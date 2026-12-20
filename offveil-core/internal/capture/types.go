package capture

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"time"
)

// AdapterName is the cosmetic Wintun adapter name (stable GUID via tunnel type).
const (
	AdapterName = "offveil"
	TunnelType  = "offveil"
	TunIPv4     = "10.87.0.1/30"
	TunIPv6     = "fd87:6f66:7665::1/126"
	DefaultMTU  = 1280
)

// ResolveFunc resolves a hostname to addresses (prefer DoH from internal/dns).
type ResolveFunc func(ctx context.Context, host string) ([]netip.Addr, error)

// Config controls capture bring-up.
type Config struct {
	// Allowlist is optional extra destinations (host or prefix). Never default-route.
	Allowlist []netip.Prefix
	// ResolveHosts are A/AAAA lookup seeds merged into allowlist.
	ResolveHosts []string
	// Resolve overrides system DNS for ResolveHosts (DoH).
	Resolve ResolveFunc
	// ApplyRoutes installs host/prefix routes into the TUN. If false, only adapter+snapshot.
	ApplyRoutes bool
	// SkipAdapter leaves the TUN to sing-box (contracts.md §6.1). Snapshot + resolve only.
	// Darwin always behaves as SkipAdapter (no Wintun).
	SkipAdapter bool
	// SplitDefault means the external dataplane already captures public traffic;
	// seed host routes and later prefix expansion are unnecessary.
	SplitDefault bool
	MTU          int
}

// DefaultConfig returns capture defaults. Engine fills resolve hosts from the ruleset.
func DefaultConfig() Config {
	return Config{
		Allowlist:    nil, // filled by resolve + optional seed
		ResolveHosts: nil,
		ApplyRoutes:  true,
		MTU:          DefaultMTU,
	}
}

// Snapshot is a multi-adapter fail-safe picture taken before mutating routes.
type Snapshot struct {
	TakenAt  time.Time     `json:"taken_at"`
	Egress   *EgressInfo   `json:"egress,omitempty"`
	Adapters []AdapterInfo `json:"adapters"`
}

// AdapterInfo describes one NIC at snapshot time.
type AdapterInfo struct {
	Name         string   `json:"name"`
	Description  string   `json:"description,omitempty"`
	IfIndex      uint32   `json:"if_index"`
	LUID         uint64   `json:"luid"`
	OperStatus   string   `json:"oper_status"`
	IPv4Metric   uint32   `json:"ipv4_metric,omitempty"`
	Gateways     []string `json:"gateways,omitempty"`
	UnicastAddrs []string `json:"unicast,omitempty"`
	Virtual      bool     `json:"virtual,omitempty"`
	IsTUNLike    bool     `json:"is_tun_like,omitempty"`
}

// EgressInfo selects physical outbound binding: ByeDPI's source IP and
// sing-box's direct interface must agree before capture routes are installed.
type EgressInfo struct {
	Name    string `json:"name"`
	IfIndex uint32 `json:"if_index"`
	LUID    uint64 `json:"luid"`
	Gateway string `json:"gateway,omitempty"`
	IPv4    string `json:"ipv4,omitempty"`
}

// Info is runtime capture status surfaced via engine/status.
type Info struct {
	AdapterName   string      `json:"adapter_name"`
	LUID          uint64      `json:"luid,omitempty"`
	IPv4          string      `json:"ipv4,omitempty"`
	MTU           int         `json:"mtu,omitempty"`
	RoutesApplied int         `json:"routes_applied"`
	RoutePrefixes []string    `json:"route_prefixes,omitempty"`
	Egress        *EgressInfo `json:"egress,omitempty"`
	WintunVersion string      `json:"wintun_version,omitempty"`
	DLLPath       string      `json:"dll_path,omitempty"`
	Snapshot      *Snapshot   `json:"snapshot,omitempty"`
}

// Session is an active capture stack (adapter + optional selected routes).
type Session interface {
	Info() Info
	Close() error
	// AddPrefixes installs extra destination prefixes (domain expand).
	// Already-present prefixes are skipped. Returns how many were newly added.
	AddPrefixes(prefixes []netip.Prefix) (added int, err error)
	// AttachAdapter binds to an existing Wintun (sing-box TUN) by friendly name
	// so later AddPrefixes can install extra /32s. No-op if this session owns the adapter.
	AttachAdapter(name string) error
}

// NeedsPrefixExpansion defaults to true for sessions that install per-host
// routes. Split-default backends can opt out without disabling DNS observation.
func NeedsPrefixExpansion(s Session) bool {
	if capability, ok := s.(interface{ NeedsPrefixExpansion() bool }); ok {
		return capability.NeedsPrefixExpansion()
	}
	return true
}

// ResolveHostsToPrefixes returns /32 IPv4 and /128 IPv6 destination prefixes.
// If resolve is nil, falls back to net.LookupIP (system DNS - avoid in production).
// Lookups run in parallel; overall budget is 12s so a hung resolver cannot stall engine start.
func ResolveHostsToPrefixes(hosts []string, resolve ResolveFunc) ([]netip.Prefix, error) {
	if len(hosts) == 0 {
		return nil, nil
	}
	var firstErr error
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()

	type one struct {
		addrs []netip.Addr
		err   error
	}
	ch := make(chan one, len(hosts))
	var wg sync.WaitGroup
	for _, h := range hosts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var addrs []netip.Addr
			var err error
			if resolve != nil {
				addrs, err = resolve(ctx, h)
			} else {
				addrs, err = systemLookup(ctx, h)
			}
			ch <- one{addrs: addrs, err: err}
		}()
	}
	go func() {
		wg.Wait()
		close(ch)
	}()

	var out []netip.Prefix
	for r := range ch {
		if r.err != nil {
			if firstErr == nil {
				firstErr = r.err
			}
			continue
		}
		for _, addr := range r.addrs {
			if !addr.IsValid() {
				continue
			}
			addr = addr.Unmap()
			out = append(out, netip.PrefixFrom(addr, addr.BitLen()))
		}
	}
	if len(out) == 0 && firstErr != nil {
		return nil, firstErr
	}
	return out, nil
}

func systemLookup(ctx context.Context, host string) ([]netip.Addr, error) {
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	var out []netip.Addr
	for _, ip := range ips {
		if ip.IsValid() {
			out = append(out, ip.Unmap())
		}
	}
	return out, nil
}

// BuildAllowlist merges static + resolved hosts and applies exclude filter.
func BuildAllowlist(cfg Config) ([]netip.Prefix, error) {
	merged := append([]netip.Prefix{}, cfg.Allowlist...)
	if len(cfg.ResolveHosts) > 0 && !(cfg.SkipAdapter && cfg.SplitDefault) {
		resolved, err := ResolveHostsToPrefixes(cfg.ResolveHosts, cfg.Resolve)
		if err != nil && len(merged) == 0 {
			return nil, err
		}
		merged = append(merged, resolved...)
	}
	return FilterAllowlist(merged, DefaultExcludePrefixes()), nil
}
