package dns

import (
	"context"
	"fmt"
	"net"
	"net/netip"
)

// PoisonError is returned when a resolution yields a known censorship fingerprint.
type PoisonError struct {
	Host  string
	Addr  netip.Addr
	ID    string
	Via   string
	Class string // contracts.md: dns_poison
}

func (e *PoisonError) Error() string {
	return fmt.Sprintf("dns_poison host=%s addr=%s fingerprint=%s via=%s", e.Host, e.Addr, e.ID, e.Via)
}

const defaultStubIP = "127.0.0.1"

// QueryObserver is called for each stub question name (domain expand).
// Must not block; engine runs expand work asynchronously.
type QueryObserver func(host string)

// Config controls the DNS protection stack.
type Config struct {
	// Context cancels DNS startup before system DNS/NRPT changes are applied (optional).
	Context context.Context
	// Client shares bootstrap DNS answers/connections with the live stub.
	// The session owns it and closes it during shutdown. Nil creates a client.
	Client *DoHClient
	// ListenAddr is the preferred stub address (default 127.0.0.1:53). Windows
	// moves to another loopback address when the port is taken; Info has the
	// one in use.
	ListenAddr string
	// ApplyLeakGuard rewrites TUN (+ egress) DNS to the stub and restores on Close.
	// Default false: catch-all NRPT (".") is the primary steering path. Rewriting
	// the physical NIC to 127.0.0.1 surprises users and leaves crash leftovers.
	ApplyLeakGuard bool
	// TunLUID is the offveil Wintun LUID (required when ApplyLeakGuard).
	TunLUID uint64
	// EgressLUID is the physical NIC LUID to pin away from ISP DNS (optional).
	EgressLUID uint64
	// NRPTSuffixes steers system DNS at the local DoH stub.
	// Windows: Name Resolution Policy (no ipconfig rewrite). Use NRPTCatchAll
	// (".") for system-wide DoH; other entries become apex + suffix namespaces.
	// Darwin: networksetup -setdnsservers on Wi-Fi / Ethernet / Thunderbolt
	// (not utun / VPN). Snapshot is written first; restore uses the old list
	// or empty. /etc/resolver/ is never used.
	NRPTSuffixes []string
	// OnQuery observes client lookups for legacy CDN auto-expand (optional).
	OnQuery QueryObserver

	// PublicSuffixes are never resolved by the local network, whatever DNS
	// suffix it announces.
	PublicSuffixes []string

	system *systemSteering
	lan    func() []lanAdapter
}

// DefaultConfig returns DoH stub defaults.
func DefaultConfig() Config {
	return Config{
		ListenAddr:     "127.0.0.1:53",
		ApplyLeakGuard: false,
	}
}

// Info is runtime DNS status for engine/status.
type Info struct {
	ListenAddr     string   `json:"listen_addr"`
	DoHEndpoints   []string `json:"doh_endpoints,omitempty"`
	StubUp         bool     `json:"stub_up"`
	LeakGuard      bool     `json:"leak_guard"`
	NRPT           bool     `json:"nrpt,omitempty"`     // Windows NRPT or Darwin networksetup applied
	Steering       string   `json:"steering,omitempty"` // checking | ok | failed | unreached | policy | vpn
	PoisonHits     int      `json:"poison_hits"`
	PreferredDoH   string   `json:"preferred_doh,omitempty"`
	IPv4Only       bool     `json:"ipv4_only,omitempty"`
	Queries        uint64   `json:"queries"`
	PlainFallbacks uint64   `json:"plain_fallbacks"`
	DoHMode        string   `json:"doh_mode,omitempty"`         // doh | plain_skip | recovering
	Transport      string   `json:"transport,omitempty"`        // doh_primary | doh_alt | dot | plain
	LastErrorClass string   `json:"last_error_class,omitempty"` // PII-free failure class
	LastPoisonID   string   `json:"last_poison_id,omitempty"`
	LastPoisonHost string   `json:"last_poison_host,omitempty"`
}

// Session is an active DoH stub + optional leak-guard.
type Session interface {
	Info() Info
	Client() *DoHClient
	Close() error
}

// ProbeSystemDNS resolves host via the OS resolver and checks poison fingerprints.
// Used for diagnostics / probe class dns_poison (contracts.md §4).
func ProbeSystemDNS(ctx context.Context, host string, poison *PoisonSet) (addrs []netip.Addr, poisonID string, err error) {
	if poison == nil {
		poison = DefaultPoisonSet()
	}
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, "", err
	}
	for _, ip := range ips {
		ip4 := ip.IP.To4()
		if ip4 == nil {
			continue
		}
		addr := netip.AddrFrom4([4]byte{ip4[0], ip4[1], ip4[2], ip4[3]})
		addrs = append(addrs, addr)
		if id, hit := poison.Match(addr); hit {
			return addrs, id, nil
		}
	}
	return addrs, "", nil
}
