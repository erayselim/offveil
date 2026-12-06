package tunnel

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"strconv"
	"strings"

	"github.com/erayselim/offveil/offveil-core/internal/ruleset"
	"github.com/erayselim/offveil/offveil-core/internal/udp"
)

const defaultTUNAddress = "10.87.0.1/30"

// sing-box terminates TCP from the TUN, so this MTU only sizes the virtual
// link between applications and the gateway. Larger frames cut per-packet
// cost; WireGuard keeps its own 1280 inner MTU. Darwin's utun loses
// throughput above 4064 (see sing-box tun inbound defaults).
var defaultTUNMTU = func() int {
	if runtime.GOOS == "darwin" {
		return 4064
	}
	return 9000
}()

// SplitDefaultCIDRs is a TUN split-default (not 0.0.0.0/0). Captures public
// IPv4 for local desync; WARP stays selective via route rules.
func SplitDefaultCIDRs() []string {
	return []string{"0.0.0.0/1", "128.0.0.0/1"}
}

// tunInterfaceName is the sing-box tun.interface_name.
// Darwin rejects names like "offveil" / "tun0" ("bad tun name"); empty lets
// sing-box pick utunN. Windows keeps the Wintun friendly name.
func tunInterfaceName(name string) string {
	if runtime.GOOS == "darwin" {
		return ""
	}
	if name == "" {
		return "offveil"
	}
	return name
}

// Windows keeps system TCP but uses gVisor UDP reassembly. The pinned system
// UDP stack drops IPv4 fragments; at MTU 1280 even a 1300-byte datagram fails.
// Darwin needs gVisor for its TCP path too.
func tunStack() string {
	if runtime.GOOS == "windows" {
		return "mixed"
	}
	if runtime.GOOS == "darwin" {
		return "gvisor"
	}
	return "system"
}

// SingBoxBuild is the generated selective tunnel config + metadata.
type SingBoxBuild struct {
	Provider ProviderID
	JSON     []byte
}

// BuildParams is the full sing-box generator input (SOCKS + optional TUN dataplane).
type BuildParams struct {
	NetworkMode   bool
	ProviderOnly  bool
	NetworkRoutes []ruleset.RouteRule
	// UpstreamSOCKS is the already verified remote provider, never a public endpoint.
	UpstreamSOCKS    string
	Provider         ProviderID
	WARP             *WARPProfile
	Reality          *RealityCredentials
	ListenIP         string
	ListenPort       int
	TunnelDomains    []string
	DirectDomains    []string
	ProtectedDomains []string
	EnableTUN        bool
	TUNInterface     string
	TUNAddress       string
	TUNAddress6      string
	TUNMTU           int
	RouteCIDRs       []string
	ExcludeCIDRs     []string
	// EgressInterface pins direct traffic to the physical interface selected
	// before TUN creation. The loopback ByeDPI outbound must remain unpinned.
	EgressInterface string
	// AllowlistOutbound tags the SOCKS-only (no TUN) path: "desync" or "tunnel".
	AllowlistOutbound string
	DesyncSOCKSHost   string
	DesyncSOCKSPort   int
	// SpecialDomains are legacy explicit UDP routes.
	SpecialDomains []string
	DNSAddress     string

	// Selective is the 1.1 single-gateway policy (see selective_config.go).
	Selective bool
	// DesyncFallback replaces the local ByeDPI SOCKS outbound with sing-box's
	// built-in TLS record fragmentation over direct egress.
	DesyncFallback     bool
	Groups             []GroupRoute
	GroupPaths         map[string]string
	ExcludeSuffixes    []string
	QuicRejectSuffixes []string
	// QuicRejectAll drops non-excluded IPv4 QUIC so general traffic falls back
	// to TCP/443 desync when the network filters QUIC Initial packets.
	QuicRejectAll   bool
	ClashController string
	ClashSecret     string
	// WARPPeerOverride redirects the WireGuard peer to a local loopback relay
	// (e.g. pre-handshake UDP noise) while route exclusions keep the real IP.
	WARPPeerOverride string
	// SplitTunnelMode is "", "all", "inclusive", or "exclusive".
	SplitTunnelMode string
	// SplitRuleSetPath is the local sing-box source rule-set JSON path for
	// active per-app split tunneling.
	SplitRuleSetPath string
}

// BuildSingBoxConfig produces a selective SOCKS→tunnel config (no TUN).
// Peer/outbound never installs a full default-route; route.final = direct.
func BuildSingBoxConfig(provider ProviderID, warp *WARPProfile, reality *RealityCredentials, listenIP string, listenPort int, tunnelDomains, directDomains []string) (*SingBoxBuild, error) {
	return BuildSingBox(BuildParams{
		Provider:      provider,
		WARP:          warp,
		Reality:       reality,
		ListenIP:      listenIP,
		ListenPort:    listenPort,
		TunnelDomains: tunnelDomains,
		DirectDomains: directDomains,
	})
}

// BuildSingBox produces SOCKS + optional TUN inbound. TUN uses auto_route with
// route_address only (never 0.0.0.0/0). Empty TUN CIDRs become split-default
// (0.0.0.0/1 + 128.0.0.0/1) for local HTTPS desync — not full WARP.
func BuildSingBox(p BuildParams) (*SingBoxBuild, error) {
	if p.Selective && !p.ProviderOnly {
		return buildSelectiveConfig(p)
	}
	if p.NetworkMode || p.Selective {
		return buildNetworkConfig(p)
	}
	if p.ListenIP == "" {
		p.ListenIP = "127.0.0.1"
	}
	if p.ListenPort == 0 {
		p.ListenPort = 18081
	}
	if !p.EnableTUN && len(p.TunnelDomains) == 0 {
		p.TunnelDomains = DefaultTunnelDomains()
	}
	if len(p.DirectDomains) == 0 {
		p.DirectDomains = DefaultDirectDomains()
	}
	if len(p.ProtectedDomains) == 0 {
		p.ProtectedDomains = defaultProtectedDomains()
	}
	allowOut := strings.ToLower(strings.TrimSpace(p.AllowlistOutbound))
	if allowOut == "" {
		if p.Provider == ProviderDesync {
			allowOut = "desync"
		} else {
			allowOut = "tunnel"
		}
	}
	if p.Provider == "" {
		if allowOut == "desync" || p.EnableTUN {
			p.Provider = ProviderDesync
		}
	}

	if p.EnableTUN {
		if p.TUNInterface == "" {
			p.TUNInterface = "offveil"
		}
		if p.TUNAddress == "" {
			p.TUNAddress = defaultTUNAddress
		}
		if p.TUNMTU <= 0 {
			p.TUNMTU = defaultTUNMTU
		}
		if _, err := netip.ParsePrefix(p.TUNAddress); err != nil {
			return nil, fmt.Errorf("invalid TUN address: %w", err)
		}
		if p.EgressInterface != "" && strings.EqualFold(p.EgressInterface, p.TUNInterface) {
			return nil, fmt.Errorf("physical egress must not be the TUN interface")
		}
		p.RouteCIDRs = FilterRouteCIDRs(p.RouteCIDRs, p.ExcludeCIDRs, p.WARP, p.TUNAddress)
		if len(p.RouteCIDRs) == 0 {
			p.RouteCIDRs = FilterRouteCIDRs(SplitDefaultCIDRs(), p.ExcludeCIDRs, p.WARP, p.TUNAddress)
		}
		if len(p.RouteCIDRs) == 0 {
			return nil, fmt.Errorf("tun enabled but no public route CIDRs (refusing default-route)")
		}
	}

	inbounds := []any{
		map[string]any{
			"type":        "socks",
			"tag":         "socks-in",
			"listen":      p.ListenIP,
			"listen_port": p.ListenPort,
		},
	}
	if p.EnableTUN {
		tunIn := map[string]any{
			"type":                  "tun",
			"tag":                   "tun-in",
			"address":               []string{p.TUNAddress},
			"mtu":                   p.TUNMTU,
			"auto_route":            true,
			"strict_route":          false,
			"route_address":         p.RouteCIDRs,
			"route_exclude_address": routeExcludeAddresses(p),
			"stack":                 tunStack(),
		}
		if name := tunInterfaceName(p.TUNInterface); name != "" {
			tunIn["interface_name"] = name
		}
		inbounds = append(inbounds, tunIn)
	}

	direct := map[string]any{"type": "direct", "tag": "direct"}
	if p.EgressInterface != "" {
		direct["bind_interface"] = p.EgressInterface
	}
	cfg := map[string]any{
		"log": map[string]any{
			"level":     "warn",
			"timestamp": true,
		},
		"dns": map[string]any{
			"servers": []any{
				map[string]any{
					"type":        "https",
					"tag":         "doh",
					"server":      "1.1.1.1",
					"server_port": 443,
					"path":        "/dns-query",
				},
			},
			"final":    "doh",
			"strategy": "ipv4_only",
		},
		"inbounds": inbounds,
		"outbounds": []any{
			direct,
		},
		"route": map[string]any{
			"auto_detect_interface":   true,
			"default_domain_resolver": "doh",
			"final":                   "direct",
			"rules": []any{
				map[string]any{"action": "sniff"},
				map[string]any{"protocol": "dns", "action": "hijack-dns"},
			},
		},
	}
	if p.DNSAddress != "" {
		host, portText, err := net.SplitHostPort(p.DNSAddress)
		if err != nil {
			return nil, fmt.Errorf("invalid core DNS address")
		}
		addr, err := netip.ParseAddr(host)
		port, portErr := strconv.Atoi(portText)
		if err != nil || !addr.IsLoopback() || portErr != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("core DNS must use a loopback IP and valid port")
		}
		// Literal loopback avoids bootstrap DNS and bypasses the TUN. Core's
		// DoH bootstrap IPs are independently excluded from capture routes.
		// Leave this dialer unpinned, like the local ByeDPI SOCKS connection.
		cfg["dns"].(map[string]any)["servers"] = []any{map[string]any{
			"type": "tcp", "tag": "doh", "server": addr.String(), "server_port": port,
		}}
	}

	route := cfg["route"].(map[string]any)
	rules := route["rules"].([]any)
	if p.EnableTUN {
		prefix, _ := netip.ParsePrefix(p.TUNAddress)
		// A destination owned by this TUN must never re-enter its own direct
		// outbound. DNS to the peer is already handled by hijack-dns above.
		rules = append(rules, map[string]any{
			"ip_cidr": []string{prefix.Masked().String()},
			"action":  "reject", "method": "drop",
		})
	}
	// Explicit DIRECT exceptions also apply to QUIC (HTTP/3), after loop guard.
	rules = append(rules,
		map[string]any{"domain_suffix": p.DirectDomains, "outbound": "direct"},
		map[string]any{"ip_is_private": true, "outbound": "direct"},
	)
	quic := udp.QuicRejectRule()
	quic["domain_suffix"] = p.ProtectedDomains
	route["rules"] = append(rules, quic)

	if p.EnableTUN || p.Provider == ProviderDesync {
		prependDesyncOutbound(cfg, p)
	}

	switch p.Provider {
	case ProviderDesync:
		appendPolicyRules(cfg, p, "desync")

	case ProviderWARP:
		if p.WARP == nil {
			return nil, fmt.Errorf("warp profile required")
		}
		epHost, epPort := splitHostPort(p.WARP.EndpointHost, 2408)
		// Prefer IPv4 endpoint when available (avoids DoH dependency for engage.).
		if p.WARP.EndpointIPv4 != "" {
			h, pport := splitHostPort(p.WARP.EndpointIPv4, 2408)
			epHost, epPort = h, pport
		}
		addr := p.WARP.AddressIPv4
		if !strings.Contains(addr, "/") {
			addr = addr + "/32"
		}
		addresses := []string{addr}
		if p.WARP.AddressIPv6 != "" {
			v6 := p.WARP.AddressIPv6
			if !strings.Contains(v6, "/") {
				v6 = v6 + "/128"
			}
			addresses = append(addresses, v6)
		}
		peer := map[string]any{
			"address":     epHost,
			"port":        epPort,
			"public_key":  p.WARP.PeerPublicKey,
			"allowed_ips": []string{"0.0.0.0/0", "::/0"}, // within WG; routing stays selective via rules
			"reserved":    []int{int(p.WARP.Reserved[0]), int(p.WARP.Reserved[1]), int(p.WARP.Reserved[2])},
		}
		cfg["endpoints"] = []any{
			map[string]any{
				"type":        "wireguard",
				"tag":         "tunnel",
				"system":      false, // userspace WG - capture TUN is the sing-box tun inbound
				"mtu":         1280,
				"address":     addresses,
				"private_key": p.WARP.PrivateKey,
				"peers":       []any{peer},
			},
		}
		appendPolicyRules(cfg, p, "tunnel")

	case ProviderReality:
		if p.Reality == nil {
			return nil, fmt.Errorf("reality credentials required")
		}
		outbounds := cfg["outbounds"].([]any)
		outbounds = append([]any{
			map[string]any{
				"type":        "vless",
				"tag":         "tunnel",
				"server":      p.Reality.Server,
				"server_port": p.Reality.ServerPort,
				"uuid":        p.Reality.UUID,
				"flow":        p.Reality.Flow,
				"tls": map[string]any{
					"enabled":     true,
					"server_name": p.Reality.ServerName,
					"utls": map[string]any{
						"enabled":     true,
						"fingerprint": "chrome",
					},
					"reality": map[string]any{
						"enabled":    true,
						"public_key": p.Reality.PublicKey,
						"short_id":   p.Reality.ShortID,
					},
				},
			},
		}, outbounds...)
		cfg["outbounds"] = outbounds
		appendPolicyRules(cfg, p, "tunnel")

	default:
		return nil, fmt.Errorf("unknown provider %q", p.Provider)
	}

	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return nil, err
	}
	return &SingBoxBuild{Provider: p.Provider, JSON: raw}, nil
}

func prependDesyncOutbound(cfg map[string]any, p BuildParams) {
	outbounds := cfg["outbounds"].([]any)
	for _, o := range outbounds {
		if m, ok := o.(map[string]any); ok && m["tag"] == "desync" {
			return
		}
	}
	if p.DesyncFallback {
		fallback := map[string]any{
			"type": "direct",
			"tag":  "desync",
		}
		if p.EgressInterface != "" {
			fallback["bind_interface"] = p.EgressInterface
		}
		cfg["outbounds"] = append([]any{fallback}, outbounds...)
		return
	}
	host := p.DesyncSOCKSHost
	port := p.DesyncSOCKSPort
	if host == "" {
		host = "127.0.0.1"
	}
	if port == 0 {
		port = 18080
	}
	cfg["outbounds"] = append([]any{
		map[string]any{
			"type":        "socks",
			"tag":         "desync",
			"server":      host,
			"server_port": port,
			"version":     "5",
		},
	}, outbounds...)
}

func appendPolicyRules(cfg map[string]any, p BuildParams, socksOutbound string) {
	rules := cfg["route"].(map[string]any)["rules"].([]any)
	if p.EnableTUN {
		// Legacy explicit tunnel suffixes apply to both TCP and UDP.
		if len(p.TunnelDomains) > 0 && (p.Provider == ProviderWARP || p.Provider == ProviderReality) {
			rules = append(rules, map[string]any{
				"domain_suffix": p.TunnelDomains,
				"outbound":      "tunnel",
			})
		}
		// Legacy explicit UDP suffix routes; all other datagrams stay direct.
		if len(p.SpecialDomains) > 0 {
			rules = append(rules, map[string]any{
				"domain_suffix": p.SpecialDomains,
				"network":       "udp",
				"outbound":      "desync",
			})
		}
		rules = append(rules, map[string]any{
			"network":  "udp",
			"outbound": "direct",
		})
		rules = append(rules, map[string]any{
			"network":  "tcp",
			"port":     443,
			"outbound": "desync",
		})
	} else if len(p.TunnelDomains) > 0 {
		rules = append(rules, map[string]any{
			"domain_suffix": p.TunnelDomains,
			"outbound":      socksOutbound,
		})
	}
	cfg["route"].(map[string]any)["rules"] = rules
}

func defaultRouteExclude() []string {
	return []string{
		"0.0.0.0/8",
		"10.0.0.0/8",
		"127.0.0.0/8",
		"169.254.0.0/16",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"224.0.0.0/4",
		"255.255.255.255/32",
		"1.1.1.1/32",
		"1.0.0.1/32",
		"8.8.8.8/32",
		"8.8.4.4/32",
		"9.9.9.9/32",
	}
}

func routeExcludeAddresses(p BuildParams) []string {
	out := append([]string{}, defaultRouteExclude()...)
	seen := map[string]struct{}{}
	for _, e := range out {
		seen[e] = struct{}{}
	}
	add := func(cidr string) {
		if cidr == "" {
			return
		}
		if _, ok := seen[cidr]; ok {
			return
		}
		seen[cidr] = struct{}{}
		out = append(out, cidr)
	}
	if p.WARP != nil {
		for _, ep := range []string{p.WARP.EndpointIPv4, p.WARP.EndpointHost} {
			host, _ := splitHostPort(ep, 2408)
			if ip, err := netip.ParseAddr(host); err == nil && ip.Is4() {
				add(netip.PrefixFrom(ip, 32).String())
			}
		}
	}
	for _, e := range p.ExcludeCIDRs {
		if n, err := normalizeCIDR(e); err == nil {
			add(n)
		}
	}
	return out
}

func isSplitDefault(p netip.Prefix) bool {
	if !p.IsValid() || !p.Addr().Is4() || p.Bits() != 1 {
		return false
	}
	a := p.Masked().Addr()
	return a.IsUnspecified() || a == netip.MustParseAddr("128.0.0.0")
}

// FilterRouteCIDRs drops default routes, private nets, public DNS, the TUN
// subnet, and the WARP endpoint so capture cannot black-hole or loop egress.
// Split-default /1 prefixes are kept (local desync capture, not 0.0.0.0/0 WARP).
func FilterRouteCIDRs(cidrs, extraExclude []string, warp *WARPProfile, tunAddr string) []string {
	exclude := map[string]struct{}{
		"1.1.1.1/32": {},
		"1.0.0.1/32": {},
		"8.8.8.8/32": {},
		"8.8.4.4/32": {},
		"9.9.9.9/32": {},
	}
	for _, e := range extraExclude {
		if p, err := normalizeCIDR(e); err == nil {
			exclude[p] = struct{}{}
		}
	}
	if tunAddr != "" {
		if p, err := netip.ParsePrefix(tunAddr); err == nil {
			exclude[p.Masked().String()] = struct{}{}
			exclude[netip.PrefixFrom(p.Addr(), 32).String()] = struct{}{}
		}
	}
	if warp != nil {
		for _, ep := range []string{warp.EndpointIPv4, warp.EndpointHost} {
			host, _ := splitHostPort(ep, 2408)
			if ip, err := netip.ParseAddr(host); err == nil && ip.Is4() {
				exclude[netip.PrefixFrom(ip, 32).String()] = struct{}{}
			}
		}
	}

	var out []string
	seen := map[string]struct{}{}
	for _, raw := range cidrs {
		p, err := normalizeCIDR(raw)
		if err != nil {
			continue
		}
		pref, err := netip.ParsePrefix(p)
		if err != nil || !pref.Addr().Is4() {
			continue
		}
		if pref.Bits() == 0 {
			continue
		}
		if !isSplitDefault(pref) {
			if pref.Addr().IsPrivate() || pref.Addr().IsLoopback() || pref.Addr().IsLinkLocalUnicast() || pref.Addr().IsMulticast() {
				continue
			}
			if _, skip := exclude[p]; skip {
				continue
			}
			if _, skip := exclude[netip.PrefixFrom(pref.Addr(), 32).String()]; skip {
				continue
			}
		}
		if _, ok := seen[p]; ok {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	return out
}

func normalizeCIDR(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", fmt.Errorf("empty")
	}
	if !strings.Contains(s, "/") {
		ip, err := netip.ParseAddr(s)
		if err != nil {
			return "", err
		}
		return netip.PrefixFrom(ip, 32).String(), nil
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return "", err
	}
	return p.Masked().String(), nil
}

func splitHostPort(hostport string, defPort int) (string, int) {
	hostport = strings.TrimSpace(hostport)
	if hostport == "" {
		return "engage.cloudflareclient.com", defPort
	}
	// Strip brackets for IPv6 literal with port.
	if h, p, err := net.SplitHostPort(hostport); err == nil {
		n, _ := strconv.Atoi(p)
		if n == 0 {
			n = defPort
		}
		return h, n
	}
	// host:port without brackets, or "ip:0" from Cloudflare.
	if i := strings.LastIndex(hostport, ":"); i > 0 {
		portStr := hostport[i+1:]
		if n, err := strconv.Atoi(portStr); err == nil {
			if n == 0 {
				n = defPort
			}
			return hostport[:i], n
		}
	}
	return hostport, defPort
}
