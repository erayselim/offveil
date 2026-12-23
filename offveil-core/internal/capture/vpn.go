package capture

import (
	"net/netip"
	"strings"
)

// linkKind says what an interface is, never whose product it is.
type linkKind int

const (
	linkPhysical linkKind = iota // real network hardware, or unknown
	linkTunnel                   // a point-to-point tunnel by type
	linkDialUp                   // PPP: either a VPN or the internet line itself
	linkVirtual                  // software Ethernet: a VPN, or a switch over real hardware
)

type vpnLink struct {
	kind linkKind
	own  bool   // offveil's adapter
	mac  string // empty when it has none
}

type vpnRoute struct {
	dst     netip.Prefix
	link    uint64
	gateway bool // has a next hop, unlike an on-link route
	metric  uint32
}

// fullTunnelVPN reports whether a VPN carries the computer's IPv4 internet
// traffic once offveil's own routes are left out. It looks at the result of
// the routing table, so one default route, two halves and many smaller pieces
// are the same thing, and a split tunnel or a virtual machine's network is not.
func fullTunnelVPN(routes []vpnRoute, links map[uint64]vpnLink) bool {
	id, ok := internetLink(routes, links)
	if !ok {
		return false
	}
	link := links[id]
	switch link.kind {
	case linkTunnel:
		return true
	case linkDialUp:
		// A VPN reaches its server around itself; a dial-up line has no server.
		return anyRoute(routes, func(r vpnRoute) bool {
			return r.link != id && !links[r.link].own && r.gateway && r.dst.Bits() == 32
		})
	case linkVirtual:
		for _, other := range links {
			if other.kind == linkPhysical && link.mac != "" && other.mac == link.mac {
				return false // a switch, bridge or team that speaks for this hardware
			}
		}
		// Without another way out this is the computer's only uplink.
		return anyRoute(routes, func(r vpnRoute) bool {
			return r.link != id && !links[r.link].own && r.gateway
		})
	}
	return false
}

func anyRoute(routes []vpnRoute, match func(vpnRoute) bool) bool {
	for _, r := range routes {
		if match(r) {
			return true
		}
	}
	return false
}

// internetLink is the interface that carries most public IPv4 addresses,
// measured with one address in each public /8.
func internetLink(routes []vpnRoute, links map[uint64]vpnLink) (uint64, bool) {
	carried, total := map[uint64]int{}, 0
	for first := 1; first < 224; first++ {
		if first == 10 || first == 127 {
			continue
		}
		total++
		dst := netip.AddrFrom4([4]byte{byte(first), 77, 77, 77})
		var best *vpnRoute
		for i := range routes {
			r := &routes[i]
			if links[r.link].own || !r.dst.Contains(dst) {
				continue
			}
			if best == nil || r.dst.Bits() > best.dst.Bits() || r.dst.Bits() == best.dst.Bits() && r.metric < best.metric {
				best = r
			}
		}
		if best != nil {
			carried[best.link]++
		}
	}
	for id, n := range carried {
		if n*2 > total {
			return id, true
		}
	}
	return 0, false
}

type namedRoute struct {
	dst     netip.Prefix
	device  string
	gateway bool
}

// parseNetstat reads the IPv4 table of BSD `netstat -rn -f inet`. Scoped routes
// only serve sockets that are already bound to their interface.
func parseNetstat(out string) []namedRoute {
	var routes []namedRoute
	for line := range strings.Lines(out) {
		f := strings.Fields(line)
		if len(f) < 4 || strings.ContainsAny(f[2], "IRB") {
			continue
		}
		dst, ok := parseBSDPrefix(f[0])
		if !ok {
			continue
		}
		routes = append(routes, namedRoute{dst: dst, device: f[3], gateway: strings.Contains(f[2], "G")})
	}
	return routes
}

// parseBSDPrefix expands netstat's short forms: default, 128.0/1, 10, 192.0.2.1.
func parseBSDPrefix(s string) (netip.Prefix, bool) {
	if s == "default" {
		s = "0/0"
	}
	addr, bits, cut := strings.Cut(s, "/")
	parts := strings.Split(addr, ".")
	if len(parts) > 4 {
		return netip.Prefix{}, false
	}
	if !cut {
		bits = [...]string{"8", "16", "24", "32"}[len(parts)-1]
	}
	for len(parts) < 4 {
		parts = append(parts, "0")
	}
	prefix, err := netip.ParsePrefix(strings.Join(parts, ".") + "/" + bits)
	return prefix, err == nil
}

// bsdLinkKind classifies a macOS device. Everything that is not a tunnel can
// only be the uplink or a virtual machine's network.
func bsdLinkKind(device string) linkKind {
	switch {
	case strings.HasPrefix(device, "utun"), strings.HasPrefix(device, "ipsec"), strings.HasPrefix(device, "gif"):
		return linkTunnel
	case strings.HasPrefix(device, "ppp"):
		return linkDialUp
	}
	return linkPhysical
}
