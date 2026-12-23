package tunnel

import (
	"net/netip"
	"testing"

	"github.com/erayselim/offveil/offveil-core/internal/capture"
)

type testRoute struct {
	dst    netip.Prefix
	via    string
	metric int
}

// subtract splits prefix into the largest pieces that avoid every exclusion,
// the way the gateway turns route_exclude_address into installed routes.
func subtract(prefix netip.Prefix, exclude []netip.Prefix) []netip.Prefix {
	touched := false
	for _, ex := range exclude {
		if ex.Bits() <= prefix.Bits() && ex.Contains(prefix.Addr()) {
			return nil
		}
		touched = touched || prefix.Contains(ex.Addr())
	}
	if !touched {
		return []netip.Prefix{prefix}
	}
	bits := prefix.Bits() + 1
	upper := prefix.Addr().As4()
	upper[(bits-1)/8] |= 1 << (7 - (bits-1)%8)
	return append(subtract(netip.PrefixFrom(prefix.Addr(), bits), exclude),
		subtract(netip.PrefixFrom(netip.AddrFrom4(upper), bits), exclude)...)
}

// nextInterface is the system's choice: longest prefix, then lowest metric.
func nextInterface(table []testRoute, dst netip.Addr) string {
	var best *testRoute
	for i := range table {
		r := &table[i]
		if r.dst.Contains(dst) && (best == nil || r.dst.Bits() > best.dst.Bits() ||
			r.dst.Bits() == best.dst.Bits() && r.metric < best.metric) {
			best = r
		}
	}
	if best == nil {
		return ""
	}
	return best.via
}

// Why the engine keeps this gateway closed next to a full-tunnel VPN: its
// routes are longer than the VPN's, and it sends what it captures out of the
// physical interface. A user's traffic would silently leave the VPN.
func TestGatewayTakesTrafficOutOfAFullTunnelVPN(t *testing.T) {
	adapters := []capture.AdapterInfo{
		{Name: "Ethernet", OperStatus: "up", IPv4Metric: 25, Gateways: []string{"192.0.2.1"}, UnicastAddrs: []string{"192.0.2.10"}},
		{Name: "vpn", OperStatus: "up", IPv4Metric: 1, Virtual: true, Gateways: []string{"0.0.0.0"}, UnicastAddrs: []string{"10.8.0.2"}},
	}
	egress := capture.PickEgress(adapters)
	p := selectiveParams(nil)
	p.EgressInterface = egress.Name
	build, err := BuildSingBox(p)
	if err != nil {
		t.Fatal(err)
	}
	cfg := decodeConfig(t, build.JSON)
	var exit map[string]any
	for _, out := range cfg["outbounds"].([]any) {
		if out := out.(map[string]any); out["tag"] == "direct" {
			exit = out
		}
	}
	var tun map[string]any
	for _, in := range cfg["inbounds"].([]any) {
		if in := in.(map[string]any); in["type"] == "tun" {
			tun = in
		}
	}
	prefixes := func(key string) (out []netip.Prefix) {
		for _, raw := range tun[key].([]any) {
			out = append(out, netip.MustParsePrefix(raw.(string)))
		}
		return out
	}
	var gateway []testRoute
	for _, wanted := range prefixes("route_address") {
		for _, piece := range subtract(wanted, prefixes("route_exclude_address")) {
			gateway = append(gateway, testRoute{piece, "offveil", 5})
		}
	}
	for name, vpn := range map[string][]string{
		"one default route": {"0.0.0.0/0"},
		"two halves":        {"0.0.0.0/1", "128.0.0.0/1"},
	} {
		table := []testRoute{{netip.MustParsePrefix("0.0.0.0/0"), "Ethernet", 25}}
		for _, raw := range vpn {
			table = append(table, testRoute{netip.MustParsePrefix(raw), "vpn", 0})
		}
		for _, dst := range []string{"8.7.6.5", "198.51.100.7", "203.0.113.9"} {
			addr := netip.MustParseAddr(dst)
			if got := nextInterface(table, addr); got != "vpn" {
				t.Fatalf("%s: without offveil %s leaves over %q", name, dst, got)
			}
			if got := nextInterface(append(table, gateway...), addr); got != "offveil" || exit["bind_interface"] != "Ethernet" {
				t.Fatalf("%s: %s enters %q and leaves over %v: the VPN is no longer bypassed, so the engine need not avoid it",
					name, dst, got, exit["bind_interface"])
			}
		}
	}
}
