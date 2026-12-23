package capture

import (
	"net/netip"
	"testing"
)

const (
	lan uint64 = iota + 1
	wifi
	vpn
	ours
	guest // a virtual machine's or WSL's network
)

func at(prefix string, link uint64, metric uint32) vpnRoute {
	return vpnRoute{dst: netip.MustParsePrefix(prefix), link: link, metric: metric}
}

func via(prefix string, link uint64, metric uint32) vpnRoute {
	r := at(prefix, link, metric)
	r.gateway = true
	return r
}

func TestFullTunnelVPN(t *testing.T) {
	home := []vpnRoute{via("0.0.0.0/0", lan, 25), at("192.168.1.0/24", lan, 281)}
	// offveil's routes are longer than any VPN's; they must never hide one.
	gateway := []vpnRoute{at("8.0.0.0/7", ours, 5), at("16.0.0.0/4", ours, 5), at("32.0.0.0/3", ours, 5), at("64.0.0.0/3", ours, 5),
		at("128.0.0.0/3", ours, 5), at("160.0.0.0/5", ours, 5), at("192.0.0.0/9", ours, 5), at("208.0.0.0/4", ours, 5)}
	halves := []vpnRoute{at("0.0.0.0/1", vpn, 0), at("128.0.0.0/1", vpn, 0)}
	server := via("203.0.113.5/32", lan, 25)
	hardware := vpnLink{kind: linkPhysical, mac: "nic-1"}

	for _, tc := range []struct {
		name   string
		routes []vpnRoute
		link   vpnLink
		want   bool
	}{
		{"no VPN", nil, vpnLink{}, false},
		{"tunnel adapter, one default route", []vpnRoute{at("0.0.0.0/0", vpn, 0)}, vpnLink{kind: linkTunnel}, true},
		{"tunnel adapter, two halves", halves, vpnLink{kind: linkTunnel}, true},
		{"tunnel adapter, small pieces around private ranges", []vpnRoute{at("0.0.0.0/5", vpn, 0), at("8.0.0.0/7", vpn, 0), at("12.0.0.0/6", vpn, 0),
			at("16.0.0.0/4", vpn, 0), at("32.0.0.0/3", vpn, 0), at("64.0.0.0/2", vpn, 0), at("128.0.0.0/3", vpn, 0)}, vpnLink{kind: linkTunnel}, true},
		{"software Ethernet, two halves", append([]vpnRoute{server}, halves...), vpnLink{kind: linkVirtual, mac: "made-up"}, true},
		{"system VPN over PPP", []vpnRoute{at("0.0.0.0/0", vpn, 1), server}, vpnLink{kind: linkDialUp}, true},
		{"a VPN that is not in use", []vpnRoute{at("0.0.0.0/0", vpn, 9000)}, vpnLink{kind: linkTunnel}, false},

		{"split tunnel, private networks", []vpnRoute{at("10.0.0.0/8", vpn, 0), at("172.16.0.0/12", vpn, 0)}, vpnLink{kind: linkTunnel}, false},
		{"split tunnel, some public networks", []vpnRoute{at("10.0.0.0/8", vpn, 0), at("198.51.100.0/24", vpn, 0), at("20.0.0.0/8", vpn, 0)}, vpnLink{kind: linkTunnel}, false},
		{"overlay network", []vpnRoute{at("100.64.0.0/10", vpn, 5)}, vpnLink{kind: linkTunnel}, false},
		{"virtual machine or WSL network", []vpnRoute{at("172.20.0.0/20", vpn, 5256), at("192.168.56.0/24", vpn, 281)}, vpnLink{kind: linkVirtual, mac: "guest"}, false},
		{"virtual switch over the network card", []vpnRoute{via("0.0.0.0/0", vpn, 10)}, vpnLink{kind: linkVirtual, mac: "nic-1"}, false},
		{"dial-up line", []vpnRoute{at("0.0.0.0/0", vpn, 1)}, vpnLink{kind: linkDialUp}, false},
		{"unknown adapter", halves, vpnLink{}, false},
	} {
		for _, running := range []bool{false, true} {
			routes := append(append([]vpnRoute(nil), home...), tc.routes...)
			routes = append(routes, at("172.24.0.0/20", guest, 5256))
			if running {
				routes = append(routes, gateway...)
			}
			links := map[uint64]vpnLink{lan: hardware, vpn: tc.link, guest: {kind: linkVirtual, mac: "guest-2"}, ours: {kind: linkTunnel, own: true}}
			if got := fullTunnelVPN(routes, links); got != tc.want {
				t.Errorf("%s, gateway running=%v: got %v", tc.name, running, got)
			}
		}
	}
}

func TestOwnAdapterIsNeverAVPN(t *testing.T) {
	links := map[uint64]vpnLink{lan: {}, ours: {kind: linkTunnel, own: true}}
	routes := []vpnRoute{via("0.0.0.0/0", lan, 25), at("0.0.0.0/1", ours, 0), at("128.0.0.0/1", ours, 0)}
	if fullTunnelVPN(routes, links) {
		t.Fatal("offveil took its own adapter for a VPN")
	}
	if fullTunnelVPN(routes[1:], links) {
		t.Fatal("a lost uplink turned offveil's adapter into a VPN")
	}
}

// The physical default route is gone in both cases, for opposite reasons.
func TestOnlyDefaultRouteOnSoftwareEthernet(t *testing.T) {
	links := map[uint64]vpnLink{lan: {mac: "nic-1"}, vpn: {kind: linkVirtual, mac: "made-up"}}
	uplink := []vpnRoute{via("0.0.0.0/0", vpn, 25)}
	if fullTunnelVPN(uplink, links) {
		t.Fatal("the only uplink of a computer was taken for a VPN")
	}
	if !fullTunnelVPN(append(uplink, via("203.0.113.5/32", lan, 25)), links) {
		t.Fatal("a VPN that replaced the default route was missed")
	}
}

func TestSwitchingUplinksIsNotAVPN(t *testing.T) {
	links := map[uint64]vpnLink{lan: {mac: "nic-1"}, wifi: {mac: "nic-2"}}
	if fullTunnelVPN([]vpnRoute{via("0.0.0.0/0", lan, 25), via("0.0.0.0/0", wifi, 5)}, links) || fullTunnelVPN(nil, links) {
		t.Fatal("ordinary hardware was taken for a VPN")
	}
}

func TestBSDRoutes(t *testing.T) {
	const header = "Routing tables\n\nInternet:\nDestination        Gateway            Flags               Netif Expire\n"
	const physical = "default            192.0.2.1          UGScIg                en0\n127                127.0.0.1          UCS                   lo0\n192.0.2            link#14            UCS                   en0      !\n192.0.2.1/32       link#14            UCS                   en0      !\n"
	for name, tc := range map[string]struct {
		table string
		want  bool
	}{
		"no VPN":            {"default            192.0.2.1          UGScg                 en0\n", false},
		"one default route": {"default            link#22            UCSg                utun4\n" + physical, true},
		"two halves":        {"0/1                10.8.0.1           UGScg               utun4\n128.0/1            10.8.0.1           UGSc                utun4\ndefault            192.0.2.1          UGScg                 en0\n", true},
		"split tunnel":      {"default            192.0.2.1          UGScg                 en0\n10                 10.8.0.1           UGSc                utun4\n172.16/12          10.8.0.1           UGSc                utun4\n", false},
		"offveil only":      {"default            192.0.2.1          UGScg                 en0\n0/1                10.87.0.1          UGSc                utun9\n128.0/1            10.87.0.1          UGSc                utun9\n", false},
		"system VPN":        {"default            ppp0               UCSg                 ppp0\n203.0.113.5        192.0.2.1          UGHS                  en0\n", true},
	} {
		ids := map[string]uint64{"en0": lan, "utun4": vpn, "ppp0": guest, "utun9": ours, "lo0": wifi}
		links := map[uint64]vpnLink{}
		for device, id := range ids {
			links[id] = vpnLink{kind: bsdLinkKind(device), own: id == ours}
		}
		var routes []vpnRoute
		for _, r := range parseNetstat(header + tc.table) {
			routes = append(routes, vpnRoute{dst: r.dst, link: ids[r.device], gateway: r.gateway})
		}
		if got := fullTunnelVPN(routes, links); got != tc.want || len(routes) == 0 {
			t.Errorf("%s: got %v from %+v", name, got, routes)
		}
	}
	for short, want := range map[string]string{"default": "0.0.0.0/0", "128.0/1": "128.0.0.0/1", "10": "10.0.0.0/8", "192.0.2": "192.0.2.0/24", "192.0.2.7": "192.0.2.7/32"} {
		if got, ok := parseBSDPrefix(short); !ok || got.String() != want {
			t.Errorf("%s -> %v", short, got)
		}
	}
	for _, bad := range []string{"", "Destination", "1.2.3.4.5", "10/99"} {
		if got, ok := parseBSDPrefix(bad); ok {
			t.Errorf("%q -> %v", bad, got)
		}
	}
}
