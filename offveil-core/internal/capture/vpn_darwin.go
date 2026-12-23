//go:build darwin

package capture

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"time"
)

// FullTunnelVPN reports whether another program's VPN carries the internet
// traffic of this computer right now.
func FullTunnelVPN() (bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/sbin/netstat", "-rn", "-f", "inet").Output()
	if err != nil {
		return false, fmt.Errorf("route table: %w", err)
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return false, fmt.Errorf("interface table: %w", err)
	}
	own := netip.MustParsePrefix(TunIPv4).Addr().String()
	links, ids := map[uint64]vpnLink{}, map[string]uint64{}
	for _, ifi := range ifaces {
		link := vpnLink{kind: bsdLinkKind(ifi.Name), mac: string(ifi.HardwareAddr)}
		if link.kind == linkTunnel { // the system names our device utunN
			addrs, _ := ifi.Addrs()
			for _, a := range addrs {
				link.own = link.own || addrIP(a) == own
			}
		}
		ids[ifi.Name], links[uint64(ifi.Index)] = uint64(ifi.Index), link
	}
	var routes []vpnRoute
	for _, r := range parseNetstat(string(out)) {
		if id, ok := ids[r.device]; ok {
			routes = append(routes, vpnRoute{dst: r.dst, link: id, gateway: r.gateway})
		}
	}
	return fullTunnelVPN(routes, links), nil
}
