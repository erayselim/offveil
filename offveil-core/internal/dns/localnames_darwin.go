//go:build darwin

package dns

import (
	"context"
	"net"
	"net/netip"
	"os/exec"
	"strings"
	"time"
)

const ipconfigBin = "/usr/sbin/ipconfig"

// readLANAdapters lists the DNS setup of the attached networks. Steering has
// replaced the live values with the stub, so the user's own servers come from
// the undo record and the network's offer from its DHCP lease.
func readLANAdapters() []lanAdapter {
	services, err := liveSystemDNS().ListServices()
	if err != nil {
		return nil
	}
	previous := map[string][]netip.Addr{}
	if snap, err := LoadRestoreSnapshot(); err == nil && snap != nil {
		for _, service := range snap.Services {
			previous[service.Name] = parseAddrs(service.DNS)
		}
	}
	var out []lanAdapter
	for _, service := range filterDNSTargets(services) {
		iface, err := net.InterfaceByName(service.Device)
		if err != nil || iface.Flags&net.FlagRunning == 0 {
			continue
		}
		offered := parseAddrs(strings.Fields(dhcpOption(service.Device, "domain_name_server")))
		suffix := dhcpOption(service.Device, "domain_name")
		if adapter, ok := newLANAdapter(iface.Index, iface.Index, []string{suffix}, previous[service.Name], offered); ok {
			out = append(out, adapter)
		}
	}
	return out
}

func dhcpOption(device, option string) string {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, ipconfigBin, "getoption", device, option).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}
