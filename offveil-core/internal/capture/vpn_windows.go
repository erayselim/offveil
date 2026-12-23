//go:build windows

package capture

import (
	"fmt"
	"strings"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// FullTunnelVPN reports whether another program's VPN carries the internet
// traffic of this computer right now.
func FullTunnelVPN() (bool, error) {
	routes, links, err := vpnTables()
	if err != nil {
		return false, err
	}
	return fullTunnelVPN(routes, links), nil
}

func vpnTables() ([]vpnRoute, map[uint64]vpnLink, error) {
	table, err := winipcfg.GetIPForwardTable2(windows.AF_INET)
	if err != nil {
		return nil, nil, fmt.Errorf("route table: %w", err)
	}
	interfaces, err := winipcfg.GetIPInterfaceTable(windows.AF_INET)
	if err != nil {
		return nil, nil, fmt.Errorf("interface table: %w", err)
	}
	rows, err := winipcfg.GetIfTable2Ex(winipcfg.MibIfEntryNormalWithoutStatistics)
	if err != nil {
		return nil, nil, fmt.Errorf("link table: %w", err)
	}
	links := make(map[uint64]vpnLink, len(rows))
	for i := range rows {
		row := &rows[i]
		if row.InterfaceAndOperStatusFlags&winipcfg.IAOSFFilterInterface != 0 {
			continue
		}
		link := vpnLink{own: strings.EqualFold(row.Alias(), AdapterName), mac: string(row.PhysicalAddress())}
		switch {
		case row.InterfaceAndOperStatusFlags&winipcfg.IAOSFHardwareInterface != 0, row.Type == ifTypeSoftwareLoopback:
			link.kind = linkPhysical
		case row.Type == ifTypePropVirtual, row.Type == ifTypeTunnel:
			link.kind = linkTunnel
		case row.Type == winipcfg.IfTypePPP:
			link.kind = linkDialUp
		default:
			link.kind = linkVirtual
		}
		links[uint64(row.InterfaceLUID)] = link
	}
	connected := make(map[uint64]*winipcfg.MibIPInterfaceRow, len(interfaces))
	for i := range interfaces {
		if interfaces[i].Connected {
			connected[uint64(interfaces[i].InterfaceLUID)] = &interfaces[i]
		}
	}
	routes := make([]vpnRoute, 0, len(table))
	for i := range table {
		row := &table[i]
		dst := row.DestinationPrefix.Prefix()
		ip := connected[uint64(row.InterfaceLUID)]
		if ip == nil || !dst.IsValid() || dst.Bits() == 0 && ip.DisableDefaultRoutes {
			continue
		}
		routes = append(routes, vpnRoute{
			dst: dst, link: uint64(row.InterfaceLUID),
			gateway: !row.NextHop.Addr().IsUnspecified(),
			metric:  row.Metric + ip.Metric, // the system adds the two
		})
	}
	return routes, links, nil
}
