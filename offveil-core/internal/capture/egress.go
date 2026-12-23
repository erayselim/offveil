package capture

import (
	"net/netip"
	"strings"
)

// PickEgress chooses the best physical NIC for loop-prevention bind.
// Prefer a physical adapter, retaining a usable virtual uplink for hosts
// whose only default gateway lives on a virtual switch.
func PickEgress(adapters []AdapterInfo) *EgressInfo {
	var best *AdapterInfo
	for i := range adapters {
		a := &adapters[i]
		// Wintun can report an Ethernet-like type. The owned adapter must
		// still be excluded when a stale/live snapshot sees its gateway.
		if a.OperStatus != "up" || a.IsTUNLike || strings.EqualFold(a.Name, AdapterName) || len(a.Gateways) == 0 {
			continue
		}
		if best == nil || (best.Virtual && !a.Virtual) || (best.Virtual == a.Virtual && a.IPv4Metric < best.IPv4Metric) {
			best = a
		}
	}
	if best == nil {
		return nil
	}
	// The OS lists IPv4 and IPv6 gateways in no fixed order, and the learned
	// strategy of a line is stored under its gateway.
	gw := best.Gateways[0]
	if v4 := FirstIPv4(best.Gateways); v4 != "" {
		gw = v4
	}
	return &EgressInfo{
		Name:    best.Name,
		IfIndex: best.IfIndex,
		LUID:    best.LUID,
		Gateway: gw,
		IPv4:    FirstIPv4(best.UnicastAddrs),
	}
}

// FirstIPv4 returns the first public-ish IPv4 unicast address (not loopback).
func FirstIPv4(addrs []string) string {
	for _, s := range addrs {
		ip, err := netip.ParseAddr(s)
		if err != nil || !ip.Is4() || ip.IsUnspecified() || ip.IsLoopback() {
			continue
		}
		return ip.String()
	}
	return ""
}
