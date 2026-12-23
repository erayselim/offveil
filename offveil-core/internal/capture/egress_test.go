package capture_test

import (
	"testing"

	"github.com/erayselim/offveil/offveil-core/internal/capture"
)

func TestPickEgressPrefersLowerMetric(t *testing.T) {
	adapters := []capture.AdapterInfo{
		{Name: "Wi-Fi", OperStatus: "up", IPv4Metric: 40, Gateways: []string{"192.168.1.1"}},
		{Name: "Ethernet", OperStatus: "up", IPv4Metric: 25, Gateways: []string{"192.168.0.1"}},
		{Name: "offveil", OperStatus: "up", IPv4Metric: 5, Gateways: []string{"10.87.0.2"}, IsTUNLike: true},
		{Name: "Disconnected", OperStatus: "down", IPv4Metric: 1, Gateways: []string{"10.0.0.1"}},
	}
	eg := capture.PickEgress(adapters)
	if eg == nil || eg.Name != "Ethernet" {
		t.Fatalf("want Ethernet, got %+v", eg)
	}
}

func TestVirtualAdapterIsOnlyAFallback(t *testing.T) {
	v := capture.AdapterInfo{Name: "Virtual", OperStatus: "up", Virtual: true, IPv4Metric: 1, Gateways: []string{"10.0.0.1"}}
	p := capture.AdapterInfo{Name: "Ethernet", OperStatus: "up", IPv4Metric: 20, Gateways: []string{"192.168.1.1"}}
	for _, list := range [][]capture.AdapterInfo{{v, p}, {p, v}} {
		if got := capture.PickEgress(list); got == nil || got.Name != p.Name {
			t.Fatalf("wrong adapter: %+v", got)
		}
	}
	if got := capture.PickEgress([]capture.AdapterInfo{v}); got == nil || got.Name != v.Name {
		t.Fatal("lost the only uplink")
	}
}

func TestPickEgressCopiesIPv4(t *testing.T) {
	adapters := []capture.AdapterInfo{
		{
			Name: "Ethernet", OperStatus: "up", IPv4Metric: 25,
			Gateways:     []string{"192.168.0.1"},
			UnicastAddrs: []string{"fe80::1", "192.168.0.10"},
		},
	}
	eg := capture.PickEgress(adapters)
	if eg == nil || eg.IPv4 != "192.168.0.10" {
		t.Fatalf("want egress IPv4, got %+v", eg)
	}
}

func TestPickEgressRejectsOwnedAdapterWithoutTunnelType(t *testing.T) {
	physical := capture.AdapterInfo{Name: "Ethernet", OperStatus: "up", IPv4Metric: 25, Gateways: []string{"192.168.0.1"}}
	owned := capture.AdapterInfo{Name: "OFFVEIL", OperStatus: "up", IPv4Metric: 1, Gateways: []string{"10.87.0.2"}}
	if got := capture.PickEgress([]capture.AdapterInfo{owned, physical}); got == nil || got.Name != "Ethernet" {
		t.Fatalf("TUN selected as physical egress: %+v", got)
	}
	if got := capture.PickEgress([]capture.AdapterInfo{owned}); got != nil {
		t.Fatalf("missing physical network was masked: %+v", got)
	}
}

// Windows lists the gateways of an adapter in no fixed order.
func TestEgressGatewayDoesNotDependOnOrder(t *testing.T) {
	for _, gateways := range [][]string{{"192.0.2.1", "fe80::1"}, {"fe80::1", "192.0.2.1"}} {
		eg := capture.PickEgress([]capture.AdapterInfo{{Name: "Ethernet", OperStatus: "up", Gateways: gateways}})
		if eg == nil || eg.Gateway != "192.0.2.1" {
			t.Fatalf("gateways %v: %+v", gateways, eg)
		}
	}
	if eg := capture.PickEgress([]capture.AdapterInfo{{Name: "Ethernet", OperStatus: "up", Gateways: []string{"fe80::1"}}}); eg == nil || eg.Gateway != "fe80::1" {
		t.Fatalf("IPv6-only gateway lost: %+v", eg)
	}
}
