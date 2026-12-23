//go:build windows

package capture

import "testing"

// Only reads the tables of the computer it runs on.
func TestVPNTablesAreReadable(t *testing.T) {
	routes, links, err := vpnTables()
	if err != nil {
		t.Fatal(err)
	}
	own, physical := 0, 0
	for _, r := range routes {
		if _, known := links[r.link]; !known {
			t.Error("a route points at an interface without a link row")
		}
		if links[r.link].own {
			own++
		}
	}
	for _, l := range links {
		if l.kind == linkPhysical && l.mac != "" {
			physical++
		}
	}
	t.Logf("routes=%d own=%d links=%d hardware=%d vpn=%v", len(routes), own, len(links), physical, fullTunnelVPN(routes, links))
}

func BenchmarkFullTunnelVPN(b *testing.B) {
	for b.Loop() {
		if _, err := FullTunnelVPN(); err != nil {
			b.Fatal(err)
		}
	}
}
