package udp_test

import (
	"github.com/erayselim/offveil/offveil-core/internal/udp"
	"testing"
)

func TestTransportPolicy(t *testing.T) {
	for _, tc := range []struct {
		in   string
		path udp.UDPPath
		quic udp.QuicPolicy
	}{
		{"tunnel", udp.PathTunnel, udp.QuicPass}, {"warp", udp.PathTunnel, udp.QuicPass}, {"reality", udp.PathTunnel, udp.QuicPass},
		{"desync", udp.PathDirect, udp.QuicDropForDesyncGroups}, {"DESYNC", udp.PathDirect, udp.QuicDropForDesyncGroups}, {"", udp.PathDirect, udp.QuicDropForDesyncGroups},
		{"direct", udp.PathDirect, udp.QuicPass},
	} {
		got := udp.ForOutbound(tc.in)
		if got.Path != tc.path || got.Quic != tc.quic || got.Note == "" {
			t.Errorf("%q: %+v", tc.in, got)
		}
	}
}

func TestQUICRejectIsProtocolOnly(t *testing.T) {
	rule := udp.QuicRejectRule()
	if rule["protocol"] != "quic" || rule["action"] != "reject" || len(rule) != 3 {
		t.Fatalf("non-generic QUIC rule: %v", rule)
	}
}

func TestForSelectiveReflectsMeasuredQUICFiltering(t *testing.T) {
	if got := udp.ForSelective("desync", false); got.Quic != udp.QuicDropForDesyncGroups {
		t.Fatalf("desync unfiltered: %+v", got)
	}
	if got := udp.ForSelective("desync", true); got.Quic != udp.QuicDrop || got.Path != udp.PathDirect {
		t.Fatalf("desync QUIC filtered: %+v", got)
	}
	if got := udp.ForSelective("tunnel", true); got.Quic != udp.QuicPass || got.Path != udp.PathTunnel {
		t.Fatalf("tunnel QUIC filtered: %+v", got)
	}
}
