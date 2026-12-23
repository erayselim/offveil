package engine

import (
	"testing"

	"github.com/erayselim/offveil/offveil-core/internal/cleanup"
	offdns "github.com/erayselim/offveil/offveil-core/internal/dns"
)

func TestPlainDNSFallbackMarksLimitedAndRecovers(t *testing.T) {
	eng := New(cleanup.NewRegistry()).WithVPNCheck(nil)
	eng.protection = true
	eng.layer = layerDNS
	eng.dnsInfo = &offdns.Info{
		StubUp:         true,
		DoHMode:        "plain_skip",
		Transport:      offdns.TransportPlain,
		LastErrorClass: "timeout",
		PlainFallbacks: 3,
	}

	eng.refreshNetworkStatusLocked()
	if eng.state != StateActive {
		t.Fatalf("state=%q want %q", eng.state, StateActive)
	}
	if eng.lastError != nil {
		t.Fatalf("plain fallback must not mark session broken: lastError=%q", *eng.lastError)
	}
	if eng.networkCheck == nil || eng.networkCheck.Reason != ReasonDNSPlainFallback || eng.networkCheck.Layers.DNS != "plain_fallback" {
		t.Fatalf("unexpected network health: %+v", eng.networkCheck)
	}
	if eng.networkCheck.Healthy {
		t.Fatal("plain fallback should mark network health false")
	}

	// Higher-priority limited reasons keep their reason while preserving the DNS layer warning.
	eng.layer = layerSelective
	eng.desyncFallback = true
	eng.refreshNetworkStatusLocked()
	if eng.networkCheck.Reason != ReasonDesyncFallback || eng.networkCheck.Layers.DNS != "plain_fallback" {
		t.Fatalf("combined fallback lost DNS layer state: %+v", eng.networkCheck)
	}

	// Recovery back to encrypted DNS restores healthy status.
	eng.layer = layerDNS
	eng.desyncFallback = false
	eng.dnsInfo.DoHMode = "doh"
	eng.dnsInfo.Transport = offdns.TransportDoHAlt
	eng.dnsInfo.LastErrorClass = ""
	eng.refreshNetworkStatusLocked()
	if eng.networkCheck.Reason != "" || eng.networkCheck.Layers.DNS != "up" || !eng.networkCheck.Healthy {
		t.Fatalf("encrypted DNS recovery did not clear fallback: %+v", eng.networkCheck)
	}
}
