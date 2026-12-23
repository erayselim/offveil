package engine

import (
	"context"
	"testing"
	"time"

	"github.com/erayselim/offveil/offveil-core/internal/capture"
	"github.com/erayselim/offveil/offveil-core/internal/desync"
	"github.com/erayselim/offveil/offveil-core/internal/netinfo"
	"github.com/erayselim/offveil/offveil-core/internal/tunnel"
)

// joinNetwork puts the engine on a network. All addresses are documentation ones.
func joinNetwork(e *Engine, asn, fingerprint, address, gateway string) {
	e.captureInfo = &capture.Info{Egress: &capture.EgressInfo{Name: "Wi-Fi", IPv4: address, Gateway: gateway}}
	e.policy.ObserveNetwork(netinfo.Info{ASN: asn, Fingerprint: fingerprint})
	e.networkFingerprint = fingerprint
}

// blockChat marks the chat group as filtered on the current line.
func blockChat(e *Engine) {
	e.classification = &Classification{DPI: DPIPresent, Checks: []HostCheck{
		{Host: "chat.test", Group: "chat", Path: "direct", Class: string(tunnel.FailReset)},
	}}
}

// roam rebinds a running session to another network on the same interface.
func roam(t *testing.T, e *Engine, asn, fingerprint, address, gateway string) {
	t.Helper()
	e.takeSnapshot = func() (*capture.Snapshot, error) {
		return &capture.Snapshot{Egress: &capture.EgressInfo{Name: "Wi-Fi", IPv4: address, Gateway: gateway}}, nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.physicalNetworkChangedLocked(fingerprint) {
		t.Fatal("the network change went unnoticed")
	}
	e.policy.ObserveNetwork(netinfo.Info{ASN: asn, Fingerprint: fingerprint})
	if !e.softRebindLocked("network_change", fingerprint) {
		t.Fatal("rebind on the same interface needed a full rebuild")
	}
}

func learned(e *Engine) string {
	got, _ := e.strategyStore.Lookup(e.strategyScopeLocked())
	return got.ID
}

// The fingerprint hashes local addresses, so a new DHCP lease or a rotated
// temporary IPv6 address changes it on the same line.
func TestLearnedStrategySurvivesAddressChange(t *testing.T) {
	win := desync.NativeScanCandidates()[1]
	for _, asn := range []string{"64500", "unknown"} {
		e, _ := localRecoveryEngine(t)
		joinNetwork(e, "64500", "lease-1", "192.0.2.10", "192.0.2.1")
		e.saveCachedStrategyLocked(desync.PassThroughFirst(win), "canary:chat")
		joinNetwork(e, asn, "lease-2", "192.0.2.77", "192.0.2.1")
		if got, ok := e.lookupCachedStrategyLocked(); !ok || got.ID != win.ID {
			t.Errorf("asn=%s: the line's strategy was forgotten: %+v", asn, got)
		}
	}
}

func TestStrategyDoesNotFollowAnotherProvider(t *testing.T) {
	e, _ := localRecoveryEngine(t)
	joinNetwork(e, "64500", "home", "192.0.2.10", "192.0.2.1")
	e.saveCachedStrategyLocked(desync.NativeScanCandidates()[1], "canary:chat")
	// Most routers share a handful of gateway addresses.
	joinNetwork(e, "64501", "office", "192.0.2.10", "192.0.2.1")
	if got, ok := e.lookupCachedStrategyLocked(); ok {
		t.Fatalf("a provider's strategy was used at another one: %+v", got)
	}
}

// A strategy from another line of the same provider is only a first guess: it
// becomes this line's own after it opened something this line blocks.
func TestBorrowedStrategyIsStoredOnlyAfterProof(t *testing.T) {
	win := desync.NativeScanCandidates()[1]
	setup := func(t *testing.T) (*Engine, *gatewayFixture) {
		e, gw := localRecoveryEngine(t)
		joinNetwork(e, "64500", "home", "192.0.2.10", "192.0.2.1")
		e.saveCachedStrategyLocked(win, "canary:chat")
		joinNetwork(e, "64500", "cafe", "198.51.100.10", "198.51.100.1")
		got, ok := e.lookupCachedStrategyLocked()
		if !ok || got.ID != win.ID {
			t.Fatalf("no first guess from the same provider: %+v", got)
		}
		e.desyncConfig.Strategy = desync.PassThroughFirst(got)
		if learned(e) != "" {
			t.Fatal("the guess counts as learned before any check")
		}
		return e, gw
	}
	t.Run("nothing blocked proves nothing", func(t *testing.T) {
		e, _ := setup(t)
		round(e, time.Now())
		if learned(e) != "" {
			t.Fatal("an open group confirmed the strategy")
		}
	})
	t.Run("old measurement proves nothing", func(t *testing.T) {
		e, _ := setup(t)
		blockChat(e)
		e.reclassify, e.directProbe = true, nil
		round(e, time.Now())
		if learned(e) != "" {
			t.Fatal("a group blocked on the previous line confirmed the strategy")
		}
	})
	t.Run("blocked group stays closed", func(t *testing.T) {
		e, gw := setup(t)
		blockChat(e)
		gw.set("chat.test", tunnel.FailReset)
		round(e, time.Now())
		if learned(e) != "" {
			t.Fatal("a failing strategy was stored")
		}
	})
	t.Run("blocked group opens", func(t *testing.T) {
		e, _ := setup(t)
		blockChat(e)
		round(e, time.Now())
		if learned(e) != win.ID {
			t.Fatal("a proven strategy was not stored for this line")
		}
	})
	t.Run("default strategy is not learned", func(t *testing.T) {
		e, _ := setup(t)
		blockChat(e)
		e.desyncConfig.Strategy = desync.PassThroughFirst(desync.NativeSafeStrategy())
		round(e, time.Now())
		if learned(e) != "" {
			t.Fatal("the default replaced a learned strategy")
		}
	})
}

func TestRoamingUsesTheStrategyOfTheNewLine(t *testing.T) {
	e, _ := localRecoveryEngine(t)
	home, cafe := desync.NativeScanCandidates()[1], desync.NativeScanCandidates()[2]
	joinNetwork(e, "64501", "cafe", "198.51.100.10", "198.51.100.1")
	e.saveCachedStrategyLocked(cafe, "canary:chat")
	joinNetwork(e, "64500", "home", "192.0.2.10", "192.0.2.1")
	e.saveCachedStrategyLocked(home, "canary:chat")
	e.desyncConfig.Strategy = desync.PassThroughFirst(home)
	chat := e.groupLocked("chat")
	scanned := time.Now()

	chat.LastScan = scanned
	roam(t, e, "64500", "home-new-lease", "192.0.2.77", "192.0.2.1")
	if got := desync.BaseID(e.desyncConfig.Strategy.ID); got != home.ID || e.desyncConfig.ConnIP != "192.0.2.77" || chat.LastScan != scanned {
		t.Fatalf("new lease: strategy=%s ip=%s", got, e.desyncConfig.ConnIP)
	}
	roam(t, e, "64501", "cafe", "198.51.100.10", "198.51.100.1")
	if got := desync.BaseID(e.desyncConfig.Strategy.ID); got != cafe.ID || !chat.LastScan.IsZero() {
		t.Fatalf("known line: strategy=%s, last scan kept=%v", got, !chat.LastScan.IsZero())
	}
}

// The capture session remembers the network it started on.
func TestGatewayRebuildKeepsTheCurrentLine(t *testing.T) {
	e, _ := localRecoveryEngine(t)
	joinNetwork(e, "64500", "home", "192.0.2.10", "192.0.2.1")
	e.cap = capture.NewFakeSession(*e.captureInfo)
	e.startTunnel = func(tunnel.Config) (tunnel.Session, error) { return newGatewayFixture(false), nil }
	roam(t, e, "64500", "cafe", "198.51.100.10", "198.51.100.1")
	line := e.lineIDLocked()
	e.mu.Lock()
	rebuilt := e.rebuildGatewayLocked(*e.tunnelConfig)
	e.mu.Unlock()
	if !rebuilt || e.lineIDLocked() != line {
		t.Fatal("a rebuilt gateway fell back to the network of the session start")
	}
	_ = e.tun.Close()
	e.recoverComponent(e.sessionGeneration, time.Now())
	if !e.tun.Info().Up || e.lineIDLocked() != line {
		t.Fatal("a recovered gateway fell back to the network of the session start")
	}
}

// Two routers may hand out the same IPv4 address, so the helper survives the
// change. What the scan found belongs to the line it ran on.
func TestScanResultOfThePreviousLineIsDropped(t *testing.T) {
	e, _ := localRecoveryEngine(t)
	joinNetwork(e, "64500", "home", "192.0.2.10", "192.0.2.1")
	e.scanDesync = func(context.Context, desync.ScanConfig) desync.ScanResult {
		roam(t, e, "64500", "cafe", "192.0.2.10", "192.0.2.254")
		return desync.ScanResult{OK: true, Strategy: desync.NativeScanCandidates()[1]}
	}
	e.recoverDesyncStrategySession(e.sessionGeneration, "chat")
	if _, ok := e.lookupCachedStrategyLocked(); ok || e.groupWork || e.desyncScan != nil {
		t.Fatal("a result measured on the previous line was kept")
	}
}
