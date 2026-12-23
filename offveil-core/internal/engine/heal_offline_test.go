package engine

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/erayselim/offveil/offveil-core/internal/capture"
	"github.com/erayselim/offveil/offveil-core/internal/cleanup"
	"github.com/erayselim/offveil/offveil-core/internal/desync"
	"github.com/erayselim/offveil/offveil-core/internal/diag"
	offdns "github.com/erayselim/offveil/offveil-core/internal/dns"
	"github.com/erayselim/offveil/offveil-core/internal/netinfo"
	"github.com/erayselim/offveil/offveil-core/internal/ruleset"
	"github.com/erayselim/offveil/offveil-core/internal/tunnel"
)

func offlineHealTestEngine(t *testing.T, netFn NetInfoFunc, snapFn func() (*capture.Snapshot, error), startCapture CaptureStartFunc) *Engine {
	t.Helper()
	t.Setenv("OFFVEIL_DIAG_DIR", t.TempDir())
	t.Setenv("OFFVEIL_RULESET_SKIP_UPDATE", "1")
	t.Setenv("OFFVEIL_DESYNC_CACHE", t.TempDir())
	t.Setenv("OFFVEIL_NETWORK_BG", "0")
	t.Setenv("OFFVEIL_POLICY_CACHE", t.TempDir())
	eng := New(cleanup.NewRegistry()).WithVPNCheck(nil).
		WithCaptureStart(startCapture).
		WithDNSStart(func(cfg offdns.Config) (offdns.Session, error) {
			return offdns.NewFakeSession(offdns.Info{ListenAddr: cfg.ListenAddr}), nil
		}).
		WithDesyncStart(func(cfg desync.Config) (desync.Session, error) {
			return desync.NewFakeSession(desync.Info{StrategyID: cfg.Strategy.ID}), nil
		}).
		WithTunnelStart(func(tunnel.Config) (tunnel.Session, error) {
			return tunnel.NewFakeSession(tunnel.Info{Up: true, Healthy: true, Mode: "selective", ProviderID: tunnel.ProviderDesync}), nil
		}).
		WithClassifier(func(context.Context, DirectProbe, DirectProbe, []string, []ruleset.CanaryGroup) Classification {
			return Classification{DPI: DPIPresent, CheckedAt: time.Now().UTC().Format(time.RFC3339)}
		}).
		WithAdapterCleanup(nil).
		WithSnapshot(snapFn).
		WithForcedLayer(func() bool { return false }).
		WithFlushDNS(nil).
		WithNetInfo(netFn)
	t.Cleanup(func() { _, _ = eng.Stop() })
	return eng
}

func TestPowerResumeWaitsForOfflineWiFiAndRecovers(t *testing.T) {
	prevMax, prevPoll := healOfflineWaitMax, healOfflinePollInterval
	healOfflineWaitMax = 400 * time.Millisecond
	healOfflinePollInterval = 20 * time.Millisecond
	t.Cleanup(func() {
		healOfflineWaitMax = prevMax
		healOfflinePollInterval = prevPoll
	})

	var calls atomic.Int32
	netFn := func(context.Context) netinfo.Info {
		n := calls.Add(1)
		// Initial Start() is call 1; power_resume sees offline on calls 2..3, then Wi-Fi returns.
		if n == 2 || n == 3 {
			return netinfo.Info{ASN: "unknown", Fingerprint: "offline"}
		}
		return netinfo.Info{ASN: "47524", Fingerprint: "fp-wifi-home"}
	}
	snapFn := func() (*capture.Snapshot, error) {
		if calls.Load() == 2 || calls.Load() == 3 {
			return nil, errors.New("no usable egress NIC")
		}
		return &capture.Snapshot{Egress: &capture.EgressInfo{Name: "en0", IPv4: "192.168.1.50"}}, nil
	}
	startCap := func(capture.Config) (capture.Session, error) {
		return capture.NewFakeSession(capture.Info{AdapterName: capture.AdapterName, Egress: &capture.EgressInfo{Name: "en0", IPv4: "192.168.1.50"}}), nil
	}

	eng := offlineHealTestEngine(t, netFn, snapFn, startCap)
	if _, err := eng.Start("auto"); err != nil {
		t.Fatal(err)
	}

	eng.SelfHeal("power_resume")
	st := eng.Status()
	if !st.Protection || st.State != StateActive {
		t.Fatalf("expected protection to stay active after Wi-Fi re-associated: %+v", st)
	}
	if calls.Load() < 4 {
		t.Fatalf("expected waitForOnlineNetwork to poll until online, calls=%d", calls.Load())
	}
}

func TestPowerResumeStaysAliveWhenStillOfflineAndRecoversLater(t *testing.T) {
	prevMax, prevPoll := healOfflineWaitMax, healOfflinePollInterval
	healOfflineWaitMax = 80 * time.Millisecond
	healOfflinePollInterval = 20 * time.Millisecond
	t.Cleanup(func() {
		healOfflineWaitMax = prevMax
		healOfflinePollInterval = prevPoll
	})

	var offline atomic.Bool
	netFn := func(context.Context) netinfo.Info {
		if offline.Load() {
			return netinfo.Info{ASN: "unknown", Fingerprint: "offline"}
		}
		return netinfo.Info{ASN: "47524", Fingerprint: "fp-wifi-home"}
	}
	snapFn := func() (*capture.Snapshot, error) {
		if offline.Load() {
			return nil, errors.New("no usable egress NIC")
		}
		return &capture.Snapshot{Egress: &capture.EgressInfo{Name: "en0", IPv4: "192.168.1.99"}}, nil
	}
	var captureStarts atomic.Int32
	startCap := func(capture.Config) (capture.Session, error) {
		captureStarts.Add(1)
		if offline.Load() {
			return nil, errors.New("no usable egress NIC")
		}
		return capture.NewFakeSession(capture.Info{AdapterName: capture.AdapterName, Egress: &capture.EgressInfo{Name: "en0", IPv4: "192.168.1.50"}}), nil
	}

	eng := offlineHealTestEngine(t, netFn, snapFn, startCap)
	if _, err := eng.Start("auto"); err != nil {
		t.Fatal(err)
	}

	// Simulate waking up with Wi-Fi still down past healOfflineWaitMax.
	offline.Store(true)
	eng.SelfHeal("power_resume")

	st := eng.Status()
	if !st.Protection || st.State != StateActive {
		t.Fatalf("offline power_resume must NOT stop protection: %+v", st)
	}
	nh, ok := st.Network.(*NetworkHealth)
	if !ok || nh.Reason != ReasonOffline {
		t.Fatalf("expected network reason=offline while waiting for Wi-Fi, got %+v", st.Network)
	}
	heal, ok := st.Heal.(*HealInfo)
	if !ok || !heal.Watching {
		t.Fatalf("netwatch must stay alive when offline heal is deferred: %+v", st.Heal)
	}
	if captureStarts.Load() != 1 {
		t.Fatalf("must not attempt capture.Start while offline: starts=%d", captureStarts.Load())
	}

	foundDeferred := false
	for _, f := range diag.ReadFailures() {
		if f.Event == "heal_deferred_offline" {
			foundDeferred = true
			break
		}
	}
	if !foundDeferred {
		t.Fatal("expected heal_deferred_offline diagnostic event")
	}

	// Later, Wi-Fi reconnects to the SAME network fingerprint with a new IPv4.
	// netwatch triggers network_change; deferred flag ensures selfHeal rebinds
	// instead of skipping due to unchanged fingerprint.
	offline.Store(false)
	eng.SelfHeal("network_change")

	st = eng.Status()
	if !st.Protection || st.State != StateActive {
		t.Fatalf("expected recovery after Wi-Fi returned: %+v", st)
	}
	heal = st.Heal.(*HealInfo)
	if heal.Count != 1 {
		t.Fatalf("expected deferred heal to complete on reconnect (heal.Count=1), got %+v", heal)
	}
}

func TestOperationSnapshotPreservesConcreteTypes(t *testing.T) {
	netFn := func(context.Context) netinfo.Info {
		return netinfo.Info{ASN: "47524", Fingerprint: "fp-wifi-home"}
	}
	snapFn := func() (*capture.Snapshot, error) {
		return &capture.Snapshot{Egress: &capture.EgressInfo{Name: "en0", IPv4: "192.168.1.50"}}, nil
	}
	startCap := func(capture.Config) (capture.Session, error) {
		return capture.NewFakeSession(capture.Info{AdapterName: capture.AdapterName, Egress: &capture.EgressInfo{Name: "en0", IPv4: "192.168.1.50"}}), nil
	}

	eng := offlineHealTestEngine(t, netFn, snapFn, startCap)
	if _, err := eng.Start("auto"); err != nil {
		t.Fatal(err)
	}
	eng.HandleExpandQueryForTest("example.com")

	// Publish a snapshot and hold e.mu so Status() must take the lock-free
	// operationSnapshot.statusCopy() path.
	eng.mu.Lock()
	eng.publishOperationLocked("")
	st := eng.Status()
	eng.mu.Unlock()

	if _, ok := st.Heal.(*HealInfo); !ok {
		t.Fatalf("snapshot Heal type=%T, want *HealInfo", st.Heal)
	}
	if _, ok := st.Network.(*NetworkHealth); !ok {
		t.Fatalf("snapshot Network type=%T, want *NetworkHealth", st.Network)
	}
	if _, ok := st.DNS.(*offdns.Info); !ok {
		t.Fatalf("snapshot DNS type=%T, want *dns.Info", st.DNS)
	}
	if _, ok := st.Capture.(*capture.Info); !ok {
		t.Fatalf("snapshot Capture type=%T, want *capture.Info", st.Capture)
	}
	if _, ok := st.Desync.(*desync.Info); !ok {
		t.Fatalf("snapshot Desync type=%T, want *desync.Info", st.Desync)
	}
	if _, ok := st.Tunnel.(*tunnel.Info); !ok {
		t.Fatalf("snapshot Tunnel type=%T, want *tunnel.Info", st.Tunnel)
	}
	if _, ok := st.Expand.(*ExpandInfo); !ok {
		t.Fatalf("snapshot Expand type=%T, want *ExpandInfo", st.Expand)
	}
}
