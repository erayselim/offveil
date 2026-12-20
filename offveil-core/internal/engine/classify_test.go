package engine

import (
	"context"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/erayselim/offveil/offveil-core/internal/desync"
	offdns "github.com/erayselim/offveil/offveil-core/internal/dns"
	"github.com/erayselim/offveil/offveil-core/internal/ruleset"
	"github.com/erayselim/offveil/offveil-core/internal/tunnel"
	"github.com/erayselim/offveil/offveil-core/internal/udp"
)

func TestClassifyNetworkQUICFilteringDetection(t *testing.T) {
	controls := []string{"ctrl-a.test", "ctrl-b.test"}
	groups := []ruleset.CanaryGroup{
		{ID: "grp", Kind: ruleset.CanaryPersistent, ProbeHosts: []string{"canary.test"}, DomainSuffix: []string{"canary.test"}},
	}

	probeMap := func(results map[string]tunnel.FailClass) DirectProbe {
		return func(_ context.Context, host string) tunnel.FailSignal {
			class, ok := results[host]
			if !ok {
				class = tunnel.FailOK
			}
			return tunnel.FailSignal{Target: host, Class: class}
		}
	}

	t.Run("open-network-no-quic-filtering", func(t *testing.T) {
		got := classifyNetwork(
			context.Background(),
			probeMap(map[string]tunnel.FailClass{}),
			probeMap(map[string]tunnel.FailClass{
				"ctrl-a.test": tunnel.FailOK,
				"ctrl-b.test": tunnel.FailConfig, // TCP-only host skipped
				"canary.test": tunnel.FailOK,
			}),
			controls,
			groups,
		)
		if got.DPI != DPINone || got.QUICFiltered || len(got.QUICChecks) != 2 {
			t.Fatalf("unexpected open classification: %+v", got)
		}
	})

	t.Run("canary-quic-dropped", func(t *testing.T) {
		got := classifyNetwork(
			context.Background(),
			probeMap(map[string]tunnel.FailClass{"canary.test": tunnel.FailReset}),
			probeMap(map[string]tunnel.FailClass{
				"ctrl-a.test": tunnel.FailOK,
				"ctrl-b.test": tunnel.FailConfig,
				"canary.test": tunnel.FailTimeout,
			}),
			controls,
			groups,
		)
		if got.DPI != DPIPresent || got.QUICFiltered {
			t.Fatalf("expected scoped QUIC fallback: %+v", got)
		}
	})

	t.Run("control-quic-dropped-while-tls-ok", func(t *testing.T) {
		got := classifyNetwork(
			context.Background(),
			probeMap(map[string]tunnel.FailClass{"canary.test": tunnel.FailReset}),
			probeMap(map[string]tunnel.FailClass{
				"ctrl-a.test": tunnel.FailTimeout,
				"ctrl-b.test": tunnel.FailConfig,
				"canary.test": tunnel.FailConfig,
			}),
			controls,
			groups,
		)
		if got.DPI != DPIPresent || got.QUICFiltered {
			t.Fatalf("one failed control must not disable general QUIC: %+v", got)
		}
	})

	t.Run("offline-never-marks-quic-filtered", func(t *testing.T) {
		got := classifyNetwork(
			context.Background(),
			probeMap(map[string]tunnel.FailClass{
				"ctrl-a.test": tunnel.FailTimeout,
				"ctrl-b.test": tunnel.FailTimeout,
				"canary.test": tunnel.FailTimeout,
			}),
			probeMap(map[string]tunnel.FailClass{
				"ctrl-a.test": tunnel.FailTimeout,
				"ctrl-b.test": tunnel.FailTimeout,
				"canary.test": tunnel.FailTimeout,
			}),
			controls,
			groups,
		)
		if got.DPI != DPIOffline || got.QUICFiltered {
			t.Fatalf("offline must not set QUICFiltered: %+v", got)
		}
	})

	t.Run("canary-quic-blocked-while-control-quic-ok-upgrades-dpi-present", func(t *testing.T) {
		got := classifyNetwork(
			context.Background(),
			probeMap(map[string]tunnel.FailClass{}), // all TLS probes passed (e.g. DPI missed TLS 1.3)
			probeMap(map[string]tunnel.FailClass{
				"ctrl-a.test": tunnel.FailOK,
				"ctrl-b.test": tunnel.FailOK,
				"canary.test": tunnel.FailTimeout,
			}),
			controls,
			groups,
		)
		if got.DPI != DPIPresent || got.QUICFiltered {
			t.Fatalf("selective canary QUIC block with healthy controls must upgrade DPIPresent: %+v", got)
		}
	})

	t.Run("global-quic-blocked-without-tls-filtering-stays-dpi-none", func(t *testing.T) {
		got := classifyNetwork(
			context.Background(),
			probeMap(map[string]tunnel.FailClass{}), // all TLS probes passed
			probeMap(map[string]tunnel.FailClass{
				"ctrl-a.test": tunnel.FailTimeout,
				"ctrl-b.test": tunnel.FailTimeout,
				"canary.test": tunnel.FailTimeout,
			}),
			controls,
			groups,
		)
		if got.DPI != DPINone || !got.QUICFiltered {
			t.Fatalf("global UDP/443 block without TLS filtering must remain DPINone: %+v", got)
		}
	})

	t.Run("direct-tls12-canary-blocked-upgrades-dpi-present", func(t *testing.T) {
		groupsWithTLS12 := []ruleset.CanaryGroup{
			{
				ID:           "grp",
				Kind:         ruleset.CanaryPersistent,
				ProbeHosts:   []string{"canary.test"},
				TLS12Hosts:   []string{"updates.canary.test"},
				DomainSuffix: []string{"canary.test"},
			},
		}
		got := classifyNetworkFull(
			context.Background(),
			probeMap(map[string]tunnel.FailClass{}), // TLS 1.3 passed
			probeMap(map[string]tunnel.FailClass{"updates.canary.test": tunnel.FailReset}),
			nil,
			controls,
			groupsWithTLS12,
		)
		if got.DPI != DPIPresent {
			t.Fatalf("direct TLS 1.2 reset on canary must set DPIPresent: %+v", got)
		}
	})

	t.Run("all-no-h3-stays-false", func(t *testing.T) {
		got := classifyNetwork(
			context.Background(),
			probeMap(map[string]tunnel.FailClass{"canary.test": tunnel.FailReset}),
			probeMap(map[string]tunnel.FailClass{
				"ctrl-a.test": tunnel.FailConfig,
				"ctrl-b.test": tunnel.FailConfig,
				"canary.test": tunnel.FailConfig,
			}),
			controls,
			groups,
		)
		if got.DPI != DPIPresent || got.QUICFiltered || len(got.QUICChecks) != 0 {
			t.Fatalf("hosts without h3 must not trigger QUICFiltered: %+v", got)
		}
	})
}

func TestDNSResolverCacheFlushesOnPolicyChangesAndQUICFilteredMode(t *testing.T) {
	e, _ := networkTestEngine(t)
	doc := ruleset.Document{
		Network: ruleset.NetworkPolicy{ControlHosts: testControls},
		Exclude: []string{"bank.test", "game.test"},
		Canaries: []ruleset.CanaryGroup{
			{ID: "chat", Label: "Chat", Kind: ruleset.CanaryPersistent, ProbeHosts: []string{"chat.test"}, DomainSuffix: []string{"chat.test"}},
			{ID: "news", Label: "News", Kind: ruleset.CanaryCrisis, ProbeHosts: []string{"news.test"}, DomainSuffix: []string{"news.test"}},
		},
	}
	snap := ruleset.Snapshot{Doc: doc}
	e.rulesetSnap = &snap
	e.initGroupsLocked(doc)
	e.tun, e.des, e.tunnelConfig, e.desyncConfig = nil, nil, nil, nil
	e.layer = ""
	e.classification = &Classification{DPI: DPIPresent, QUICFiltered: true}

	dnsFake := offdns.NewFakeSession(offdns.Info{ListenAddr: "127.0.0.1:53"})
	e.dns = dnsFake

	var flushes atomic.Int32
	e.flushDNS = func() { flushes.Add(1) }

	var startedTunCfg tunnel.Config
	gw := newGatewayFixture(true)
	e.startDesync = func(desync.Config) (desync.Session, error) {
		return desync.NewFakeSession(desync.Info{Up: true}), nil
	}
	e.startTunnel = func(cfg tunnel.Config) (tunnel.Session, error) {
		startedTunCfg = cfg
		return gw, nil
	}

	e.mu.Lock()
	if err := e.startLayer1Locked(nil); err != nil {
		e.mu.Unlock()
		t.Fatal(err)
	}
	e.mu.Unlock()

	if !startedTunCfg.QuicRejectAll {
		t.Fatal("expected QuicRejectAll=true on tunnel config when QUICFiltered")
	}
	if !dnsFake.IPv4Only() || !dnsFake.QUICDropAll() {
		t.Fatalf("expected ipv4Only and QUICDropAll enabled: ipv4=%v quicAll=%v", dnsFake.IPv4Only(), dnsFake.QUICDropAll())
	}
	if want := []string{"bank.test", "game.test"}; !slices.Equal(dnsFake.QUICDropExcept(), want) {
		t.Fatalf("QUICDropExcept=%v want %v", dnsFake.QUICDropExcept(), want)
	}
	if flushes.Load() != 1 {
		t.Fatalf("expected 1 coalesced flush on startLayer1Locked, got %d", flushes.Load())
	}

	// Unchanged sync must not flush again.
	e.mu.Lock()
	e.syncDNSQUICDropLocked()
	e.setIPv4OnlyLocked(true)
	e.mu.Unlock()
	if flushes.Load() != 1 {
		t.Fatalf("redundant flush on unchanged state: got %d", flushes.Load())
	}

	// Status UDP posture reflects general QUIC drop.
	st := e.Status()
	udpInfo, ok := st.UDP.(udp.Info)
	if !ok || udpInfo.Quic != udp.QuicDrop {
		t.Fatalf("status.UDP=%+v want QuicDrop", st.UDP)
	}

	// Escalating chat to tunnel adds chat.test to QUICDropExcept and flushes once.
	gw.set("chat.test|desync", tunnel.FailReset)
	e.scanDesync = func(context.Context, desync.ScanConfig) desync.ScanResult {
		return desync.ScanResult{Reason: "exhausted"}
	}
	now := time.Now()
	for i := range 3 {
		round(e, now.Add(time.Duration(i)*networkCheckInterval))
	}
	if want := []string{"bank.test", "chat.test", "game.test"}; !slices.Equal(dnsFake.QUICDropExcept(), want) {
		t.Fatalf("after escalation QUICDropExcept=%v want %v", dnsFake.QUICDropExcept(), want)
	}
	if flushes.Load() != 2 {
		t.Fatalf("expected flush after group tunnel escalation, got %d", flushes.Load())
	}

	// Stopping layer 1 clears IPv4Only + QUICDropAll and flushes once.
	e.mu.Lock()
	e.stopLayer1Locked()
	e.mu.Unlock()
	if dnsFake.IPv4Only() || dnsFake.QUICDropAll() || len(dnsFake.QUICDropExcept()) != 0 {
		t.Fatalf("DNS policy not cleared on stopLayer1Locked: ipv4=%v all=%v except=%v",
			dnsFake.IPv4Only(), dnsFake.QUICDropAll(), dnsFake.QUICDropExcept())
	}
	if flushes.Load() != 3 {
		t.Fatalf("expected flush on stopLayer1Locked, got %d", flushes.Load())
	}

	// Second stopLayer1Locked is a no-op and must not flush again.
	e.mu.Lock()
	e.stopLayer1Locked()
	e.mu.Unlock()
	if flushes.Load() != 3 {
		t.Fatalf("redundant flush on second stopLayer1Locked: got %d", flushes.Load())
	}
}

func TestDiscordGatewayCanTriggerTCPAtStartup(t *testing.T) {
	probe := func(_ context.Context, host string) tunnel.FailSignal {
		if host == "gateway.discord.gg" {
			return tunnel.FailSignal{Class: tunnel.FailReset}
		}
		return tunnel.FailSignal{Class: tunnel.FailOK}
	}
	got := classifyNetwork(context.Background(), probe, nil, testControls, []ruleset.CanaryGroup{{ID: "discord", ProbeHosts: []string{"discord.com", "updates.discord.com", "gateway.discord.gg"}}})
	if got.DPI != DPIPresent {
		t.Fatalf("missed gateway reset: %+v", got)
	}
}

func TestQUICRequiresRepeatedIndependentFailures(t *testing.T) {
	probe := func(context.Context, string) tunnel.FailSignal { return tunnel.FailSignal{Class: tunnel.FailOK} }
	var n atomic.Int32
	quic := func(_ context.Context, host string) tunnel.FailSignal {
		if host == "chat.test" || host == "news.test" || host == testControls[2] {
			return tunnel.FailSignal{Class: tunnel.FailConfig}
		}
		if n.Add(1) > 2 {
			return tunnel.FailSignal{Class: tunnel.FailOK}
		}
		return tunnel.FailSignal{Class: tunnel.FailTimeout}
	}
	got := classifyNetwork(context.Background(), probe, quic, testControls, testDoc.Canaries)
	if got.QUICFiltered || n.Load() != 4 {
		t.Fatalf("transient loss disabled QUIC: %+v", got)
	}
}
