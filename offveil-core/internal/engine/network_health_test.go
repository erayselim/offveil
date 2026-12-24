package engine

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/erayselim/offveil/offveil-core/internal/capture"
	"github.com/erayselim/offveil/offveil-core/internal/desync"
	"github.com/erayselim/offveil/offveil-core/internal/diag"
	offdns "github.com/erayselim/offveil/offveil-core/internal/dns"
	"github.com/erayselim/offveil/offveil-core/internal/ruleset"
	"github.com/erayselim/offveil/offveil-core/internal/tunnel"
)

var testControls = []string{"control-a.test", "control-b.test", "control-c.test"}

// Test canaries: one persistent group and one crisis group.
var testDoc = ruleset.Document{
	Network: ruleset.NetworkPolicy{ControlHosts: testControls},
	Canaries: []ruleset.CanaryGroup{
		{ID: "chat", Label: "Chat", Kind: ruleset.CanaryPersistent, ProbeHosts: []string{"chat.test"}, DomainSuffix: []string{"chat.test"}},
		{ID: "news", Label: "News", Kind: ruleset.CanaryCrisis, ProbeHosts: []string{"news.test"}, DomainSuffix: []string{"news.test"}},
	},
}

type gatewayFixture struct {
	*tunnel.FakeSession
	mu      sync.Mutex
	results map[string]tunnel.FailClass // key: host or host|path
}

func (g *gatewayFixture) set(key string, class tunnel.FailClass) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.results[key] = class
}

func newGatewayFixture(tunnelReady bool) *gatewayFixture {
	g := &gatewayFixture{results: map[string]tunnel.FailClass{}}
	g.FakeSession = tunnel.NewFakeSession(tunnel.Info{Up: true, Healthy: true, Mode: "selective", ProviderID: tunnel.ProviderDesync, TunnelAvailable: tunnelReady}).
		WithHostGroups(map[string]string{"chat.test": "chat", "news.test": "news"}).
		WithProbe(func(host, path string) tunnel.FailClass {
			g.mu.Lock()
			defer g.mu.Unlock()
			if class, ok := g.results[host+"|"+path]; ok {
				return class
			}
			if class, ok := g.results[host]; ok {
				return class
			}
			return tunnel.FailOK
		})
	return g
}

func networkTestEngine(t *testing.T) (*Engine, *gatewayFixture) {
	t.Helper()
	t.Setenv("OFFVEIL_DIAG_DIR", t.TempDir())
	e := activeBackgroundEngine(t)
	snap := ruleset.Snapshot{Doc: testDoc}
	e.rulesetSnap = &snap
	e.extraProbeHosts = append([]string(nil), testControls...)
	e.initGroupsLocked(testDoc)
	useChat(e) // most tests are about a service in use
	gateway := newGatewayFixture(false)
	e.tun = gateway
	e.layer = layerSelective
	e.classification = &Classification{DPI: DPIPresent}
	e.des = desync.NewFakeSession(desync.Info{Up: true, StrategyID: desync.PassThroughFirst(desync.NativeSafeStrategy()).ID})
	e.tunnelConfig = &tunnel.Config{Selective: true, Context: e.sessionContextLocked(), Groups: e.groupRoutesLocked(), GroupPaths: e.groupPathsLocked()}
	e.desyncConfig = &desync.Config{Context: e.sessionContextLocked(), ListenIP: "127.0.0.1", ListenPort: 18080, Strategy: desync.PassThroughFirst(desync.NativeSafeStrategy())}
	e.directProbe = func(_ context.Context, host string) tunnel.FailSignal {
		return tunnel.FailSignal{Target: host, Class: tunnel.FailOK}
	}
	e.cleanup.Register("layer", func() error {
		if e.des != nil {
			_ = e.des.Close()
		}
		if e.tun != nil {
			_ = e.tun.Close()
		}
		return nil
	})
	e.refreshNetworkStatusLocked()
	return e, gateway
}

func round(e *Engine, at time.Time) {
	e.mu.Lock()
	e.lastPathCheck = time.Time{}
	e.mu.Unlock()
	e.checkNetworkSession(e.sessionGeneration, at)
}

func TestHealthyGroupsReportProtected(t *testing.T) {
	e, _ := networkTestEngine(t)
	round(e, time.Now())
	st := e.Status()
	if st.State != StateActive || st.Summary != "Açık" || st.LastError != nil || !e.networkCheck.Healthy {
		t.Fatalf("status=%+v network=%+v", st, e.networkCheck)
	}
	for _, g := range e.networkCheck.Groups {
		if !g.Checked || !g.Healthy || g.Path != tunnel.PathDesync {
			t.Fatalf("group: %+v", g)
		}
	}
}

func TestFailedTunnelConfirmationRestoresPreviousPath(t *testing.T) {
	e, _ := networkTestEngine(t)
	gw := newGatewayFixture(true)
	gw.set("chat.test|tunnel", tunnel.FailTimeout)
	e.tun = gw
	e.escalateGroupSession(e.sessionGeneration, "chat")
	g := e.groupLocked("chat")
	if !g.Unreachable || g.Path != tunnel.PathDesync || gw.GroupPaths()["chat"] != g.Path || e.tunnelConfig.GroupPaths["chat"] != g.Path {
		t.Fatalf("failed route retained: %+v moves=%v", g, gw.Moves())
	}
	round(e, time.Now().Add(networkCheckInterval))
	if !g.OK || g.Unreachable || len(gw.Moves()) != 2 {
		t.Fatalf("previous route not rechecked: %+v", g)
	}
}

func TestAlternatingFailuresTriggerScanWithoutImmediateTunnel(t *testing.T) {
	e, gw := networkTestEngine(t)
	var scans int
	e.scanDesync = func(context.Context, desync.ScanConfig) desync.ScanResult {
		scans++
		return desync.ScanResult{Reason: "exhausted"}
	}
	now := time.Now()
	for i := range 5 {
		gw.set("chat.test", []tunnel.FailClass{tunnel.FailReset, tunnel.FailOK}[i%2])
		round(e, now.Add(time.Duration(i)*networkCheckInterval))
	}
	if scans != 1 || len(gw.Moves()) != 0 {
		t.Fatalf("scans=%d moves=%v", scans, gw.Moves())
	}
}

func TestDNSOnlyInterfaceChangeRequiresRebind(t *testing.T) {
	e, _ := networkTestEngine(t)
	e.layer = layerDNS
	e.captureInfo = &capture.Info{Egress: &capture.EgressInfo{Name: "Wi-Fi", IPv4: "192.168.1.2"}}
	e.takeSnapshot = func() (*capture.Snapshot, error) {
		return &capture.Snapshot{Egress: &capture.EgressInfo{Name: "Ethernet", IPv4: "192.168.2.3"}}, nil
	}
	if e.softRebindLocked("network_change", "next") {
		t.Fatal("kept probes bound to the old interface")
	}
}

func TestSelectiveNetworkChangeRefreshesQUICPolicy(t *testing.T) {
	e, _ := networkTestEngine(t)
	e.reclassify = true
	e.dns = offdns.NewFakeSession(offdns.Info{})
	e.classify = func(context.Context, DirectProbe, DirectProbe, []string, []ruleset.CanaryGroup) Classification {
		return Classification{DPI: DPIPresent, QUICFiltered: true}
	}
	e.startTunnel = func(cfg tunnel.Config) (tunnel.Session, error) {
		if !cfg.QuicRejectAll {
			t.Fatal("stale gateway policy")
		}
		return newGatewayFixture(false), nil
	}
	round(e, time.Now())
	if e.reclassify || !e.tunnelConfig.QuicRejectAll || !e.dnsQUICDropAll {
		t.Fatal("gateway and DNS policies diverged")
	}
}

func TestFailingGroupScansThenEscalatesToTunnel(t *testing.T) {
	e, gateway := networkTestEngine(t)
	gateway.set("chat.test|desync", tunnel.FailReset)
	var scans []desync.ScanConfig
	e.scanDesync = func(_ context.Context, cfg desync.ScanConfig) desync.ScanResult {
		scans = append(scans, cfg)
		return desync.ScanResult{Reason: "exhausted"}
	}
	var prepared, rebuilt int
	var rebuiltCfg tunnel.Config
	e.prepareTunnel = func(context.Context, tunnel.Config, string) (tunnel.ProviderID, *tunnel.WARPProfile, []tunnel.EndpointTrial, error) {
		prepared++
		return tunnel.ProviderWARP, &tunnel.WARPProfile{EndpointIPv4: "162.159.192.1:500"}, []tunnel.EndpointTrial{{Endpoint: "162.159.192.1:2408", Class: tunnel.FailTimeout}}, nil
	}
	next := newGatewayFixture(true)
	next.set("chat.test|desync", tunnel.FailReset)
	e.startTunnel = func(cfg tunnel.Config) (tunnel.Session, error) {
		rebuilt++
		rebuiltCfg = cfg
		_ = next.SetGroupPath(context.Background(), "chat", cfg.GroupPaths["chat"])
		return next, nil
	}
	e.startDesync = func(desync.Config) (desync.Session, error) { return desync.NewFakeSession(desync.Info{}), nil }
	now := time.Now()
	round(e, now)
	if len(scans) != 0 || e.Status().Summary != "Açık" {
		t.Fatal("one failed round must not trigger repairs")
	}
	round(e, now.Add(networkCheckInterval))
	if len(scans) != 1 || len(scans[0].Required) != 2 || scans[0].Required[0] != "chat.test" || scans[0].Required[1] != "news.test" || scans[0].VerifyQuorum != 2 {
		t.Fatalf("scan must target failing canary plus healthy desync sibling: %+v", scans)
	}
	round(e, now.Add(2*networkCheckInterval))
	if prepared != 1 || rebuilt != 1 || rebuiltCfg.TunnelProvider != tunnel.ProviderWARP || rebuiltCfg.GroupPaths["chat"] != tunnel.PathTunnel || rebuiltCfg.GroupPaths["news"] != tunnel.PathDesync {
		t.Fatalf("escalation: prepared=%d rebuilt=%d cfg=%+v", prepared, rebuilt, rebuiltCfg)
	}
	g := e.groupLocked("chat")
	if g.Path != tunnel.PathTunnel || !g.OK || g.Unreachable || e.Status().Summary != "Açık" || len(e.tunnelTrials) != 1 {
		t.Fatalf("group after escalation: %+v status=%+v", g, e.Status())
	}
	if network := e.networkCheck; network.Layers.Tunnel != "up" || network.Coverage != "dns_web_desync_tunnel" {
		t.Fatalf("tunnel layer: %+v", network.Layers)
	}
}

func TestExistingTunnelSwitchesGroupWithoutRebuild(t *testing.T) {
	e, _ := networkTestEngine(t)
	gateway := newGatewayFixture(true)
	gateway.set("chat.test|desync", tunnel.FailReset)
	e.tun = gateway
	e.scanDesync = func(context.Context, desync.ScanConfig) desync.ScanResult {
		return desync.ScanResult{Reason: "exhausted"}
	}
	e.startTunnel = func(tunnel.Config) (tunnel.Session, error) { t.Fatal("gateway rebuilt"); return nil, nil }
	now := time.Now()
	for i := range 3 {
		round(e, now.Add(time.Duration(i)*networkCheckInterval))
	}
	if moves := gateway.Moves(); len(moves) != 1 || moves[0] != "chat=tunnel" || e.groupLocked("chat").Path != tunnel.PathTunnel {
		t.Fatalf("moves=%v", gateway.Moves())
	}
}

func TestUnreachablePersistentGroupIsLimitedButCrisisGroupIsNot(t *testing.T) {
	for _, tc := range []struct {
		host, summary string
	}{{"chat.test", "Sınırlı koruma"}, {"news.test", "Açık"}} {
		t.Run(tc.host, func(t *testing.T) {
			e, gateway := networkTestEngine(t)
			gateway.set(tc.host, tunnel.FailTimeout)
			e.scanDesync = func(context.Context, desync.ScanConfig) desync.ScanResult {
				return desync.ScanResult{Reason: "exhausted"}
			}
			e.prepareTunnel = func(context.Context, tunnel.Config, string) (tunnel.ProviderID, *tunnel.WARPProfile, []tunnel.EndpointTrial, error) {
				return "", nil, nil, errors.New("no endpoint passed")
			}
			now := time.Now()
			for i := range 16 {
				round(e, now.Add(time.Duration(i)*networkCheckInterval))
			}
			st := e.Status()
			if st.Summary != tc.summary || st.LastError != nil || st.State != StateActive {
				t.Fatalf("status=%+v groups=%+v", st, e.networkCheck.Groups)
			}
			history := diag.ReadFailures()
			found := false
			for _, f := range history {
				found = found || f.Event == "tunnel_unavailable"
			}
			if !found {
				t.Fatalf("tunnel failure not journaled: %+v", history)
			}
		})
	}
}

func TestOfflineIsDistinguishedFromGatewayFailure(t *testing.T) {
	e, gateway := networkTestEngine(t)
	for _, host := range testControls {
		gateway.set(host, tunnel.FailTimeout)
	}
	direct := tunnel.FailTimeout
	e.directProbe = func(_ context.Context, host string) tunnel.FailSignal {
		return tunnel.FailSignal{Target: host, Class: direct}
	}
	round(e, time.Now())
	if st := e.Status(); st.Summary != "Bağlantı yok" || st.State != StateActive || st.LastError != nil {
		t.Fatalf("offline: %+v", st)
	}
	for _, host := range testControls {
		gateway.set(host, tunnel.FailOK)
	}
	direct = tunnel.FailOK
	round(e, time.Now().Add(networkCheckInterval))
	if st := e.Status(); st.Summary != "Açık" {
		t.Fatalf("recovered: %+v", st)
	}
}

func TestDNSLayerEscalatesWhenFilteringAppears(t *testing.T) {
	e, _ := networkTestEngine(t)
	e.tun, e.des, e.tunnelConfig, e.desyncConfig = nil, nil, nil, nil
	e.layer = layerDNS
	e.dns = offdns.NewFakeSession(offdns.Info{ListenAddr: "127.0.0.1:53"})
	dpi := DPINone
	e.classify = func(context.Context, DirectProbe, DirectProbe, []string, []ruleset.CanaryGroup) Classification {
		return Classification{DPI: dpi}
	}
	starts := 0
	e.startDesync = func(desync.Config) (desync.Session, error) { return desync.NewFakeSession(desync.Info{}), nil }
	e.startTunnel = func(tunnel.Config) (tunnel.Session, error) { starts++; return newGatewayFixture(false), nil }
	e.closeOrphan = nil
	now := time.Now()
	round(e, now)
	if starts != 0 || e.layer != layerDNS {
		t.Fatal("unfiltered network got a gateway")
	}
	dpi = DPIPresent
	e.lastClassify = now.Add(-reclassifyInterval)
	round(e, now.Add(networkCheckInterval))
	if starts != 1 || e.layer != layerSelective || !e.dns.(*offdns.FakeSession).IPv4Only() {
		t.Fatalf("escalation: starts=%d layer=%s", starts, e.layer)
	}
}

func TestFallbackRetriesTCPLayerWithinBudget(t *testing.T) {
	e, _ := networkTestEngine(t)
	e.tun, e.des, e.tunnelConfig, e.desyncConfig = nil, nil, nil, nil
	e.layer, e.layerReason = layerFallback, "tun_unavailable"
	e.lastClassify = time.Now()
	e.closeOrphan = nil
	starts := 0
	e.startDesync = func(desync.Config) (desync.Session, error) { return desync.NewFakeSession(desync.Info{}), nil }
	e.startTunnel = func(tunnel.Config) (tunnel.Session, error) { starts++; return nil, errors.New("adapter busy") }
	now := time.Now()
	for i := range 10 {
		e.lastLayerTry = now.Add(-layerRetryInterval)
		round(e, now.Add(time.Duration(i)*networkCheckInterval))
	}
	if starts != layerRetryBudget || e.layer != layerFallback || e.Status().Summary != "Sınırlı koruma" {
		t.Fatalf("starts=%d layer=%s", starts, e.layer)
	}
}

func TestNetworkChecksDiscardReplacementSessionResults(t *testing.T) {
	e, _ := networkTestEngine(t)
	entered, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	blocking := newGatewayFixture(false)
	var once sync.Once
	blocking.WithProbe(func(string, string) tunnel.FailClass {
		once.Do(func() { close(entered) })
		<-release
		return tunnel.FailReset
	})
	e.tun = blocking
	generation := e.sessionGeneration
	go func() { defer close(done); round(e, time.Now()) }()
	awaitBackground(t, entered)
	replaceBackgroundSession(e)
	close(release)
	awaitBackground(t, done)
	if g := e.groupLocked("chat"); g.Failures != 0 || g.Checked {
		t.Fatalf("old result reached a replacement session: %+v", g)
	}
	_ = generation
}

func TestRetainedActiveSnapshotReportsCurrentProtectionOff(t *testing.T) {
	e, _ := networkTestEngine(t)
	e.freezeSupportLocked()
	e.protection, e.state = false, StateStopped
	in := e.diagnosticsInputLocked()
	if !in.Cascade.Protection || in.System["protection_state"] != "off" || e.lastSupport.System["protection_state"] != "on" {
		t.Fatal("retained snapshot mutated or misreported current protection")
	}
}

func TestTLS12ResetEscalatesOnlyFailingGroupToTunnel(t *testing.T) {
	e, _ := networkTestEngine(t)
	doc := ruleset.Document{
		Network: ruleset.NetworkPolicy{ControlHosts: testControls},
		Canaries: []ruleset.CanaryGroup{
			{
				ID:           "discord",
				Label:        "Discord",
				Kind:         ruleset.CanaryPersistent,
				ProbeHosts:   []string{"discord.com", "updates.discord.com", "gateway.discord.gg"},
				TLS12Hosts:   []string{"updates.discord.com"},
				DomainSuffix: []string{"discord.com", "discord.gg"},
			},
			{
				ID:           "roblox",
				Label:        "Roblox",
				Kind:         ruleset.CanaryPersistent,
				ProbeHosts:   []string{"www.roblox.com"},
				TLS12Hosts:   []string{"www.roblox.com"},
				DomainSuffix: []string{"roblox.com"},
			},
		},
	}
	snap := ruleset.Snapshot{Doc: doc}
	e.rulesetSnap = &snap
	e.initGroupsLocked(doc)
	hostGroups := map[string]string{
		"discord.com":         "discord",
		"updates.discord.com": "discord",
		"gateway.discord.gg":  "discord",
		"www.roblox.com":      "roblox",
	}
	makeGateway := func(tunnelReady bool) *tunnel.FakeSession {
		return tunnel.NewFakeSession(tunnel.Info{
			Up: true, Healthy: true, Mode: "selective",
			ProviderID: tunnel.ProviderDesync, TunnelAvailable: tunnelReady,
			GroupPaths: map[string]string{"discord": tunnel.PathDesync, "roblox": tunnel.PathDesync},
		}).WithHostGroups(hostGroups).
			WithProbe(func(host, path string) tunnel.FailClass {
				// TLS 1.3 passes on desync for every host.
				return tunnel.FailOK
			}).
			WithProbeTLS12(func(host, path string) tunnel.FailClass {
				// TLS 1.2 is reset on desync for updates.discord.com, passes on tunnel.
				if host == "updates.discord.com" && path != tunnel.PathTunnel {
					return tunnel.FailReset
				}
				return tunnel.FailOK
			})
	}
	e.tun = makeGateway(false)
	e.tunnelConfig = &tunnel.Config{
		Selective:  true,
		Context:    e.sessionContextLocked(),
		Groups:     e.groupRoutesLocked(),
		GroupPaths: e.groupPathsLocked(),
	}
	var scans []desync.ScanConfig
	e.scanDesync = func(_ context.Context, cfg desync.ScanConfig) desync.ScanResult {
		scans = append(scans, cfg)
		return desync.ScanResult{Reason: "exhausted"}
	}
	e.prepareTunnel = func(context.Context, tunnel.Config, string) (tunnel.ProviderID, *tunnel.WARPProfile, []tunnel.EndpointTrial, error) {
		return tunnel.ProviderWARP, &tunnel.WARPProfile{EndpointIPv4: "162.159.192.1:2408"}, nil, nil
	}
	next := makeGateway(true)
	var rebuiltCfg tunnel.Config
	e.startTunnel = func(cfg tunnel.Config) (tunnel.Session, error) {
		rebuiltCfg = cfg
		for id, path := range cfg.GroupPaths {
			_ = next.SetGroupPath(context.Background(), id, path)
		}
		return next, nil
	}
	now := time.Now()
	round(e, now)
	if g := e.groupLocked("discord"); g.OK || g.FailedHost != "updates.discord.com" || g.TLS12Class != "reset" {
		t.Fatalf("TLS 1.2 failure not captured: %+v", g)
	}
	round(e, now.Add(networkCheckInterval))
	if len(scans) != 1 || len(scans[0].RequiredTLS12) != 2 || scans[0].RequiredTLS12[0] != "updates.discord.com" || scans[0].RequiredTLS12[1] != "www.roblox.com" {
		t.Fatalf("scan did not require TLS 1.2 host: %+v", scans)
	}
	foundRoblox := false
	for _, h := range scans[0].Required {
		if h == "www.roblox.com" {
			foundRoblox = true
		}
	}
	if !foundRoblox {
		t.Fatalf("scan must include healthy desync sibling www.roblox.com: %+v", scans[0].Required)
	}
	round(e, now.Add(2*networkCheckInterval))
	if rebuiltCfg.GroupPaths["discord"] != tunnel.PathTunnel || rebuiltCfg.GroupPaths["roblox"] != tunnel.PathDesync {
		t.Fatalf("only discord should escalate: %+v", rebuiltCfg.GroupPaths)
	}
	dg := e.groupLocked("discord")
	rg := e.groupLocked("roblox")
	if dg.Path != tunnel.PathTunnel || !dg.OK || dg.TLS12Class != "ok" || dg.FailedHost != "" {
		t.Fatalf("discord after escalation: %+v", dg)
	}
	if rg.Path != tunnel.PathDesync || !rg.OK || rg.TLS12Class != "ok" {
		t.Fatalf("roblox should remain on desync: %+v", rg)
	}
}

type flakyAttachCapture struct {
	*capture.FakeSession
	onAttach func(name string) error
}

func (f *flakyAttachCapture) AttachAdapter(name string) error {
	if f.onAttach != nil {
		return f.onAttach(name)
	}
	return f.FakeSession.AttachAdapter(name)
}

func TestColdStartTUNSetupExitRetriesWithoutDNSFallback(t *testing.T) {
	e, _ := networkTestEngine(t)
	e.tun, e.des, e.tunnelConfig, e.desyncConfig = nil, nil, nil, nil
	e.layer, e.layerReason = "", ""
	dnsFake := offdns.NewFakeSession(offdns.Info{ListenAddr: "127.0.0.1:53"})
	e.dns = dnsFake

	var orphanCleanups atomic.Int32
	e.closeOrphan = func() error {
		orphanCleanups.Add(1)
		return nil
	}
	var tunnelStarts atomic.Int32
	var firstGW *tunnel.FakeSession
	e.startDesync = func(desync.Config) (desync.Session, error) {
		return desync.NewFakeSession(desync.Info{}), nil
	}
	e.startTunnel = func(cfg tunnel.Config) (tunnel.Session, error) {
		n := tunnelStarts.Add(1)
		if n == 1 {
			firstGW = tunnel.NewFakeSession(tunnel.Info{
				Up:          true,
				ProviderID:  tunnel.ProviderDesync,
				StderrClass: "tun_setup",
			})
			return firstGW, nil
		}
		return newGatewayFixture(false), nil
	}
	e.cap = &flakyAttachCapture{
		FakeSession: capture.NewFakeSession(capture.Info{}),
		onAttach: func(name string) error {
			if tunnelStarts.Load() == 1 && firstGW != nil {
				// Simulate sing-box exiting with tun_setup during cold Wintun load.
				_ = firstGW.Close()
				return errors.New("adapter not yet present")
			}
			return nil
		},
	}

	e.mu.Lock()
	err := e.startLayer1Locked(nil)
	layer := e.layer
	e.mu.Unlock()
	if err != nil {
		t.Fatalf("cold-start transient tun_setup should recover via retry, got: %v", err)
	}
	if layer != layerSelective || tunnelStarts.Load() != 2 || orphanCleanups.Load() < 2 {
		t.Fatalf("expected selective after 2 starts with orphan cleanup, got layer=%s starts=%d cleanups=%d",
			layer, tunnelStarts.Load(), orphanCleanups.Load())
	}
	if !dnsFake.IPv4Only() || len(dnsFake.QUICDropSuffixes()) == 0 {
		t.Fatalf("expected ipv4-only and QUIC h3-drop suffixes active: ipv4=%v suffixes=%v",
			dnsFake.IPv4Only(), dnsFake.QUICDropSuffixes())
	}
}

func TestCrossGroupConflictPreservesHealthyDesyncAndEscalatesOnlyFailingGroup(t *testing.T) {
	e, _ := networkTestEngine(t)
	doc := ruleset.Document{
		Network: ruleset.NetworkPolicy{ControlHosts: testControls},
		Canaries: []ruleset.CanaryGroup{
			{ID: "alpha", Label: "Alpha", Kind: ruleset.CanaryPersistent, ProbeHosts: []string{"alpha.test"}, DomainSuffix: []string{"alpha.test"}},
			{ID: "beta", Label: "Beta", Kind: ruleset.CanaryPersistent, ProbeHosts: []string{"beta.test"}, DomainSuffix: []string{"beta.test"}},
		},
		Strategies: []ruleset.StrategySpec{
			{ID: "ruleset:alpha-only", Args: []string{"--split", "1", "--tlsrec", "0+sm"}},
		},
	}
	snap := ruleset.Snapshot{Doc: doc}
	e.rulesetSnap = &snap
	e.initGroupsLocked(doc)

	originalStrategy := e.desyncConfig.Strategy.ID
	makeGW := func(tunnelReady bool) *tunnel.FakeSession {
		return tunnel.NewFakeSession(tunnel.Info{
			Up: true, Healthy: true, Mode: "selective",
			ProviderID: tunnel.ProviderDesync, TunnelAvailable: tunnelReady,
			GroupPaths: map[string]string{"alpha": tunnel.PathDesync, "beta": tunnel.PathDesync},
		}).WithHostGroups(map[string]string{
			"alpha.test": "alpha",
			"beta.test":  "beta",
		}).WithProbe(func(host, path string) tunnel.FailClass {
			if host == "alpha.test" && path != tunnel.PathTunnel {
				return tunnel.FailReset
			}
			return tunnel.FailOK
		})
	}
	e.tun = makeGW(false)
	e.tunnelConfig = &tunnel.Config{
		Selective:  true,
		Context:    e.sessionContextLocked(),
		Groups:     e.groupRoutesLocked(),
		GroupPaths: e.groupPathsLocked(),
	}
	// Real Scan runs against candidates that open alpha.test only by breaking beta.test.
	e.scanDesync = desync.Scan
	e.startDesync = func(cfg desync.Config) (desync.Session, error) {
		return &desyncHostCheck{
			FakeSession: desync.NewFakeSession(desync.Info{Up: true, StrategyID: cfg.Strategy.ID}),
			check: func(host string) desync.FailSignal {
				if host == "beta.test" {
					return desync.FailSignal{Target: host, Class: desync.FailReset}
				}
				return desync.FailSignal{Target: host, Class: desync.FailOK}
			},
		}, nil
	}
	e.prepareTunnel = func(context.Context, tunnel.Config, string) (tunnel.ProviderID, *tunnel.WARPProfile, []tunnel.EndpointTrial, error) {
		return tunnel.ProviderWARP, &tunnel.WARPProfile{EndpointIPv4: "162.159.192.1:2408"}, nil, nil
	}
	nextGW := makeGW(true)
	var rebuiltCfg tunnel.Config
	e.startTunnel = func(cfg tunnel.Config) (tunnel.Session, error) {
		rebuiltCfg = cfg
		for id, path := range cfg.GroupPaths {
			_ = nextGW.SetGroupPath(context.Background(), id, path)
		}
		return nextGW, nil
	}

	now := time.Now()
	round(e, now)
	if !e.groupLocked("beta").OK || e.groupLocked("alpha").OK {
		t.Fatalf("unexpected round 1 state: alpha=%+v beta=%+v", e.groupLocked("alpha"), e.groupLocked("beta"))
	}
	// Round 2 scans and rejects every candidate because none keep beta.test open.
	round(e, now.Add(networkCheckInterval))
	if e.desyncConfig.Strategy.ID != originalStrategy {
		t.Fatalf("conflicting strategy replaced working helper: got %s want %s", e.desyncConfig.Strategy.ID, originalStrategy)
	}
	if e.groupLocked("beta").Path != tunnel.PathDesync || !e.groupLocked("beta").OK {
		t.Fatalf("healthy sibling beta was disrupted: %+v", e.groupLocked("beta"))
	}
	// Round 3 escalates only alpha to the selective tunnel.
	round(e, now.Add(2*networkCheckInterval))
	if rebuiltCfg.GroupPaths["alpha"] != tunnel.PathTunnel || rebuiltCfg.GroupPaths["beta"] != tunnel.PathDesync {
		t.Fatalf("expected only alpha escalated: %+v", rebuiltCfg.GroupPaths)
	}
	if e.desyncConfig.Strategy.ID != originalStrategy {
		t.Fatalf("desync strategy changed during escalation: %s", e.desyncConfig.Strategy.ID)
	}
	if !e.groupLocked("alpha").OK || e.groupLocked("alpha").Path != tunnel.PathTunnel {
		t.Fatalf("alpha after escalation: %+v", e.groupLocked("alpha"))
	}
	if !e.groupLocked("beta").OK || e.groupLocked("beta").Path != tunnel.PathDesync {
		t.Fatalf("beta must stay healthy on desync: %+v", e.groupLocked("beta"))
	}
}

func TestHRRFailureTriggersRecoveryAndEscalation(t *testing.T) {
	e, gateway := networkTestEngine(t)
	gateway.WithProbeTLSHRR(func(host, path string) tunnel.FailClass {
		if host == "chat.test" && path == tunnel.PathDesync {
			return tunnel.FailReset
		}
		return tunnel.FailOK
	})
	var sawRequiredHRR []string
	e.scanDesync = func(_ context.Context, cfg desync.ScanConfig) desync.ScanResult {
		sawRequiredHRR = append([]string(nil), cfg.RequiredHRR...)
		return desync.ScanResult{Reason: "exhausted"}
	}
	e.prepareTunnel = func(context.Context, tunnel.Config, string) (tunnel.ProviderID, *tunnel.WARPProfile, []tunnel.EndpointTrial, error) {
		return tunnel.ProviderWARP, &tunnel.WARPProfile{EndpointIPv4: "162.159.192.1:2408"}, nil, nil
	}
	nextGW := newGatewayFixture(true)
	nextGW.WithProbeTLSHRR(func(host, path string) tunnel.FailClass {
		if host == "chat.test" && path == tunnel.PathDesync {
			return tunnel.FailReset
		}
		return tunnel.FailOK
	})
	e.startTunnel = func(cfg tunnel.Config) (tunnel.Session, error) {
		for id, path := range cfg.GroupPaths {
			_ = nextGW.SetGroupPath(context.Background(), id, path)
		}
		return nextGW, nil
	}

	now := time.Now()
	round(e, now)
	if g := e.groupLocked("chat"); g.OK || g.HRRClass != string(tunnel.FailReset) || g.FailedMode != "hrr" {
		t.Fatalf("expected HRR failure recorded on round 1: %+v", g)
	}
	// Round 2 triggers strategy scan with RequiredHRR=["chat.test"].
	round(e, now.Add(networkCheckInterval))
	if len(sawRequiredHRR) != 1 || sawRequiredHRR[0] != "chat.test" {
		t.Fatalf("expected RequiredHRR=[chat.test], got %v", sawRequiredHRR)
	}
	// Round 3 escalates chat to tunnel where HRR passes.
	round(e, now.Add(2*networkCheckInterval))
	g := e.groupLocked("chat")
	if !g.OK || g.Path != tunnel.PathTunnel || g.HRRClass != string(tunnel.FailOK) {
		t.Fatalf("expected chat healthy on tunnel after HRR escalation: %+v", g)
	}
}
