package engine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/erayselim/offveil/offveil-core/internal/capture"
	"github.com/erayselim/offveil/offveil-core/internal/desync"
	offdns "github.com/erayselim/offveil/offveil-core/internal/dns"
	"github.com/erayselim/offveil/offveil-core/internal/netinfo"
	"github.com/erayselim/offveil/offveil-core/internal/ruleset"
	"github.com/erayselim/offveil/offveil-core/internal/splittunnel"
	"github.com/erayselim/offveil/offveil-core/internal/tunnel"
)

// protectionEngine is a startable engine on a network with the given verdict.
func protectionEngine(t *testing.T, dpi string) (*Engine, *gatewayLog) {
	t.Helper()
	t.Setenv("OFFVEIL_PROTECTION_PATH", filepath.Join(t.TempDir(), "protection.json"))
	t.Setenv("OFFVEIL_DESYNC_CACHE", t.TempDir())
	e := startedNetworkFixture(t, func(offdns.Config) (offdns.Session, error) {
		return offdns.NewFakeSession(offdns.Info{}), nil
	})
	if _, err := e.Stop(); err != nil {
		t.Fatal(err)
	}
	store, err := splittunnel.OpenStore(filepath.Join(t.TempDir(), "split-tunnel.json"))
	if err != nil {
		t.Fatal(err)
	}
	log := &gatewayLog{}
	e.splitStore = store
	e.splitScanner = func(context.Context) ([]splittunnel.ProcessInfo, error) { return nil, nil }
	e.startTunnel = log.start
	e.startDesync = func(cfg desync.Config) (desync.Session, error) {
		return desync.NewFakeSession(desync.Info{Up: true, StrategyID: cfg.Strategy.ID}), nil
	}
	e.startCapture = func(capture.Config) (capture.Session, error) {
		return capture.NewFakeSession(capture.Info{Egress: &capture.EgressInfo{Name: "Ethernet", IPv4: "192.0.2.10", Gateway: "192.0.2.1"}}), nil
	}
	e.forceLayer = func() bool { return false }
	e.classify = func(context.Context, DirectProbe, DirectProbe, []string, []ruleset.CanaryGroup) Classification {
		return Classification{DPI: dpi}
	}
	t.Cleanup(func() { _, _ = e.Stop() })
	return e, log
}

func startProtection(t *testing.T, e *Engine) {
	t.Helper()
	if _, err := e.Start("auto"); err != nil {
		t.Fatal(err)
	}
}

func requireLayer(t *testing.T, e *Engine, log *gatewayLog, want string) {
	t.Helper()
	e.mu.Lock()
	layer, switching := e.layer, e.strategySwitching
	e.mu.Unlock()
	gateways := 0
	if want == layerSelective {
		gateways = 1
	}
	if open := len(log.open()); layer != want || open != gateways || switching {
		t.Fatalf("layer=%s open gateways=%d switching=%v, want %s with %d", layer, open, switching, want, gateways)
	}
}

// Without the choice an unfiltered canary list leaves every other blocked
// site to the DNS layer. That stays the default.
func TestFullProtectionIsOffByDefault(t *testing.T) {
	for dpi, want := range map[string]string{DPINone: layerDNS, DPIPresent: layerSelective} {
		e, log := protectionEngine(t, dpi)
		startProtection(t, e)
		requireLayer(t, e, log, want)
	}
}

func TestUnreadableChoiceMeansAutomatic(t *testing.T) {
	e, log := protectionEngine(t, DPINone)
	if err := os.WriteFile(protectionPath(), []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	startProtection(t, e)
	requireLayer(t, e, log, layerDNS)
}

func TestFullProtectionIsRemembered(t *testing.T) {
	e, log := protectionEngine(t, DPINone)
	if err := e.SetFullProtection(true); err != nil { // protection is off
		t.Fatal(err)
	}
	if len(log.open()) != 0 || e.Status().Protection {
		t.Fatal("storing the choice turned protection on")
	}
	startProtection(t, e)
	requireLayer(t, e, log, layerSelective)
	// The setting adds a layer; it does not falsify the measurement.
	if st := e.Status(); e.classification.DPI != DPINone || st.Summary != "Açık" {
		t.Fatalf("dpi=%s status=%+v", e.classification.DPI, st)
	}
	if _, err := e.Stop(); err != nil {
		t.Fatal(err)
	}
	if len(log.open()) != 0 {
		t.Fatal("Stop left a gateway open")
	}
	// Nothing but the file carries the choice into the next process.
	if !loadFullProtection() {
		t.Fatal("the choice is not on disk")
	}
	e.fullProtection = false
	startProtection(t, e)
	requireLayer(t, e, log, layerSelective)
}

func TestFullProtectionSurvivesNetworkRebuild(t *testing.T) {
	e, log := protectionEngine(t, DPINone)
	if err := e.SetFullProtection(true); err != nil {
		t.Fatal(err)
	}
	startProtection(t, e)
	e.lookupNet = func(context.Context) netinfo.Info { return netinfo.Info{ASN: "64500", Fingerprint: "elsewhere"} }
	e.takeSnapshot = func() (*capture.Snapshot, error) {
		return &capture.Snapshot{Egress: &capture.EgressInfo{Name: "Other", IPv4: "192.0.2.9"}}, nil
	}
	e.SelfHeal("network_change")
	if e.healCount != 1 {
		t.Fatal("fixture did not rebuild")
	}
	requireLayer(t, e, log, layerSelective)
}

func TestFullProtectionAppliesToRunningSession(t *testing.T) {
	e, log := protectionEngine(t, DPINone)
	startProtection(t, e)
	for range 2 {
		for _, step := range []struct {
			on   bool
			want string
		}{{true, layerSelective}, {true, layerSelective}, {false, layerDNS}, {false, layerDNS}} {
			if err := e.SetFullProtection(step.on); err != nil {
				t.Fatal(err)
			}
			requireLayer(t, e, log, step.want)
			if st := e.Status(); !st.Protection || st.Summary != "Açık" || st.Transition != "" {
				t.Fatalf("after %v: %+v", step.on, st)
			}
		}
	}
	if len(log.sessions) != 2 {
		t.Fatalf("setting the same value again restarted the gateway: %d starts", len(log.sessions))
	}
	if e.tun != nil || e.des != nil || e.tunnelConfig != nil || e.desyncConfig != nil {
		t.Fatal("the lowered layer left something to recover")
	}
}

// Turning the choice off means "automatic", not "off".
func TestAutomaticKeepsTheLayerOnAFilteredLine(t *testing.T) {
	for _, dpi := range []string{DPIPresent, DPIOffline, DPIUnknown} {
		e, log := protectionEngine(t, dpi)
		if err := e.SetFullProtection(true); err != nil {
			t.Fatal(err)
		}
		startProtection(t, e)
		if err := e.SetFullProtection(false); err != nil {
			t.Fatal(err)
		}
		requireLayer(t, e, log, layerSelective)
		if len(log.sessions) != 1 {
			t.Fatalf("%s: the gateway was restarted for nothing", dpi)
		}
	}
}

// The CI flag and the user's choice are two switches.
func TestDiagnosticFlagIsSeparateFromTheChoice(t *testing.T) {
	e, log := protectionEngine(t, DPINone)
	e.forceLayer = func() bool { return true }
	startProtection(t, e)
	requireLayer(t, e, log, layerSelective)
	if loadFullProtection() || e.fullProtection {
		t.Fatal("the diagnostics flag turned the user's setting on")
	}
	if err := e.SetFullProtection(true); err != nil {
		t.Fatal(err)
	}
	if err := e.SetFullProtection(false); err != nil {
		t.Fatal(err)
	}
	requireLayer(t, e, log, layerSelective)
}

func TestFullProtectionThatCannotStartIsLimited(t *testing.T) {
	e, log := protectionEngine(t, DPINone)
	startProtection(t, e)
	e.startTunnel = func(tunnel.Config) (tunnel.Session, error) { return nil, errors.New("no adapter") }
	if err := e.SetFullProtection(true); err != nil {
		t.Fatal(err)
	}
	requireLayer(t, e, log, layerFallback)
	if st := e.Status(); !st.Protection || st.Summary != "Sınırlı koruma" {
		t.Fatalf("status=%+v", st)
	}
	if err := e.SetFullProtection(false); err != nil {
		t.Fatal(err)
	}
	requireLayer(t, e, log, layerDNS)
	if st := e.Status(); st.Summary != "Açık" {
		t.Fatalf("automatic on an open line is not limited: %+v", st)
	}
}

func TestFailedSaveChangesNothing(t *testing.T) {
	e, log := protectionEngine(t, DPINone)
	startProtection(t, e)
	// A directory in the way makes the write fail.
	if err := os.MkdirAll(filepath.Join(protectionPath(), "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := e.SetFullProtection(true); err == nil {
		t.Fatal("a choice that was not stored was reported as applied")
	}
	requireLayer(t, e, log, layerDNS)
}

func TestStopDuringLayerMeasurement(t *testing.T) {
	e, log := protectionEngine(t, DPINone)
	if err := e.SetFullProtection(true); err != nil {
		t.Fatal(err)
	}
	startProtection(t, e)
	entered, done := make(chan struct{}), make(chan error, 1)
	e.classify = func(ctx context.Context, _, _ DirectProbe, _ []string, _ []ruleset.CanaryGroup) Classification {
		close(entered)
		<-ctx.Done()
		return Classification{DPI: DPINone}
	}
	go func() { done <- e.SetFullProtection(false) }()
	awaitBackground(t, entered)
	if st := e.Status(); !st.Protection {
		t.Fatal("status is blocked or wrong during the measurement")
	}
	if _, err := e.Stop(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Stop did not release the change")
	}
	if st := e.Status(); st.Protection || len(log.open()) != 0 || loadFullProtection() {
		t.Fatalf("status=%+v open=%d", st, len(log.open()))
	}
}

// Every owner of the gateway at once: the setting, app modes, crashes, group
// moves, checks, network changes and a user who turns protection off and on.
func TestFullProtectionUnderRace(t *testing.T) {
	e, log := protectionEngine(t, DPINone)
	var lease atomic.Int32
	e.lookupNet = func(context.Context) netinfo.Info { return netinfo.Info{ASN: "64500", Fingerprint: "lease"} }
	e.prepareTunnel = func(context.Context, tunnel.Config, string) (tunnel.ProviderID, *tunnel.WARPProfile, []tunnel.EndpointTrial, error) {
		return tunnel.ProviderWARP, &tunnel.WARPProfile{}, nil, nil
	}
	e.startTunnel = func(cfg tunnel.Config) (tunnel.Session, error) {
		time.Sleep(time.Millisecond)
		return log.start(cfg)
	}
	e.takeSnapshot = func() (*capture.Snapshot, error) {
		address := []string{"192.0.2.10", "192.0.2.11"}[lease.Load()%2]
		return &capture.Snapshot{Egress: &capture.EgressInfo{Name: "Ethernet", IPv4: address, Gateway: "192.0.2.1"}}, nil
	}
	startProtection(t, e)
	generation := func() uint64 {
		e.mu.Lock()
		defer e.mu.Unlock()
		return e.sessionGeneration
	}
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		var wg sync.WaitGroup
		for worker := range 2 {
			wg.Go(func() {
				for i := range 25 {
					_ = e.SetFullProtection((i+worker)%2 == 0)
				}
			})
		}
		wg.Go(func() {
			modes := []splittunnel.Mode{splittunnel.ModeAll, splittunnel.ModeInclusive, splittunnel.ModeExclusive}
			for i := range 25 {
				_, _ = e.SetSplitTunnel(splitConfig(modes[i%3], "Alpha"))
			}
		})
		wg.Go(func() {
			for i := range 50 {
				e.mu.Lock()
				if i%3 == 0 && e.tun != nil && !e.strategySwitching {
					_ = e.tun.Close()
				}
				if i%5 == 0 && e.protection && !e.strategySwitching {
					lease.Add(1)
					_ = e.softRebindLocked("network_change", e.networkFingerprint)
				}
				e.resetRecoveryLocked()
				e.mu.Unlock()
				e.recoverComponent(generation(), time.Now())
			}
		})
		wg.Go(func() {
			for range 25 {
				e.escalateGroupSession(generation(), "discord")
				e.recoverDesyncStrategySession(generation(), "discord")
				e.checkNetworkSession(generation(), time.Now().Add(time.Hour))
				_ = e.Status()
			}
		})
		wg.Go(func() {
			for range 4 {
				time.Sleep(5 * time.Millisecond)
				_, _ = e.Stop()
				_, _ = e.Start("auto")
			}
		})
		wg.Wait()
	}()
	select {
	case <-finished:
	case <-time.After(90 * time.Second):
		t.Fatal("gateway owners deadlocked")
	}
	for _, step := range []struct {
		on   bool
		want string
	}{{true, layerSelective}, {false, layerDNS}, {true, layerSelective}} {
		if err := e.SetFullProtection(step.on); err != nil {
			t.Fatal(err)
		}
		e.mu.Lock()
		e.resetRecoveryLocked()
		e.mu.Unlock()
		e.recoverComponent(generation(), time.Now())
		requireLayer(t, e, log, step.want)
	}
	requireSingleGateway(t, e, log, e.SplitTunnel().Mode)
	if _, err := e.Stop(); err != nil {
		t.Fatal(err)
	}
	if open := len(log.open()); open != 0 {
		t.Fatalf("Stop left %d gateways open", open)
	}
}
