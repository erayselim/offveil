package engine

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/erayselim/offveil/offveil-core/internal/capture"
	"github.com/erayselim/offveil/offveil-core/internal/cleanup"
	"github.com/erayselim/offveil/offveil-core/internal/desync"
	"github.com/erayselim/offveil/offveil-core/internal/diag"
	offdns "github.com/erayselim/offveil/offveil-core/internal/dns"
	"github.com/erayselim/offveil/offveil-core/internal/netinfo"
	"github.com/erayselim/offveil/offveil-core/internal/proc"
	"github.com/erayselim/offveil/offveil-core/internal/ruleset"
	"github.com/erayselim/offveil/offveil-core/internal/tunnel"
)

func eventsOf(history []diag.Failure, component string) []diag.Failure {
	var out []diag.Failure
	for _, f := range history {
		if f.Component == component {
			out = append(out, f)
		}
	}
	return out
}

func TestRecoveryLeavesHealthyDataplaneRunning(t *testing.T) {
	e, gateway := networkTestEngine(t)
	dead := e.des.(*desync.FakeSession)
	_ = dead.Close()
	calls := 0
	e.startDesync = func(cfg desync.Config) (desync.Session, error) {
		if cfg.ProbeHost != "" {
			t.Fatal("component recovery triggered endpoint routing")
		}
		calls++
		return desync.NewFakeSession(desync.Info{Up: true}), nil
	}
	e.recoverComponent(e.sessionGeneration, time.Now())
	if st := e.Status(); calls != 1 || st.State != StateActive || st.LastError != nil || gateway.Closed() {
		t.Fatalf("helper recovery disrupted transport: %+v", st)
	}
	history := eventsOf(diag.ReadFailures(), "desync")
	if len(history) != 2 || history[0].Event != "unavailable" || history[1].Event != "recovered" {
		t.Fatalf("history=%+v", history)
	}
}

type failedDNSCleanup struct{ offdns.Session }

func (failedDNSCleanup) Close() error { return errors.New("fixture DNS restoration failed") }

func TestRecoveryDoesNotRestartAfterFailedDNSCleanup(t *testing.T) {
	e, _ := networkTestEngine(t)
	dead := offdns.NewFakeSession(offdns.Info{})
	_ = dead.Close()
	e.dns = failedDNSCleanup{dead}
	e.dnsConfig = &offdns.Config{}
	calls := 0
	e.startDNS = func(offdns.Config) (offdns.Session, error) { calls++; return nil, nil }
	e.recoverComponent(e.sessionGeneration, time.Now())
	e.recoverComponent(e.sessionGeneration, time.Now().Add(recoveryCooldown))
	if calls != 0 || e.Status().State != StateDegraded {
		t.Fatal("recovery continued after failed DNS restoration")
	}
}

func TestRecoveryBudgetAndSessionOwnership(t *testing.T) {
	e, _ := networkTestEngine(t)
	_ = e.des.Close()
	calls := 0
	e.startDesync = func(desync.Config) (desync.Session, error) {
		calls++
		return nil, errors.New("fixture restart failure")
	}
	e.startTunnel = func(cfg tunnel.Config) (tunnel.Session, error) {
		if cfg.DesyncFallback {
			return nil, errors.New("fixture fallback gateway unavailable")
		}
		return newGatewayFixture(false), nil
	}
	generation, now := e.sessionGeneration, time.Now()
	if st := e.Status(); st.State != StateActive || st.Transition != "transport_recovery" {
		t.Fatalf("pending recovery must read as reconnecting: %+v", st)
	}
	tCur := now
	for range recoveryBudget + 2 {
		e.recoverComponent(generation, tCur)
		tCur = tCur.Add(recoveryMaxBackoff)
	}
	if calls != recoveryBudget || e.Status().State != StateDegraded {
		t.Fatalf("calls=%d state=%s", calls, e.Status().State)
	}
	e.mu.Lock()
	e.cancelSessionLocked()
	e.mu.Unlock()
	e.recoverComponent(generation, now.Add(time.Hour))
	if calls != recoveryBudget {
		t.Fatal("cancelled session restarted a component")
	}
}

func TestRecoveryWindowResetsAfterHealthyUptime(t *testing.T) {
	e, _ := networkTestEngine(t)
	now := time.Now()
	e.nowFn = func() time.Time { return now }
	restarts := 0
	e.startDesync = func(desync.Config) (desync.Session, error) {
		restarts++
		return desync.NewFakeSession(desync.Info{Up: true}), nil
	}
	generation := e.sessionGeneration

	// Simulate transient exits spaced by healthy uptime over a long session.
	// More than recoveryBudget total exits must never lock the session into degraded.
	for i := range recoveryBudget + 3 {
		_ = e.des.Close()
		e.recoverComponent(generation, now)
		if st := e.Status(); st.State != StateActive {
			t.Fatalf("iteration %d: expected active after recovery, got %+v", i, st)
		}
		// Advance past healthy reset threshold and run a healthy tick.
		now = now.Add(recoveryHealthyReset + time.Second)
		e.recoverComponent(generation, now)
	}
	if restarts != recoveryBudget+3 {
		t.Fatalf("restarts=%d want %d", restarts, recoveryBudget+3)
	}
}

func TestRecoverySlidingWindowExpiresOldAttempts(t *testing.T) {
	e, _ := networkTestEngine(t)
	now := time.Now()
	e.nowFn = func() time.Time { return now }
	_ = e.des.Close()
	failRestart := true
	calls := 0
	e.startDesync = func(desync.Config) (desync.Session, error) {
		calls++
		if failRestart {
			return nil, errors.New("fixture restart failure")
		}
		return desync.NewFakeSession(desync.Info{Up: true}), nil
	}
	e.startTunnel = func(cfg tunnel.Config) (tunnel.Session, error) {
		if cfg.DesyncFallback {
			return nil, errors.New("fixture fallback gateway unavailable")
		}
		return newGatewayFixture(false), nil
	}
	generation := e.sessionGeneration

	// Exhaust budget in a burst.
	for range recoveryBudget + 1 {
		e.recoverComponent(generation, now)
		now = now.Add(recoveryMaxBackoff)
	}
	if calls != recoveryBudget || e.Status().State != StateDegraded {
		t.Fatalf("expected degraded after burst: calls=%d state=%s", calls, e.Status().State)
	}

	// After the sliding window elapses, old attempts expire and recovery succeeds.
	failRestart = false
	now = now.Add(recoveryWindow + time.Second)
	e.recoverComponent(generation, now)
	if calls != recoveryBudget+1 {
		t.Fatalf("expected restart after window expiry: calls=%d", calls)
	}
	if st := e.Status(); st.State != StateActive || st.LastError != nil {
		t.Fatalf("expected active after window expiry recovery: %+v", st)
	}
}

func TestRecoveryBackoffIncreasesBetweenConsecutiveAttempts(t *testing.T) {
	e, _ := networkTestEngine(t)
	now := time.Now()
	e.nowFn = func() time.Time { return now }
	_ = e.des.Close()
	calls := 0
	e.startDesync = func(desync.Config) (desync.Session, error) {
		calls++
		return nil, errors.New("fixture crash loop")
	}
	e.startTunnel = func(cfg tunnel.Config) (tunnel.Session, error) {
		if cfg.DesyncFallback {
			return nil, errors.New("fixture fallback gateway unavailable")
		}
		return newGatewayFixture(false), nil
	}
	generation := e.sessionGeneration

	// Attempt 1 runs immediately.
	e.recoverComponent(generation, now)
	if calls != 1 {
		t.Fatalf("attempt 1: calls=%d", calls)
	}

	// Too early for attempt 2 (< 5s).
	now = now.Add(recoveryCooldown - time.Second)
	e.recoverComponent(generation, now)
	if calls != 1 {
		t.Fatalf("attempt 2 fired too early: calls=%d", calls)
	}

	// At 5s, attempt 2 runs.
	now = now.Add(time.Second)
	e.recoverComponent(generation, now)
	if calls != 2 {
		t.Fatalf("attempt 2 did not fire after 5s: calls=%d", calls)
	}

	// Too early for attempt 3 (< 10s).
	now = now.Add(recoveryCooldown)
	e.recoverComponent(generation, now)
	if calls != 2 {
		t.Fatalf("attempt 3 did not honor increasing backoff (10s): calls=%d", calls)
	}

	// At 10s, attempt 3 runs.
	now = now.Add(recoveryCooldown)
	e.recoverComponent(generation, now)
	if calls != 3 {
		t.Fatalf("attempt 3 did not fire after 10s: calls=%d", calls)
	}

	// At 20s, attempt 4 runs and exhausts the budget.
	now = now.Add(4 * recoveryCooldown)
	e.recoverComponent(generation, now)
	if calls != 4 {
		t.Fatalf("attempt 4 did not fire after 20s: calls=%d", calls)
	}
	if st := e.Status(); st.State != StateDegraded {
		t.Fatalf("expected degraded after exhausting crash-loop budget: %+v", st)
	}
}

func TestComponentRecoveryKeepsGroupState(t *testing.T) {
	e, _ := networkTestEngine(t)
	e.groupLocked("chat").Unreachable = true
	_ = e.des.Close()
	e.startDesync = func(desync.Config) (desync.Session, error) { return desync.NewFakeSession(desync.Info{Up: true}), nil }
	e.recoverComponent(e.sessionGeneration, time.Now())
	if st := e.Status(); st.State != StateActive || st.Summary != "Sınırlı koruma" || e.networkCheck.Reason != ReasonGroup {
		t.Fatalf("process recovery erased group state: %+v %+v", st, e.networkCheck)
	}
}

func TestGatewayIsRecoveredBeforeHelper(t *testing.T) {
	e, _ := networkTestEngine(t)
	_ = e.des.Close()
	_ = e.tun.Close()
	var helpers, gateways int
	e.startDesync = func(desync.Config) (desync.Session, error) {
		helpers++
		return nil, errors.New("helper remains unavailable")
	}
	e.startTunnel = func(cfg tunnel.Config) (tunnel.Session, error) {
		gateways++
		if !cfg.Selective {
			t.Fatal("recovery lost the selective configuration")
		}
		return newGatewayFixture(false), nil
	}
	e.recoverComponent(e.sessionGeneration, time.Now())
	if st := e.Status(); gateways != 1 || helpers != 0 || st.State != StateActive || st.Transition != "transport_recovery" {
		t.Fatalf("gateways=%d helpers=%d status=%+v", gateways, helpers, st)
	}
}

func TestComponentRecoveryDoesNotBlockStopOrAdoptLateSession(t *testing.T) {
	e, _ := networkTestEngine(t)
	_ = e.des.Close()
	entered, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	late := desync.NewFakeSession(desync.Info{Up: true})
	e.startDesync = func(desync.Config) (desync.Session, error) { close(entered); <-release; return late, nil }
	generation := e.sessionGeneration
	go func() { defer close(done); e.recoverComponent(generation, time.Now()) }()
	awaitBackground(t, entered)
	stopped := make(chan struct{})
	go func() { _, _ = e.Stop(); close(stopped) }()
	awaitBackground(t, stopped)
	close(release)
	awaitBackground(t, done)
	if !late.Closed() || e.Status().Protection {
		t.Fatal("late component survived Stop")
	}
}

func startedNetworkFixture(t *testing.T, dnsStart DNSStartFunc) *Engine {
	t.Helper()
	t.Setenv("OFFVEIL_NETWORK_BG", "0")
	t.Setenv("OFFVEIL_DESYNC_CACHE", t.TempDir())
	t.Setenv("OFFVEIL_DIAG_DIR", t.TempDir())
	e := New(cleanup.NewRegistry()).WithVPNCheck(nil)
	e.closeOrphan, e.takeSnapshot, e.flushDNS = nil, nil, nil
	e.classify = func(context.Context, DirectProbe, DirectProbe, []string, []ruleset.CanaryGroup) Classification {
		return Classification{DPI: DPIPresent}
	}
	e.loadRuleset = func(context.Context) (ruleset.Snapshot, error) { return ruleset.MustLoadEmbedded(), nil }
	e.lookupNet = func(context.Context) netinfo.Info { return netinfo.Info{ASN: "64512", Fingerprint: "fixture"} }
	e.startCapture = func(capture.Config) (capture.Session, error) { return capture.NewFakeSession(capture.Info{}), nil }
	e.startDNS = dnsStart
	e.startDesync = func(desync.Config) (desync.Session, error) { return desync.NewFakeSession(desync.Info{Up: true}), nil }
	e.startTunnel = func(tunnel.Config) (tunnel.Session, error) { return newGatewayFixture(false), nil }
	if _, err := e.Start("auto"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = e.Stop() })
	return e
}

func TestStopClosesReplacementDNSAfterComponentRecovery(t *testing.T) {
	old, next := offdns.NewFakeSession(offdns.Info{}), offdns.NewFakeSession(offdns.Info{})
	calls := 0
	e := startedNetworkFixture(t, func(offdns.Config) (offdns.Session, error) {
		calls++
		if calls == 1 {
			return old, nil
		}
		return next, nil
	})
	_ = old.Close()
	e.recoverComponent(e.sessionGeneration, time.Now())
	if !next.Info().StubUp || calls != 2 {
		t.Fatal("resolver was not replaced")
	}
	_, _ = e.Stop()
	if next.Info().StubUp {
		t.Fatal("Stop cleaned only the old DNS session")
	}
}

func TestStartupFailureReplacesPreviousSuccessfulDiagnostics(t *testing.T) {
	e := startedNetworkFixture(t, func(offdns.Config) (offdns.Session, error) { return offdns.NewFakeSession(offdns.Info{}), nil })
	_, _ = e.Stop()
	e.startCapture = func(capture.Config) (capture.Session, error) {
		return nil, errors.New("fixture capture startup failure")
	}
	if _, err := e.Start("auto"); err == nil {
		t.Fatal("expected capture startup failure")
	}
	e.mu.Lock()
	report := e.diagnosticsInputLocked()
	e.mu.Unlock()
	if report.Cascade.Protection || report.Cascade.State != StateStopped || !strings.Contains(report.Cascade.LastError, "fixture capture startup failure") {
		t.Fatalf("new startup failure masked by retained success: %+v", report.Cascade)
	}
}

func TestGatewayStartupFailureIsJournaledAndFallsBackToDNS(t *testing.T) {
	e := startedNetworkFixture(t, func(offdns.Config) (offdns.Session, error) {
		return offdns.NewFakeSession(offdns.Info{}), nil
	})
	_, _ = e.Stop()
	exit := &proc.ExitInfo{Code: 1, StderrClass: "tun_setup", Reason: "adapter_busy"}
	e.startTunnel = func(tunnel.Config) (tunnel.Session, error) {
		return nil, &tunnel.StartupError{Err: errors.New("fixture gateway startup failure"), Failures: []tunnel.ProviderFailure{
			{ProviderID: tunnel.ProviderDesync, Stage: "gateway_startup", Class: tunnel.FailDial, Exit: exit, ExitOrigin: "natural"},
		}}
	}
	st, err := e.Start("auto")
	if err != nil || !st.Protection || st.Summary != "Sınırlı koruma" {
		t.Fatalf("fallback: status=%+v err=%v", st, err)
	}
	// A fresh engine has no in-memory snapshot, like an offline collector
	// after the service stopped. The durable journal keeps the facts.
	_ = New(cleanup.NewRegistry())
	var attempt, layer, fallback bool
	for _, f := range diag.ReadFailures() {
		switch f.Event {
		case "startup_attempt_failed":
			attempt = f.Stage == "gateway_startup" && f.Exit != nil && f.Exit.Reason == "adapter_busy" && f.ExitOrigin == "natural"
		case "layer_failed":
			layer = f.Stage == "gateway_startup"
		case "dns_only_fallback":
			fallback = true
		}
	}
	if !attempt || !layer || !fallback {
		t.Fatalf("startup evidence lost: %+v", diag.ReadFailures())
	}
}

func TestCaptureFailureIsDistinctFromGatewayStartup(t *testing.T) {
	e := startedNetworkFixture(t, func(offdns.Config) (offdns.Session, error) {
		return offdns.NewFakeSession(offdns.Info{}), nil
	})
	_, _ = e.Stop()
	e.startCapture = func(capture.Config) (capture.Session, error) {
		return nil, context.DeadlineExceeded
	}
	if _, err := e.Start("auto"); err == nil {
		t.Fatal("fixture capture unexpectedly started")
	}
	history := eventsOf(diag.ReadFailures(), "engine")
	if len(history) != 1 || history[0].Stage != "capture" || history[0].Class != "timeout" || history[0].Reason != "tun_failed" {
		t.Fatalf("capture error collapsed into generic TUN failure: %+v", history)
	}
}

type unavailableAdapter struct {
	capture.Session
	attempts atomic.Int32
}

func (s *unavailableAdapter) AttachAdapter(string) error {
	s.attempts.Add(1)
	return errors.New("fixture adapter not ready")
}

func TestAdapterReadinessHonorsSessionDeadline(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel()
	cap := &unavailableAdapter{Session: capture.NewFakeSession(capture.Info{})}
	started := time.Now()
	err := attachCaptureAdapter(ctx, cap, "fixture", nil)
	if !errors.Is(err, context.DeadlineExceeded) || cap.attempts.Load() == 0 || time.Since(started) > time.Second {
		t.Fatalf("adapter readiness ignored cancellation: %v", err)
	}
}

func TestAdapterReadinessStopsWhenGatewayExits(t *testing.T) {
	cap := &unavailableAdapter{Session: capture.NewFakeSession(capture.Info{})}
	gateway := tunnel.NewFakeSession(tunnel.Info{Up: true})
	_ = gateway.Close()
	started := time.Now()
	err := attachCaptureAdapter(context.Background(), cap, "fixture", gateway)
	if err == nil || !strings.Contains(err.Error(), "gateway exited") || time.Since(started) > time.Second {
		t.Fatalf("adapter wait ignored a dead gateway: %v", err)
	}
}

func TestAttachFailureIsJournaledWithGatewayLogClass(t *testing.T) {
	e, _ := networkTestEngine(t)
	e.cap = &unavailableAdapter{Session: capture.NewFakeSession(capture.Info{})}
	gateway := tunnel.NewFakeSession(tunnel.Info{Up: true, StderrClass: "tun_setup"})
	_ = gateway.Close()
	if err := e.attachLocked(gateway); err == nil {
		t.Fatal("attach unexpectedly succeeded")
	}
	history := eventsOf(diag.ReadFailures(), "engine")
	if len(history) != 1 || history[0].Event != "adapter_attach_failed" || history[0].Class != "gateway_exit" || history[0].Reason != "tun_setup" {
		t.Fatalf("attach evidence: %+v", history)
	}
}

func TestDesyncExhaustedSwitchesToTLSRecordFragmentFallbackAndRecovers(t *testing.T) {
	e, _ := networkTestEngine(t)
	now := time.Now()
	e.nowFn = func() time.Time { return now }
	_ = e.des.Close()

	desyncHealthy := false
	desyncCalls := 0
	e.startDesync = func(desync.Config) (desync.Session, error) {
		desyncCalls++
		if !desyncHealthy {
			return nil, errors.New("fixture helper unavailable")
		}
		return desync.NewFakeSession(desync.Info{Up: true, SocksAddr: "127.0.0.1:18080"}), nil
	}

	var gwConfigs []tunnel.Config
	e.startTunnel = func(cfg tunnel.Config) (tunnel.Session, error) {
		gwConfigs = append(gwConfigs, cfg)
		return tunnel.NewFakeSession(tunnel.Info{
			Up:             true,
			Healthy:        true,
			Mode:           "selective",
			ProviderID:     tunnel.ProviderDesync,
			DesyncFallback: cfg.DesyncFallback,
		}), nil
	}

	generation := e.sessionGeneration
	for range recoveryBudget {
		e.recoverComponent(generation, now)
		now = now.Add(recoveryMaxBackoff)
	}

	if desyncCalls != recoveryBudget {
		t.Fatalf("desyncCalls=%d want %d", desyncCalls, recoveryBudget)
	}
	if len(gwConfigs) != 1 || !gwConfigs[0].DesyncFallback || gwConfigs[0].DesyncSOCKS != "" {
		t.Fatalf("expected gateway rebuild with DesyncFallback=true: %+v", gwConfigs)
	}
	st := e.Status()
	if st.State != StateActive || st.Summary != "Sınırlı koruma" || st.LastError != nil {
		t.Fatalf("expected limited active status during fallback: %+v", st)
	}
	if e.networkCheck.Reason != ReasonDesyncFallback || e.networkCheck.Layers.TCP != "fallback" || e.networkCheck.TCPPath != "tls_record_fragment" {
		t.Fatalf("unexpected network health during fallback: %+v", e.networkCheck)
	}

	// Before retry interval elapses, helper is not retried.
	e.recoverComponent(generation, now)
	if desyncCalls != recoveryBudget {
		t.Fatalf("helper retried before fallback interval: %d", desyncCalls)
	}

	// After interval, failed retry stays quietly in fallback.
	now = now.Add(desyncFallbackRetryInterval)
	e.recoverComponent(generation, now)
	if desyncCalls != recoveryBudget+1 || !e.desyncFallback || e.Status().Summary != "Sınırlı koruma" {
		t.Fatalf("failed retry broke fallback: calls=%d fallback=%v status=%+v", desyncCalls, e.desyncFallback, e.Status())
	}

	// Once helper can start again, periodic retry restores normal desync mode.
	desyncHealthy = true
	now = now.Add(desyncFallbackRetryInterval)
	e.recoverComponent(generation, now)
	if desyncCalls != recoveryBudget+2 {
		t.Fatalf("expected periodic helper retry: calls=%d", desyncCalls)
	}
	if len(gwConfigs) != 2 || gwConfigs[1].DesyncFallback || gwConfigs[1].DesyncSOCKS == "" {
		t.Fatalf("expected gateway rebuild back to ByeDPI SOCKS: %+v", gwConfigs)
	}
	st = e.Status()
	if e.desyncFallback || st.State != StateActive || st.Summary != "Açık" || st.LastError != nil {
		t.Fatalf("expected full protection after fallback recovery: fallback=%v status=%+v", e.desyncFallback, st)
	}
	if e.networkCheck.Reason != "" || e.networkCheck.Layers.TCP != "up" {
		t.Fatalf("unexpected network health after recovery: %+v", e.networkCheck)
	}
	var sawFallback, sawRecovered bool
	for _, f := range eventsOf(diag.ReadFailures(), "desync") {
		if f.Event == "tls_record_fragment_fallback" {
			sawFallback = true
		}
		if f.Event == "recovered_from_fallback" {
			sawRecovered = true
		}
	}
	if !sawFallback || !sawRecovered {
		t.Fatalf("missing fallback lifecycle events: %+v", eventsOf(diag.ReadFailures(), "desync"))
	}
}

func TestDesyncStartupFailureEntersTLSRecordFragmentFallback(t *testing.T) {
	t.Setenv("OFFVEIL_NETWORK_BG", "0")
	t.Setenv("OFFVEIL_DESYNC_CACHE", t.TempDir())
	t.Setenv("OFFVEIL_DIAG_DIR", t.TempDir())

	now := time.Now()
	e := New(cleanup.NewRegistry()).WithVPNCheck(nil)
	e.nowFn = func() time.Time { return now }
	e.closeOrphan, e.takeSnapshot, e.flushDNS = nil, nil, nil
	e.classify = func(context.Context, DirectProbe, DirectProbe, []string, []ruleset.CanaryGroup) Classification {
		return Classification{DPI: DPIPresent}
	}
	e.loadRuleset = func(context.Context) (ruleset.Snapshot, error) { return ruleset.MustLoadEmbedded(), nil }
	e.lookupNet = func(context.Context) netinfo.Info { return netinfo.Info{ASN: "64512", Fingerprint: "fixture"} }
	e.startCapture = func(capture.Config) (capture.Session, error) { return capture.NewFakeSession(capture.Info{}), nil }
	e.startDNS = func(offdns.Config) (offdns.Session, error) {
		return offdns.NewFakeSession(offdns.Info{ListenAddr: "127.0.0.1:53"}), nil
	}

	desyncHealthy := false
	e.startDesync = func(desync.Config) (desync.Session, error) {
		if !desyncHealthy {
			return nil, errors.New("fixture helper startup failed")
		}
		return desync.NewFakeSession(desync.Info{Up: true, SocksAddr: "127.0.0.1:18080"}), nil
	}
	var gwConfigs []tunnel.Config
	e.startTunnel = func(cfg tunnel.Config) (tunnel.Session, error) {
		gwConfigs = append(gwConfigs, cfg)
		return tunnel.NewFakeSession(tunnel.Info{
			Up:             true,
			Healthy:        true,
			Mode:           "selective",
			ProviderID:     tunnel.ProviderDesync,
			DesyncFallback: cfg.DesyncFallback,
		}), nil
	}

	st, rpcErr := e.Start("auto")
	if rpcErr != nil {
		t.Fatalf("startup failed instead of entering tls_record_fragment fallback: %v", rpcErr)
	}
	t.Cleanup(func() { _, _ = e.Stop() })

	if !st.Protection || st.State != StateActive || st.Summary != "Sınırlı koruma" || st.LastError != nil {
		t.Fatalf("unexpected status on startup fallback: %+v", st)
	}
	if e.layer != layerSelective || !e.desyncFallback || e.networkCheck.Reason != ReasonDesyncFallback {
		t.Fatalf("expected selective tls_record_fragment fallback: layer=%s fallback=%v net=%+v", e.layer, e.desyncFallback, e.networkCheck)
	}
	if len(gwConfigs) != 1 || !gwConfigs[0].DesyncFallback || gwConfigs[0].DesyncSOCKS != "" {
		t.Fatalf("gateway config mismatch: %+v", gwConfigs)
	}

	// Background retry later recovers the helper and restores full protection.
	desyncHealthy = true
	now = now.Add(desyncFallbackRetryInterval)
	e.recoverComponent(e.sessionGeneration, now)
	st = e.Status()
	if e.desyncFallback || st.Summary != "Açık" || len(gwConfigs) != 2 || gwConfigs[1].DesyncFallback {
		t.Fatalf("helper did not recover from startup fallback: fallback=%v status=%+v configs=%+v", e.desyncFallback, st, gwConfigs)
	}
}
