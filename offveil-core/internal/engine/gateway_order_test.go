package engine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/erayselim/offveil/offveil-core/internal/desync"
	offdns "github.com/erayselim/offveil/offveil-core/internal/dns"
	"github.com/erayselim/offveil/offveil-core/internal/ruleset"
	"github.com/erayselim/offveil/offveil-core/internal/splittunnel"
	"github.com/erayselim/offveil/offveil-core/internal/tunnel"
)

// splitGateway answers rule reloads like a live gateway: a closed one fails.
type splitGateway struct {
	*gatewayFixture
	mode    string
	reloads atomic.Int32
}

func (g *splitGateway) ReloadSplitRules(context.Context) error {
	if g.Closed() {
		return errors.New("fixture gateway is gone")
	}
	g.reloads.Add(1)
	return nil
}

// gatewayLog hands out gateways and remembers every one of them.
type gatewayLog struct {
	mu       sync.Mutex
	sessions []*splitGateway
	// gate, when set, blocks the next start until released.
	entered, release chan struct{}
}

func (l *gatewayLog) start(cfg tunnel.Config) (tunnel.Session, error) {
	l.mu.Lock()
	entered, release := l.entered, l.release
	l.entered, l.release = nil, nil
	l.mu.Unlock()
	if entered != nil {
		close(entered)
		<-release
	}
	g := &splitGateway{gatewayFixture: newGatewayFixture(cfg.TunnelProvider != ""), mode: cfg.SplitTunnelMode}
	for group, path := range cfg.GroupPaths {
		_ = g.SetGroupPath(context.Background(), group, path) // refused without a tunnel
	}
	l.mu.Lock()
	l.sessions = append(l.sessions, g)
	l.mu.Unlock()
	return g, nil
}

func (l *gatewayLog) blockNext() (entered, release chan struct{}) {
	entered, release = make(chan struct{}), make(chan struct{})
	l.mu.Lock()
	l.entered, l.release = entered, release
	l.mu.Unlock()
	return entered, release
}

func (l *gatewayLog) open() []*splitGateway {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []*splitGateway
	for _, g := range l.sessions {
		if !g.Closed() {
			out = append(out, g)
		}
	}
	return out
}

func fixtureApps(names ...string) []splittunnel.AppEntry {
	var out []splittunnel.AppEntry
	for _, name := range names {
		path := "/Applications/" + name + ".app"
		if runtime.GOOS == "windows" {
			path = `C:\Apps\` + name + `\` + name + `.exe`
		}
		out = append(out, splittunnel.AppEntry{Name: name, Path: path})
	}
	return out
}

func splitConfig(mode splittunnel.Mode, names ...string) splittunnel.Config {
	return splittunnel.Config{Mode: mode, Apps: fixtureApps(names...)}
}

// splitEngine runs a live gateway in the stored mode.
func splitEngine(t *testing.T, cfg splittunnel.Config) (*Engine, *gatewayLog) {
	t.Helper()
	store, err := splittunnel.OpenStore(filepath.Join(t.TempDir(), "split-tunnel.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Set(cfg); err != nil {
		t.Fatal(err)
	}
	e, _ := networkTestEngine(t)
	log := &gatewayLog{}
	e.startTunnel = log.start
	e.splitStore = store
	e.splitScanner = func(context.Context) ([]splittunnel.ProcessInfo, error) { return nil, nil }
	e.mu.Lock()
	defer e.mu.Unlock()
	next := *e.tunnelConfig
	if _, _, err := e.prepareSplitTunnelConfigLocked(&next); err != nil {
		t.Fatal(err)
	}
	if !e.rebuildGatewayLocked(next) {
		t.Fatal("fixture gateway did not start")
	}
	t.Cleanup(func() { _, _ = e.Stop() })
	return e, log
}

func (e *Engine) crashGateway() {
	e.mu.Lock()
	defer e.mu.Unlock()
	_ = e.tun.Close()
}

func requireSingleGateway(t *testing.T, e *Engine, log *gatewayLog, want splittunnel.Mode) {
	t.Helper()
	open := log.open()
	if len(open) != 1 {
		t.Fatalf("open gateways=%d, want 1", len(open))
	}
	running := splittunnel.Mode(open[0].mode)
	if running == "" {
		running = splittunnel.ModeAll
	}
	if stored := e.SplitTunnel().Mode; running != want || stored != want {
		t.Fatalf("running mode=%s stored mode=%s, want %s", running, stored, want)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.tun != tunnel.Session(open[0]) || e.strategySwitching {
		t.Fatalf("engine does not own the open gateway (switching=%v)", e.strategySwitching)
	}
}

func requireRuleFile(t *testing.T, e *Engine, want string) {
	t.Helper()
	e.mu.Lock()
	path := e.tunnelConfig.SplitRuleSetPath
	e.mu.Unlock()
	raw, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(raw), want) {
		t.Fatalf("rule set misses %q: %v", want, err)
	}
}

type splitResult struct {
	cfg splittunnel.Config
	err error
}

func setSplitAsync(e *Engine, cfg splittunnel.Config) <-chan splitResult {
	done := make(chan splitResult, 1)
	go func() {
		got, err := e.SetSplitTunnel(cfg)
		done <- splitResult{got, err}
	}()
	return done
}

func awaitSplit(t *testing.T, done <-chan splitResult) splitResult {
	t.Helper()
	select {
	case res := <-done:
		return res
	case <-time.After(5 * time.Second):
		t.Fatal("split tunnel change never returned")
		return splitResult{}
	}
}

// startRecovery crashes the gateway and stops its replacement mid-start.
func startRecovery(t *testing.T, e *Engine, log *gatewayLog) (release, done chan struct{}) {
	t.Helper()
	e.crashGateway()
	entered, release := log.blockNext()
	done = make(chan struct{})
	generation := e.sessionGeneration
	go func() { defer close(done); e.recoverComponent(generation, time.Now()) }()
	awaitBackground(t, entered)
	return release, done
}

// settle gives a wrongly unblocked operation time to finish.
const settle = 100 * time.Millisecond

func TestSplitListChangesAfterGatewayRecovery(t *testing.T) {
	e, log := splitEngine(t, splitConfig(splittunnel.ModeExclusive, "Alpha"))
	e.crashGateway()
	e.recoverComponent(e.sessionGeneration, time.Now())
	if _, err := e.SetSplitTunnel(splitConfig(splittunnel.ModeExclusive, "Alpha", "Beta")); err != nil {
		t.Fatalf("list change after recovery: %v", err)
	}
	requireSingleGateway(t, e, log, splittunnel.ModeExclusive)
	if got := log.open()[0].reloads.Load(); got == 0 {
		t.Fatal("recovered gateway never reloaded its rules")
	}
	if len(e.SplitTunnel().Apps) != 2 {
		t.Fatal("list change was not stored")
	}
	requireRuleFile(t, e, "Beta")
}

func TestSplitChangeDuringGatewayRecovery(t *testing.T) {
	for name, next := range map[string]splittunnel.Config{
		"mode": splitConfig(splittunnel.ModeInclusive, "Alpha"),
		"all":  splitConfig(splittunnel.ModeAll, "Alpha"),
		"list": splitConfig(splittunnel.ModeExclusive, "Alpha", "Beta"),
	} {
		t.Run(name, func(t *testing.T) {
			e, log := splitEngine(t, splitConfig(splittunnel.ModeExclusive, "Alpha"))
			release, done := startRecovery(t, e, log)
			set := setSplitAsync(e, next)
			time.Sleep(settle)
			close(release)
			awaitBackground(t, done)
			if res := awaitSplit(t, set); res.err != nil || res.cfg.Mode != next.Mode {
				t.Fatalf("change during recovery: %+v %v", res.cfg, res.err)
			}
			requireSingleGateway(t, e, log, next.Mode)
			if len(e.SplitTunnel().Apps) != len(next.Apps) {
				t.Fatal("list change was not stored")
			}
			if name == "list" {
				requireRuleFile(t, e, "Beta")
			}
		})
	}
}

// Two changes sent while the gateway is busy must land in the order sent.
func TestSplitChangesKeepTheirOrder(t *testing.T) {
	e, log := splitEngine(t, splitConfig(splittunnel.ModeExclusive, "Alpha"))
	release, done := startRecovery(t, e, log)
	first := setSplitAsync(e, splitConfig(splittunnel.ModeAll))
	time.Sleep(settle)
	second := setSplitAsync(e, splitConfig(splittunnel.ModeInclusive, "Alpha"))
	time.Sleep(settle)
	close(release)
	awaitBackground(t, done)
	for _, set := range []<-chan splitResult{first, second} {
		if res := awaitSplit(t, set); res.err != nil {
			t.Fatal(res.err)
		}
	}
	requireSingleGateway(t, e, log, splittunnel.ModeInclusive)
}

// Between a crash and its recovery there is no gateway to confirm a change.
func TestSplitChangeWhileGatewayIsDownReachesRecovery(t *testing.T) {
	for name, next := range map[string]splittunnel.Config{
		"mode": splitConfig(splittunnel.ModeInclusive, "Beta"),
		"all":  splitConfig(splittunnel.ModeAll, "Beta"),
		"list": splitConfig(splittunnel.ModeExclusive, "Alpha", "Beta"),
	} {
		for _, gone := range []bool{false, true} {
			t.Run(name, func(t *testing.T) {
				e, log := splitEngine(t, splitConfig(splittunnel.ModeExclusive, "Alpha"))
				e.crashGateway()
				if gone { // a failed rebuild leaves no session at all
					e.mu.Lock()
					e.tun = nil
					e.mu.Unlock()
				}
				if _, err := e.SetSplitTunnel(next); err != nil {
					t.Fatalf("change while the gateway is down: %v", err)
				}
				e.recoverComponent(e.sessionGeneration, time.Now())
				requireSingleGateway(t, e, log, next.Mode)
				if next.Mode != splittunnel.ModeAll {
					requireRuleFile(t, e, "Beta")
				}
			})
		}
	}
}

func TestStopReleasesWaitingSplitChange(t *testing.T) {
	e, log := splitEngine(t, splitConfig(splittunnel.ModeExclusive, "Alpha"))
	release, done := startRecovery(t, e, log)
	set := setSplitAsync(e, splitConfig(splittunnel.ModeInclusive, "Alpha"))
	time.Sleep(settle)
	if _, err := e.Stop(); err != nil {
		t.Fatal(err)
	}
	if res := awaitSplit(t, set); res.err != nil {
		t.Fatal(res.err)
	}
	close(release)
	awaitBackground(t, done)
	if open := log.open(); len(open) != 0 || e.SplitTunnel().Mode != splittunnel.ModeInclusive {
		t.Fatalf("open gateways=%d stored=%s", len(open), e.SplitTunnel().Mode)
	}
}

func TestGroupEscalationWaitsForGatewayRecovery(t *testing.T) {
	e, log := splitEngine(t, splitConfig(splittunnel.ModeExclusive, "Alpha"))
	e.prepareTunnel = func(context.Context, tunnel.Config, string) (tunnel.ProviderID, *tunnel.WARPProfile, []tunnel.EndpointTrial, error) {
		return tunnel.ProviderWARP, &tunnel.WARPProfile{}, nil, nil
	}
	release, done := startRecovery(t, e, log)
	escalated := make(chan struct{})
	generation := e.sessionGeneration
	go func() { defer close(escalated); e.escalateGroupSession(generation, "chat") }()
	time.Sleep(settle)
	close(release)
	awaitBackground(t, done)
	awaitBackground(t, escalated)
	requireSingleGateway(t, e, log, splittunnel.ModeExclusive)
	e.mu.Lock()
	defer e.mu.Unlock()
	if path := e.tun.(tunnel.SelectiveSession).GroupPaths()["chat"]; path != e.groupLocked("chat").Path {
		t.Fatalf("gateway path=%s engine path=%s", path, e.groupLocked("chat").Path)
	}
}

// A crash while a group moves is not the group's fault.
func TestGroupSwitchFailureDuringRecoveryIsNotBlamedOnGroup(t *testing.T) {
	e, log := splitEngine(t, splitConfig(splittunnel.ModeAll))
	e.mu.Lock()
	next := *e.tunnelConfig
	next.TunnelProvider = tunnel.ProviderWARP
	e.rebuildGatewayLocked(next)
	session := e.tun
	e.mu.Unlock()
	entered, release := make(chan struct{}), make(chan struct{})
	e.mu.Lock()
	e.tun = &stallingGateway{SelectiveSession: session.(tunnel.SelectiveSession), entered: entered, release: release}
	e.mu.Unlock()
	generation := e.sessionGeneration
	moved := make(chan struct{})
	go func() { defer close(moved); e.escalateGroupSession(generation, "chat") }()
	awaitBackground(t, entered)
	releaseStart, done := startRecovery(t, e, log)
	close(release)
	time.Sleep(settle)
	close(releaseStart)
	awaitBackground(t, done)
	awaitBackground(t, moved)
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.groupLocked("chat").Unreachable {
		t.Fatal("gateway crash marked the group unreachable")
	}
}

type stallingGateway struct {
	tunnel.SelectiveSession
	entered, release chan struct{}
}

func (s *stallingGateway) SetGroupPath(ctx context.Context, group, path string) error {
	close(s.entered)
	<-s.release
	return s.SelectiveSession.SetGroupPath(ctx, group, path)
}

func TestRecoveryClosesItsGatewayWhenAnotherTookOver(t *testing.T) {
	e, log := splitEngine(t, splitConfig(splittunnel.ModeAll))
	release, done := startRecovery(t, e, log)
	other := newGatewayFixture(false)
	e.mu.Lock()
	e.tun = other
	e.mu.Unlock()
	close(release)
	awaitBackground(t, done)
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(log.open()) != 0 || other.Closed() || e.tun != tunnel.Session(other) || e.strategySwitching {
		t.Fatalf("late gateway replaced the current one (open=%d)", len(log.open()))
	}
}

func TestLayerStartWaitsForResolverRecovery(t *testing.T) {
	e, _ := splitEngine(t, splitConfig(splittunnel.ModeAll))
	e.mu.Lock()
	e.stopLayer1Locked()
	e.layer, e.classification = layerDNS, &Classification{DPI: DPINone}
	dead := offdns.NewFakeSession(offdns.Info{StubUp: true})
	_ = dead.Close()
	e.dns, e.dnsConfig = dead, &offdns.Config{}
	entered, release := make(chan struct{}), make(chan struct{})
	e.startDNS = func(offdns.Config) (offdns.Session, error) {
		close(entered)
		<-release
		return offdns.NewFakeSession(offdns.Info{StubUp: true}), nil
	}
	e.startDesync = func(desync.Config) (desync.Session, error) {
		return desync.NewFakeSession(desync.Info{Up: true}), nil
	}
	// The round is already measuring when the resolver starts recovering.
	measuring, measured := make(chan struct{}), make(chan struct{})
	e.classify = func(context.Context, DirectProbe, DirectProbe, []string, []ruleset.CanaryGroup) Classification {
		close(measuring)
		<-measured
		return Classification{DPI: DPIPresent}
	}
	generation := e.sessionGeneration
	e.mu.Unlock()
	checked := make(chan struct{})
	go func() { defer close(checked); e.checkNetworkSession(generation, time.Now()) }()
	awaitBackground(t, measuring)
	done := make(chan struct{})
	go func() { defer close(done); e.recoverComponent(generation, time.Now()) }()
	awaitBackground(t, entered)
	close(measured)
	awaitBackground(t, checked)
	e.mu.Lock()
	switching, layer := e.strategySwitching, e.layer
	e.mu.Unlock()
	close(release)
	awaitBackground(t, done)
	if !switching || layer != layerDNS {
		t.Fatalf("layer start took over a running recovery: switching=%v layer=%s", switching, layer)
	}
}

// Work left over from an old session must not end the new session's recovery.
func TestStaleStrategyCheckKeepsNewSessionOrder(t *testing.T) {
	e, _ := localRecoveryEngine(t)
	entered, release := make(chan struct{}), make(chan struct{})
	e.scanDesync = func(context.Context, desync.ScanConfig) desync.ScanResult {
		return desync.ScanResult{OK: true, Strategy: desync.NativeScanCandidates()[1]}
	}
	e.startDesync = func(desync.Config) (desync.Session, error) {
		close(entered)
		<-release
		return desync.NewFakeSession(desync.Info{Up: true}), nil
	}
	generation := e.sessionGeneration
	done := make(chan struct{})
	go func() { defer close(done); e.recoverDesyncStrategySession(generation, "chat") }()
	awaitBackground(t, entered)
	replaceBackgroundSession(e)
	e.mu.Lock()
	e.strategySwitching = true
	e.mu.Unlock()
	close(release)
	awaitBackground(t, done)
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.strategySwitching {
		t.Fatal("stale work released the new session's gateway")
	}
}

// Crashes, recoveries, user changes, escalations and Stop in random order.
func TestGatewayOwnersUnderRace(t *testing.T) {
	e, log := splitEngine(t, splitConfig(splittunnel.ModeAll))
	e.prepareTunnel = func(context.Context, tunnel.Config, string) (tunnel.ProviderID, *tunnel.WARPProfile, []tunnel.EndpointTrial, error) {
		return tunnel.ProviderWARP, &tunnel.WARPProfile{}, nil, nil
	}
	e.startTunnel = func(cfg tunnel.Config) (tunnel.Session, error) {
		time.Sleep(time.Millisecond)
		return log.start(cfg)
	}
	generation := e.sessionGeneration
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		modes := []splittunnel.Mode{splittunnel.ModeAll, splittunnel.ModeInclusive, splittunnel.ModeExclusive}
		var wg sync.WaitGroup
		for worker := range 2 {
			wg.Go(func() {
				for i := range 25 {
					_, _ = e.SetSplitTunnel(splitConfig(modes[(i+worker)%3], "Alpha", "Beta"))
				}
			})
		}
		wg.Go(func() {
			for i := range 60 {
				e.mu.Lock()
				if i%3 == 0 && e.tun != nil && !e.strategySwitching {
					_ = e.tun.Close()
				}
				e.resetRecoveryLocked()
				e.mu.Unlock()
				e.recoverComponent(generation, time.Now())
			}
		})
		wg.Go(func() {
			for range 25 {
				e.escalateGroupSession(generation, "chat")
				e.revertGroupSession(generation, "chat")
				_ = e.Status()
			}
		})
		wg.Wait()
	}()
	select {
	case <-finished:
	case <-time.After(60 * time.Second):
		t.Fatal("gateway owners deadlocked")
	}
	e.mu.Lock()
	e.resetRecoveryLocked()
	e.mu.Unlock()
	e.recoverComponent(generation, time.Now())
	requireSingleGateway(t, e, log, e.SplitTunnel().Mode)
	if _, err := e.Stop(); err != nil {
		t.Fatal(err)
	}
	if open := log.open(); len(open) != 0 {
		t.Fatalf("Stop left %d gateways open", len(open))
	}
}
