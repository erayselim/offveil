package engine

import (
	"context"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/erayselim/offveil/offveil-core/internal/desync"
	"github.com/erayselim/offveil/offveil-core/internal/netinfo"
	"github.com/erayselim/offveil/offveil-core/internal/ruleset"
	"github.com/erayselim/offveil/offveil-core/internal/tunnel"
)

type desyncHostCheck struct {
	*desync.FakeSession
	check      func(string) desync.FailSignal
	checkTLS12 func(string) desync.FailSignal
	checkHRR   func(string) desync.FailSignal
}

func (s *desyncHostCheck) ProbeTLS(host string) desync.FailSignal { return s.check(host) }
func (s *desyncHostCheck) ProbeTLS12(host string) desync.FailSignal {
	if s.checkTLS12 != nil {
		return s.checkTLS12(host)
	}
	return s.check(host)
}
func (s *desyncHostCheck) ProbeTLSHRR(host string) desync.FailSignal {
	if s.checkHRR != nil {
		return s.checkHRR(host)
	}
	return s.check(host)
}

func localRecoveryEngine(t *testing.T) (*Engine, *gatewayFixture) {
	t.Helper()
	e, gateway := networkTestEngine(t)
	var err error
	e.strategyStore, err = desync.OpenStrategyStore(t.TempDir() + "/strategies.json")
	if err != nil {
		t.Fatal(err)
	}
	e.scanDesync = func(context.Context, desync.ScanConfig) desync.ScanResult {
		return desync.ScanResult{Reason: "exhausted"}
	}
	e.startDesync = func(cfg desync.Config) (desync.Session, error) {
		return desync.NewFakeSession(desync.Info{Up: true, StrategyID: cfg.Strategy.ID}), nil
	}
	return e, gateway
}

func TestStrategyRecoveryTargetsCanaryAndCachesBaseStrategy(t *testing.T) {
	e, gateway := localRecoveryEngine(t)
	original := e.des.(*desync.FakeSession)
	bare := desync.NativeScanCandidates()[1]
	deployed := desync.PassThroughFirst(bare)
	e.scanDesync = func(_ context.Context, cfg desync.ScanConfig) desync.ScanResult {
		if original.Closed() || cfg.VerifyQuorum != 2 || len(cfg.VerifyHosts) != 3 || len(cfg.Required) != 1 || cfg.Required[0] != "chat.test" || len(cfg.RequiredHRR) != 1 || cfg.RequiredHRR[0] != "chat.test" {
			t.Fatalf("invalid trial: %+v", cfg)
		}
		if _, skip := cfg.SkipIDs[desync.NativeSafeStrategy().ID]; !skip {
			t.Fatalf("current strategy not skipped: %+v", cfg.SkipIDs)
		}
		return desync.ScanResult{OK: true, Strategy: bare, Reason: "ok"}
	}
	var checked atomic.Int32
	e.startDesync = func(cfg desync.Config) (desync.Session, error) {
		if cfg.ProbeHost != "" || cfg.ListenPort != 18080 || cfg.Strategy.ID != deployed.ID || !desync.IsPassThrough(cfg.Strategy) {
			t.Fatalf("unexpected adoption config: %+v", cfg)
		}
		return &desyncHostCheck{FakeSession: desync.NewFakeSession(desync.Info{Up: true, StrategyID: cfg.Strategy.ID}), check: func(host string) desync.FailSignal {
			checked.Add(1)
			class := desync.FailOK
			if host == testControls[0] {
				class = desync.FailReset
			}
			return desync.FailSignal{Target: host, Class: class}
		}}, nil
	}
	e.groupLocked("chat").Failures = 2
	e.recoverDesyncStrategySession(e.sessionGeneration, "chat")
	if !original.Closed() || checked.Load() != 5 || gateway.Closed() || e.desyncConfig.Strategy.ID != deployed.ID {
		t.Fatalf("winner not verified/adopted: checked=%d strategy=%s", checked.Load(), e.desyncConfig.Strategy.ID)
	}
	if g := e.groupLocked("chat"); !g.OK || g.Failures != 0 || e.groupWork {
		t.Fatalf("group: %+v", g)
	}
	cached, ok := e.strategyStore.Lookup(e.strategyScopeLocked())
	if !ok || cached.ID != bare.ID || desync.IsPassThrough(cached) {
		t.Fatalf("cache must hold the bare candidate: %+v", cached)
	}
	if desync.PassThroughFirst(cached).ID != deployed.ID {
		t.Fatal("cached strategy does not rebuild the deployed chain")
	}
}

func TestStrategyRecoveryRollsBackWhenGatewayStillFails(t *testing.T) {
	e, gateway := localRecoveryEngine(t)
	gateway.set("chat.test", tunnel.FailReset)
	original := e.desyncConfig.Strategy
	winner := desync.NativeScanCandidates()[1]
	deployed := desync.PassThroughFirst(winner)
	e.scanDesync = func(context.Context, desync.ScanConfig) desync.ScanResult {
		return desync.ScanResult{OK: true, Strategy: winner}
	}
	var starts atomic.Int32
	var rejected *desync.FakeSession
	e.startDesync = func(cfg desync.Config) (desync.Session, error) {
		starts.Add(1)
		f := desync.NewFakeSession(desync.Info{Up: true, StrategyID: cfg.Strategy.ID})
		if cfg.Strategy.ID == deployed.ID {
			rejected = f
		}
		return f, nil
	}
	e.recoverDesyncStrategySession(e.sessionGeneration, "chat")
	if starts.Load() != 2 || rejected == nil || !rejected.Closed() || e.des.StrategyID() != original.ID || e.desyncScan != nil {
		t.Fatal("candidate that the gateway could not use replaced the accepted helper")
	}
	if g := e.groupLocked("chat"); g.Failures != groupFailureThreshold || e.groupWork {
		t.Fatalf("failed recovery must hand the group to escalation: %+v", g)
	}
}

func TestRulesetCandidatesJoinTheScan(t *testing.T) {
	e, _ := localRecoveryEngine(t)
	var got []desync.Strategy
	e.scanDesync = func(_ context.Context, cfg desync.ScanConfig) desync.ScanResult {
		got = cfg.Candidates
		return desync.ScanResult{Reason: "exhausted"}
	}
	snap := *e.rulesetSnap
	snap.Doc.Strategies = append(snap.Doc.Strategies,
		ruleset.StrategySpec{ID: "extra:split", Args: []string{"--split", "2"}},
		ruleset.StrategySpec{ID: "extra:bad", Args: []string{"--ip", "0.0.0.0"}})
	e.rulesetSnap = &snap
	e.recoverDesyncStrategySession(e.sessionGeneration, "chat")
	found := false
	for _, s := range got {
		if s.ID == "extra:split" {
			found = true
		}
		if s.ID == "extra:bad" {
			t.Fatal("unsafe ruleset strategy reached the scan")
		}
	}
	if !found || len(got) <= len(desync.NativeScanCandidates()) {
		t.Fatalf("candidates: %d", len(got))
	}
}

func TestStrategyScanDoesNotBlockStatusOrStopAndDiscardsLateResult(t *testing.T) {
	e, _ := localRecoveryEngine(t)
	entered, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	e.scanDesync = func(context.Context, desync.ScanConfig) desync.ScanResult {
		close(entered)
		<-release
		return desync.ScanResult{OK: true, Strategy: desync.NativeScanCandidates()[1]}
	}
	var starts atomic.Int32
	e.startDesync = func(desync.Config) (desync.Session, error) {
		starts.Add(1)
		return desync.NewFakeSession(desync.Info{Up: true}), nil
	}
	generation := e.sessionGeneration
	go func() { defer close(done); e.recoverDesyncStrategySession(generation, "chat") }()
	awaitBackground(t, entered)
	stopped := make(chan struct{})
	go func() { _ = e.Status(); _, _ = e.Stop(); close(stopped) }()
	awaitBackground(t, stopped)
	close(release)
	awaitBackground(t, done)
	if starts.Load() != 0 || e.Status().Protection {
		t.Fatal("stale scan started a helper after Stop")
	}
}

func TestPendingScanOwnershipClearsWhenHelperChanges(t *testing.T) {
	e, _ := localRecoveryEngine(t)
	entered, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	e.scanDesync = func(context.Context, desync.ScanConfig) desync.ScanResult {
		close(entered)
		<-release
		return desync.ScanResult{Reason: "exhausted"}
	}
	generation := e.sessionGeneration
	go func() { defer close(done); e.recoverDesyncStrategySession(generation, "chat") }()
	awaitBackground(t, entered)
	e.mu.Lock()
	e.des = desync.NewFakeSession(desync.Info{Up: true})
	e.mu.Unlock()
	close(release)
	awaitBackground(t, done)
	if e.desyncScan != nil || e.groupWork {
		t.Fatal("superseded scan left a permanent running marker")
	}
}

func TestStrategyRecoveryDirectScanThenLivePassThroughVerification(t *testing.T) {
	t.Run("adopts after direct scan and live +pass verification", func(t *testing.T) {
		e, _ := localRecoveryEngine(t)
		var firstCandidate string
		e.scanDesync = func(ctx context.Context, cfg desync.ScanConfig) desync.ScanResult {
			if len(cfg.Candidates) > 0 {
				firstCandidate = cfg.Candidates[0].ID
			}
			return desync.Scan(ctx, cfg)
		}
		wantBare := "ruleset:tlsrec-first"
		snap := *e.rulesetSnap
		snap.Doc.Strategies = []ruleset.StrategySpec{
			{ID: wantBare, Args: []string{"--split", "1", "--tlsrec", "0+sm"}},
		}
		e.rulesetSnap = &snap

		var mu sync.Mutex
		var scanIDs, liveIDs []string
		e.startDesync = func(cfg desync.Config) (desync.Session, error) {
			mu.Lock()
			if cfg.ListenPort == 18080 {
				liveIDs = append(liveIDs, cfg.Strategy.ID)
			} else {
				scanIDs = append(scanIDs, cfg.Strategy.ID)
			}
			mu.Unlock()
			return &desyncHostCheck{
				FakeSession: desync.NewFakeSession(desync.Info{Up: true, StrategyID: cfg.Strategy.ID}),
				check: func(host string) desync.FailSignal {
					if desync.BaseID(cfg.Strategy.ID) == wantBare {
						return desync.FailSignal{Target: host, Class: desync.FailOK}
					}
					return desync.FailSignal{Target: host, Class: desync.FailReset}
				},
			}, nil
		}

		e.recoverDesyncStrategySession(e.sessionGeneration, "chat")
		if firstCandidate != wantBare {
			t.Fatalf("expected ruleset tlsrec first in candidate list, got %s", firstCandidate)
		}
		if len(scanIDs) == 0 {
			t.Fatal("expected direct scan trials")
		}
		wantDeployed := wantBare + desync.PassThroughSuffix
		if !slices.Contains(scanIDs, wantBare) || !slices.Contains(scanIDs, wantDeployed) {
			t.Fatalf("missing bare or wrapped preflight: %v", scanIDs)
		}
		if len(liveIDs) != 1 || liveIDs[0] != wantDeployed || e.desyncConfig.Strategy.ID != wantDeployed {
			t.Fatalf("expected live helper verified with +pass: liveIDs=%v active=%s", liveIDs, e.desyncConfig.Strategy.ID)
		}
	})

	t.Run("keeps live helper when wrapped preflight fails", func(t *testing.T) {
		e, _ := localRecoveryEngine(t)
		e.scanDesync = desync.Scan
		original := e.desyncConfig.Strategy
		live := e.des
		wantBare := "ruleset:direct-only"
		snap := *e.rulesetSnap
		snap.Doc.Strategies = []ruleset.StrategySpec{
			{ID: wantBare, Args: []string{"--split", "1", "--tlsrec", "0+sm"}},
		}
		e.rulesetSnap = &snap

		e.startDesync = func(cfg desync.Config) (desync.Session, error) {
			return &desyncHostCheck{
				FakeSession: desync.NewFakeSession(desync.Info{Up: true, StrategyID: cfg.Strategy.ID}),
				check: func(host string) desync.FailSignal {
					// Passes direct trial without +pass, fails when wrapped with +pass live.
					if cfg.Strategy.ID == wantBare {
						return desync.FailSignal{Target: host, Class: desync.FailOK}
					}
					return desync.FailSignal{Target: host, Class: desync.FailTimeout}
				},
			}, nil
		}

		e.recoverDesyncStrategySession(e.sessionGeneration, "chat")
		if e.des != live || e.des.StrategyID() != original.ID || e.desyncConfig.Strategy.ID != original.ID {
			t.Fatalf("expected rollback to %s when live +pass failed, got %s", original.ID, e.des.StrategyID())
		}
		if g := e.groupLocked("chat"); g.Failures != groupFailureThreshold {
			t.Fatalf("expected failing group ready for escalation: %+v", g)
		}
	})
}

func TestRulesetCandidatesReachedWithinScanBudget(t *testing.T) {
	e, _ := localRecoveryEngine(t)
	snap := *e.rulesetSnap
	snap.Doc.Strategies = []ruleset.StrategySpec{
		{ID: "ruleset:custom-split", Args: []string{"--split", "1", "--oob", "3+s"}},
	}
	e.rulesetSnap = &snap

	// Budget allows 4 waves of 3 concurrent 40ms trials (~160ms), which reaches
	// all TTL-independent tlsrec variants plus the signed ruleset candidate,
	// whereas putting ruleset candidates behind all 14 built-ins would time out.
	e.scanDesync = func(ctx context.Context, cfg desync.ScanConfig) desync.ScanResult {
		cfg.Timeout = 220 * time.Millisecond
		cfg.PerStrategy = 35 * time.Millisecond
		return desync.Scan(ctx, cfg)
	}
	e.startDesync = func(cfg desync.Config) (desync.Session, error) {
		return &desyncHostCheck{
			FakeSession: desync.NewFakeSession(desync.Info{Up: true, StrategyID: cfg.Strategy.ID}),
			check: func(host string) desync.FailSignal {
				if desync.BaseID(cfg.Strategy.ID) == "ruleset:custom-split" {
					return desync.FailSignal{Target: host, Class: desync.FailOK}
				}
				if cfg.Context != nil {
					<-cfg.Context.Done()
				}
				return desync.FailSignal{Target: host, Class: desync.FailTimeout}
			},
		}, nil
	}

	e.recoverDesyncStrategySession(e.sessionGeneration, "chat")
	want := "ruleset:custom-split" + desync.PassThroughSuffix
	if e.desyncConfig.Strategy.ID != want {
		t.Fatalf("ruleset candidate not reached within budget: active=%s", e.desyncConfig.Strategy.ID)
	}
}

func TestStrategyRecoveryCrossGroupRegressionProtection(t *testing.T) {
	makeEngine := func(t *testing.T) (*Engine, *gatewayFixture) {
		t.Helper()
		e, _ := localRecoveryEngine(t)
		doc := ruleset.Document{
			Network: ruleset.NetworkPolicy{ControlHosts: testControls},
			Canaries: []ruleset.CanaryGroup{
				{ID: "alpha", Label: "Alpha", Kind: ruleset.CanaryPersistent, ProbeHosts: []string{"alpha.test", "extra.alpha.test"}, DomainSuffix: []string{"alpha.test"}},
				{ID: "beta", Label: "Beta", Kind: ruleset.CanaryPersistent, ProbeHosts: []string{"beta.test", "extra.beta.test"}, DomainSuffix: []string{"beta.test"}},
				{ID: "gamma", Label: "Gamma", Kind: ruleset.CanaryPersistent, ProbeHosts: []string{"gamma.test"}, DomainSuffix: []string{"gamma.test"}},
			},
		}
		snap := ruleset.Snapshot{Doc: doc}
		e.rulesetSnap = &snap
		e.initGroupsLocked(doc)
		e.groupLocked("beta").OK = true
		e.groupLocked("beta").Checked = true
		e.groupLocked("gamma").OK = true
		e.groupLocked("gamma").Checked = true
		e.groupLocked("gamma").Path = tunnel.PathTunnel

		gw := newGatewayFixture(true)
		gw.WithHostGroups(map[string]string{
			"alpha.test":       "alpha",
			"extra.alpha.test": "alpha",
			"beta.test":        "beta",
			"extra.beta.test":  "beta",
			"gamma.test":       "gamma",
		})
		e.tun = gw
		e.tunnelConfig.Groups = e.groupRoutesLocked()
		e.tunnelConfig.GroupPaths = e.groupPathsLocked()
		return e, gw
	}

	t.Run("scan rejects candidate that breaks healthy desync sibling", func(t *testing.T) {
		e, _ := makeEngine(t)
		snap := *e.rulesetSnap
		snap.Doc.Strategies = []ruleset.StrategySpec{
			{ID: "ruleset:breaks-beta", Args: []string{"--split", "1", "--tlsrec", "1+s"}},
			{ID: "ruleset:opens-both", Args: []string{"--split", "1", "--tlsrec", "0+sm"}},
		}
		e.rulesetSnap = &snap
		var gotReq []string
		e.scanDesync = func(ctx context.Context, cfg desync.ScanConfig) desync.ScanResult {
			gotReq = append([]string(nil), cfg.Required...)
			cfg.Concurrency = 1
			return desync.Scan(ctx, cfg)
		}
		e.startDesync = func(cfg desync.Config) (desync.Session, error) {
			return &desyncHostCheck{
				FakeSession: desync.NewFakeSession(desync.Info{Up: true, StrategyID: cfg.Strategy.ID}),
				check: func(host string) desync.FailSignal {
					base := desync.BaseID(cfg.Strategy.ID)
					if base == "ruleset:breaks-beta" && host == "beta.test" {
						return desync.FailSignal{Target: host, Class: desync.FailReset}
					}
					if base == "ruleset:breaks-beta" || base == "ruleset:opens-both" {
						return desync.FailSignal{Target: host, Class: desync.FailOK}
					}
					return desync.FailSignal{Target: host, Class: desync.FailReset}
				},
			}, nil
		}

		e.recoverDesyncStrategySession(e.sessionGeneration, "alpha")
		hasBeta, hasGamma := false, false
		for _, h := range gotReq {
			if h == "beta.test" {
				hasBeta = true
			}
			if h == "gamma.test" {
				hasGamma = true
			}
		}
		if !hasBeta || hasGamma {
			t.Fatalf("required must include healthy desync sibling beta.test and exclude tunneled gamma.test: %v", gotReq)
		}
		want := "ruleset:opens-both" + desync.PassThroughSuffix
		if e.desyncConfig.Strategy.ID != want {
			t.Fatalf("expected non-regressing strategy %s, got %s", want, e.desyncConfig.Strategy.ID)
		}
	})

	t.Run("rolls back when live gateway check breaks healthy sibling", func(t *testing.T) {
		e, gw := makeEngine(t)
		original := e.desyncConfig.Strategy
		gw.set("beta.test", tunnel.FailReset)
		e.scanDesync = func(context.Context, desync.ScanConfig) desync.ScanResult {
			return desync.ScanResult{OK: true, Strategy: desync.NativeScanCandidates()[1]}
		}
		e.recoverDesyncStrategySession(e.sessionGeneration, "alpha")
		if e.des.StrategyID() != original.ID || e.desyncConfig.Strategy.ID != original.ID {
			t.Fatalf("expected rollback when sibling regressed on gateway, got %s", e.des.StrategyID())
		}
		if g := e.groupLocked("alpha"); g.Failures != groupFailureThreshold {
			t.Fatalf("alpha should escalate next round: %+v", g)
		}
	})
}

func TestStrategyCacheFallsBackToFingerprintWhenASNUnknown(t *testing.T) {
	e, _ := localRecoveryEngine(t)
	win := desync.NativeScanCandidates()[1]

	e.mu.Lock()
	e.policy.ObserveNetwork(netinfo.Info{ASN: "47524", Fingerprint: "fp-turksat-home"})
	e.saveCachedStrategyLocked(desync.PassThroughFirst(win), "canary:discord")

	// Simulate next startup where ASN lookup times out ("unknown"), while the
	// local gateway/NIC fingerprint is unchanged.
	e.policy.ObserveNetwork(netinfo.Info{ASN: "unknown", Fingerprint: "fp-turksat-home"})
	got, ok := e.lookupCachedStrategyLocked()
	e.mu.Unlock()

	if !ok || got.ID != win.ID {
		t.Fatalf("expected fingerprint fallback cache hit %q, got ok=%v strat=%+v", win.ID, ok, got)
	}

	// A different network fingerprint must NOT reuse the cached strategy.
	e.mu.Lock()
	e.policy.ObserveNetwork(netinfo.Info{ASN: "unknown", Fingerprint: "fp-coffee-shop"})
	_, otherHit := e.lookupCachedStrategyLocked()
	e.mu.Unlock()
	if otherHit {
		t.Fatal("different fingerprint must not hit cached strategy")
	}
}
