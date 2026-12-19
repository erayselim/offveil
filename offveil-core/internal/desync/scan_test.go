package desync_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/erayselim/offveil/offveil-core/internal/desync"
	"github.com/erayselim/offveil/offveil-core/internal/ruleset"
)

type hostTrialSession struct {
	*desync.FakeSession
	check      func(string) desync.FailSignal
	checkTLS12 func(string) desync.FailSignal
	checkHRR   func(string) desync.FailSignal
}

func (s *hostTrialSession) ProbeTLS(host string) desync.FailSignal { return s.check(host) }
func (s *hostTrialSession) ProbeTLS12(host string) desync.FailSignal {
	if s.checkTLS12 != nil {
		return s.checkTLS12(host)
	}
	return s.check(host)
}
func (s *hostTrialSession) ProbeTLSHRR(host string) desync.FailSignal {
	if s.checkHRR != nil {
		return s.checkHRR(host)
	}
	return s.check(host)
}

func TestScanRejectsStrategyThatBreaksAnAlreadyWorkingTarget(t *testing.T) {
	var mu sync.Mutex
	var trials []*desync.FakeSession
	var hosts []string
	res := desync.Scan(context.Background(), desync.ScanConfig{
		Host: "legacy.example.test", VerifyHosts: []string{"modern.example.test", "legacy.example.test"},
		Concurrency: 1,
		ConnIP:      "192.0.2.10", BindInterface: "Wi-Fi",
		Candidates: []desync.Strategy{
			{ID: "one-target", Args: []string{"--split", "1"}},
			{ID: "both", Args: []string{"--split", "2"}},
		},
		Start: func(cfg desync.Config) (desync.Session, error) {
			if cfg.Context == nil || cfg.Sink != nil || cfg.ProbeHost != "" ||
				cfg.ConnIP != "192.0.2.10" || cfg.BindInterface != "Wi-Fi" || cfg.ListenPort == 18080 {
				t.Fatalf("trial config lost isolation/egress: %+v", cfg)
			}
			base := desync.NewFakeSession(desync.Info{StrategyID: cfg.Strategy.ID})
			mu.Lock()
			trials = append(trials, base)
			mu.Unlock()
			return &hostTrialSession{FakeSession: base, check: func(host string) desync.FailSignal {
				mu.Lock()
				hosts = append(hosts, host)
				mu.Unlock()
				class := desync.FailOK
				if cfg.Strategy.ID == "one-target" && host == "modern.example.test" {
					class = desync.FailReset
				}
				return desync.FailSignal{Target: host, Class: class}
			}}, nil
		},
	})
	if !res.OK || res.Strategy.ID != "both" || len(res.Tried) != 2 || len(hosts) != 4 || len(res.Tried[0].Checks) != 2 {
		t.Fatalf("single-target winner accepted: %+v hosts=%v", res, hosts)
	}
	for _, trial := range trials {
		if !trial.Closed() {
			t.Fatal("trial helper left running")
		}
	}
}

func TestScanIndependentQuorumSurvivesOneStalledControl(t *testing.T) {
	result := desync.Scan(context.Background(), desync.ScanConfig{
		Host: "a.control.test", VerifyHosts: []string{"a.control.test", "b.control.test", "unavailable.control.test"}, VerifyQuorum: 2,
		Timeout: time.Second, PerStrategy: 40 * time.Millisecond, Candidates: []desync.Strategy{{ID: "fixture", Args: []string{"--split", "1"}}},
		Start: func(cfg desync.Config) (desync.Session, error) {
			return &hostTrialSession{FakeSession: desync.NewFakeSession(desync.Info{Up: true}), check: func(host string) desync.FailSignal {
				class := desync.FailOK
				if host == "unavailable.control.test" {
					<-cfg.Context.Done()
					class = desync.FailTimeout
				}
				return desync.FailSignal{Target: host, Class: class}
			}}, nil
		},
	})
	if !result.OK || len(result.Tried) != 1 || result.Tried[0].Class != desync.FailOK || len(result.Tried[0].Checks) != 3 {
		t.Fatalf("one unavailable host vetoed a verified quorum: %+v", result)
	}
}

func TestScanSlowFirstCandidateCannotStarveWorkingAlternative(t *testing.T) {
	blocked := make(chan struct{})
	var active, peak atomic.Int32
	var trials sync.Map
	res := desync.Scan(context.Background(), desync.ScanConfig{
		Host: "modern.example.test", Timeout: time.Second, PerStrategy: time.Second,
		Candidates: []desync.Strategy{{ID: "slow", Args: []string{"--split", "1"}}, {ID: "works", Args: []string{"--tlsrec", "1+s"}}},
		Start: func(cfg desync.Config) (desync.Session, error) {
			n := active.Add(1)
			for old := peak.Load(); n > old && !peak.CompareAndSwap(old, n); old = peak.Load() {
			}
			base := desync.NewFakeSession(desync.Info{StrategyID: cfg.Strategy.ID})
			trials.Store(cfg.Strategy.ID, base)
			return &hostTrialSession{FakeSession: base, check: func(host string) desync.FailSignal {
				defer active.Add(-1)
				if cfg.Strategy.ID == "slow" {
					close(blocked)
					<-cfg.Context.Done()
					return desync.FailSignal{Target: host, Class: desync.FailTimeout}
				}
				<-blocked
				return desync.FailSignal{Target: host, Class: desync.FailOK}
			}}, nil
		},
	})
	if !res.OK || res.Strategy.ID != "works" || peak.Load() != 2 || active.Load() != 0 {
		t.Fatalf("alternative was starved or worker leaked: %+v peak=%d active=%d", res, peak.Load(), active.Load())
	}
	trials.Range(func(_, value any) bool {
		if !value.(*desync.FakeSession).Closed() {
			t.Error("trial leaked")
		}
		return true
	})
}

func TestScanSharesDeadlineAcrossConcurrentTargetChecks(t *testing.T) {
	var entered atomic.Int32
	all := make(chan struct{})
	res := desync.Scan(context.Background(), desync.ScanConfig{
		Host: "modern.example.test", VerifyHosts: []string{"updates.modern.example.test", "gateway.discord.gg"},
		Timeout: time.Second, PerStrategy: time.Second,
		Candidates: []desync.Strategy{{ID: "all", Args: []string{"--split", "1"}}},
		Start: func(cfg desync.Config) (desync.Session, error) {
			return &hostTrialSession{FakeSession: desync.NewFakeSession(desync.Info{}), check: func(host string) desync.FailSignal {
				if entered.Add(1) == 3 {
					close(all)
				}
				select {
				case <-all:
					return desync.FailSignal{Target: host, Class: desync.FailOK}
				case <-cfg.Context.Done():
					return desync.FailSignal{Target: host, Class: desync.FailTimeout}
				}
			}}, nil
		},
	})
	if !res.OK || len(res.Tried[0].Checks) != 3 {
		t.Fatalf("targets serialized or omitted: %+v", res)
	}
}

func TestScanCancellationRejectsLateSuccess(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	base := desync.NewFakeSession(desync.Info{})
	res := desync.Scan(ctx, desync.ScanConfig{
		Host: "modern.example.test", Candidates: []desync.Strategy{{ID: "late", Args: []string{"--split", "1"}}},
		Start: func(cfg desync.Config) (desync.Session, error) {
			return &hostTrialSession{FakeSession: base, check: func(host string) desync.FailSignal {
				cancel()
				return desync.FailSignal{Target: host, Class: desync.FailOK}
			}}, nil
		},
	})
	if res.OK || !base.Closed() {
		t.Fatal("cancelled trial won or leaked its process")
	}
}

func TestScanBoundsStartupWithParentDeadline(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	began := time.Now()
	res := desync.Scan(ctx, desync.ScanConfig{
		Timeout: time.Minute, PerStrategy: time.Minute,
		Candidates: []desync.Strategy{{ID: "blocked", Args: []string{"--split", "1"}}},
		Start: func(cfg desync.Config) (desync.Session, error) {
			<-cfg.Context.Done()
			return nil, errors.New("cancelled startup")
		},
	})
	if res.OK || time.Since(began) > time.Second {
		t.Fatal("startup ignored the caller's total scan deadline")
	}
}

func TestScanCandidates(t *testing.T) {
	cands := desync.ScanCandidates()
	if len(cands) < 4 {
		t.Fatalf("expected >=4 candidates, got %d", len(cands))
	}
	if cands[0].ID != desync.DefaultSafeStrategy().ID {
		t.Fatalf("first candidate should be default safe, got %s", cands[0].ID)
	}
	for _, c := range cands {
		if c.ID == "" || len(c.Args) == 0 {
			t.Fatalf("invalid candidate: %+v", c)
		}
	}
}

func TestScanFindsWorkingStrategy(t *testing.T) {
	want := "byedpi:disorder-fake"
	start := func(cfg desync.Config) (desync.Session, error) {
		class := desync.FailReset
		if cfg.Strategy.ID == want {
			class = desync.FailOK
		}
		return &probeClassSession{
			FakeSession: desync.NewFakeSession(desync.Info{
				StrategyID: cfg.Strategy.ID,
				LastProbe:  class,
			}),
			class: class,
		}, nil
	}

	res := desync.Scan(context.Background(), desync.ScanConfig{
		Host:        "modern.example.test",
		Concurrency: 1,
		Timeout:     5 * time.Second,
		PerStrategy: 500 * time.Millisecond,
		Start:       start,
		Candidates: []desync.Strategy{
			{ID: "byedpi:windows-safe", Args: []string{"--no-domain"}},
			{ID: "byedpi:split-disorder", Args: []string{"--no-domain"}},
			{ID: want, Args: []string{"--no-domain", "--fake", "-1"}},
		},
	})
	if !res.OK {
		t.Fatalf("expected OK, got %+v", res)
	}
	if res.Strategy.ID != want {
		t.Fatalf("strategy=%s want %s (tried=%v)", res.Strategy.ID, want, res.Tried)
	}
	if len(res.Tried) < 3 {
		t.Fatalf("expected to try failed ones first, tried=%v", res.Tried)
	}
}

func TestScanTimeout(t *testing.T) {
	start := func(cfg desync.Config) (desync.Session, error) {
		return &slowFailSession{id: cfg.Strategy.ID}, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	res := desync.Scan(ctx, desync.ScanConfig{
		Host:        "modern.example.test",
		Timeout:     80 * time.Millisecond,
		PerStrategy: 50 * time.Millisecond,
		Start:       start,
		Candidates: []desync.Strategy{
			{ID: "a", Args: []string{"--x"}},
			{ID: "b", Args: []string{"--y"}},
			{ID: "c", Args: []string{"--z"}},
		},
	})
	if res.OK {
		t.Fatalf("expected fail on timeout, got %+v", res)
	}
}

func TestStrategyStoreRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "desync-strategies.json")
	store, err := desync.OpenStrategyStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := store.Lookup("9121"); ok {
		t.Fatal("expected empty")
	}
	s := desync.Strategy{
		ID:   "byedpi:split2-tlsrec",
		Args: []string{"--no-domain", "--split", "1", "--tlsrec", "1+s"},
	}
	if err := store.Put("9121", s, "modern.example.test"); err != nil {
		t.Fatal(err)
	}
	got, ok := store.Lookup("9121")
	if !ok || got.ID != s.ID || len(got.Args) != len(s.Args) {
		t.Fatalf("lookup=%v ok=%v", got, ok)
	}

	store2, err := desync.OpenStrategyStore(path)
	if err != nil {
		t.Fatal(err)
	}
	got2, ok := store2.Lookup("9121")
	if !ok || got2.ID != s.ID {
		t.Fatalf("reload lookup=%v ok=%v", got2, ok)
	}
	if err := store2.Delete("9121"); err != nil {
		t.Fatal(err)
	}
	if _, ok := store2.Lookup("9121"); ok {
		t.Fatal("expected deleted")
	}
}

func TestStrategyStoreRejectsUntrustedArgs(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "desync-strategies.json")

	store, err := desync.OpenStrategyStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Put("9121", desync.Strategy{
		ID:   "evil",
		Args: []string{"--cache-dump", `C:\Windows\System32\evil.txt`},
	}, "x.test"); err == nil {
		t.Fatal("expected Put to reject --cache-dump")
	}

	raw := `{"version":1,"entries":{"9121":{"asn":"9121","strategy_id":"evil","args":["--ip","0.0.0.0","--fake-data","C:\\Windows\\win.ini"],"updated_at":"2026-12-19T00:00:00Z","ttl_seconds":604800}}}`
	if err := os.WriteFile(path, []byte(raw), 0o644); err != nil {
		t.Fatal(err)
	}
	store2, err := desync.OpenStrategyStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := store2.Lookup("9121"); ok {
		t.Fatalf("expected Lookup to reject tampered cached args, got %+v", got)
	}
}

type probeClassSession struct {
	*desync.FakeSession
	class desync.FailClass
}

func (p *probeClassSession) ProbeTLS(host string) desync.FailSignal {
	return desync.FailSignal{Target: host, Class: p.class, StrategyID: p.StrategyID()}
}
func (p *probeClassSession) ProbeTLS12(host string) desync.FailSignal {
	return p.ProbeTLS(host)
}
func (p *probeClassSession) ProbeTLSHRR(host string) desync.FailSignal {
	return p.ProbeTLS(host)
}

type slowFailSession struct {
	id string
}

func (s *slowFailSession) Info() desync.Info {
	return desync.Info{StrategyID: s.id, Up: true, LastProbe: desync.FailTimeout}
}
func (s *slowFailSession) SocksAddr() string  { return "127.0.0.1:0" }
func (s *slowFailSession) StrategyID() string { return s.id }
func (s *slowFailSession) ProbeTLS(host string) desync.FailSignal {
	time.Sleep(40 * time.Millisecond)
	return desync.FailSignal{Target: host, Class: desync.FailTimeout, StrategyID: s.id}
}
func (s *slowFailSession) ProbeTLS12(host string) desync.FailSignal {
	return s.ProbeTLS(host)
}
func (s *slowFailSession) ProbeTLSHRR(host string) desync.FailSignal {
	return s.ProbeTLS(host)
}
func (s *slowFailSession) Close() error { return nil }

func TestScanRequiresTLS12WhenConfigured(t *testing.T) {
	res := desync.Scan(context.Background(), desync.ScanConfig{
		Required:      []string{"chat.test", "updates.chat.test"},
		RequiredTLS12: []string{"updates.chat.test"},
		VerifyHosts:   []string{"a.control.test", "b.control.test"},
		VerifyQuorum:  2,
		Concurrency:   1,
		Candidates: []desync.Strategy{
			{ID: "tls13-only", Args: []string{"--split", "1"}},
			{ID: "tls12-ok", Args: []string{"--split", "2", "--tlsrec", "1+s"}},
		},
		Start: func(cfg desync.Config) (desync.Session, error) {
			return &hostTrialSession{
				FakeSession: desync.NewFakeSession(desync.Info{StrategyID: cfg.Strategy.ID}),
				check: func(host string) desync.FailSignal {
					return desync.FailSignal{Target: host, Class: desync.FailOK}
				},
				checkTLS12: func(host string) desync.FailSignal {
					if cfg.Strategy.ID == "tls13-only" {
						return desync.FailSignal{Target: host, Class: desync.FailReset}
					}
					return desync.FailSignal{Target: host, Class: desync.FailOK}
				},
			}, nil
		},
	})
	if !res.OK || res.Strategy.ID != "tls12-ok" || len(res.Tried) != 2 {
		t.Fatalf("TLS 1.2 requirement not enforced: %+v", res)
	}
}

func TestScanTestsCandidatesDirectlyWithoutPassThroughWrapper(t *testing.T) {
	wrapped := desync.PassThroughFirst(desync.Strategy{
		ID:   "byedpi:split2-tlsrec",
		Args: []string{"--no-domain", "--timeout", "3", "--split", "2", "--tlsrec", "1+s"},
	})
	var seen []desync.Strategy
	res := desync.Scan(context.Background(), desync.ScanConfig{
		Host:        "canary.example.test",
		Concurrency: 1,
		Candidates:  []desync.Strategy{wrapped},
		Start: func(cfg desync.Config) (desync.Session, error) {
			seen = append(seen, cfg.Strategy)
			return &hostTrialSession{
				FakeSession: desync.NewFakeSession(desync.Info{StrategyID: cfg.Strategy.ID}),
				check: func(host string) desync.FailSignal {
					return desync.FailSignal{Target: host, Class: desync.FailOK}
				},
			}, nil
		},
	})
	if !res.OK || len(seen) != 1 {
		t.Fatalf("expected direct trial success: res=%+v seen=%+v", res, seen)
	}
	if desync.IsPassThrough(seen[0]) || desync.IsPassThrough(res.Strategy) {
		t.Fatalf("scan must test and return bare candidate without +pass: trial=%+v winner=%+v", seen[0], res.Strategy)
	}
	for _, arg := range seen[0].Args {
		if arg == "--auto" || arg == "--auto-mode" {
			t.Fatalf("pass-through wrapper leaked into trial args: %v", seen[0].Args)
		}
	}
}

func TestScanDefaultConcurrencyIsThree(t *testing.T) {
	var active, peak atomic.Int32
	ready := make(chan struct{})
	res := desync.Scan(context.Background(), desync.ScanConfig{
		Host:        "canary.example.test",
		Timeout:     2 * time.Second,
		PerStrategy: time.Second,
		Candidates: []desync.Strategy{
			{ID: "c1", Args: []string{"--split", "1"}},
			{ID: "c2", Args: []string{"--split", "2"}},
			{ID: "c3", Args: []string{"--tlsrec", "1+s"}},
		},
		Start: func(cfg desync.Config) (desync.Session, error) {
			return &hostTrialSession{
				FakeSession: desync.NewFakeSession(desync.Info{StrategyID: cfg.Strategy.ID}),
				check: func(host string) desync.FailSignal {
					n := active.Add(1)
					for old := peak.Load(); n > old && !peak.CompareAndSwap(old, n); old = peak.Load() {
					}
					if n == 3 {
						close(ready)
					}
					defer active.Add(-1)
					select {
					case <-ready:
					case <-cfg.Context.Done():
						return desync.FailSignal{Target: host, Class: desync.FailTimeout}
					}
					if cfg.Strategy.ID == "c3" {
						return desync.FailSignal{Target: host, Class: desync.FailOK}
					}
					return desync.FailSignal{Target: host, Class: desync.FailReset}
				},
			}, nil
		},
	})
	if !res.OK || res.Strategy.ID != "c3" || peak.Load() != 3 {
		t.Fatalf("expected default concurrency 3 and c3 winner, got res=%+v peak=%d", res, peak.Load())
	}
}

func TestPrioritizeCandidatesOrdersTLSRecAndRulesetBeforeFallbacks(t *testing.T) {
	bundled, errs := desync.CandidatesFrom(ruleset.MustLoadEmbedded().Doc.Strategies)
	if len(errs) > 0 {
		t.Fatalf("bundled ruleset candidates invalid: %v", errs)
	}
	ordered := desync.PrioritizeCandidates(bundled, desync.NativeScanCandidates())
	if len(ordered) == 0 || ordered[0].ID != "byedpi:split-tlsrec-mid" {
		t.Fatalf("expected ruleset tlsrec first, got %+v", ordered)
	}
	idx := map[string]int{}
	for i, s := range ordered {
		idx[s.ID] = i
	}
	// Built-in TTL-independent tlsrec variants follow ruleset tlsrec.
	for _, id := range []string{"byedpi:split2-tlsrec", "byedpi:split2-tlsrec-mid", "byedpi:tlsrec-sni", "byedpi:tlsrec-sni-mid"} {
		pos, ok := idx[id]
		if !ok || pos == 0 || pos > 6 {
			t.Fatalf("expected built-in tlsrec %s near the front, pos=%d ok=%v", id, pos, ok)
		}
	}
	// Every signed ruleset candidate must precede non-tlsrec built-in fallbacks
	// and fit within the 5-wave (15-candidate) default scan window.
	fallbackPos := idx[desync.NativeSafeStrategy().ID]
	for _, s := range bundled {
		pos, ok := idx[s.ID]
		if !ok {
			t.Fatalf("ruleset candidate %s missing", s.ID)
		}
		if pos >= fallbackPos {
			t.Fatalf("ruleset candidate %s (pos %d) placed after built-in fallback (pos %d)", s.ID, pos, fallbackPos)
		}
		if pos >= 15 {
			t.Fatalf("ruleset candidate %s at pos %d risks missing the 32s scan budget", s.ID, pos)
		}
	}
}

func TestScanRequiresHRRWhenConfigured(t *testing.T) {
	res := desync.Scan(context.Background(), desync.ScanConfig{
		Required:     []string{"chat.test"},
		RequiredHRR:  []string{"chat.test"},
		VerifyHosts:  []string{"a.control.test", "b.control.test"},
		VerifyQuorum: 2,
		Concurrency:  1,
		Candidates: []desync.Strategy{
			{ID: "first-flight-only", Args: []string{"--split", "1"}},
			{ID: "hrr-ok", Args: []string{"--split", "2", "--tlsrec", "1+s"}},
		},
		Start: func(cfg desync.Config) (desync.Session, error) {
			return &hostTrialSession{
				FakeSession: desync.NewFakeSession(desync.Info{StrategyID: cfg.Strategy.ID}),
				check: func(host string) desync.FailSignal {
					return desync.FailSignal{Target: host, Class: desync.FailOK}
				},
				checkHRR: func(host string) desync.FailSignal {
					if cfg.Strategy.ID == "first-flight-only" {
						return desync.FailSignal{Target: host, Class: desync.FailReset}
					}
					return desync.FailSignal{Target: host, Class: desync.FailOK}
				},
			}, nil
		},
	})
	if !res.OK || res.Strategy.ID != "hrr-ok" {
		t.Fatalf("expected scan to reject first-flight-only and pick hrr-ok, got %+v", res)
	}
}
