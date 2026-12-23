package engine

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/erayselim/offveil/offveil-core/internal/desync"
	"github.com/erayselim/offveil/offveil-core/internal/ipc"
	"github.com/erayselim/offveil/offveil-core/internal/tunnel"
)

// The fixtures below take as long as the real steps do on a bad line.
const (
	fixtureScanTime    = desync.ScanDefaultTimeout
	fixturePrepareTime = 20 * time.Second
)

// slowGateway answers probes of blocked hosts only after a TLS timeout.
type slowGateway struct {
	*gatewayFixture
	delay time.Duration
}

func (g slowGateway) ProbeTLS(host string) tunnel.FailSignal {
	sig := g.gatewayFixture.ProbeTLS(host)
	if sig.Class != tunnel.FailOK {
		time.Sleep(g.delay)
	}
	return sig
}

// inBubble runs the real monitor loop on a virtual clock.
func inBubble(t *testing.T, setup func(e *Engine, gw *gatewayFixture), check func(e *Engine, gw *gatewayFixture)) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		e, gw := localRecoveryEngine(t)
		setup(e, gw)
		done := make(chan struct{})
		go func() { defer close(done); e.monitorNetworkSession(e.sessionGeneration) }()
		check(e, gw)
		e.mu.Lock()
		e.cancelSessionLocked()
		e.mu.Unlock()
		<-done
	})
}

// A blocked group must not wait for the regular 30 second rounds between the
// first failure, its confirmation, the scan and the tunnel.
func TestBlockedGroupRecoveryTime(t *testing.T) {
	for _, tc := range []struct {
		name  string
		delay time.Duration
		limit time.Duration // time the engine itself may add to probes, scan and tunnel
	}{
		{"reset", 0, 10 * time.Second},
		{"silent drop", 8 * time.Second, 10 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var scanAt, openAt time.Duration
			var start time.Time
			inBubble(t, func(e *Engine, gw *gatewayFixture) {
				start = time.Now()
				gw.set("chat.test|desync", tunnel.FailReset)
				e.tun = slowGateway{gw, tc.delay}
				e.scanDesync = func(context.Context, desync.ScanConfig) desync.ScanResult {
					scanAt = time.Since(start)
					time.Sleep(fixtureScanTime)
					return desync.ScanResult{Reason: "exhausted"}
				}
				e.prepareTunnel = func(context.Context, tunnel.Config, string) (tunnel.ProviderID, *tunnel.WARPProfile, []tunnel.EndpointTrial, error) {
					time.Sleep(fixturePrepareTime)
					return tunnel.ProviderWARP, &tunnel.WARPProfile{}, nil, nil
				}
				e.startTunnel = func(cfg tunnel.Config) (tunnel.Session, error) {
					next := newGatewayFixture(true)
					next.set("chat.test|desync", tunnel.FailReset)
					_ = next.SetGroupPath(context.Background(), "chat", cfg.GroupPaths["chat"])
					openAt = time.Since(start)
					return next, nil
				}
			}, func(e *Engine, _ *gatewayFixture) {
				time.Sleep(10 * time.Minute)
				synctest.Wait()
				if g := chatGroup(e); !g.OK || g.Path != tunnel.PathTunnel {
					t.Fatalf("group did not recover: %+v", g)
				}
			})
			t.Logf("scan starts after %v, group opens after %v", scanAt, openAt)
			// Three probes decide: first failure, confirmation, scan result.
			work := 3*tc.delay + fixtureScanTime + fixturePrepareTime
			if openAt > work+tc.limit {
				t.Fatalf("group opened after %v, %v of it only waiting", openAt, openAt-work)
			}
		})
	}
}

// While a strategy scan or a tunnel is being prepared the status says so.
func TestPathSearchIsVisibleWhileItRuns(t *testing.T) {
	var scanning, preparing *ipc.Status
	inBubble(t, func(e *Engine, gw *gatewayFixture) {
		gw.set("chat.test|desync", tunnel.FailReset)
		e.scanDesync = func(context.Context, desync.ScanConfig) desync.ScanResult {
			scanning = e.Status()
			return desync.ScanResult{Reason: "exhausted"}
		}
		e.prepareTunnel = func(context.Context, tunnel.Config, string) (tunnel.ProviderID, *tunnel.WARPProfile, []tunnel.EndpointTrial, error) {
			preparing = e.Status()
			return "", nil, nil, errors.New("no tunnel here")
		}
	}, func(e *Engine, _ *gatewayFixture) {
		if st := e.Status(); st.Transition != "" {
			t.Fatalf("idle session claims work: %q", st.Transition)
		}
		time.Sleep(3 * time.Minute)
		synctest.Wait()
		for name, seen := range map[string]*ipc.Status{"scan": scanning, "tunnel": preparing} {
			if seen == nil || !seen.Protection || seen.Transition != "path_search" {
				t.Errorf("%s in progress is invisible: %+v", name, seen)
			}
		}
		if st := e.Status(); st.Transition != "" {
			t.Fatalf("status still shows a finished search: %q", st.Transition)
		}
	})
}

// chatGroup copies the group while the monitor may be writing to it.
func chatGroup(e *Engine) groupState {
	e.mu.Lock()
	defer e.mu.Unlock()
	return *e.groupLocked("chat")
}

func countScans(e *Engine) *int {
	scans := new(int)
	e.scanDesync = func(context.Context, desync.ScanConfig) desync.ScanResult {
		*scans++
		return desync.ScanResult{Reason: "exhausted"}
	}
	return scans
}

// One failed look is confirmed soon, and nothing happens when it does not repeat.
func TestSingleFailureHasNoConsequence(t *testing.T) {
	var scans *int
	inBubble(t, func(e *Engine, gw *gatewayFixture) {
		scans = countScans(e)
		gw.set("chat.test", tunnel.FailTimeout)
	}, func(e *Engine, gw *gatewayFixture) {
		time.Sleep(recheckDelay - time.Second)
		synctest.Wait()
		chat := chatGroup(e)
		if st := e.Status(); chat.Failures != 1 || st.Summary != "Açık" || st.Transition != "" {
			t.Fatalf("one failure is already visible: failures=%d status=%+v", chat.Failures, st)
		}
		gw.set("chat.test", tunnel.FailOK)
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if chat = chatGroup(e); !chat.OK || chat.Failures != 0 {
			t.Fatalf("recovery was not noticed early: %+v", chat)
		}
		time.Sleep(5 * time.Minute)
		synctest.Wait()
		if *scans != 0 {
			t.Fatalf("a single failure started %d scans", *scans)
		}
	})
}

// When everything fails at once the line hiccuped. The group is not to blame,
// so the early look does not count against it.
func TestShortOutageStartsNoScan(t *testing.T) {
	var scans *int
	hosts := append([]string{"chat.test"}, testControls...)
	inBubble(t, func(e *Engine, gw *gatewayFixture) {
		scans = countScans(e)
		for _, host := range hosts {
			gw.set(host, tunnel.FailTimeout)
		}
	}, func(e *Engine, gw *gatewayFixture) {
		time.Sleep(20 * time.Second)
		synctest.Wait()
		for _, host := range hosts {
			gw.set(host, tunnel.FailOK)
		}
		time.Sleep(5 * time.Minute)
		synctest.Wait()
		if chat := chatGroup(e); *scans != 0 || !chat.OK || chat.Unreachable {
			t.Fatalf("a 20 second outage: scans=%d group=%+v", *scans, chat)
		}
	})
}

// A group that fails in every other round still counts as unstable: the early
// looks in between must not push its history out of the window.
func TestEarlyLooksKeepTheFlappingHistory(t *testing.T) {
	var scans *int
	inBubble(t, func(e *Engine, _ *gatewayFixture) { scans = countScans(e) }, func(e *Engine, gw *gatewayFixture) {
		for range 6 {
			gw.set("chat.test", tunnel.FailReset)
			e.mu.Lock()
			seq := e.monitorRound
			e.mu.Unlock()
			for {
				time.Sleep(time.Second)
				synctest.Wait()
				e.mu.Lock()
				next := e.monitorRound != seq
				e.mu.Unlock()
				if next {
					break
				}
			}
			gw.set("chat.test", tunnel.FailOK)
			time.Sleep(networkCheckInterval + recheckDelay + time.Second)
			synctest.Wait()
		}
		if *scans == 0 {
			t.Fatal("an unstable group is no longer noticed")
		}
	})
}

// A repair that outlives its session must neither end the work of the next one
// nor leave its own mark on a stopped engine.
func TestGroupWorkBelongsToItsSession(t *testing.T) {
	e, _ := localRecoveryEngine(t)
	entered, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	e.prepareTunnel = func(context.Context, tunnel.Config, string) (tunnel.ProviderID, *tunnel.WARPProfile, []tunnel.EndpointTrial, error) {
		close(entered)
		<-release
		return "", nil, nil, errors.New("late")
	}
	old := e.sessionGeneration
	e.groupWork = true
	go func() { defer close(done); e.escalateGroupSession(old, "chat") }()
	awaitBackground(t, entered)
	if st := e.Status(); st.Transition != "path_search" {
		t.Fatalf("tunnel preparation is invisible: %q", st.Transition)
	}
	e.mu.Lock()
	e.beginSessionLocked()
	if e.groupWork {
		t.Error("a new session inherited the old one's work")
	}
	e.groupWork = true
	e.mu.Unlock()
	close(release)
	awaitBackground(t, done)
	if !e.groupWork {
		t.Fatal("an old repair ended the new session's work")
	}
	if _, err := e.Stop(); err != nil {
		t.Fatal(err)
	}
	if st := e.Status(); st.Transition != "" {
		t.Fatalf("stopped protection claims to search: %q", st.Transition)
	}
}

// A gateway that dies during the search is a reconnection, not a search.
func TestCrashDuringSearchReadsAsReconnecting(t *testing.T) {
	e, gw := localRecoveryEngine(t)
	e.groupWork = true
	_ = gw.Close()
	if st := e.Status(); st.Transition != "transport_recovery" {
		t.Fatalf("transition=%q", st.Transition)
	}
}
