package appservice

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/erayselim/offveil/offveil-core/internal/capture"
	"github.com/erayselim/offveil/offveil-core/internal/desync"
	offdns "github.com/erayselim/offveil/offveil-core/internal/dns"
	"github.com/erayselim/offveil/offveil-core/internal/engine"
	"github.com/erayselim/offveil/offveil-core/internal/netinfo"
	"github.com/erayselim/offveil/offveil-core/internal/repair"
	"github.com/erayselim/offveil/offveil-core/internal/resume"
	"github.com/erayselim/offveil/offveil-core/internal/ruleset"
	"github.com/erayselim/offveil/offveil-core/internal/tunnel"
)

// testCore is one core process: dropping it without Stop is a crash, and a
// second one over the same store is the restarted service.
type testCore struct {
	*Program
	exit chan int
	fail chan struct{}
}

func startTestCore(t *testing.T, store resume.Store) *testCore {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("OFFVEIL_DIAG_DIR", filepath.Join(dir, "diag"))
	t.Setenv("OFFVEIL_POLICY_CACHE", filepath.Join(dir, "policy"))
	t.Setenv("OFFVEIL_DESYNC_CACHE", filepath.Join(dir, "desync"))
	t.Setenv("OFFVEIL_RULESET_CACHE", filepath.Join(dir, "ruleset"))
	t.Setenv("OFFVEIL_SPLIT_TUNNEL_PATH", filepath.Join(dir, "split.json"))
	t.Setenv("OFFVEIL_RULESET_SKIP_UPDATE", "1")
	t.Setenv("OFFVEIL_NETWORK_BG", "0")

	core := &testCore{Program: NewProgram(), exit: make(chan int, 1), fail: make(chan struct{})}
	core.eng.WithResumeStore(store).
		WithCaptureStart(func(capture.Config) (capture.Session, error) {
			return capture.NewFakeSession(capture.Info{Egress: &capture.EgressInfo{Name: "Ethernet", IPv4: "192.0.2.10"}}), nil
		}).
		WithDNSStart(func(cfg offdns.Config) (offdns.Session, error) {
			return offdns.NewFakeSession(offdns.Info{ListenAddr: cfg.ListenAddr}), nil
		}).
		WithDesyncStart(func(desync.Config) (desync.Session, error) { return nil, errors.New("not used") }).
		WithTunnelStart(func(tunnel.Config) (tunnel.Session, error) { return nil, errors.New("not used") }).
		WithClassifier(func(context.Context, engine.DirectProbe, engine.DirectProbe, []string, []ruleset.CanaryGroup) engine.Classification {
			return engine.Classification{DPI: engine.DPINone}
		}).
		WithNetInfo(func(context.Context) netinfo.Info { return netinfo.Info{Fingerprint: "fixture"} }).
		WithAdapterCleanup(nil).WithSnapshot(nil).WithFlushDNS(nil).
		WithForcedLayer(func() bool { return false })

	ready := make(chan struct{})
	core.ipcReady = ready
	core.serveIPC = func(ctx context.Context) error {
		close(ready)
		select {
		case <-ctx.Done():
			return nil
		case <-core.fail:
			return errors.New("injected accept failure")
		}
	}
	core.exitProcess = func(code int) { core.exit <- code }
	if err := core.Start(nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = core.Stop(nil) })
	return core
}

func (c *testCore) call(t *testing.T, method string) {
	t.Helper()
	if _, rpcErr := c.api.Handle(method, nil); rpcErr != nil {
		t.Fatalf("%s: %s", method, rpcErr.Message)
	}
}

func (c *testCore) requireProtection(t *testing.T, want bool) {
	t.Helper()
	wait := 5 * time.Second
	if !want {
		wait = 300 * time.Millisecond
	}
	deadline := time.Now().Add(wait)
	for time.Now().Before(deadline) {
		if c.eng.Status().Protection {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := c.eng.Status().Protection; got != want {
		t.Fatalf("protection=%v want %v", got, want)
	}
}

func TestCrashedCoreRestoresProtection(t *testing.T) {
	store := &resume.Memory{}
	startTestCore(t, store).call(t, "start")
	startTestCore(t, store).requireProtection(t, true)
}

func TestListenerLossRestoresProtectionAfterRestart(t *testing.T) {
	store := &resume.Memory{}
	core := startTestCore(t, store)
	core.call(t, "start")
	close(core.fail)
	select {
	case <-core.exit:
	case <-time.After(5 * time.Second):
		t.Fatal("core did not exit")
	}
	if core.eng.Status().Protection {
		t.Fatal("exiting core left protection running")
	}
	startTestCore(t, store).requireProtection(t, true)
}

func TestCoreStaysOffWhenProtectionWasNotWanted(t *testing.T) {
	for name, end := range map[string]func(*testing.T, *testCore){
		"never started": func(*testing.T, *testCore) {},
		"user stop":     func(t *testing.T, c *testCore) { c.call(t, "start"); c.call(t, "stop") },
		"user repair": func(t *testing.T, c *testCore) {
			c.eng.WithRepair(func() repair.Result { return repair.Result{} })
			c.call(t, "start")
			c.call(t, "repair")
		},
		"app quit": func(t *testing.T, c *testCore) {
			c.stopSCM = func() {}
			c.call(t, "start")
			c.call(t, "shutdown")
		},
		"service stop": func(t *testing.T, c *testCore) { c.call(t, "start"); _ = c.Stop(nil) },
	} {
		t.Run(name, func(t *testing.T) {
			store := &resume.Memory{}
			end(t, startTestCore(t, store))
			startTestCore(t, store).requireProtection(t, false)
		})
	}
}
