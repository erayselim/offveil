package engine_test

import (
	"archive/zip"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/erayselim/offveil/offveil-core/internal/netinfo"
	"github.com/erayselim/offveil/offveil-core/internal/splittunnel"
	"github.com/erayselim/offveil/offveil-core/internal/tunnel"
)

func testAppPath(name string) string {
	if runtime.GOOS == "windows" {
		return `C:\Apps\` + name + `\` + name + `.exe`
	}
	return "/Applications/" + name + ".app"
}

func TestEngineSplitTunnelLiveModeSwitchAndHotReload(t *testing.T) {
	dir := t.TempDir()
	store, err := splittunnel.OpenStore(filepath.Join(dir, "split-tunnel.json"))
	if err != nil {
		t.Fatal(err)
	}

	var (
		mu       sync.Mutex
		starts   []tunnel.Config
		sessions []*tunnel.FakeSession
	)

	eng := newTestEngine(t).
		WithSplitTunnelStore(store).
		WithSplitProcessScanner(func(context.Context) ([]splittunnel.ProcessInfo, error) {
			return nil, nil
		}).
		WithTunnelStart(func(cfg tunnel.Config) (tunnel.Session, error) {
			sess := tunnel.NewFakeSession(tunnel.Info{
				Up:         true,
				Healthy:    true,
				ProviderID: tunnel.ProviderDesync,
			})
			mu.Lock()
			starts = append(starts, cfg)
			sessions = append(sessions, sess)
			mu.Unlock()
			return sess, nil
		})

	if _, rpcErr := eng.Start("auto"); rpcErr != nil {
		t.Fatalf("start: %v", rpcErr)
	}
	defer eng.Stop()

	// Default mode is "all": gateway starts without split-tunnel fields.
	mu.Lock()
	if len(starts) != 1 || starts[0].SplitTunnelMode != "" || starts[0].SplitRuleSetPath != "" {
		mu.Unlock()
		t.Fatalf("unexpected initial tunnel config: %+v", starts)
	}
	firstSession := sessions[0]
	mu.Unlock()

	// Transition all -> exclusive: must rebuild gateway and write split-apps.json.
	cfg1 := splittunnel.Config{
		Mode: splittunnel.ModeExclusive,
		Apps: []splittunnel.AppEntry{{Name: "Alpha", Path: testAppPath("Alpha")}},
	}
	got, err := eng.SetSplitTunnel(cfg1)
	if err != nil {
		t.Fatalf("all -> exclusive: %v", err)
	}
	if got.Mode != splittunnel.ModeExclusive || len(got.Apps) != 1 {
		t.Fatalf("unexpected saved config: %+v", got)
	}

	mu.Lock()
	if len(starts) != 2 {
		mu.Unlock()
		t.Fatalf("expected gateway rebuild on mode switch, starts=%d", len(starts))
	}
	if !firstSession.Closed() {
		mu.Unlock()
		t.Fatal("previous gateway session was not closed on rebuild")
	}
	exclusiveCfg := starts[1]
	secondSession := sessions[1]
	mu.Unlock()

	if exclusiveCfg.SplitTunnelMode != "exclusive" || exclusiveCfg.SplitRuleSetPath == "" {
		t.Fatalf("expected active exclusive split config on rebuild: %+v", exclusiveCfg)
	}
	raw, err := os.ReadFile(exclusiveCfg.SplitRuleSetPath)
	if err != nil {
		t.Fatalf("split-apps.json missing after rebuild: %v", err)
	}
	var rs splittunnel.PlainRuleSet
	if err := json.Unmarshal(raw, &rs); err != nil {
		t.Fatal(err)
	}
	if len(rs.Rules) != 1 || len(rs.Rules[0].ProcessPathRegex) != 1 {
		t.Fatalf("unexpected rule-set after all -> exclusive: %+v", rs)
	}

	// Same-mode update (exclusive -> exclusive): hot-reloads split-apps.json
	// and calls SyncSplitConnections WITHOUT restarting the gateway!
	cfg2 := splittunnel.Config{
		Mode: splittunnel.ModeExclusive,
		Apps: []splittunnel.AppEntry{
			{Name: "Alpha", Path: testAppPath("Alpha")},
			{Name: "Beta", Path: testAppPath("Beta")},
		},
	}
	if _, err := eng.SetSplitTunnel(cfg2); err != nil {
		t.Fatalf("same-mode update: %v", err)
	}

	mu.Lock()
	startCount := len(starts)
	mu.Unlock()
	if startCount != 2 {
		t.Fatalf("same-mode update must not rebuild gateway, starts=%d", startCount)
	}
	if secondSession.Closed() {
		t.Fatal("gateway session must stay open during same-mode hot reload")
	}
	if secondSession.SyncSplitCalls() != 1 {
		t.Fatalf("expected 1 SyncSplitConnections call on hot reload, got %d", secondSession.SyncSplitCalls())
	}

	raw, err = os.ReadFile(exclusiveCfg.SplitRuleSetPath)
	if err != nil {
		t.Fatal(err)
	}
	rs = splittunnel.PlainRuleSet{}
	if err := json.Unmarshal(raw, &rs); err != nil {
		t.Fatal(err)
	}
	if len(rs.Rules) != 1 || len(rs.Rules[0].ProcessPathRegex) != 2 {
		t.Fatalf("expected 2 patterns after hot reload, got %+v", rs)
	}

	// Mode switch exclusive -> inclusive: must rebuild gateway cleanly.
	cfg3 := splittunnel.Config{
		Mode: splittunnel.ModeInclusive,
		Apps: []splittunnel.AppEntry{{Name: "Alpha", Path: testAppPath("Alpha")}},
	}
	if _, err := eng.SetSplitTunnel(cfg3); err != nil {
		t.Fatalf("exclusive -> inclusive: %v", err)
	}
	mu.Lock()
	if len(starts) != 3 || starts[2].SplitTunnelMode != "inclusive" {
		mu.Unlock()
		t.Fatalf("expected rebuild to inclusive, starts=%+v", starts)
	}
	mu.Unlock()

	// Mode switch inclusive -> all: rebuilds gateway with split tunneling disabled.
	cfg4 := splittunnel.Config{
		Mode: splittunnel.ModeAll,
		Apps: cfg3.Apps,
	}
	if _, err := eng.SetSplitTunnel(cfg4); err != nil {
		t.Fatalf("inclusive -> all: %v", err)
	}
	mu.Lock()
	if len(starts) != 4 || starts[3].SplitTunnelMode != "" || starts[3].SplitRuleSetPath != "" {
		mu.Unlock()
		t.Fatalf("expected rebuild back to all (no split fields), starts=%+v", starts)
	}
	mu.Unlock()
}

func TestEngineSplitTunnelPreservedAcrossSelfHeal(t *testing.T) {
	t.Setenv("OFFVEIL_DIAG_DIR", t.TempDir())
	dir := t.TempDir()
	store, err := splittunnel.OpenStore(filepath.Join(dir, "split-tunnel.json"))
	if err != nil {
		t.Fatal(err)
	}
	initial := splittunnel.Config{
		Mode: splittunnel.ModeInclusive,
		Apps: []splittunnel.AppEntry{{Name: "KeepMe", Path: testAppPath("KeepMe")}},
	}
	if err := store.Set(initial); err != nil {
		t.Fatal(err)
	}

	var (
		mu     sync.Mutex
		starts []tunnel.Config
		fp     atomic.Value
	)
	fp.Store("fp-before")

	eng := newTestEngine(t).
		WithSplitTunnelStore(store).
		WithSplitProcessScanner(func(context.Context) ([]splittunnel.ProcessInfo, error) {
			return nil, nil
		}).
		WithNetInfo(func(context.Context) netinfo.Info {
			return netinfo.Info{
				ASN:         "64512",
				ISPHint:     "Fixture",
				Fingerprint: fp.Load().(string),
			}
		}).
		WithTunnelStart(func(cfg tunnel.Config) (tunnel.Session, error) {
			mu.Lock()
			starts = append(starts, cfg)
			mu.Unlock()
			return tunnel.NewFakeSession(tunnel.Info{
				Up:         true,
				Healthy:    true,
				ProviderID: tunnel.ProviderDesync,
			}), nil
		})

	if _, rpcErr := eng.Start("auto"); rpcErr != nil {
		t.Fatalf("start: %v", rpcErr)
	}
	defer eng.Stop()

	mu.Lock()
	if len(starts) != 1 || starts[0].SplitTunnelMode != "inclusive" || starts[0].SplitRuleSetPath == "" {
		mu.Unlock()
		t.Fatalf("initial start missing split tunnel config: %+v", starts)
	}
	mu.Unlock()

	// Force a full self-heal by changing fingerprint and disabling snapshot so softRebind falls through.
	eng.WithSnapshot(nil)
	fp.Store("fp-after")
	eng.SelfHeal("network_change")

	mu.Lock()
	defer mu.Unlock()
	if len(starts) < 2 {
		t.Fatalf("expected full self-heal to restart gateway, starts=%d", len(starts))
	}
	last := starts[len(starts)-1]
	if last.SplitTunnelMode != "inclusive" || last.SplitRuleSetPath == "" {
		t.Fatalf("split-tunnel config lost after self-heal: %+v", last)
	}
	if got := eng.SplitTunnel(); got.Mode != splittunnel.ModeInclusive || len(got.Apps) != 1 {
		t.Fatalf("persisted split-tunnel config changed after heal: %+v", got)
	}
}

func TestSplitModeFailureRestoresStoredConfig(t *testing.T) {
	store, err := splittunnel.OpenStore(filepath.Join(t.TempDir(), "split.json"))
	if err != nil {
		t.Fatal(err)
	}
	eng := newTestEngine(t).WithSplitTunnelStore(store).WithTunnelStart(func(cfg tunnel.Config) (tunnel.Session, error) {
		if cfg.SplitTunnelMode == "inclusive" {
			return nil, os.ErrPermission
		}
		return tunnel.NewFakeSession(tunnel.Info{Up: true, Healthy: true, ProviderID: tunnel.ProviderDesync}), nil
	})
	if _, err := eng.Start("auto"); err != nil {
		t.Fatal(err)
	}
	defer eng.Stop()
	_, err = eng.SetSplitTunnel(splittunnel.Config{Mode: splittunnel.ModeInclusive, Apps: []splittunnel.AppEntry{{Path: testAppPath("Test")}}})
	if err == nil {
		t.Fatal("accepted failed mode switch")
	}
	saved, err := splittunnel.OpenStore(store.Path())
	if err != nil || saved.Get().Mode != splittunnel.ModeAll || eng.SplitTunnel().Mode != splittunnel.ModeAll {
		t.Fatalf("rollback failed: %v", err)
	}
}

func TestEngineSplitTunnelSavedWhenStopped(t *testing.T) {
	dir := t.TempDir()
	store, err := splittunnel.OpenStore(filepath.Join(dir, "split-tunnel.json"))
	if err != nil {
		t.Fatal(err)
	}
	eng := newTestEngine(t).WithSplitTunnelStore(store)

	want := splittunnel.Config{
		Mode: splittunnel.ModeExclusive,
		Apps: []splittunnel.AppEntry{{Name: "Saved", Path: testAppPath("Saved")}},
	}
	got, err := eng.SetSplitTunnel(want)
	if err != nil {
		t.Fatalf("SetSplitTunnel while stopped: %v", err)
	}
	if got.Mode != splittunnel.ModeExclusive || len(got.Apps) != 1 {
		t.Fatalf("unexpected saved config: %+v", got)
	}
	if got2 := eng.SplitTunnel(); got2.Mode != splittunnel.ModeExclusive || len(got2.Apps) != 1 {
		t.Fatalf("SplitTunnel() did not reflect saved config: %+v", got2)
	}
}

func TestEngineDiagnosticsNeverLeaksSplitTunnelAppsOrPaths(t *testing.T) {
	t.Setenv("OFFVEIL_DIAG_DIR", t.TempDir())
	dir := t.TempDir()
	store, err := splittunnel.OpenStore(filepath.Join(dir, "split-tunnel.json"))
	if err != nil {
		t.Fatal(err)
	}

	secretUser := "privateperson99"
	secretAppOne := "SecretClientOne"
	secretAppTwo := "PrivateLauncherTwo"
	var pathOne, pathTwo string
	if runtime.GOOS == "windows" {
		pathOne = `C:\Users\` + secretUser + `\AppData\Local\` + secretAppOne + `\` + secretAppOne + `.exe`
		pathTwo = `D:\CustomApps\` + secretAppTwo + `\bin\runner.exe`
	} else {
		pathOne = "/Users/" + secretUser + "/Applications/" + secretAppOne + ".app"
		pathTwo = "/Applications/" + secretAppTwo + ".app"
	}

	eng := newTestEngine(t).
		WithSplitTunnelStore(store).
		WithSplitProcessScanner(func(context.Context) ([]splittunnel.ProcessInfo, error) {
			return nil, nil
		})

	if _, err := eng.SetSplitTunnel(splittunnel.Config{
		Mode: splittunnel.ModeExclusive,
		Apps: []splittunnel.AppEntry{
			{Name: secretAppOne, Path: pathOne},
			{Name: secretAppTwo, Path: pathTwo},
		},
	}); err != nil {
		t.Fatal(err)
	}

	st := eng.Status()
	if st.SplitTunnel == nil || st.SplitTunnel.Mode != "exclusive" || st.SplitTunnel.AppCount != 2 {
		t.Fatalf("unexpected Status.SplitTunnel: %+v", st.SplitTunnel)
	}

	meta, err := eng.Diagnostics()
	if err != nil {
		t.Fatalf("Diagnostics: %v", err)
	}

	zr, err := zip.OpenReader(meta.Path)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()

	var diagDoc map[string]any
	forbidden := []string{secretUser, secretAppOne, secretAppTwo, "CustomApps", "runner.exe"}
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			t.Fatal(err)
		}
		text := string(raw)
		for _, needle := range forbidden {
			if strings.Contains(strings.ToLower(text), strings.ToLower(needle)) {
				t.Fatalf("diagnostics file %s leaked %q:\n%s", f.Name, needle, text)
			}
		}
		if f.Name == "diagnostics.json" {
			if err := json.Unmarshal(raw, &diagDoc); err != nil {
				t.Fatal(err)
			}
		}
	}

	splitObj, ok := diagDoc["split_tunnel"].(map[string]any)
	if !ok {
		t.Fatalf("diagnostics.json missing split_tunnel summary: %+v", diagDoc)
	}
	if splitObj["mode"] != "exclusive" || splitObj["app_count"] != float64(2) || len(splitObj) != 2 {
		t.Fatalf("unexpected diagnostics split_tunnel summary: %+v", splitObj)
	}
}
