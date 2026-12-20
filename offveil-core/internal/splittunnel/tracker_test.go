package splittunnel

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestTrackerMultiLevelPropagationAndBlacklistWindows(t *testing.T) {
	plat := platformWindows
	cfg := Config{
		Mode: ModeExclusive,
		Apps: []AppEntry{
			{Name: "Launcher", Path: `C:\Apps\Launcher\launcher.exe`},
		},
	}

	var (
		mu    sync.Mutex
		procs = []ProcessInfo{
			// Root app
			{PID: 100, PPID: 1, Path: `C:\Apps\Launcher\launcher.exe`},
			// In-tree helper (already covered by C:\Apps\Launcher\ static regex)
			{PID: 101, PPID: 100, Path: `C:\Apps\Launcher\helpers\renderer.exe`},
			// Out-of-tree child (e.g. game on another drive)
			{PID: 200, PPID: 100, Path: `D:\Games\Title\game.exe`},
			// Grandchild spawned by the out-of-tree child in another directory
			{PID: 300, PPID: 200, Path: `D:\AntiCheat\service.exe`},
			// System shell child that must be ignored AND not traversed through
			{PID: 400, PPID: 100, Path: `C:\Windows\System32\cmd.exe`},
			{PID: 401, PPID: 400, Path: `C:\Users\Alice\AppData\Local\Browser\browser.exe`},
			{PID: 402, PPID: 100, Path: `C:\Windows\explorer.exe`},
			{PID: 403, PPID: 402, Path: `C:\Apps\Unrelated\other.exe`},
			{PID: 404, PPID: 100, Path: `C:\Windows\System32\conhost.exe`},
			{PID: 405, PPID: 100, Path: `C:\Windows\System32\svchost.exe`},
			// Offveil's own binaries must never be adopted
			{PID: 406, PPID: 100, Path: `C:\Program Files\Offveil\sing-box.exe`},
			// Unrelated process
			{PID: 999, PPID: 1, Path: `C:\Apps\Other\other.exe`},
		}
	)

	tracker, err := NewTracker(TrackerOptions{
		Config:   cfg,
		platform: &plat,
		Scanner: func(context.Context) ([]ProcessInfo, error) {
			mu.Lock()
			defer mu.Unlock()
			return append([]ProcessInfo(nil), procs...), nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	dyn, changed, err := tracker.ScanOnce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !changed {
		t.Fatal("expected initial scan to detect out-of-tree children")
	}
	want := []string{
		`D:\AntiCheat\service.exe`,
		`D:\Games\Title\game.exe`,
	}
	if !reflect.DeepEqual(dyn, want) {
		t.Fatalf("got dynamic paths %v, want %v", dyn, want)
	}

	// Simulate parent launcher exiting while out-of-tree child + grandchild keep running.
	mu.Lock()
	procs = []ProcessInfo{
		{PID: 200, PPID: 100, Path: `D:\Games\Title\game.exe`},
		{PID: 300, PPID: 200, Path: `D:\AntiCheat\service.exe`},
		{PID: 999, PPID: 1, Path: `C:\Apps\Other\other.exe`},
	}
	mu.Unlock()

	dyn, _, err = tracker.ScanOnce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(dyn, want) {
		t.Fatalf("surviving children lost after parent exit: got %v, want %v", dyn, want)
	}

	// When out-of-tree descendants exit, dynamic paths must clear.
	mu.Lock()
	procs = []ProcessInfo{
		{PID: 999, PPID: 1, Path: `C:\Apps\Other\other.exe`},
	}
	mu.Unlock()

	dyn, _, err = tracker.ScanOnce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(dyn) != 0 {
		t.Fatalf("expected dynamic paths cleared after child exit, got %v", dyn)
	}
}

func TestTrackerFailedConfirmationRestoresPreviousFile(t *testing.T) {
	plat := platformWindows
	cfg := Config{Mode: ModeInclusive, Apps: []AppEntry{{Path: "C:/Apps/Old/old.exe"}}}
	file := filepath.Join(t.TempDir(), "split.json")
	var calls int
	tr, err := NewTracker(TrackerOptions{platform: &plat, Config: cfg, RuleSetPath: file,
		Scanner: func(context.Context) ([]ProcessInfo, error) { return nil, nil },
		Confirm: func(context.Context) error {
			calls++
			if calls == 1 {
				return os.ErrPermission
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	next := Config{Mode: ModeInclusive, Apps: []AppEntry{{Path: "C:/Apps/New/new.exe"}}}
	if _, err = tr.UpdateConfig(context.Background(), next); err == nil {
		t.Fatal("unconfirmed change accepted")
	}
	want, _ := compileRuleSetForPlatform(cfg, nil, plat)
	got, err := os.ReadFile(file)
	if err != nil || string(got) != string(want) || calls != 2 {
		t.Fatalf("rollback failed: %v %d %s", err, calls, got)
	}
	if _, err = tr.UpdateConfig(context.Background(), next); err != nil || calls != 3 {
		t.Fatalf("retry failed: %v", err)
	}
}

func TestTrackerDarwinBundleAndShellBlacklist(t *testing.T) {
	plat := platformDarwin
	cfg := Config{
		Mode: ModeInclusive,
		Apps: []AppEntry{
			{Name: "Studio", Path: "/Applications/Studio.app"},
		},
	}

	procs := []ProcessInfo{
		{PID: 10, PPID: 1, Path: "/Applications/Studio.app/Contents/MacOS/Studio"},
		// In-bundle helper: covered by static bundle regex, must not enter dynamicPaths
		{PID: 11, PPID: 10, Path: "/Applications/Studio.app/Contents/Frameworks/Studio Helper.app/Contents/MacOS/Studio Helper"},
		// Out-of-bundle child binary
		{PID: 20, PPID: 10, Path: "/Users/alice/Library/StudioTools/worker"},
		// Shell / system utilities must be filtered and not traversed
		{PID: 30, PPID: 10, Path: "/bin/zsh"},
		{PID: 31, PPID: 30, Path: "/Applications/Safari.app/Contents/MacOS/Safari"},
		{PID: 32, PPID: 10, Path: "/usr/bin/osascript"},
		{PID: 33, PPID: 10, Path: "/usr/bin/open"},
		{PID: 34, PPID: 10, Path: "/sbin/launchd"},
	}

	tracker, err := NewTracker(TrackerOptions{
		Config:   cfg,
		platform: &plat,
		Scanner: func(context.Context) ([]ProcessInfo, error) {
			return procs, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	dyn, changed, err := tracker.ScanOnce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !changed {
		t.Fatal("expected out-of-bundle child to trigger change")
	}
	want := []string{"/Users/alice/Library/StudioTools/worker"}
	if !reflect.DeepEqual(dyn, want) {
		t.Fatalf("got %v, want %v", dyn, want)
	}
}

func TestTrackerDebouncedRuleSetWriteAndCleanStop(t *testing.T) {
	dir := t.TempDir()
	rsPath := filepath.Join(dir, "split-apps.json")

	var (
		appPath   string
		childPath string
	)
	if runtime.GOOS == "windows" {
		appPath = `C:\Apps\Demo\demo.exe`
		childPath = `D:\Plugins\worker.exe`
	} else {
		appPath = "/opt/demo/demo"
		childPath = "/opt/plugins/worker"
	}

	cfg := Config{
		Mode: ModeExclusive,
		Apps: []AppEntry{{Name: "Demo", Path: appPath}},
	}
	if err := WriteRuleSetFile(rsPath, cfg, nil); err != nil {
		t.Fatal(err)
	}

	var (
		mu        sync.Mutex
		withChild = false
		changes   atomic.Int32
		changedCh = make(chan []string, 4)
	)

	tracker, err := NewTracker(TrackerOptions{
		RuleSetPath:  rsPath,
		Config:       cfg,
		PollInterval: 15 * time.Millisecond,
		Debounce:     25 * time.Millisecond,
		Scanner: func(context.Context) ([]ProcessInfo, error) {
			mu.Lock()
			inc := withChild
			mu.Unlock()
			out := []ProcessInfo{{PID: 50, PPID: 1, Path: appPath}}
			if inc {
				out = append(out, ProcessInfo{PID: 51, PPID: 50, Path: childPath})
			}
			return out, nil
		},
		OnChange: func(_ Config, dyn []string) {
			changes.Add(1)
			select {
			case changedCh <- dyn:
			default:
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	tracker.Start(ctx)

	// No out-of-tree children yet: should not trigger unnecessary writes.
	time.Sleep(60 * time.Millisecond)
	if changes.Load() != 0 {
		t.Fatalf("expected 0 writes without dynamic changes, got %d", changes.Load())
	}

	// Spawn out-of-tree child: expect debounced write + OnChange.
	mu.Lock()
	withChild = true
	mu.Unlock()

	select {
	case dyn := <-changedCh:
		if len(dyn) != 1 || dyn[0] != childPath {
			t.Fatalf("unexpected dynamic paths on spawn: %v", dyn)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for tracker to write dynamic child")
	}

	raw, err := os.ReadFile(rsPath)
	if err != nil {
		t.Fatal(err)
	}
	var rs PlainRuleSet
	if err := json.Unmarshal(raw, &rs); err != nil {
		t.Fatal(err)
	}
	if len(rs.Rules) != 1 || len(rs.Rules[0].ProcessPathRegex) != 2 {
		t.Fatalf("expected static + dynamic regex in split-apps.json, got %+v", rs)
	}

	// Child exits: rule-set must shrink back to static rule only.
	mu.Lock()
	withChild = false
	mu.Unlock()

	select {
	case dyn := <-changedCh:
		if len(dyn) != 0 {
			t.Fatalf("expected empty dynamic paths on child exit, got %v", dyn)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for tracker to clear exited child")
	}

	raw, err = os.ReadFile(rsPath)
	if err != nil {
		t.Fatal(err)
	}
	rs = PlainRuleSet{}
	if err := json.Unmarshal(raw, &rs); err != nil {
		t.Fatal(err)
	}
	if len(rs.Rules) != 1 || len(rs.Rules[0].ProcessPathRegex) != 1 {
		t.Fatalf("expected only static regex after child exit, got %+v", rs)
	}

	// Clean stop via context cancel and Stop().
	cancel()
	tracker.Stop()
	// Second Stop must be a safe no-op.
	tracker.Stop()
}

func TestCompileMatcherShouldBypass(t *testing.T) {
	plat := platformWindows
	cfg := Config{
		Mode: ModeExclusive,
		Apps: []AppEntry{{Name: "Demo", Path: `C:\Apps\Demo\demo.exe`}},
	}
	m, err := compileMatcherForPlatform(cfg, []string{`D:\Worker\child.exe`}, plat)
	if err != nil {
		t.Fatal(err)
	}
	if !m.ShouldBypass(`c:\apps\demo\demo.exe`) {
		t.Fatal("exclusive mode must bypass configured app")
	}
	if !m.ShouldBypass(`C:\Apps\Demo\sub\helper.exe`) {
		t.Fatal("exclusive mode must bypass in-tree helper")
	}
	if !m.ShouldBypass(`d:\worker\child.exe`) {
		t.Fatal("exclusive mode must bypass dynamic child")
	}
	if m.ShouldBypass(`C:\Apps\Other\other.exe`) {
		t.Fatal("exclusive mode must not bypass unselected app")
	}
	if m.ShouldBypass("") {
		t.Fatal("exclusive mode must not bypass unknown process")
	}

	cfg.Mode = ModeInclusive
	mInc, err := compileMatcherForPlatform(cfg, []string{`D:\Worker\child.exe`}, plat)
	if err != nil {
		t.Fatal(err)
	}
	if mInc.ShouldBypass(`C:\Apps\Demo\demo.exe`) {
		t.Fatal("inclusive mode must tunnel configured app")
	}
	if mInc.ShouldBypass(`D:\Worker\child.exe`) {
		t.Fatal("inclusive mode must tunnel dynamic child")
	}
	if !mInc.ShouldBypass(`C:\Apps\Other\other.exe`) {
		t.Fatal("inclusive mode must bypass unselected app")
	}
	if !mInc.ShouldBypass("") {
		t.Fatal("inclusive mode must bypass unknown process")
	}

	cfg.Mode = ModeAll
	mAll, err := compileMatcherForPlatform(cfg, nil, plat)
	if err != nil {
		t.Fatal(err)
	}
	if mAll.ShouldBypass(`C:\Apps\Demo\demo.exe`) {
		t.Fatal("all mode must never bypass")
	}
}

func TestTrackerDarwinAdoptsSiblingBundleByBundleID(t *testing.T) {
	plat := platformDarwin
	bundleIDs := map[string]string{
		"/Applications/ChatApp.app": "com.example.ChatApp",
		"/Users/alice/Library/Application Support/chatapp/phoenix-2.0.101321/ChatApp.app": "com.example.ChatApp",
		"/Users/alice/Library/Application Support/other/app-1.0/Other.app":                "com.example.Other",
	}
	lookup := darwinBundleLookup{
		readID: func(bundleRoot string) string {
			return bundleIDs[bundleRoot]
		},
	}

	cfg := Config{
		Mode: ModeInclusive,
		Apps: []AppEntry{{Name: "ChatApp", Path: "/Applications/ChatApp.app"}},
	}

	// Simulate LaunchServices launching the real runtime bundle under launchd (PPID=1)
	// after the /Applications/ChatApp.app launcher stub has already exited.
	procs := []ProcessInfo{
		{PID: 500, PPID: 1, Path: "/Users/alice/Library/Application Support/chatapp/phoenix-2.0.101321/ChatApp.app/Contents/MacOS/ChatApp"},
		{PID: 501, PPID: 500, Path: "/Users/alice/Library/Application Support/chatapp/phoenix-2.0.101321/ChatApp.app/Contents/Frameworks/ChatApp Helper.app/Contents/MacOS/ChatApp Helper"},
		{PID: 600, PPID: 1, Path: "/Users/alice/Library/Application Support/other/app-1.0/Other.app/Contents/MacOS/Other"},
	}

	tracker, err := NewTracker(TrackerOptions{
		Config:       cfg,
		platform:     &plat,
		bundleLookup: &lookup,
		Scanner: func(context.Context) ([]ProcessInfo, error) {
			return procs, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	dyn, changed, err := tracker.ScanOnce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !changed {
		t.Fatal("expected tracker to adopt sibling bundle by CFBundleIdentifier")
	}
	want := []string{"/Users/alice/Library/Application Support/chatapp/phoenix-2.0.101321/ChatApp.app"}
	if !reflect.DeepEqual(dyn, want) {
		t.Fatalf("got dynamic paths %v, want %v", dyn, want)
	}

	// Compiled ruleset and matcher must expand the adopted .app root so BOTH
	// the main runtime binary and helper binaries inside the app root match.
	raw, err := compileRuleSetWithLookup(cfg, dyn, plat, lookup)
	if err != nil {
		t.Fatal(err)
	}
	rs := parseRuleSetJSON(t, raw)
	matchers := compileRuleSetMatchers(t, rs)
	m, err := compileMatcherWithLookup(cfg, dyn, plat, lookup)
	if err != nil {
		t.Fatal(err)
	}

	for _, p := range []string{procs[0].Path, procs[1].Path} {
		if !matchesAny(matchers, p) || m.ShouldBypass(p) {
			t.Fatalf("adopted bundle scope must match %q; rules=%+v", p, rs.Rules)
		}
	}
	if matchesAny(matchers, procs[2].Path) || !m.ShouldBypass(procs[2].Path) {
		t.Fatalf("unrelated bundle must not be adopted: %q", procs[2].Path)
	}
}
