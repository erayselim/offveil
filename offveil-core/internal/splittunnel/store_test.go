package splittunnel

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

func sampleHostAppPath(name string) string {
	if runtime.GOOS == "windows" {
		return fmt.Sprintf(`C:\Program Files\ExampleVendor\%s\%s.exe`, name, name)
	}
	return fmt.Sprintf("/Applications/%s.app/Contents/MacOS/%s", name, name)
}

func TestOpenStoreMissingFileReturnsDefault(t *testing.T) {
	path := filepath.Join(t.TempDir(), "split-tunnel.json")
	st, err := OpenStore(path)
	if err != nil {
		t.Fatalf("OpenStore missing file: %v", err)
	}
	cfg := st.Get()
	if cfg.Version != CurrentVersion {
		t.Fatalf("version=%d want %d", cfg.Version, CurrentVersion)
	}
	if cfg.Mode != ModeAll {
		t.Fatalf("mode=%q want %q", cfg.Mode, ModeAll)
	}
	if len(cfg.Apps) != 0 {
		t.Fatalf("apps=%d want 0", len(cfg.Apps))
	}
	sum := st.Summary()
	if sum.Mode != ModeAll || sum.AppCount != 0 {
		t.Fatalf("summary=%+v", sum)
	}
}

func TestOpenStoreCorruptJSON(t *testing.T) {
	path := filepath.Join(t.TempDir(), "split-tunnel.json")
	if err := os.WriteFile(path, []byte("{not valid json"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenStore(path); err == nil {
		t.Fatal("expected error for corrupt JSON")
	}
}

func TestOpenStoreInvalidPersistedConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "split-tunnel.json")
	raw := `{"version":1,"mode":"bogus","apps":[]}`
	if err := os.WriteFile(path, []byte(raw), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenStore(path); err == nil {
		t.Fatal("expected error for invalid persisted mode")
	}
}

func TestStoreSaveReloadAndEnvOverride(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "nested", "split-tunnel.json")
	t.Setenv(storePathEnv, path)

	if got := DefaultStorePath(); got != path {
		t.Fatalf("DefaultStorePath=%q want %q", got, path)
	}

	st, err := OpenStore("")
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}

	app1 := sampleHostAppPath("Alpha")
	app2 := sampleHostAppPath("Beta")
	want := Config{
		Mode: ModeExclusive,
		Apps: []AppEntry{
			{Name: "Alpha App", Path: app1},
			{Name: "", Path: app2},
		},
	}
	if err := st.Set(want); err != nil {
		t.Fatalf("Set: %v", err)
	}

	// Ensure no leftover temp files in directory.
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "split-tunnel.json" {
		t.Fatalf("unexpected files after atomic write: %v", entries)
	}

	reloaded, err := OpenStore(path)
	if err != nil {
		t.Fatalf("OpenStore reload: %v", err)
	}
	got := reloaded.Get()
	if got.Version != CurrentVersion || got.Mode != ModeExclusive {
		t.Fatalf("reloaded header: %+v", got)
	}
	if len(got.Apps) != 2 {
		t.Fatalf("apps=%d want 2", len(got.Apps))
	}
	if got.Apps[0].Name != "Alpha App" || got.Apps[0].ID == "" || got.Apps[0].MatchScope == "" {
		t.Fatalf("app[0]=%+v", got.Apps[0])
	}
	if got.Apps[1].Name != "Beta" || got.Apps[1].ID == "" {
		t.Fatalf("app[1]=%+v want derived Name=Beta", got.Apps[1])
	}
	if got.Apps[0].ID == got.Apps[1].ID {
		t.Fatalf("expected distinct IDs: %+v", got.Apps)
	}

	// Verify ModeAll preserves the saved app list.
	allCfg := got
	allCfg.Mode = ModeAll
	if err := reloaded.Set(allCfg); err != nil {
		t.Fatalf("Set ModeAll: %v", err)
	}
	afterAll := reloaded.Get()
	if afterAll.Mode != ModeAll || len(afterAll.Apps) != 2 {
		t.Fatalf("ModeAll should preserve apps: %+v", afterAll)
	}
}

func TestStoreSetValidationRejectsWithoutMutation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "split-tunnel.json")
	st, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	valid := Config{
		Mode: ModeInclusive,
		Apps: []AppEntry{{Name: "Valid", Path: sampleHostAppPath("Valid")}},
	}
	if err := st.Set(valid); err != nil {
		t.Fatalf("initial Set: %v", err)
	}

	cases := []struct {
		name string
		cfg  Config
		want error
	}{
		{
			name: "empty mode",
			cfg:  Config{Mode: ""},
			want: ErrInvalidMode,
		},
		{
			name: "unknown mode",
			cfg:  Config{Mode: "custom"},
			want: ErrInvalidMode,
		},
		{
			name: "empty path",
			cfg:  Config{Mode: ModeExclusive, Apps: []AppEntry{{Name: "A", Path: "   "}}},
			want: ErrInvalidPath,
		},
		{
			name: "relative path",
			cfg:  Config{Mode: ModeExclusive, Apps: []AppEntry{{Name: "A", Path: "relative/app.exe"}}},
			want: ErrInvalidPath,
		},
		{
			name: "null byte in path",
			cfg:  Config{Mode: ModeExclusive, Apps: []AppEntry{{Name: "A", Path: sampleHostAppPath("Null") + "\x00"}}},
			want: ErrInvalidPath,
		},
		{
			name: "newline in path",
			cfg:  Config{Mode: ModeExclusive, Apps: []AppEntry{{Name: "A", Path: sampleHostAppPath("Line") + "\n"}}},
			want: ErrInvalidPath,
		},
		{
			name: "control char in name",
			cfg:  Config{Mode: ModeExclusive, Apps: []AppEntry{{Name: "Bad\x00Name", Path: sampleHostAppPath("Bad")}}},
			want: ErrInvalidName,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := st.Set(tc.cfg)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err=%v want %v", err, tc.want)
			}
		})
	}

	// Exceeding MaxApps.
	tooMany := make([]AppEntry, MaxApps+1)
	for i := range tooMany {
		tooMany[i] = AppEntry{
			Name: fmt.Sprintf("App%d", i),
			Path: sampleHostAppPath(fmt.Sprintf("App%d", i)),
		}
	}
	if err := st.Set(Config{Mode: ModeExclusive, Apps: tooMany}); !errors.Is(err, ErrTooManyApps) {
		t.Fatalf("tooMany err=%v want %v", err, ErrTooManyApps)
	}

	// Previous state must remain intact.
	cur := st.Get()
	if cur.Mode != ModeInclusive || len(cur.Apps) != 1 {
		t.Fatalf("state mutated after rejected Sets: %+v", cur)
	}
}

func TestStoreGetReturnsIsolatedClone(t *testing.T) {
	st, err := OpenStore(filepath.Join(t.TempDir(), "split-tunnel.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Set(Config{
		Mode: ModeExclusive,
		Apps: []AppEntry{{Name: "Alpha", Path: sampleHostAppPath("Alpha")}},
	}); err != nil {
		t.Fatal(err)
	}

	snap := st.Get()
	snap.Apps[0].Name = "Tampered"
	snap.Mode = ModeAll

	fresh := st.Get()
	if fresh.Mode != ModeExclusive || fresh.Apps[0].Name != "Alpha" {
		t.Fatalf("store mutated through returned copy: %+v", fresh)
	}
}

func TestNormalizeDeduplicationByPlatform(t *testing.T) {
	t.Run("windows case-insensitive deduplication", func(t *testing.T) {
		cfg := Config{
			Mode: ModeExclusive,
			Apps: []AppEntry{
				{Name: "First", Path: `c:/Program Files/ExampleApp/app.exe`},
				{Name: "Second", Path: `C:\PROGRAM FILES\EXAMPLEAPP\APP.EXE`},
				{Name: "Third", Path: `C:\Program Files\ExampleApp\..\ExampleApp\app.exe`},
				{Name: "Other", Path: `C:\Program Files\OtherApp\other.exe`},
			},
		}
		got, err := normalizeForPlatform(cfg, platformWindows)
		if err != nil {
			t.Fatalf("normalize windows: %v", err)
		}
		if len(got.Apps) != 2 {
			t.Fatalf("apps=%d want 2: %+v", len(got.Apps), got.Apps)
		}
		if got.Apps[0].Name != "First" || got.Apps[0].Path != `C:\Program Files\ExampleApp\app.exe` {
			t.Fatalf("apps[0]=%+v", got.Apps[0])
		}
		if got.Apps[1].Name != "Other" {
			t.Fatalf("apps[1]=%+v", got.Apps[1])
		}
	})

	t.Run("darwin case-sensitive deduplication", func(t *testing.T) {
		cfg := Config{
			Mode: ModeInclusive,
			Apps: []AppEntry{
				{Name: "Upper", Path: "/Applications/Example.app/"},
				{Name: "Duplicate", Path: "/Applications/./Example.app"},
				{Name: "Lower", Path: "/Applications/example.app"},
			},
		}
		got, err := normalizeForPlatform(cfg, platformDarwin)
		if err != nil {
			t.Fatalf("normalize darwin: %v", err)
		}
		if len(got.Apps) != 2 {
			t.Fatalf("apps=%d want 2: %+v", len(got.Apps), got.Apps)
		}
		if got.Apps[0].Name != "Upper" || got.Apps[0].Path != "/Applications/Example.app" {
			t.Fatalf("apps[0]=%+v", got.Apps[0])
		}
		if got.Apps[1].Name != "Lower" || got.Apps[1].Path != "/Applications/example.app" {
			t.Fatalf("apps[1]=%+v", got.Apps[1])
		}
	})
}

func TestSummaryPrivacy(t *testing.T) {
	cfg := Config{
		Mode: ModeExclusive,
		Apps: []AppEntry{
			{Name: "SecretClient", Path: sampleHostAppPath("SecretClient")},
		},
	}
	raw, err := json.Marshal(cfg.Summary())
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	if strings.Contains(s, "SecretClient") || strings.Contains(s, "ExampleVendor") {
		t.Fatalf("summary leaked app details: %s", s)
	}
	if s != `{"mode":"exclusive","app_count":1}` {
		t.Fatalf("unexpected summary JSON: %s", s)
	}
}

func TestStoreConcurrentAccess(t *testing.T) {
	st, err := OpenStore(filepath.Join(t.TempDir(), "split-tunnel.json"))
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < 10; i++ {
				cfg := Config{
					Mode: ModeExclusive,
					Apps: []AppEntry{
						{Name: fmt.Sprintf("W%d-%d", worker, i), Path: sampleHostAppPath(fmt.Sprintf("W%d-%d", worker, i))},
					},
				}
				if err := st.Set(cfg); err != nil {
					t.Errorf("Set: %v", err)
					return
				}
				_ = st.Get()
				_ = st.Summary()
			}
		}(w)
	}
	wg.Wait()

	final := st.Get()
	if final.Mode != ModeExclusive || len(final.Apps) != 1 {
		t.Fatalf("final=%+v", final)
	}
}
