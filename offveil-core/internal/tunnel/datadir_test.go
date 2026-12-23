package tunnel

import (
	"maps"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/erayselim/offveil/offveil-core/internal/appdir"
)

const testSidecarEnv = "OFFVEIL_TEST_SIDECAR_ADDR"

// TestMain lets the test binary stand in for a sidecar that only opens its
// SOCKS port.
func TestMain(m *testing.M) {
	if addr := os.Getenv(testSidecarEnv); addr != "" {
		l, err := net.Listen("tcp", addr)
		if err != nil {
			os.Exit(1)
		}
		for {
			conn, err := l.Accept()
			if err != nil {
				os.Exit(1)
			}
			_ = conn.Close()
		}
	}
	os.Exit(m.Run())
}

func TestDefaultDataDirIsUnderTheProtectedRoot(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("only the Windows root can be redirected in a test")
	}
	t.Setenv("ProgramData", t.TempDir())
	dir, err := resolveDataDir("")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(dir, appdir.Root()+string(filepath.Separator)) {
		t.Fatalf("secrets are kept outside the protected root: %s", dir)
	}
}

func TestConfigIsRemovedWhenTheProcessDies(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().(*net.TCPAddr)
	_ = l.Close()
	t.Setenv(testSidecarEnv, addr.String())
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	started, err := Start(Config{DataDir: t.TempDir(), BinaryPath: bin, ListenPort: addr.Port, AllowlistOutbound: "desync"})
	if err != nil {
		t.Fatal(err)
	}
	defer started.Close()
	s := started.(*session)
	if !s.Info().Up {
		t.Fatalf("sidecar did not start: %s", s.Info().FailDetail)
	}
	if _, err := os.Stat(s.configPath); err != nil {
		t.Fatal(err)
	}
	// The process goes away while the session itself is still open.
	s.child.Close()
	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, err := os.Stat(s.configPath); os.IsNotExist(err) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("configuration with secrets outlived its process")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func writeFiles(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func readFiles(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		raw, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		out[entry.Name()] = string(raw)
	}
	return out
}

func TestMigrateDataDirMovesSecrets(t *testing.T) {
	from, to := filepath.Join(t.TempDir(), "data"), t.TempDir()
	if err := os.Mkdir(from, 0o755); err != nil {
		t.Fatal(err)
	}
	writeFiles(t, from, map[string]string{
		warpAccountFile: "account", warpEndpointFile: "endpoint", realityFile: "reality",
		"sing-box-123.json": "config", "sing-box-tunnel.json": "old config",
	})
	for range 2 { // The second run finds nothing to do.
		if err := migrateDataDir(from, to); err != nil {
			t.Fatal(err)
		}
	}
	want := map[string]string{warpAccountFile: "account", warpEndpointFile: "endpoint", realityFile: "reality"}
	if got := readFiles(t, to); !maps.Equal(got, want) {
		t.Fatalf("moved %v", got)
	}
	if _, err := os.Stat(from); !os.IsNotExist(err) {
		t.Fatalf("old directory remains: %v", err)
	}
}

func TestMigrateDataDirKeepsCurrentAccountAndForeignFiles(t *testing.T) {
	from, to := t.TempDir(), t.TempDir()
	writeFiles(t, from, map[string]string{warpAccountFile: "old", "README.md": "note"})
	writeFiles(t, to, map[string]string{warpAccountFile: "current"})
	if err := migrateDataDir(from, to); err != nil {
		t.Fatal(err)
	}
	if got := readFiles(t, to); got[warpAccountFile] != "current" {
		t.Fatal("old account replaced the current one")
	}
	if got := readFiles(t, from); !maps.Equal(got, map[string]string{"README.md": "note"}) {
		t.Fatalf("old directory: %v", got)
	}
}

func TestMigrateDataDirKeepsTheSourceWhenTheCopyFails(t *testing.T) {
	from, to := t.TempDir(), t.TempDir()
	writeFiles(t, from, map[string]string{warpAccountFile: "account"})
	// A file where the directory should be makes every write fail.
	blocked := filepath.Join(to, "blocked")
	writeFiles(t, to, map[string]string{"blocked": ""})
	if err := migrateDataDir(from, blocked); err == nil {
		t.Fatal("failed copy was not reported")
	}
	if got := readFiles(t, from); got[warpAccountFile] != "account" {
		t.Fatal("account was lost")
	}
}

func TestMigrateDataDirLeavesASharedDirectoryAlone(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{warpAccountFile: "account"}
	writeFiles(t, dir, files)
	if err := migrateDataDir(dir, dir); err != nil {
		t.Fatal(err)
	}
	if got := readFiles(t, dir); !maps.Equal(got, files) {
		t.Fatalf("same directory changed: %v", got)
	}
}

func TestCleanDataDirRemovesLeftoverConfigs(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("only the Windows root can be redirected in a test")
	}
	t.Setenv("ProgramData", t.TempDir())
	dir, err := resolveDataDir("")
	if err != nil {
		t.Fatal(err)
	}
	writeFiles(t, dir, map[string]string{warpAccountFile: "account", "sing-box-1.json": "left by a crash"})
	if err := CleanDataDir(); err != nil {
		t.Fatal(err)
	}
	if got := readFiles(t, dir); !maps.Equal(got, map[string]string{warpAccountFile: "account"}) {
		t.Fatalf("data directory: %v", got)
	}
}
