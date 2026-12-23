package crashlog

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const crashHelperEnv = "OFFVEIL_CRASHLOG_HELPER"

// TestMain doubles as the crashing process: only a real exit shows whether the
// runtime wrote the trace.
func TestMain(m *testing.M) {
	if os.Getenv(crashHelperEnv) == "" {
		os.Exit(m.Run())
	}
	if err := Start(); err != nil {
		fmt.Println(err)
		os.Exit(0) // The parent expects a crash.
	}
	go func() { panic("background-boom") }()
	time.Sleep(10 * time.Second)
}

func crashOnce(t *testing.T, dir string) {
	t.Helper()
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), crashHelperEnv+"=1", "OFFVEIL_LOG_DIR="+dir)
	if err := cmd.Run(); err == nil {
		t.Fatal("helper did not crash")
	}
}

func logsWith(t *testing.T, dir, text string) int {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*.log"))
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), text) {
			found++
		}
	}
	return found
}

func TestBackgroundPanicIsLogged(t *testing.T) {
	dir := t.TempDir()
	crashOnce(t, dir)
	if got := logsWith(t, dir, "background-boom"); got != 1 {
		t.Fatalf("logs with the panic=%d", got)
	}
}

func TestNextStartFilesPreviousCrash(t *testing.T) {
	dir := t.TempDir()
	for i := range keepLogs + 2 {
		name := fmt.Sprintf("panic-202601%02dT000000Z.log", i+1)
		if err := os.WriteFile(filepath.Join(dir, name), []byte("old"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	crashOnce(t, dir)
	crashOnce(t, dir)
	if got := logsWith(t, dir, "background-boom"); got != 2 {
		t.Fatalf("the second start lost the first trace: %d", got)
	}
	if got := logsWith(t, dir, "old"); got != keepLogs-1 {
		t.Fatalf("old traces=%d want %d", got, keepLogs-1)
	}
}
