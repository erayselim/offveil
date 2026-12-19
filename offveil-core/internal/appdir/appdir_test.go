package appdir

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestRoot(t *testing.T) {
	got := Root()
	if got == "" || !strings.Contains(got, "offveil") {
		t.Fatalf("Root()=%q", got)
	}
	switch runtime.GOOS {
	case "windows":
		if strings.Contains(got, "Application Support") {
			t.Fatalf("windows Root used Darwin path: %s", got)
		}
	case "darwin":
		want := "/Library/Application Support/offveil"
		if got != want {
			t.Fatalf("Root()=%q want %q", got, want)
		}
	}
}

func TestWriteFileAtomicRoundTrip(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "nested")
	target := filepath.Join(dir, "state.json")
	if err := WriteFileAtomic(target, []byte("first"), 0o644); err != nil {
		t.Fatalf("first write: %v", err)
	}
	if err := WriteFileAtomic(target, []byte("second"), 0o644); err != nil {
		t.Fatalf("second write: %v", err)
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(got) != "second" {
		t.Fatalf("got %q, want second", string(got))
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != "state.json" {
		t.Fatalf("leftover temp files: %v", entries)
	}
}
