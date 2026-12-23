// Package crashlog keeps the traces of fatal crashes in the machine data dir
// (logs/). No minidump: SYSTEM process memory would leak PII / packet scraps.
package crashlog

import (
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"

	"github.com/erayselim/offveil/offveil-core/internal/appdir"
)

const (
	liveName = "crash.log"
	// keepLogs bounds what a crash loop can write.
	keepLogs = 10
)

// Dir is the crash trace directory.
func Dir() string {
	if d := os.Getenv("OFFVEIL_LOG_DIR"); d != "" {
		return d
	}
	return filepath.Join(appdir.Root(), "logs")
}

// Start makes the runtime write the trace of any later crash, in whichever
// goroutine it happens, and files the trace the previous process left.
func Start() error {
	dir := Dir()
	if err := appdir.EnsureDir(dir); err != nil {
		return err
	}
	live := filepath.Join(dir, liveName)
	if err := appdir.RejectReparsePoint(live); err != nil {
		return err
	}
	if info, err := os.Stat(live); err == nil && info.Size() > 0 {
		name := "panic-" + info.ModTime().UTC().Format("20060102T150405Z") + ".log"
		if err := os.Rename(live, filepath.Join(dir, name)); err != nil {
			return err
		}
		prune(dir)
	}
	f, err := os.OpenFile(live, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer f.Close() // The runtime keeps its own duplicate.
	return debug.SetCrashOutput(f, debug.CrashOptions{})
}

func prune(dir string) {
	logs, _ := filepath.Glob(filepath.Join(dir, "panic-*.log"))
	slices.Sort(logs) // The timestamp in the name sorts oldest first.
	for len(logs) > keepLogs {
		_ = os.Remove(logs[0])
		logs = logs[1:]
	}
}
