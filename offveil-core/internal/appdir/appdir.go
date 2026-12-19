// Package appdir is the per-machine data root for the privileged core.
// Env overrides (OFFVEIL_LOG_DIR, OFFVEIL_DIAG_DIR, …) stay in each caller.
package appdir

import (
	"os"
	"path/filepath"
	"runtime"
)

// Root is ProgramData/offveil on Windows, /Library/Application Support/offveil
// on Darwin (root daemon), and ~/.local/share/offveil elsewhere.
func Root() string {
	switch runtime.GOOS {
	case "windows":
		base := os.Getenv("ProgramData")
		if base == "" {
			base = `C:\ProgramData`
		}
		return filepath.Join(base, "offveil")
	case "darwin":
		return filepath.Join("/Library/Application Support", "offveil")
	default:
		home, err := os.UserHomeDir()
		if err != nil || home == "" {
			return filepath.Join(os.TempDir(), "offveil")
		}
		return filepath.Join(home, ".local", "share", "offveil")
	}
}

// WriteFileAtomic writes data to a random temp file in filepath.Dir(path),
// fsyncs it, and renames it into place while rejecting symlinks/reparse points.
func WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := EnsureDir(dir); err != nil {
		return err
	}
	if err := RejectReparsePoint(path); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, perm); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
