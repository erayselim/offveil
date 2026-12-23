package tunnel

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/erayselim/offveil/offveil-core/internal/appdir"
)

const (
	warpAccountFile = "warp-account.json"
	realityFile     = "reality.json"
	configPattern   = "sing-box-*.json"
)

func resolveDataDir(explicit string) (string, error) {
	dir := explicit
	if dir == "" {
		dir = filepath.Join(appdir.Root(), "data")
	}
	return dir, appdir.EnsurePrivateDir(dir)
}

// CleanDataDir runs before any sidecar starts. It removes configs a crash or a
// power loss left behind and completes MigrateDataDir.
func CleanDataDir() error {
	dir, err := resolveDataDir("")
	if err != nil {
		return err
	}
	return errors.Join(removeConfigs(dir), MigrateDataDir())
}

// MigrateDataDir moves secrets out of the "data" directory beside the
// executable. Releases up to 1.1.1-beta.4 kept them there, and under Program
// Files every local user can read that directory.
func MigrateDataDir() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	dir, err := resolveDataDir("")
	if err != nil {
		return err
	}
	return migrateDataDir(filepath.Join(filepath.Dir(exe), "data"), dir)
}

func migrateDataDir(from, to string) error {
	if err := appdir.RejectReparsePoint(from); err != nil {
		return err
	}
	old, err := os.Stat(from)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	// On macOS the daemon runs from the data root, so both are one directory.
	if current, err := os.Stat(to); err != nil {
		return err
	} else if os.SameFile(old, current) {
		return nil
	}
	var errs []error
	for _, name := range []string{warpAccountFile, warpEndpointFile, realityFile} {
		if err := moveSecret(filepath.Join(from, name), filepath.Join(to, name)); err != nil {
			errs = append(errs, fmt.Errorf("move %s: %w", name, err))
		}
	}
	errs = append(errs, removeConfigs(from))
	_ = os.Remove(from) // Only succeeds when nothing else is left in it.
	return errors.Join(errs...)
}

// moveSecret writes a new file because a rename would keep the old, readable
// permissions. The source stays until its copy is safe.
func moveSecret(from, to string) error {
	if err := appdir.RejectReparsePoint(from); err != nil {
		return err
	}
	raw, err := os.ReadFile(from)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if _, err := os.Lstat(to); os.IsNotExist(err) {
		if err := appdir.WriteFileAtomic(to, raw, 0o600); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	return os.Remove(from)
}

func removeConfigs(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	var errs []error
	for _, entry := range entries {
		if ok, _ := filepath.Match(configPattern, entry.Name()); ok {
			errs = append(errs, os.Remove(filepath.Join(dir, entry.Name())))
		}
	}
	return errors.Join(errs...)
}
