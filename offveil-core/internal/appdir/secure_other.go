//go:build !windows

package appdir

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// RejectReparsePoint rejects symlinks at path (and along components beneath Root()).
func RejectReparsePoint(path string) error {
	clean := filepath.Clean(path)
	if clean == "" || clean == "." {
		return nil
	}
	root := filepath.Clean(Root())
	if clean == root || strings.HasPrefix(clean, root+string(filepath.Separator)) {
		if err := checkNotSymlink(root); err != nil {
			return err
		}
		rel, err := filepath.Rel(root, clean)
		if err == nil && rel != "." {
			cur := root
			for _, part := range strings.Split(rel, string(filepath.Separator)) {
				if part == "" || part == "." {
					continue
				}
				cur = filepath.Join(cur, part)
				if err := checkNotSymlink(cur); err != nil {
					return err
				}
			}
			return nil
		}
	}
	return checkNotSymlink(clean)
}

func checkNotSymlink(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("appdir: lstat %s: %w", path, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("appdir: refusing symlink %s", path)
	}
	return nil
}

// EnsureDir creates dir after rejecting symlinks.
func EnsureDir(dir string) error {
	clean := filepath.Clean(dir)
	if err := RejectReparsePoint(clean); err != nil {
		return err
	}
	if err := os.MkdirAll(clean, 0o755); err != nil {
		return err
	}
	return RejectReparsePoint(clean)
}

// EnsureRoot ensures Root() exists.
func EnsureRoot() error {
	return EnsureDir(Root())
}
