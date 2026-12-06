//go:build windows

package tunnel

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/erayselim/offveil/offveil-core/internal/capture"
	"github.com/erayselim/offveil/offveil-core/internal/proc"
)

func closeOrphanTUN() {
	_ = capture.CloseOrphanAdapter()
}

// waitTUNAdapterContext waits for the named Wintun adapter to appear while the
// sing-box child is still alive. A child exit ends the wait immediately so the
// startup retry loop can clean up and relaunch.
func waitTUNAdapterContext(parent context.Context, iface string, timeout time.Duration, child *proc.Child) error {
	if iface == "" {
		iface = capture.AdapterName
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	for {
		if child != nil && !child.Running() {
			return fmt.Errorf("process exited before adapter appeared")
		}
		if _, err := capture.FindAdapterLUIDByName(iface); err == nil {
			if child != nil && !child.Running() {
				return fmt.Errorf("process exited before adapter appeared")
			}
			return nil
		}
		timer := time.NewTimer(100 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

// ensureWintunBeside copies official wintun.dll next to sing-box.exe so the
// child process can CreateAdapter (Windows LoadLibrary searches the exe dir).
func ensureWintunBeside(singBoxPath string) error {
	if singBoxPath == "" {
		return fmt.Errorf("empty sing-box path")
	}
	dest := filepath.Join(filepath.Dir(singBoxPath), "wintun.dll")
	if st, err := os.Stat(dest); err == nil && !st.IsDir() && st.Size() > 0 {
		return nil
	}
	src, err := locateWintunDLL()
	if err != nil {
		return err
	}
	if filepath.Clean(src) == filepath.Clean(dest) {
		return nil
	}
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return os.WriteFile(dest, b, 0o644)
}

func locateWintunDLL() (string, error) {
	var candidates []string
	if dir := os.Getenv("OFFVEIL_WINTUN_DIR"); dir != "" {
		candidates = append(candidates, filepath.Join(dir, "wintun.dll"))
	}
	if exe, err := os.Executable(); err == nil {
		candidates = append(candidates, filepath.Join(filepath.Dir(exe), "wintun.dll"))
	}
	if cwd, err := os.Getwd(); err == nil {
		candidates = append(candidates,
			filepath.Join(cwd, "wintun.dll"),
			filepath.Join(cwd, "third_party", "wintun", "wintun.dll"),
		)
	}
	candidates = append(candidates, filepath.Join("third_party", "wintun", "wintun.dll"))
	for _, p := range candidates {
		abs, err := filepath.Abs(p)
		if err != nil {
			continue
		}
		if st, err := os.Stat(abs); err == nil && !st.IsDir() {
			return abs, nil
		}
	}
	return "", fmt.Errorf("wintun.dll not found")
}
