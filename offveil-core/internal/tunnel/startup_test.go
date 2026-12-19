package tunnel

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/erayselim/offveil/offveil-core/internal/proc"
)

func TestTUNStartupHelper(t *testing.T) {
	if text := os.Getenv("OFFVEIL_TUN_STARTUP_FIXTURE"); text != "" {
		fmt.Fprintln(os.Stderr, "FATAL configure tun interface:", text)
		os.Exit(1)
	}
}

func failedAdapterChild(t *testing.T, text string) (*proc.Child, error) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestTUNStartupHelper$")
	cmd.Env = append(os.Environ(), "OFFVEIL_TUN_STARTUP_FIXTURE="+text)
	cmd.Stderr = &proc.TailBuffer{}
	proc.PrepareCmd(cmd)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	child := proc.WatchChild(cmd)
	err := proc.WaitTCP("127.0.0.1:1", time.Second, child)
	child.Close()
	return child, err
}

func TestTUNStartupRetriesOnlyTransientAdapterFailure(t *testing.T) {
	for _, tc := range []struct {
		name, text string
		enabled    bool
		want       int
	}{
		{"adapter-release", "Cannot create a file when that file already exists.", true, 2},
		{"turkish-removing", "Aygıt kaldırılıyor.", true, 2},
		{"turkish-busy", "İstenen kaynak kullanımda.", true, 2},
		{"turkish-timeout", "İşlem zaman aşımı nedeniyle başarısız.", true, 2},
		{"cold-tun-setup", "create adapter failed: Wintun driver not ready", true, 2},
		{"permission", "Access is denied.", true, 1},
		{"turkish-permission", "Erişim engellendi.", true, 1},
		{"config", "invalid configuration", true, 1},
		{"no-tun", "Cannot create a file when that file already exists.", false, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls, cleanups := 0, 0
			_, attempts, err := startWithTUNRetryHook(context.Background(), tc.enabled, func() { cleanups++ }, func(context.Context) (*proc.Child, error) {
				calls++
				if calls == 2 {
					return nil, nil
				}
				return failedAdapterChild(t, tc.text)
			})
			wantCleanups := tc.want - 1
			if calls != tc.want || attempts != tc.want || cleanups != wantCleanups || (err == nil) != (tc.want == 2) {
				t.Fatalf("calls=%d attempts=%d cleanups=%d err=%v", calls, attempts, cleanups, err)
			}
		})
	}
}

func TestTUNStartupCancellationStopsRetry(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls := 0
	_, _, err := startWithTUNRetry(ctx, true, func(context.Context) (*proc.Child, error) {
		calls++
		child, err := failedAdapterChild(t, "The device is being removed")
		cancel()
		return child, err
	})
	if calls != 1 || !errors.Is(err, context.Canceled) {
		t.Fatalf("retry escaped canceled session: calls=%d err=%v", calls, err)
	}
}

func TestWithDefaultEnvSetsGoMemLimitWithoutOverriding(t *testing.T) {
	added := withDefaultEnv([]string{"PATH=C:\\Windows"}, "GOMEMLIMIT", "192MiB")
	if len(added) != 2 || added[1] != "GOMEMLIMIT=192MiB" {
		t.Fatalf("unexpected default env: %v", added)
	}
	kept := withDefaultEnv([]string{"gomemlimit=512MiB", "PATH=C:\\Windows"}, "GOMEMLIMIT", "192MiB")
	if len(kept) != 2 || kept[0] != "gomemlimit=512MiB" {
		t.Fatalf("existing GOMEMLIMIT was overridden: %v", kept)
	}
}

func TestTUNStartupRetriesReadinessTimeoutOnce(t *testing.T) {
	t.Run("retries_once_and_recovers", func(t *testing.T) {
		calls, cleanups := 0, 0
		_, attempts, err := startWithTUNRetryHook(context.Background(), true, func() { cleanups++ }, func(context.Context) (*proc.Child, error) {
			calls++
			if calls == 2 {
				return nil, nil
			}
			return nil, fmt.Errorf("socks not ready: %w; stderr: ", context.DeadlineExceeded)
		})
		if err != nil || calls != 2 || attempts != 2 || cleanups != 1 {
			t.Fatalf("calls=%d attempts=%d cleanups=%d err=%v", calls, attempts, cleanups, err)
		}
	})

	t.Run("stops_after_second_readiness_timeout", func(t *testing.T) {
		calls := 0
		_, attempts, err := startWithTUNRetryHook(context.Background(), true, nil, func(context.Context) (*proc.Child, error) {
			calls++
			return nil, fmt.Errorf("socks not ready: %w; stderr: ", context.DeadlineExceeded)
		})
		if !errors.Is(err, context.DeadlineExceeded) || calls != 2 || attempts != 2 {
			t.Fatalf("expected 2 attempts on repeated timeout: calls=%d attempts=%d err=%v", calls, attempts, err)
		}
	})

	t.Run("no_retry_when_tun_disabled", func(t *testing.T) {
		calls := 0
		_, attempts, err := startWithTUNRetryHook(context.Background(), false, nil, func(context.Context) (*proc.Child, error) {
			calls++
			return nil, fmt.Errorf("socks not ready: %w; stderr: ", context.DeadlineExceeded)
		})
		if !errors.Is(err, context.DeadlineExceeded) || calls != 1 || attempts != 1 {
			t.Fatalf("expected 1 attempt when disabled: calls=%d attempts=%d err=%v", calls, attempts, err)
		}
	})

	t.Run("no_retry_when_permission_error_wrapped_with_timeout", func(t *testing.T) {
		calls := 0
		_, attempts, err := startWithTUNRetryHook(context.Background(), true, nil, func(context.Context) (*proc.Child, error) {
			calls++
			child, _ := failedAdapterChild(t, "Access is denied.")
			return child, fmt.Errorf("socks not ready: %w", context.DeadlineExceeded)
		})
		if err == nil || calls != 1 || attempts != 1 {
			t.Fatalf("permanent permission error must not retry: calls=%d attempts=%d err=%v", calls, attempts, err)
		}
	})
}
