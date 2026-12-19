package tunnel

import (
	"context"
	"errors"
	"time"

	"github.com/erayselim/offveil/offveil-core/internal/proc"
)

const (
	tunRetryBudget       = 40 * time.Second
	tunSocksReadyTimeout = 15 * time.Second
	tunClashReadyTimeout = 10 * time.Second
	tunAdapterTimeout    = 18 * time.Second
)

func isTransientTUNExit(exit *proc.ExitInfo) bool {
	if exit == nil {
		return false
	}
	switch exit.Reason {
	case "adapter_exists", "adapter_removing", "adapter_busy", "adapter_timeout":
		return true
	case "access_denied":
		return false
	}
	return exit.StderrClass == "tun_setup" && exit.Reason == ""
}

func isPermanentTUNExit(exit *proc.ExitInfo) bool {
	if exit == nil {
		return false
	}
	if exit.Reason == "access_denied" {
		return true
	}
	switch exit.StderrClass {
	case "permission", "config_invalid", "address_in_use":
		return true
	}
	return false
}

// shouldRetryTUNAttempt retries known transient adapter exits up to 3 attempts
// and retries a slow cold-start readiness timeout once while the shared
// startup budget still has time remaining.
func shouldRetryTUNAttempt(startup context.Context, enabled bool, attempt int, exit *proc.ExitInfo, err error) bool {
	if !enabled || startup.Err() != nil || isPermanentTUNExit(exit) {
		return false
	}
	if isTransientTUNExit(exit) {
		return attempt < 3
	}
	if attempt < 2 && errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	return false
}

// All attempts share one readiness budget. Only known transient adapter errors
// and a single cold-start readiness timeout are retried; auth, configuration,
// permission and network errors are not.
func startWithTUNRetry(ctx context.Context, enabled bool, launch func(context.Context) (*proc.Child, error)) (*proc.Child, int, error) {
	return startWithTUNRetryHook(ctx, enabled, nil, launch)
}

func startWithTUNRetryHook(ctx context.Context, enabled bool, beforeRetry func(), launch func(context.Context) (*proc.Child, error)) (*proc.Child, int, error) {
	budget := 8 * time.Second
	if enabled {
		budget = tunRetryBudget
	}
	startup, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	var lastChild *proc.Child
	for attempt := 1; ; attempt++ {
		if err := startup.Err(); err != nil {
			return lastChild, attempt - 1, err
		}
		child, err := launch(startup)
		lastChild = child
		if err == nil {
			if startup.Err() != nil {
				child.Close()
				return child, attempt, startup.Err()
			}
			return child, attempt, nil
		}
		if child != nil {
			child.Close()
		}
		if startup.Err() != nil {
			return child, attempt, startup.Err()
		}
		var exit *proc.ExitInfo
		if child != nil {
			exit = child.Exit()
		}
		if !shouldRetryTUNAttempt(startup, enabled, attempt, exit, err) {
			return child, attempt, err
		}
		if beforeRetry != nil {
			beforeRetry()
		}
		timer := time.NewTimer(time.Duration(attempt) * 250 * time.Millisecond)
		select {
		case <-startup.Done():
			timer.Stop()
			return child, attempt, startup.Err()
		case <-timer.C:
		}
	}
}
