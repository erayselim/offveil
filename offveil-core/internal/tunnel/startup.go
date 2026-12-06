package tunnel

import (
	"context"
	"time"

	"github.com/erayselim/offveil/offveil-core/internal/proc"
)

const (
	tunRetryBudget    = 35 * time.Second
	tunAdapterTimeout = 18 * time.Second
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

// All attempts share one readiness budget. Only known transient adapter errors
// are retried; auth, configuration, permission and network errors are not.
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
		transient := isTransientTUNExit(child.Exit())
		if !enabled || !transient || attempt >= 3 {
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
