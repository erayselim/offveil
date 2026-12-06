package engine

import (
	"context"
	"log/slog"
	"time"

	"github.com/erayselim/offveil/offveil-core/internal/diag"
	"github.com/erayselim/offveil/offveil-core/internal/proc"
	"github.com/erayselim/offveil/offveil-core/internal/tunnel"
)

const (
	componentInterval           = 2 * time.Second
	recoveryCooldown            = 5 * time.Second
	recoveryMaxBackoff          = 30 * time.Second
	recoveryBudget              = 4
	recoveryWindow              = 5 * time.Minute
	recoveryHealthyReset        = 2 * time.Minute
	desyncFallbackRetryInterval = 2 * time.Minute
)

type componentRecovery struct {
	attempts        []time.Time
	healthySince    time.Time
	exhaustedLogged bool
	lockedOut       bool
}

func (e *Engine) nowLocked() time.Time {
	if e.nowFn != nil {
		return e.nowFn()
	}
	return time.Now()
}

func (e *Engine) resetRecoveryLocked() {
	e.recovery = make(map[string]*componentRecovery)
}

func (e *Engine) recoveryStateLocked(component string) *componentRecovery {
	if e.recovery == nil {
		e.recovery = make(map[string]*componentRecovery)
	}
	st, ok := e.recovery[component]
	if !ok {
		st = &componentRecovery{}
		e.recovery[component] = st
	}
	return st
}

func (e *Engine) pruneRecoveryLocked(st *componentRecovery, now time.Time) {
	if len(st.attempts) == 0 {
		return
	}
	kept := st.attempts[:0]
	for _, ts := range st.attempts {
		if now.Sub(ts) < recoveryWindow {
			kept = append(kept, ts)
		}
	}
	st.attempts = kept
	if !st.lockedOut && len(st.attempts) < recoveryBudget {
		st.exhaustedLogged = false
	}
}

func (e *Engine) observeRecoveryHealthLocked(now time.Time, failedComponent string) {
	for comp, st := range e.recovery {
		e.pruneRecoveryLocked(st, now)
		if comp == failedComponent {
			st.healthySince = time.Time{}
			continue
		}
		if st.healthySince.IsZero() {
			st.healthySince = now
			continue
		}
		if !st.lockedOut && now.Sub(st.healthySince) >= recoveryHealthyReset {
			st.attempts = nil
			st.exhaustedLogged = false
		}
	}
}

func recoveryBackoff(attempts int) time.Duration {
	if attempts <= 0 {
		return 0
	}
	backoff := recoveryCooldown
	for i := 1; i < attempts; i++ {
		backoff *= 2
		if backoff >= recoveryMaxBackoff {
			return recoveryMaxBackoff
		}
	}
	return backoff
}

func (e *Engine) recoveryExhaustedAtLocked(component string, now time.Time) bool {
	st := e.recovery[component]
	if st == nil {
		return false
	}
	if st.lockedOut {
		return true
	}
	recent := 0
	for _, ts := range st.attempts {
		if now.Sub(ts) < recoveryWindow {
			recent++
		}
	}
	return recent >= recoveryBudget
}

func (e *Engine) recoveryExhaustedLocked(component string) bool {
	st := e.recovery[component]
	if st == nil {
		return false
	}
	if st.lockedOut {
		return true
	}
	ref := e.nowLocked()
	if len(st.attempts) > 0 && st.attempts[len(st.attempts)-1].After(ref) {
		ref = st.attempts[len(st.attempts)-1]
	}
	return e.recoveryExhaustedAtLocked(component, ref)
}

func (e *Engine) failedComponentLocked() (component, reason string, pid int, exit *proc.ExitInfo) {
	switch {
	case e.dnsInfo != nil && !e.dnsInfo.StubUp:
		return "dns", "dns: local resolver stopped", 0, nil
	case !e.strategySwitching && e.tunnelInfo != nil && !e.tunnelInfo.Up:
		return "tunnel", "tunnel: sidecar exited", e.tunnelInfo.PID, e.tunnelInfo.Exit
	case !e.strategySwitching && e.tun == nil && e.tunnelConfig != nil:
		return "tunnel", "tunnel: dataplane unavailable", 0, nil
	case !e.strategySwitching && !e.desyncFallback && e.desyncInfo != nil && !e.desyncInfo.Up:
		return "desync", "desync: sidecar exited", e.desyncInfo.PID, e.desyncInfo.Exit
	case !e.strategySwitching && !e.desyncFallback && e.des == nil && e.desyncConfig != nil:
		return "desync", "desync: sidecar unavailable", 0, nil
	}
	return "", "", 0, nil
}

func (e *Engine) recordFailureLocked(failure diag.Failure) {
	failure.Generation = e.sessionGeneration
	if err := diag.RecordFailure(failure); err != nil {
		slog.Warn("engine: save failure", "err", err)
	}
}

func (e *Engine) recordTunnelFailuresLocked(event string, failures []tunnel.ProviderFailure) {
	for _, failure := range failures {
		e.recordFailureLocked(diag.Failure{Component: "tunnel", Event: event,
			Provider: string(failure.ProviderID), Stage: failure.Stage, Class: string(failure.Class),
			Reason: failure.Reason, Target: failure.Target, Exit: failure.Exit, ExitOrigin: failure.ExitOrigin})
	}
}

func (e *Engine) watchComponents(ctx context.Context, generation uint64) {
	ticker := time.NewTicker(componentInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			e.recoverComponent(generation, now)
		}
	}
}
