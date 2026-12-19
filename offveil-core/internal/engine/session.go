package engine

import (
	"context"
	"time"
)

// All helpers in this file require e.mu (except cancelActiveSession).
func (e *Engine) beginSessionLocked() {
	e.cancelSessionLocked()
	ctx, cancel := context.WithCancel(context.Background())
	e.sessionCtx, e.sessionCancel = ctx, cancel
	e.cancelMu.Lock()
	e.activeCancel = cancel
	e.cancelMu.Unlock()
}

// cancelActiveSession cancels any in-flight Start or gateway rebuild without
// waiting for e.mu so Stop/CrashCleanup stay within OS service stop budgets.
func (e *Engine) cancelActiveSession() {
	e.cancelMu.Lock()
	cancel := e.activeCancel
	e.cancelMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (e *Engine) cancelSessionLocked() {
	e.sessionGeneration++
	e.strategySwitching = false
	e.extraProbeHosts = nil
	e.desyncScan = nil
	e.networkCheck = nil
	e.networkFailures = 0
	e.lastPathCheck = time.Time{}
	e.cancelMu.Lock()
	e.activeCancel = nil
	e.cancelMu.Unlock()
	if e.sessionCancel != nil {
		e.sessionCancel()
		e.sessionCancel = nil
	}
	e.sessionCtx = nil
}

func (e *Engine) sessionContextLocked() context.Context {
	if e.sessionCtx != nil {
		return e.sessionCtx
	}
	return context.Background()
}

func (e *Engine) currentSessionLocked(generation uint64) bool {
	return generation == e.sessionGeneration && e.protection &&
		(e.state == StateActive || e.state == StateDegraded)
}
