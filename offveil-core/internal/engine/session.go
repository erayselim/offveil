package engine

import (
	"context"
	"time"

	"github.com/erayselim/offveil/offveil-core/internal/tunnel"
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
	e.endSwitchLocked()
	e.groupWork, e.groupWorkID, e.recheckAt = false, "", time.Time{}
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

// endSwitchLocked ends the current owner's work on the gateway or its helpers
// and wakes everyone in awaitSwitchLocked.
func (e *Engine) endSwitchLocked() {
	e.strategySwitching = false
	if e.switchDone != nil {
		close(e.switchDone)
		e.switchDone = nil
	}
}

// endGroupWorkLocked ends the group repair that a session started. A repair
// that outlived its session must not end the work of the next one.
func (e *Engine) endGroupWorkLocked(generation uint64) {
	if generation != e.sessionGeneration {
		return
	}
	e.groupWork, e.groupWorkID = false, ""
	e.publishOperationLocked("")
}

// searchingPathLocked reports a group repair on an otherwise working session.
// Preparing a path for a group nobody uses is not worth showing.
func (e *Engine) searchingPathLocked() bool {
	if !e.groupWork || !e.protection || e.layer != layerSelective {
		return false
	}
	if g := e.groupLocked(e.groupWorkID); g != nil && !g.inUse(e.nowLocked()) {
		return false
	}
	if e.networkCheck != nil {
		switch e.networkCheck.Reason {
		case ReasonRecovering, ReasonComponent, ReasonDNSUnavailable, ReasonOffline:
			return false
		}
	}
	return true
}

// awaitSwitchLocked waits until nobody else is replacing the gateway or its
// helpers. It releases e.mu while waiting, so callers must read engine state
// again afterwards. Stop ends the wait.
func (e *Engine) awaitSwitchLocked() {
	for e.strategySwitching {
		if e.switchDone == nil {
			e.switchDone = make(chan struct{})
		}
		done := e.switchDone
		e.mu.Unlock()
		<-done
		e.mu.Lock()
	}
}

// ownsGatewayLocked waits for any running switch, then reports whether session
// is still the live gateway. Results measured on a gateway that crashed or was
// replaced say nothing about the current one.
func (e *Engine) ownsGatewayLocked(generation uint64, session tunnel.Session) bool {
	e.awaitSwitchLocked()
	return e.currentSessionLocked(generation) && e.tun == session && session != nil && session.Info().Up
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
