package engine

import (
	"context"
	"log/slog"

	"github.com/erayselim/offveil/offveil-core/internal/diag"
	"github.com/erayselim/offveil/offveil-core/internal/resume"
)

// Resume turns protection back on when the previous core process ended without
// being asked to. It reports true when the start failed and is worth another
// try. The attempt is stored before starting, so a core that crashes during
// startup runs out of budget too.
func (e *Engine) Resume(ctx context.Context) (retry bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	// Stop clears the mark and service teardown cancels ctx before either
	// takes mu, so neither can be followed by a late start.
	if ctx.Err() != nil || e.resume == nil || e.state != StateStopped {
		return false
	}
	state, wanted := e.resume.Load()
	if !wanted {
		return false
	}
	now := e.nowLocked()
	state = state.Recent(now)
	if len(state.Attempts) >= resume.Budget {
		e.recoveryFailed = true
		e.recordFailureLocked(diag.Failure{Component: "core", Event: "resume_exhausted", Attempt: len(state.Attempts)})
		return false
	}
	state.Attempts = append(state.Attempts, now)
	attempt := len(state.Attempts)
	if err := e.resume.Save(state); err != nil {
		// Without a stored count a crash loop would have no limit.
		e.recoveryFailed = true
		slog.Warn("engine: resume mark", "err", err)
		return false
	}
	e.lifecycleGeneration++
	e.healing = false
	if _, err := e.startLocked("auto"); err != nil {
		e.recordFailureLocked(diag.Failure{Component: "core", Event: "resume_failed", Reason: err.Code, Attempt: attempt})
		return true
	}
	e.recordFailureLocked(diag.Failure{Component: "core", Event: "resumed", Attempt: attempt})
	return false
}

// markWantedLocked keeps recent attempts: starting by hand between two crashes
// does not turn a crash loop into an unlimited one.
func (e *Engine) markWantedLocked() {
	if e.resume == nil {
		return
	}
	state, _ := e.resume.Load()
	if err := e.resume.Save(state.Recent(e.nowLocked())); err != nil {
		slog.Warn("engine: resume mark", "err", err)
	}
}

func (e *Engine) clearWantedLocked() {
	e.recoveryFailed = false
	if e.resume == nil {
		return
	}
	if err := e.resume.Clear(); err != nil {
		slog.Warn("engine: resume mark", "err", err)
	}
}
