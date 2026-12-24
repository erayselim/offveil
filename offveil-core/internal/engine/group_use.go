package engine

import (
	"strings"
	"time"

	"github.com/erayselim/offveil/offveil-core/internal/ruleset"
)

const (
	// groupUseWindow is how long a group stays in use after its last DNS lookup.
	// A program that cannot reach its service keeps asking, so the window only
	// has to outlast cached answers and short breaks.
	groupUseWindow = time.Hour
	// groupUseSpan is how far apart lookups must be to count as use. A page that
	// embeds something from the service, or our own support check, asks only once.
	groupUseSpan = time.Minute
	// unusedGroupRetry spaces the searches for a group nobody uses. The first
	// one still runs right away, so a path is ready when it is needed.
	unusedGroupRetry = time.Hour
)

// What the user notices of an unreachable group, see GroupHealth.Impact.
const (
	ImpactDown    = "down"    // the service does not open
	ImpactPartial = "partial" // it opens, but its updater does not
)

func (g *groupState) covers(host string) bool {
	for _, suffix := range g.Suffixes {
		if host == suffix || strings.HasSuffix(host, "."+suffix) {
			return true
		}
	}
	return false
}

func (g *groupState) inUse(now time.Time) bool {
	return g.LastLookup.Sub(g.FirstLookup) >= groupUseSpan && now.Sub(g.LastLookup) < groupUseWindow
}

// impact is empty while nothing is wrong or nobody uses the group. Crisis groups
// never count.
func (g *groupState) impact(now time.Time) string {
	switch {
	case g.Kind != ruleset.CanaryPersistent || !g.Unreachable || !g.inUse(now):
		return ""
	case g.Partial:
		return ImpactPartial
	}
	return ImpactDown
}

// resting reports whether the last search for a path is too recent to repeat. A
// group in use with a RetryAfter keeps being probed in the meantime.
func (g *groupState) resting(now time.Time) bool {
	if !g.Unreachable {
		return false
	}
	since := now.Sub(g.LastEscalation)
	if !g.inUse(now) {
		return since < unusedGroupRetry
	}
	return g.RetryAfter.IsZero() && since < groupRetryInterval
}

// measured stores the result of a probe through the gateway.
func (g *groupState) measured(res groupProbeResult) {
	g.Class, g.TLS12Class, g.HRRClass = string(res.Class), string(res.TLS12Class), string(res.HRRClass)
	g.FailedHost, g.FailedMode, g.Partial = res.FailedHost, res.FailedMode, res.Partial
}

// noteGroupUseLocked remembers when programs look up a group. The name itself is
// not kept.
func (e *Engine) noteGroupUseLocked(host string) {
	now := e.nowLocked()
	for _, g := range e.groups {
		if !g.covers(host) {
			continue
		}
		used := g.inUse(now)
		if now.Sub(g.LastLookup) >= groupUseWindow {
			g.FirstLookup = now
		}
		g.LastLookup = now
		if !used && g.inUse(now) && g.Unreachable && !g.resting(now) {
			e.recheckLocked(now)
		}
	}
}

// groupDownLocked reports whether a service in use does not open.
func (e *Engine) groupDownLocked() bool {
	now := e.nowLocked()
	for _, g := range e.groups {
		if g.impact(now) == ImpactDown {
			return true
		}
	}
	return false
}
