// Package resume remembers that protection is supposed to be on, so a core
// that crashed can bring it back. The mark belongs to the running OS session:
// after a reboot protection starts only when the user asks for it.
package resume

import "time"

const (
	// Budget is how many automatic starts are allowed per Window.
	Budget = 3
	Window = 10 * time.Minute
)

// State is what survives a core crash.
type State struct {
	// Attempts are the recent automatic starts, oldest first.
	Attempts []time.Time `json:"attempts,omitempty"`
}

// Recent drops attempts that left the window.
func (s State) Recent(now time.Time) State {
	var kept []time.Time
	for _, at := range s.Attempts {
		if now.Sub(at) < Window {
			kept = append(kept, at)
		}
	}
	return State{Attempts: kept}
}

// Store keeps the mark outside the core process.
type Store interface {
	// Load reports false when protection is not supposed to be on.
	Load() (State, bool)
	Save(State) error
	// Clear removes the mark. Missing is OK.
	Clear() error
}
