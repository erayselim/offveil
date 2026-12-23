package resume

import "sync"

// Memory is an in-process Store for tests.
type Memory struct {
	mu     sync.Mutex
	state  State
	wanted bool
}

func (m *Memory) Load() (State, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.state, m.wanted
}

func (m *Memory) Save(state State) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.state, m.wanted = state, true
	return nil
}

func (m *Memory) Clear() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.state, m.wanted = State{}, false
	return nil
}
