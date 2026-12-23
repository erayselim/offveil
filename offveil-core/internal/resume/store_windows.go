//go:build windows

package resume

import (
	"encoding/json"
	"errors"

	"golang.org/x/sys/windows/registry"

	"github.com/erayselim/offveil/offveil-core/internal/winreg"
)

const (
	systemKey  = `SOFTWARE\offveil-core-resume`
	stateValue = "State"
)

// keyStore uses a volatile key: Windows itself drops it at the next boot, and
// only administrators can write below HKLM\SOFTWARE.
type keyStore struct {
	root registry.Key
	path string
}

// System is the machine-wide store.
func System() Store { return keyStore{root: registry.LOCAL_MACHINE, path: systemKey} }

func (s keyStore) Load() (State, bool) {
	key, err := registry.OpenKey(s.root, s.path, registry.QUERY_VALUE)
	if err != nil {
		return State{}, false
	}
	defer key.Close()
	raw, _, err := key.GetStringValue(stateValue)
	if err != nil {
		return State{}, false
	}
	var state State
	if json.Unmarshal([]byte(raw), &state) != nil {
		return State{}, false
	}
	return state, true
}

func (s keyStore) Save(state State) error {
	raw, err := json.Marshal(state)
	if err != nil {
		return err
	}
	key, _, err := winreg.CreateVolatile(s.root, s.path, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer key.Close()
	return key.SetStringValue(stateValue, string(raw))
}

func (s keyStore) Clear() error {
	if err := registry.DeleteKey(s.root, s.path); err != nil && !errors.Is(err, registry.ErrNotExist) {
		return err
	}
	return nil
}
