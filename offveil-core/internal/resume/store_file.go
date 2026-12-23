//go:build !windows

package resume

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/erayselim/offveil/offveil-core/internal/appdir"
)

// fileStore ties the mark to one boot by storing the boot's identity with it.
type fileStore struct {
	path string
	boot func() (string, error)
}

type fileRecord struct {
	Boot string `json:"boot"`
	State
}

// System is the machine-wide store.
func System() Store {
	return fileStore{path: filepath.Join(appdir.Root(), "resume.json"), boot: bootID}
}

func (s fileStore) Load() (State, bool) {
	if appdir.RejectReparsePoint(s.path) != nil {
		return State{}, false
	}
	raw, err := os.ReadFile(s.path)
	if err != nil {
		return State{}, false
	}
	var record fileRecord
	if json.Unmarshal(raw, &record) != nil {
		return State{}, false
	}
	boot, err := s.boot()
	if err != nil || boot == "" || record.Boot != boot {
		return State{}, false
	}
	return record.State, true
}

func (s fileStore) Save(state State) error {
	boot, err := s.boot()
	if err != nil {
		return fmt.Errorf("boot identity: %w", err)
	}
	raw, err := json.Marshal(fileRecord{Boot: boot, State: state})
	if err != nil {
		return err
	}
	return appdir.WriteFileAtomic(s.path, raw, 0o644)
}

func (s fileStore) Clear() error {
	if err := os.Remove(s.path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}
