package splittunnel

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/erayselim/offveil/offveil-core/internal/appdir"
)

const storePathEnv = "OFFVEIL_SPLIT_TUNNEL_PATH"

// DefaultStorePath returns <appdir>/split-tunnel.json unless overridden by
// OFFVEIL_SPLIT_TUNNEL_PATH.
func DefaultStorePath() string {
	if p := os.Getenv(storePathEnv); p != "" {
		return p
	}
	return filepath.Join(appdir.Root(), "split-tunnel.json")
}

// Store persists split-tunnel configuration with atomic file replacement.
type Store struct {
	mu   sync.RWMutex
	path string
	cfg  Config
}

// OpenStore loads split-tunnel configuration from path (empty uses
// DefaultStorePath). A missing file starts with DefaultConfig.
func OpenStore(path string) (*Store, error) {
	if path == "" {
		path = DefaultStorePath()
	}
	s := &Store{
		path: path,
		cfg:  DefaultConfig(),
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return s, nil
		}
		return nil, fmt.Errorf("splittunnel store read: %w", err)
	}

	var loaded Config
	if err := json.Unmarshal(raw, &loaded); err != nil {
		return nil, fmt.Errorf("splittunnel store parse: %w", err)
	}
	norm, err := Normalize(loaded)
	if err != nil {
		return nil, fmt.Errorf("splittunnel store validate: %w", err)
	}
	s.cfg = norm
	return s, nil
}

// Path returns the backing file path of the store.
func (s *Store) Path() string {
	if s == nil {
		return ""
	}
	return s.path
}

// Get returns a copy of the current configuration.
func (s *Store) Get() Config {
	if s == nil {
		return DefaultConfig()
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cfg.Clone()
}

// Summary returns the privacy-safe summary of the current configuration.
func (s *Store) Summary() Summary {
	if s == nil {
		return DefaultConfig().Summary()
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cfg.Summary()
}

// Set validates, normalizes, persists atomically, and commits cfg to memory.
func (s *Store) Set(cfg Config) error {
	if s == nil {
		return fmt.Errorf("splittunnel store: nil store")
	}
	norm, err := Normalize(cfg)
	if err != nil {
		return err
	}

	raw, err := json.MarshalIndent(norm, "", "  ")
	if err != nil {
		return fmt.Errorf("splittunnel store marshal: %w", err)
	}
	raw = append(raw, '\n')

	s.mu.Lock()
	defer s.mu.Unlock()
	if err := writeFileAtomic(s.path, raw, 0o644); err != nil {
		return fmt.Errorf("splittunnel store write: %w", err)
	}
	s.cfg = norm
	return nil
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, perm); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
