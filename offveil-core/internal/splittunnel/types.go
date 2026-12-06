package splittunnel

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// CurrentVersion is the persisted split-tunnel schema version.
const CurrentVersion = 1

// MaxApps bounds the number of configured applications.
const MaxApps = 256

// Mode controls which applications bypass selective tunneling / DPI desync.
type Mode string

const (
	ModeAll       Mode = "all"
	ModeInclusive Mode = "inclusive"
	ModeExclusive Mode = "exclusive"
)

// Valid reports whether m is a supported split-tunnel mode.
func (m Mode) Valid() bool {
	switch m {
	case ModeAll, ModeInclusive, ModeExclusive:
		return true
	default:
		return false
	}
}

// MatchScope describes how a configured path is expanded into a process match.
type MatchScope string

const (
	ScopeDirectory MatchScope = "directory"
	ScopeBundle    MatchScope = "bundle"
	ScopeExact     MatchScope = "exact"
)

// AppEntry is one user-selected application in split-tunnel configuration.
type AppEntry struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	Path       string     `json:"path"`
	MatchScope MatchScope `json:"match_scope,omitempty"`
}

// Config is the persisted per-app split-tunnel configuration.
type Config struct {
	Version int        `json:"version"`
	Mode    Mode       `json:"mode"`
	Apps    []AppEntry `json:"apps"`
}

// Summary is the privacy-safe status view used by IPC status and diagnostics.
// It intentionally excludes application names and file paths.
type Summary struct {
	Mode     Mode `json:"mode"`
	AppCount int  `json:"app_count"`
}

var (
	ErrInvalidMode = errors.New("splittunnel: invalid mode")
	ErrInvalidPath = errors.New("splittunnel: invalid application path")
	ErrInvalidName = errors.New("splittunnel: invalid application name")
	ErrTooManyApps = errors.New("splittunnel: too many applications")
)

// DefaultConfig returns the default split-tunnel configuration (all traffic).
func DefaultConfig() Config {
	return Config{
		Version: CurrentVersion,
		Mode:    ModeAll,
		Apps:    []AppEntry{},
	}
}

// Clone returns a deep copy of c.
func (c Config) Clone() Config {
	out := Config{
		Version: c.Version,
		Mode:    c.Mode,
		Apps:    make([]AppEntry, len(c.Apps)),
	}
	copy(out.Apps, c.Apps)
	return out
}

// Summary returns a PII-free summary of c.
func (c Config) Summary() Summary {
	mode := c.Mode
	if !mode.Valid() {
		mode = ModeAll
	}
	return Summary{
		Mode:     mode,
		AppCount: len(c.Apps),
	}
}

// Validate checks cfg against the host platform rules without mutating it.
func (c Config) Validate() error {
	_, err := Normalize(c)
	return err
}

// Normalize validates, cleans, derives scopes/IDs, and deduplicates cfg for the
// current host OS.
func Normalize(cfg Config) (Config, error) {
	return normalizeForPlatform(cfg, hostPlatform)
}

func normalizeForPlatform(cfg Config, plat targetPlatform) (Config, error) {
	if !cfg.Mode.Valid() {
		return Config{}, fmt.Errorf("%w: %q", ErrInvalidMode, cfg.Mode)
	}
	if len(cfg.Apps) > MaxApps {
		return Config{}, fmt.Errorf("%w: %d exceeds limit %d", ErrTooManyApps, len(cfg.Apps), MaxApps)
	}

	out := Config{
		Version: CurrentVersion,
		Mode:    cfg.Mode,
		Apps:    make([]AppEntry, 0, len(cfg.Apps)),
	}

	seen := make(map[string]struct{}, len(cfg.Apps))
	for i, raw := range cfg.Apps {
		cleanedPath, err := cleanPathForPlatform(raw.Path, plat)
		if err != nil {
			return Config{}, fmt.Errorf("apps[%d]: %w", i, err)
		}

		name, err := normalizeName(raw.Name, cleanedPath, plat)
		if err != nil {
			return Config{}, fmt.Errorf("apps[%d]: %w", i, err)
		}

		key := canonicalKeyForPlatform(cleanedPath, plat)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}

		resolved := resolveScopeForPlatform(cleanedPath, plat)
		out.Apps = append(out.Apps, AppEntry{
			ID:         deriveAppID(key),
			Name:       name,
			Path:       cleanedPath,
			MatchScope: resolved.Scope,
		})
	}

	return out, nil
}

func normalizeName(rawName, cleanedPath string, plat targetPlatform) (string, error) {
	if containsControlChars(rawName) {
		return "", ErrInvalidName
	}
	name := strings.TrimSpace(rawName)
	if name != "" {
		return name, nil
	}
	return defaultNameForPath(cleanedPath, plat), nil
}

func containsControlChars(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == 0 || s[i] == '\r' || s[i] == '\n' {
			return true
		}
	}
	return false
}

func deriveAppID(canonicalKey string) string {
	sum := sha256.Sum256([]byte(canonicalKey))
	return hex.EncodeToString(sum[:8])
}
