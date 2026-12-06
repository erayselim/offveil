package splittunnel

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

// RuleSetVersion is the sing-box PlainRuleSet source schema version.
const RuleSetVersion = 3

// HeadlessRule is one rule object inside a sing-box PlainRuleSet.
type HeadlessRule struct {
	ProcessPathRegex []string `json:"process_path_regex,omitempty"`
}

// PlainRuleSet is the sing-box local source rule-set JSON document.
type PlainRuleSet struct {
	Version int            `json:"version"`
	Rules   []HeadlessRule `json:"rules"`
}

// CompileRuleSet compiles cfg and optional out-of-tree dynamic child process
// paths into a sing-box PlainRuleSet (version 3) JSON document.
func CompileRuleSet(cfg Config, dynamicPaths []string) ([]byte, error) {
	return compileRuleSetForPlatform(cfg, dynamicPaths, hostPlatform)
}

// WriteRuleSetFile compiles cfg and dynamicPaths and writes the resulting
// sing-box PlainRuleSet JSON atomically to path.
func WriteRuleSetFile(path string, cfg Config, dynamicPaths []string) error {
	if strings.TrimSpace(path) == "" {
		return fmt.Errorf("splittunnel ruleset: empty output path")
	}
	data, err := CompileRuleSet(cfg, dynamicPaths)
	if err != nil {
		return err
	}
	if err := writeFileAtomic(path, data, 0o644); err != nil {
		return fmt.Errorf("splittunnel ruleset write: %w", err)
	}
	return nil
}

func compileRuleSetForPlatform(cfg Config, dynamicPaths []string, plat targetPlatform) ([]byte, error) {
	norm, err := normalizeForPlatform(cfg, plat)
	if err != nil {
		return nil, err
	}

	rs := PlainRuleSet{
		Version: RuleSetVersion,
		Rules:   []HeadlessRule{},
	}

	if norm.Mode == ModeAll {
		return marshalRuleSet(rs)
	}

	patterns := make([]string, 0, len(norm.Apps)+len(dynamicPaths))
	compiledStatic := make([]*regexp.Regexp, 0, len(norm.Apps))
	seen := make(map[string]struct{}, len(norm.Apps)+len(dynamicPaths))

	for _, app := range norm.Apps {
		res := resolveScopeForPlatform(app.Path, plat)
		dedupKey := regexDedupKey(res.Regex, plat)
		if _, dup := seen[dedupKey]; dup {
			continue
		}
		re, err := regexp.Compile(res.Regex)
		if err != nil {
			return nil, fmt.Errorf("splittunnel compile regex: %w", err)
		}
		seen[dedupKey] = struct{}{}
		patterns = append(patterns, res.Regex)
		compiledStatic = append(compiledStatic, re)
	}

	for i, rawDyn := range dynamicPaths {
		if strings.TrimSpace(rawDyn) == "" {
			continue
		}
		cleaned, err := cleanPathForPlatform(rawDyn, plat)
		if err != nil {
			return nil, fmt.Errorf("dynamicPaths[%d]: %w", i, err)
		}
		if matchesAny(compiledStatic, cleaned) {
			continue
		}
		pattern := buildExactRegexForPlatform(cleaned, plat)
		dedupKey := regexDedupKey(pattern, plat)
		if _, dup := seen[dedupKey]; dup {
			continue
		}
		if _, err := regexp.Compile(pattern); err != nil {
			return nil, fmt.Errorf("splittunnel compile dynamic regex: %w", err)
		}
		seen[dedupKey] = struct{}{}
		patterns = append(patterns, pattern)
	}

	if len(patterns) > 0 {
		rs.Rules = []HeadlessRule{
			{ProcessPathRegex: patterns},
		}
	}

	return marshalRuleSet(rs)
}

func regexDedupKey(pattern string, plat targetPlatform) string {
	if plat == platformWindows {
		return strings.ToLower(pattern)
	}
	return pattern
}

func matchesAny(res []*regexp.Regexp, target string) bool {
	for _, re := range res {
		if re.MatchString(target) {
			return true
		}
	}
	return false
}

func marshalRuleSet(rs PlainRuleSet) ([]byte, error) {
	raw, err := json.MarshalIndent(rs, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("splittunnel ruleset marshal: %w", err)
	}
	return append(raw, '\n'), nil
}

// Matcher evaluates whether a process path matches a compiled split-tunnel
// configuration (including any active dynamic child process paths).
type Matcher struct {
	mode     Mode
	patterns []*regexp.Regexp
	plat     targetPlatform
}

// CompileMatcher compiles cfg and optional dynamicPaths into an in-memory
// matcher using the same scoping and escaping rules as CompileRuleSet.
func CompileMatcher(cfg Config, dynamicPaths []string) (*Matcher, error) {
	return compileMatcherForPlatform(cfg, dynamicPaths, hostPlatform)
}

func compileMatcherForPlatform(cfg Config, dynamicPaths []string, plat targetPlatform) (*Matcher, error) {
	norm, err := normalizeForPlatform(cfg, plat)
	if err != nil {
		return nil, err
	}
	m := &Matcher{
		mode: norm.Mode,
		plat: plat,
	}
	if norm.Mode == ModeAll {
		return m, nil
	}

	seen := make(map[string]struct{}, len(norm.Apps)+len(dynamicPaths))
	for _, app := range norm.Apps {
		res := resolveScopeForPlatform(app.Path, plat)
		dedupKey := regexDedupKey(res.Regex, plat)
		if _, dup := seen[dedupKey]; dup {
			continue
		}
		re, err := regexp.Compile(res.Regex)
		if err != nil {
			return nil, fmt.Errorf("splittunnel compile regex: %w", err)
		}
		seen[dedupKey] = struct{}{}
		m.patterns = append(m.patterns, re)
	}

	for i, rawDyn := range dynamicPaths {
		if strings.TrimSpace(rawDyn) == "" {
			continue
		}
		cleaned, err := cleanPathForPlatform(rawDyn, plat)
		if err != nil {
			return nil, fmt.Errorf("dynamicPaths[%d]: %w", i, err)
		}
		if matchesAny(m.patterns, cleaned) {
			continue
		}
		pattern := buildExactRegexForPlatform(cleaned, plat)
		dedupKey := regexDedupKey(pattern, plat)
		if _, dup := seen[dedupKey]; dup {
			continue
		}
		re, err := regexp.Compile(pattern)
		if err != nil {
			return nil, fmt.Errorf("splittunnel compile dynamic regex: %w", err)
		}
		seen[dedupKey] = struct{}{}
		m.patterns = append(m.patterns, re)
	}

	return m, nil
}

// MatchesApp reports whether processPath belongs to any configured app scope
// or tracked dynamic child process.
func (m *Matcher) MatchesApp(processPath string) bool {
	if m == nil || len(m.patterns) == 0 {
		return false
	}
	cleaned, err := cleanPathForPlatform(processPath, m.plat)
	if err != nil {
		return false
	}
	return matchesAny(m.patterns, cleaned)
}

// ShouldBypass reports whether a tun-in connection owned by processPath should
// route directly (bypassing desync/tunnel) under m's mode.
func (m *Matcher) ShouldBypass(processPath string) bool {
	if m == nil {
		return false
	}
	switch m.mode {
	case ModeExclusive:
		return m.MatchesApp(processPath)
	case ModeInclusive:
		return !m.MatchesApp(processPath)
	default:
		return false
	}
}
