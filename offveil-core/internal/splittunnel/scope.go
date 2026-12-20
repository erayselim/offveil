package splittunnel

import (
	"fmt"
	"path"
	"regexp"
	"strings"
)

type targetPlatform int

const (
	platformWindows targetPlatform = iota
	platformDarwin
	platformOther
)

type scopeResult struct {
	Scope MatchScope
	Root  string
	Regex string
}

// versionedAppDirRe matches Squirrel/Electron/Phoenix versioned app directories
// such as "app-1.0.9182", "app-2.3.4-beta.1", or "phoenix-2.0.101321".
var versionedAppDirRe = regexp.MustCompile(`(?i)^(app|phoenix)-\d+(\.\d+)*([.-][a-z0-9]+)*$`)

func cleanPathForPlatform(raw string, plat targetPlatform) (string, error) {
	switch plat {
	case platformWindows:
		return cleanWindowsPath(raw)
	case platformDarwin, platformOther:
		return cleanPOSIXPath(raw)
	default:
		return "", fmt.Errorf("%w: unsupported platform", ErrInvalidPath)
	}
}

func canonicalKeyForPlatform(cleanedPath string, plat targetPlatform) string {
	if plat == platformWindows {
		return strings.ToLower(cleanedPath)
	}
	return cleanedPath
}

func defaultNameForPath(cleanedPath string, plat targetPlatform) string {
	switch plat {
	case platformWindows:
		base := winBase(cleanedPath)
		if len(base) > 4 && strings.EqualFold(base[len(base)-4:], ".exe") {
			return base[:len(base)-4]
		}
		return base
	case platformDarwin:
		if bundleRoot, ok := findDarwinAppBundle(cleanedPath); ok {
			base := path.Base(bundleRoot)
			if len(base) > 4 && strings.EqualFold(base[len(base)-4:], ".app") {
				return base[:len(base)-4]
			}
			return base
		}
		return path.Base(cleanedPath)
	default:
		return path.Base(cleanedPath)
	}
}

func resolveScopeForPlatform(cleanedPath string, plat targetPlatform) scopeResult {
	switch plat {
	case platformWindows:
		return resolveWindowsScope(cleanedPath, plat == hostPlatform)
	case platformDarwin:
		return resolveDarwinScope(cleanedPath)
	default:
		return resolvePOSIXScope(cleanedPath)
	}
}

func buildExactRegexForPlatform(cleanedPath string, plat targetPlatform) string {
	if plat == platformWindows {
		return "(?i)^" + regexp.QuoteMeta(cleanedPath) + "$"
	}
	return "^" + regexp.QuoteMeta(cleanedPath) + "$"
}

func cleanWindowsPath(raw string) (string, error) {
	if containsControlChars(raw) {
		return "", ErrInvalidPath
	}
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", ErrInvalidPath
	}
	s = strings.ReplaceAll(s, "/", `\`)

	if len(s) >= 8 && strings.EqualFold(s[:8], `\\?\UNC\`) {
		s = `\\` + s[8:]
	} else if strings.HasPrefix(s, `\\?\`) {
		s = s[4:]
	}

	if len(s) >= 3 && isASCIIAlpha(s[0]) && s[1] == ':' && s[2] == '\\' {
		drive := strings.ToUpper(s[:1])
		segs := cleanSegments(strings.Split(s[3:], `\`))
		if len(segs) == 0 {
			return "", ErrInvalidPath
		}
		return drive + `:\` + strings.Join(segs, `\`), nil
	}

	if strings.HasPrefix(s, `\\`) && !strings.HasPrefix(s, `\\\`) {
		parts := strings.Split(s[2:], `\`)
		if len(parts) < 3 {
			return "", ErrInvalidPath
		}
		server, share := parts[0], parts[1]
		if server == "" || share == "" || server == "." || server == ".." || share == "." || share == ".." {
			return "", ErrInvalidPath
		}
		segs := cleanSegments(parts[2:])
		if len(segs) == 0 {
			return "", ErrInvalidPath
		}
		return `\\` + server + `\` + share + `\` + strings.Join(segs, `\`), nil
	}

	return "", ErrInvalidPath
}

func cleanPOSIXPath(raw string) (string, error) {
	if containsControlChars(raw) {
		return "", ErrInvalidPath
	}
	s := strings.TrimSpace(raw)
	if s == "" || !strings.HasPrefix(s, "/") {
		return "", ErrInvalidPath
	}
	cleaned := path.Clean(s)
	if cleaned == "/" || cleaned == "." || !strings.HasPrefix(cleaned, "/") {
		return "", ErrInvalidPath
	}
	return cleaned, nil
}

func cleanSegments(parts []string) []string {
	stack := make([]string, 0, len(parts))
	for _, seg := range parts {
		switch seg {
		case "", ".":
			continue
		case "..":
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		default:
			stack = append(stack, seg)
		}
	}
	return stack
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z')
}

func splitWindowsPath(cleanedPath string) (rootPrefix string, segs []string) {
	if len(cleanedPath) >= 3 && isASCIIAlpha(cleanedPath[0]) && cleanedPath[1] == ':' && cleanedPath[2] == '\\' {
		return cleanedPath[:2], strings.Split(cleanedPath[3:], `\`)
	}
	if strings.HasPrefix(cleanedPath, `\\`) {
		parts := strings.Split(cleanedPath[2:], `\`)
		if len(parts) >= 2 {
			return `\\` + parts[0] + `\` + parts[1], parts[2:]
		}
	}
	return "", nil
}

func joinWindowsPath(rootPrefix string, segs []string) string {
	if len(segs) == 0 {
		return rootPrefix + `\`
	}
	return rootPrefix + `\` + strings.Join(segs, `\`)
}

func winBase(cleanedPath string) string {
	if idx := strings.LastIndexByte(cleanedPath, '\\'); idx >= 0 && idx+1 < len(cleanedPath) {
		return cleanedPath[idx+1:]
	}
	return cleanedPath
}

var (
	robloxVersion  = regexp.MustCompile(`(?i)^version-[a-f0-9]{16}$`)
	browserVersion = regexp.MustCompile(`^[0-9]+(\.[0-9]+){2,3}$`)
)

// Match only version siblings under the selected product. Never grant
// directory-wide coverage to a shared parent such as Downloads or WindowsApps.
func versionSiblingPattern(dirs []string, exe string) string {
	if len(dirs) < 2 {
		return ""
	}
	last := dirs[len(dirs)-1]
	parent := strings.ToLower(dirs[len(dirs)-2])
	if parent == "versions" && len(dirs) >= 3 && strings.EqualFold(dirs[len(dirs)-3], "Roblox") && robloxVersion.MatchString(last) && strings.HasPrefix(strings.ToLower(exe), "roblox") {
		return `version-[a-f0-9]{16}`
	}
	if browserVersion.MatchString(last) {
		switch strings.ToLower(exe) {
		case "opera.exe", "opera_gx.exe", "vivaldi.exe", "browser.exe":
			return `[0-9]+(?:\.[0-9]+){2,3}`
		}
	}
	return ""
}

func resolveWindowsScope(cleanedPath string, includeHostTemp bool) scopeResult {
	rootPrefix, segs := splitWindowsPath(cleanedPath)
	if len(segs) <= 1 {
		return scopeResult{
			Scope: ScopeExact,
			Root:  cleanedPath,
			Regex: buildExactRegexForPlatform(cleanedPath, platformWindows),
		}
	}
	dirSegs := segs[:len(segs)-1]

	if pattern := versionSiblingPattern(dirSegs, winBase(cleanedPath)); pattern != "" && !isWindowsBlockedDir(rootPrefix, dirSegs[:len(dirSegs)-1], includeHostTemp) {
		root := joinWindowsPath(rootPrefix, dirSegs[:len(dirSegs)-1])
		return scopeResult{Scope: ScopeDirectory, Root: root, Regex: "(?i)^" + regexp.QuoteMeta(root) + `\\` + pattern + `\\`}
	}

	// Climb above Squirrel/Electron/Phoenix versioned subdirectories
	// (app-X.Y.Z, phoenix-X.Y.Z) so helpers and auto-updated versions stay
	// covered, unless climbing lands in a shared OS/user root.
	for i := len(dirSegs) - 1; i > 0; i-- {
		if versionedAppDirRe.MatchString(dirSegs[i]) {
			candidate := dirSegs[:i]
			if !isWindowsBlockedDir(rootPrefix, candidate, includeHostTemp) {
				root := joinWindowsPath(rootPrefix, candidate)
				return scopeResult{
					Scope: ScopeDirectory,
					Root:  root,
					Regex: "(?i)^" + regexp.QuoteMeta(root) + `\\`,
				}
			}
			break
		}
	}

	if isWindowsBlockedDir(rootPrefix, dirSegs, includeHostTemp) {
		return scopeResult{
			Scope: ScopeExact,
			Root:  cleanedPath,
			Regex: buildExactRegexForPlatform(cleanedPath, platformWindows),
		}
	}

	root := joinWindowsPath(rootPrefix, dirSegs)
	return scopeResult{
		Scope: ScopeDirectory,
		Root:  root,
		Regex: "(?i)^" + regexp.QuoteMeta(root) + `\\`,
	}
}

func isWindowsBlockedDir(rootPrefix string, segs []string, includeHostTemp bool) bool {
	if len(segs) == 0 {
		return true
	}

	fullDir := joinWindowsPath(rootPrefix, segs)
	if includeHostTemp && matchesHostTempDir(fullDir) {
		return true
	}

	// UNC paths only block the share root (handled by len(segs) == 0 above)
	// and host temp directories.
	if strings.HasPrefix(rootPrefix, `\\`) {
		return false
	}

	lower := make([]string, len(segs))
	for i, s := range segs {
		lower[i] = strings.ToLower(s)
	}

	// Never expand anything inside Windows or root Temp/Tmp directories.
	switch lower[0] {
	case "windows", "temp", "tmp":
		return true
	}

	if len(lower) == 1 {
		switch lower[0] {
		case "program files",
			"program files (x86)",
			"programdata",
			"users",
			"system volume information",
			"$recycle.bin",
			"recovery",
			"perflogs":
			return true
		}
		return false
	}

	if len(lower) == 2 && (lower[0] == "program files" || lower[0] == "program files (x86)") {
		switch lower[1] {
		case "common files", "windowsapps":
			return true
		}
		return false
	}

	if lower[0] == "users" {
		if len(lower) == 2 {
			return true
		}
		if len(lower) == 3 {
			switch lower[2] {
			case "appdata",
				"desktop",
				"downloads",
				"documents",
				"pictures",
				"videos",
				"music",
				"favorites",
				"links",
				"contacts",
				"searches",
				"saved games",
				"onedrive",
				"temp",
				"tmp":
				return true
			}
			return false
		}
		if lower[2] == "appdata" {
			if len(lower) == 4 {
				switch lower[3] {
				case "local", "locallow", "roaming":
					return true
				}
				return false
			}
			if lower[3] == "local" {
				if len(lower) == 5 && lower[4] == "programs" {
					return true
				}
				if len(lower) >= 5 && lower[4] == "temp" {
					return true
				}
			}
		}
		if len(lower) == 4 && lower[2] == "onedrive" {
			switch lower[3] {
			case "desktop", "downloads", "documents":
				return true
			}
		}
	}

	return false
}

func findDarwinAppBundle(cleanedPath string) (string, bool) {
	if !strings.HasPrefix(cleanedPath, "/") || cleanedPath == "/" {
		return "", false
	}
	segs := strings.Split(cleanedPath[1:], "/")
	for i, seg := range segs {
		if len(seg) > 4 && strings.HasSuffix(strings.ToLower(seg), ".app") {
			return "/" + strings.Join(segs[:i+1], "/"), true
		}
	}
	return "", false
}

func resolveDarwinScope(cleanedPath string) scopeResult {
	if bundleRoot, ok := findDarwinAppBundle(cleanedPath); ok {
		parent := path.Dir(bundleRoot)
		if versionedAppDirRe.MatchString(path.Base(parent)) {
			grandparent := path.Dir(parent)
			if !isDarwinBlockedDir(grandparent) {
				return scopeResult{
					Scope: ScopeDirectory,
					Root:  grandparent,
					Regex: "^" + regexp.QuoteMeta(grandparent) + "/",
				}
			}
		}
		return scopeResult{
			Scope: ScopeBundle,
			Root:  bundleRoot,
			Regex: "^" + regexp.QuoteMeta(bundleRoot) + "/",
		}
	}

	dir := path.Dir(cleanedPath)
	if isDarwinBlockedDir(dir) {
		return scopeResult{
			Scope: ScopeExact,
			Root:  cleanedPath,
			Regex: buildExactRegexForPlatform(cleanedPath, platformDarwin),
		}
	}

	return scopeResult{
		Scope: ScopeDirectory,
		Root:  dir,
		Regex: "^" + regexp.QuoteMeta(dir) + "/",
	}
}

func isDarwinBlockedDir(dir string) bool {
	if dir == "/" || dir == "." || dir == "" {
		return true
	}

	switch dir {
	case "/bin", "/sbin",
		"/usr", "/usr/bin", "/usr/sbin", "/usr/libexec",
		"/usr/local", "/usr/local/bin", "/usr/local/sbin", "/usr/local/libexec",
		"/opt", "/opt/homebrew", "/opt/homebrew/bin", "/opt/homebrew/sbin",
		"/opt/local", "/opt/local/bin", "/opt/local/sbin",
		"/Applications", "/Applications/Utilities",
		"/Library", "/Library/Application Support", "/Library/LaunchDaemons", "/Library/LaunchAgents",
		"/Users":
		return true
	}

	for _, tree := range []string{
		"/System",
		"/tmp",
		"/private/tmp",
		"/var/tmp",
		"/private/var/tmp",
		"/var/folders",
		"/private/var/folders",
	} {
		if dir == tree || strings.HasPrefix(dir, tree+"/") {
			return true
		}
	}

	segs := strings.Split(strings.TrimPrefix(dir, "/"), "/")
	if len(segs) >= 2 && segs[0] == "Users" {
		if len(segs) == 2 {
			return true
		}
		if len(segs) == 3 {
			switch segs[2] {
			case "Applications", "Desktop", "Downloads", "Documents", "Library", "bin", "Movies", "Music", "Pictures", "Public":
				return true
			}
		}
		if len(segs) == 4 {
			if (segs[2] == "Library" && segs[3] == "Application Support") ||
				(segs[2] == ".local" && segs[3] == "bin") {
				return true
			}
		}
	}

	return false
}

func resolvePOSIXScope(cleanedPath string) scopeResult {
	dir := path.Dir(cleanedPath)
	if isPOSIXBlockedDir(dir) {
		return scopeResult{
			Scope: ScopeExact,
			Root:  cleanedPath,
			Regex: buildExactRegexForPlatform(cleanedPath, platformOther),
		}
	}
	return scopeResult{
		Scope: ScopeDirectory,
		Root:  dir,
		Regex: "^" + regexp.QuoteMeta(dir) + "/",
	}
}

func isPOSIXBlockedDir(dir string) bool {
	if dir == "/" || dir == "." || dir == "" {
		return true
	}

	switch dir {
	case "/bin", "/sbin",
		"/usr", "/usr/bin", "/usr/sbin", "/usr/libexec",
		"/usr/local", "/usr/local/bin", "/usr/local/sbin",
		"/opt", "/home":
		return true
	}

	for _, tree := range []string{"/tmp", "/var/tmp"} {
		if dir == tree || strings.HasPrefix(dir, tree+"/") {
			return true
		}
	}

	segs := strings.Split(strings.TrimPrefix(dir, "/"), "/")
	if len(segs) >= 2 && segs[0] == "home" {
		if len(segs) == 2 {
			return true
		}
		if len(segs) == 3 {
			switch segs[2] {
			case "Desktop", "Downloads", "Documents", "bin":
				return true
			}
		}
		if len(segs) == 4 && segs[2] == ".local" && segs[3] == "bin" {
			return true
		}
	}

	return false
}
