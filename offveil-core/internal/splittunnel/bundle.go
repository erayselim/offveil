package splittunnel

import (
	"bytes"
	"encoding/xml"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
)

const (
	maxInfoPlistBytes      = 2 * 1024 * 1024
	maxDiscoveryDirEntries = 256
)

type darwinBundleLookup struct {
	usersRoot   string
	posixPrefix string
	readID      func(bundleRoot string) string
}

func defaultDarwinBundleLookup() darwinBundleLookup {
	if hostPlatform != platformDarwin {
		return darwinBundleLookup{}
	}
	return darwinBundleLookup{
		usersRoot:   "/Users",
		posixPrefix: "/Users",
		readID:      readDarwinBundleID,
	}
}

func isDarwinBundlePath(cleanedPath string) bool {
	return len(cleanedPath) > 4 && strings.HasSuffix(strings.ToLower(cleanedPath), ".app")
}

// readDarwinBundleID reads CFBundleIdentifier from <bundleRoot>/Contents/Info.plist.
// Supports XML plists on all platforms and falls back to plutil on Darwin for
// binary plists ("bplist00").
func readDarwinBundleID(bundleRoot string) string {
	if strings.TrimSpace(bundleRoot) == "" {
		return ""
	}
	plistPath := filepath.Join(filepath.FromSlash(bundleRoot), "Contents", "Info.plist")
	info, err := os.Lstat(plistPath)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxInfoPlistBytes {
		return ""
	}
	raw, err := os.ReadFile(plistPath)
	if err != nil {
		return ""
	}
	if bytes.HasPrefix(raw, []byte("bplist00")) {
		return sanitizeBundleID(readBinaryPlistBundleID(plistPath))
	}
	return sanitizeBundleID(parseXMLPlistString(raw, "CFBundleIdentifier"))
}

func parseXMLPlistString(raw []byte, targetKey string) string {
	dec := xml.NewDecoder(bytes.NewReader(raw))
	expectValue := false
	for {
		tok, err := dec.Token()
		if err != nil {
			if err == io.EOF {
				return ""
			}
			return ""
		}
		start, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		switch start.Name.Local {
		case "key":
			var key string
			if err := dec.DecodeElement(&key, &start); err != nil {
				return ""
			}
			expectValue = strings.TrimSpace(key) == targetKey
		case "string":
			if expectValue {
				var val string
				if err := dec.DecodeElement(&val, &start); err != nil {
					return ""
				}
				return strings.TrimSpace(val)
			}
		default:
			if expectValue {
				// Target key's value was not a <string>.
				expectValue = false
			}
		}
	}
}

func sanitizeBundleID(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 255 || containsControlChars(s) || strings.ContainsAny(s, `/\`) {
		return ""
	}
	return s
}

func configuredBundleIDs(apps []AppEntry, readID func(string) string) map[string]struct{} {
	if readID == nil || len(apps) == 0 {
		return nil
	}
	ids := make(map[string]struct{}, len(apps))
	for _, app := range apps {
		bundleRoot, ok := findDarwinAppBundle(app.Path)
		if !ok {
			continue
		}
		if id := sanitizeBundleID(readID(bundleRoot)); id != "" {
			ids[id] = struct{}{}
		}
	}
	if len(ids) == 0 {
		return nil
	}
	return ids
}

// discoverDarwinSiblingScopes finds installed sibling .app bundles under
// <usersRoot>/*/Library/Application Support/* (including versioned app-* and
// phoenix-* subdirectories) that share a CFBundleIdentifier with a configured
// bundle. This handles macOS thin launchers whose stub lives in /Applications
// while the real runtime bundle launches out of Application Support via
// LaunchServices.
func discoverDarwinSiblingScopes(apps []AppEntry, lookup darwinBundleLookup) []scopeResult {
	if lookup.usersRoot == "" || lookup.readID == nil {
		return nil
	}
	targetIDs := configuredBundleIDs(apps, lookup.readID)
	if len(targetIDs) == 0 {
		return nil
	}

	usersEntries := readDirBounded(lookup.usersRoot, maxDiscoveryDirEntries)
	var out []scopeResult
	seenRoot := make(map[string]struct{})

	checkBundle := func(fsPath string) {
		id := sanitizeBundleID(lookup.readID(fsPath))
		if _, match := targetIDs[id]; !match {
			return
		}
		posixPath := filepath.ToSlash(fsPath)
		if lookup.posixPrefix != "" {
			if rel, err := filepath.Rel(lookup.usersRoot, fsPath); err == nil {
				posixPath = path.Join(lookup.posixPrefix, filepath.ToSlash(rel))
			}
		}
		cleaned, err := cleanPOSIXPath(posixPath)
		if err != nil {
			return
		}
		scope := resolveDarwinScope(cleaned)
		if _, dup := seenRoot[scope.Root]; dup {
			return
		}
		seenRoot[scope.Root] = struct{}{}
		out = append(out, scope)
	}

	for _, userEntry := range usersEntries {
		if !isRealDir(userEntry) || strings.HasPrefix(userEntry.Name(), ".") {
			continue
		}
		appSupport := filepath.Join(lookup.usersRoot, userEntry.Name(), "Library", "Application Support")
		appDirs := readDirBounded(appSupport, maxDiscoveryDirEntries)
		for _, appDir := range appDirs {
			if !isRealDir(appDir) || strings.HasPrefix(appDir.Name(), ".") {
				continue
			}
			appRoot := filepath.Join(appSupport, appDir.Name())
			children := readDirBounded(appRoot, maxDiscoveryDirEntries)
			for _, child := range children {
				if !isRealDir(child) || strings.HasPrefix(child.Name(), ".") {
					continue
				}
				name := child.Name()
				childPath := filepath.Join(appRoot, name)
				if isDarwinBundlePath(name) {
					checkBundle(childPath)
					continue
				}
				if versionedAppDirRe.MatchString(name) {
					grandChildren := readDirBounded(childPath, maxDiscoveryDirEntries)
					for _, gc := range grandChildren {
						if !isRealDir(gc) || strings.HasPrefix(gc.Name(), ".") {
							continue
						}
						if isDarwinBundlePath(gc.Name()) {
							checkBundle(filepath.Join(childPath, gc.Name()))
						}
					}
				}
			}
		}
	}
	return out
}

func readDirBounded(dir string, limit int) []fs.DirEntry {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	if len(entries) > limit {
		return entries[:limit]
	}
	return entries
}

func isRealDir(e fs.DirEntry) bool {
	return e.Type()&fs.ModeSymlink == 0 && e.IsDir()
}

// resolveDynamicDarwinScope returns a bundle/app-root scope when dynPath is an
// adopted .app bundle root, or an exact binary regex for regular child paths.
func resolveDynamicDarwinScope(cleanedPath string) string {
	if isDarwinBundlePath(cleanedPath) {
		return resolveDarwinScope(cleanedPath).Regex
	}
	return buildExactRegexForPlatform(cleanedPath, platformDarwin)
}

func isDarwinBundleRootMatch(cleanedPath string) (string, bool) {
	bundleRoot, ok := findDarwinAppBundle(cleanedPath)
	if !ok {
		return "", false
	}
	// Guard against matching system/offveil bundles via bundle ID.
	base := strings.ToLower(path.Base(bundleRoot))
	if base == "offveil.app" || strings.HasPrefix(bundleRoot, "/System/") {
		return "", false
	}
	return bundleRoot, true
}
