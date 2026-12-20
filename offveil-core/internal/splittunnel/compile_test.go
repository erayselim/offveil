package splittunnel

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

func parseRuleSetJSON(t *testing.T, raw []byte) PlainRuleSet {
	t.Helper()
	var rs PlainRuleSet
	if err := json.Unmarshal(raw, &rs); err != nil {
		t.Fatalf("unmarshal PlainRuleSet: %v\n%s", err, string(raw))
	}
	if rs.Version != RuleSetVersion {
		t.Fatalf("version=%d want %d", rs.Version, RuleSetVersion)
	}
	return rs
}

func compileRuleSetMatchers(t *testing.T, rs PlainRuleSet) []*regexp.Regexp {
	t.Helper()
	var out []*regexp.Regexp
	for _, r := range rs.Rules {
		for _, p := range r.ProcessPathRegex {
			re, err := regexp.Compile(p)
			if err != nil {
				t.Fatalf("invalid compiled regex %q: %v", p, err)
			}
			out = append(out, re)
		}
	}
	return out
}

func TestWindowsScopeDetection(t *testing.T) {
	cases := []struct {
		name      string
		path      string
		wantScope MatchScope
		wantRoot  string
		matches   []string
		noMatches []string
	}{
		{
			name:      "squirrel versioned dir climbs to app root",
			path:      `C:\Users\alice\AppData\Local\ExampleChat\app-1.0.9182\ExampleChat.exe`,
			wantScope: ScopeDirectory,
			wantRoot:  `C:\Users\alice\AppData\Local\ExampleChat`,
			matches: []string{
				`C:\Users\alice\AppData\Local\ExampleChat\app-1.0.9182\ExampleChat.exe`,
				`c:\users\alice\appdata\local\examplechat\app-1.0.9200\ExampleChat.exe`,
				`C:\Users\alice\AppData\Local\ExampleChat\Update.exe`,
				`C:\Users\alice\AppData\Local\ExampleChat\app-1.0.9182\resources\helper.exe`,
			},
			noMatches: []string{
				`C:\Users\alice\AppData\Local\ExampleChat2\other.exe`,
				`C:\Users\alice\AppData\Local\ExampleChat.exe`,
				`C:\Users\alice\AppData\Local\OtherApp\app.exe`,
			},
		},
		{
			name:      "game library directory",
			path:      `C:\Program Files (x86)\GameLibrary\library\common\ExampleGame\Binaries\Win64\game.exe`,
			wantScope: ScopeDirectory,
			wantRoot:  `C:\Program Files (x86)\GameLibrary\library\common\ExampleGame\Binaries\Win64`,
			matches: []string{
				`C:\Program Files (x86)\GameLibrary\library\common\ExampleGame\Binaries\Win64\game.exe`,
				`C:\Program Files (x86)\GameLibrary\library\common\ExampleGame\Binaries\Win64\crashreporter.exe`,
			},
			noMatches: []string{
				`C:\Program Files (x86)\GameLibrary\library\common\OtherGame\game.exe`,
			},
		},
		{
			name:      "browser application directory",
			path:      `C:\Program Files\Vendor\Browser\Application\browser.exe`,
			wantScope: ScopeDirectory,
			wantRoot:  `C:\Program Files\Vendor\Browser\Application`,
			matches: []string{
				`C:\Program Files\Vendor\Browser\Application\browser.exe`,
				`C:\Program Files\Vendor\Browser\Application\132.0.1\elevation_service.exe`,
			},
			noMatches: []string{
				`C:\Program Files\Vendor\Browser\Application2\other.exe`,
			},
		},
		{
			name:      "user programs app subdirectory",
			path:      `C:\Users\alice\AppData\Local\Programs\ExampleEditor\Code.exe`,
			wantScope: ScopeDirectory,
			wantRoot:  `C:\Users\alice\AppData\Local\Programs\ExampleEditor`,
			matches: []string{
				`C:\Users\alice\AppData\Local\Programs\ExampleEditor\Code.exe`,
				`C:\Users\alice\AppData\Local\Programs\ExampleEditor\bin\helper.exe`,
			},
			noMatches: []string{
				`C:\Users\alice\AppData\Local\Programs\OtherEditor\Other.exe`,
			},
		},
		{
			name:      "regex metacharacters escaped safely",
			path:      `C:\Program Files (x86)\App [1]+(test)\app.exe`,
			wantScope: ScopeDirectory,
			wantRoot:  `C:\Program Files (x86)\App [1]+(test)`,
			matches: []string{
				`C:\Program Files (x86)\App [1]+(test)\app.exe`,
				`c:\program files (x86)\app [1]+(test)\sub\helper.exe`,
			},
			noMatches: []string{
				`C:\Program Files (x86)\App 1+test\app.exe`,
				`C:\Program Files (x86)\App 11(test)\app.exe`,
				`C:\Program Files (x86)\App [1]+(test)2\app.exe`,
			},
		},
		{
			name:      "windows system32 exact only",
			path:      `C:\Windows\System32\curl.exe`,
			wantScope: ScopeExact,
			wantRoot:  `C:\Windows\System32\curl.exe`,
			matches: []string{
				`C:\Windows\System32\curl.exe`,
				`c:\windows\system32\CURL.EXE`,
			},
			noMatches: []string{
				`C:\Windows\System32\ping.exe`,
				`C:\Windows\System32\curl.exe.bak`,
			},
		},
		{
			name:      "windows syswow64 exact only",
			path:      `C:\Windows\SysWOW64\tool.exe`,
			wantScope: ScopeExact,
			wantRoot:  `C:\Windows\SysWOW64\tool.exe`,
			matches:   []string{`C:\Windows\SysWOW64\tool.exe`},
			noMatches: []string{`C:\Windows\SysWOW64\other.exe`},
		},
		{
			name:      "windows root exact only",
			path:      `C:\Windows\explorer.exe`,
			wantScope: ScopeExact,
			wantRoot:  `C:\Windows\explorer.exe`,
			matches:   []string{`C:\Windows\explorer.exe`},
			noMatches: []string{`C:\Windows\notepad.exe`},
		},
		{
			name:      "program files root exact only",
			path:      `C:\Program Files\standalone.exe`,
			wantScope: ScopeExact,
			wantRoot:  `C:\Program Files\standalone.exe`,
			matches:   []string{`C:\Program Files\standalone.exe`},
			noMatches: []string{`C:\Program Files\OtherApp\other.exe`},
		},
		{
			name:      "program files x86 root exact only",
			path:      `C:\Program Files (x86)\standalone.exe`,
			wantScope: ScopeExact,
			wantRoot:  `C:\Program Files (x86)\standalone.exe`,
			matches:   []string{`C:\Program Files (x86)\standalone.exe`},
			noMatches: []string{`C:\Program Files (x86)\OtherApp\other.exe`},
		},
		{
			name:      "programdata root exact only",
			path:      `C:\ProgramData\standalone.exe`,
			wantScope: ScopeExact,
			wantRoot:  `C:\ProgramData\standalone.exe`,
			matches:   []string{`C:\ProgramData\standalone.exe`},
			noMatches: []string{`C:\ProgramData\Other\a.exe`},
		},
		{
			name:      "downloads exact only",
			path:      `C:\Users\alice\Downloads\tool.exe`,
			wantScope: ScopeExact,
			wantRoot:  `C:\Users\alice\Downloads\tool.exe`,
			matches:   []string{`C:\Users\alice\Downloads\tool.exe`},
			noMatches: []string{`C:\Users\alice\Downloads\other.exe`},
		},
		{
			name:      "desktop exact only",
			path:      `C:\Users\alice\Desktop\tool.exe`,
			wantScope: ScopeExact,
			wantRoot:  `C:\Users\alice\Desktop\tool.exe`,
			matches:   []string{`C:\Users\alice\Desktop\tool.exe`},
			noMatches: []string{`C:\Users\alice\Desktop\other.exe`},
		},
		{
			name:      "appdata local root exact only",
			path:      `C:\Users\alice\AppData\Local\tool.exe`,
			wantScope: ScopeExact,
			wantRoot:  `C:\Users\alice\AppData\Local\tool.exe`,
			matches:   []string{`C:\Users\alice\AppData\Local\tool.exe`},
			noMatches: []string{`C:\Users\alice\AppData\Local\Other\a.exe`},
		},
		{
			name:      "appdata roaming root exact only",
			path:      `C:\Users\alice\AppData\Roaming\tool.exe`,
			wantScope: ScopeExact,
			wantRoot:  `C:\Users\alice\AppData\Roaming\tool.exe`,
			matches:   []string{`C:\Users\alice\AppData\Roaming\tool.exe`},
			noMatches: []string{`C:\Users\alice\AppData\Roaming\Other\a.exe`},
		},
		{
			name:      "appdata temp subtree exact only",
			path:      `C:\Users\alice\AppData\Local\Temp\unpacked\setup.exe`,
			wantScope: ScopeExact,
			wantRoot:  `C:\Users\alice\AppData\Local\Temp\unpacked\setup.exe`,
			matches:   []string{`C:\Users\alice\AppData\Local\Temp\unpacked\setup.exe`},
			noMatches: []string{`C:\Users\alice\AppData\Local\Temp\unpacked\other.exe`},
		},
		{
			name:      "drive root binary exact only",
			path:      `D:\tool.exe`,
			wantScope: ScopeExact,
			wantRoot:  `D:\tool.exe`,
			matches:   []string{`D:\tool.exe`},
			noMatches: []string{`D:\other.exe`, `D:\Apps\other.exe`},
		},
		{
			name:      "path traversal into system32 stays exact",
			path:      `C:\Program Files\MyApp\..\..\Windows\System32\curl.exe`,
			wantScope: ScopeExact,
			wantRoot:  `C:\Windows\System32\curl.exe`,
			matches:   []string{`C:\Windows\System32\curl.exe`},
			noMatches: []string{`C:\Windows\System32\cmd.exe`},
		},
		{
			name:      "squirrel subdir inside downloads does not climb into downloads",
			path:      `C:\Users\alice\Downloads\app-1.0.0\portable.exe`,
			wantScope: ScopeDirectory,
			wantRoot:  `C:\Users\alice\Downloads\app-1.0.0`,
			matches:   []string{`C:\Users\alice\Downloads\app-1.0.0\portable.exe`},
			noMatches: []string{`C:\Users\alice\Downloads\unrelated.exe`},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cleaned, err := cleanWindowsPath(tc.path)
			if err != nil {
				t.Fatalf("cleanWindowsPath(%q): %v", tc.path, err)
			}
			res := resolveWindowsScope(cleaned, false)
			if res.Scope != tc.wantScope {
				t.Fatalf("scope=%q want %q (root=%q regex=%q)", res.Scope, tc.wantScope, res.Root, res.Regex)
			}
			if res.Root != tc.wantRoot {
				t.Fatalf("root=%q want %q", res.Root, tc.wantRoot)
			}
			re, err := regexp.Compile(res.Regex)
			if err != nil {
				t.Fatalf("compile regex %q: %v", res.Regex, err)
			}
			for _, m := range tc.matches {
				if !re.MatchString(m) {
					t.Errorf("regex %q did not match %q", res.Regex, m)
				}
			}
			for _, nm := range tc.noMatches {
				if re.MatchString(nm) {
					t.Errorf("regex %q unexpectedly matched %q", res.Regex, nm)
				}
			}
		})
	}
}

func TestWindowsVersionSiblingsDoNotExpandParent(t *testing.T) {
	for _, tc := range []struct{ selected, updated, other string }{
		{"C:/Apps/Roblox/Versions/version-0123456789abcdef/RobloxPlayerBeta.exe", "C:/Apps/Roblox/Versions/version-deadbeef01234567/RobloxPlayerBeta.exe", "C:/Apps/Roblox/Versions/other/game.exe"},
		{"C:/Apps/Opera GX/115.0.1234.5/opera.exe", "C:/Apps/Opera GX/116.0.4321.8/opera.exe", "C:/Apps/Opera GX/Downloads/other.exe"},
	} {
		m, err := compileMatcherForPlatform(Config{Mode: ModeInclusive, Apps: []AppEntry{{Path: tc.selected}}}, nil, platformWindows)
		if err != nil || !m.MatchesApp(tc.selected) || !m.MatchesApp(tc.updated) || m.MatchesApp(tc.other) {
			t.Fatalf("%+v err=%v", tc, err)
		}
	}
}

func TestDarwinScopeDetection(t *testing.T) {
	cases := []struct {
		name      string
		path      string
		wantScope MatchScope
		wantRoot  string
		matches   []string
		noMatches []string
	}{
		{
			name:      "app bundle path",
			path:      "/Applications/Example.app",
			wantScope: ScopeBundle,
			wantRoot:  "/Applications/Example.app",
			matches: []string{
				"/Applications/Example.app/Contents/MacOS/Example",
				"/Applications/Example.app/Contents/Frameworks/Example Helper.app/Contents/MacOS/Example Helper",
			},
			noMatches: []string{
				"/Applications/Example.app2/Contents/MacOS/Example",
				"/Applications/example.app/Contents/MacOS/Example",
				"/Applications/Other.app/Contents/MacOS/Other",
			},
		},
		{
			name:      "nested helper inside app bundle resolves to outer bundle",
			path:      "/Applications/Example [1]+(dev).app/Contents/Frameworks/Helper.app/Contents/MacOS/Helper",
			wantScope: ScopeBundle,
			wantRoot:  "/Applications/Example [1]+(dev).app",
			matches: []string{
				"/Applications/Example [1]+(dev).app/Contents/MacOS/Example",
				"/Applications/Example [1]+(dev).app/Contents/Frameworks/Helper.app/Contents/MacOS/Helper",
			},
			noMatches: []string{
				"/Applications/Example 1+dev.app/Contents/MacOS/Example",
			},
		},
		{
			name:      "system app bundle",
			path:      "/System/Applications/Preview.app/Contents/MacOS/Preview",
			wantScope: ScopeBundle,
			wantRoot:  "/System/Applications/Preview.app",
			matches: []string{
				"/System/Applications/Preview.app/Contents/MacOS/Preview",
			},
			noMatches: []string{
				"/System/Applications/Calculator.app/Contents/MacOS/Calculator",
			},
		},
		{
			name:      "applications root plain binary exact only",
			path:      "/Applications/standalone",
			wantScope: ScopeExact,
			wantRoot:  "/Applications/standalone",
			matches:   []string{"/Applications/standalone"},
			noMatches: []string{"/Applications/other", "/Applications/Example.app/Contents/MacOS/Example"},
		},
		{
			name:      "system applications plain binary exact only",
			path:      "/System/Applications/standalone",
			wantScope: ScopeExact,
			wantRoot:  "/System/Applications/standalone",
			matches:   []string{"/System/Applications/standalone"},
			noMatches: []string{"/System/Applications/other"},
		},
		{
			name:      "usr bin exact only",
			path:      "/usr/bin/curl",
			wantScope: ScopeExact,
			wantRoot:  "/usr/bin/curl",
			matches:   []string{"/usr/bin/curl"},
			noMatches: []string{"/usr/bin/ssh", "/usr/bin/curl2"},
		},
		{
			name:      "usr local bin exact only",
			path:      "/usr/local/bin/tool",
			wantScope: ScopeExact,
			wantRoot:  "/usr/local/bin/tool",
			matches:   []string{"/usr/local/bin/tool"},
			noMatches: []string{"/usr/local/bin/other"},
		},
		{
			name:      "homebrew bin exact only",
			path:      "/opt/homebrew/bin/tool",
			wantScope: ScopeExact,
			wantRoot:  "/opt/homebrew/bin/tool",
			matches:   []string{"/opt/homebrew/bin/tool"},
			noMatches: []string{"/opt/homebrew/bin/other"},
		},
		{
			name:      "downloads exact only",
			path:      "/Users/alice/Downloads/tool",
			wantScope: ScopeExact,
			wantRoot:  "/Users/alice/Downloads/tool",
			matches:   []string{"/Users/alice/Downloads/tool"},
			noMatches: []string{"/Users/alice/Downloads/other"},
		},
		{
			name:      "dedicated directory non-bundle",
			path:      "/Users/alice/tools/myapp/myapp",
			wantScope: ScopeDirectory,
			wantRoot:  "/Users/alice/tools/myapp",
			matches: []string{
				"/Users/alice/tools/myapp/myapp",
				"/Users/alice/tools/myapp/libexec/worker",
			},
			noMatches: []string{
				"/Users/alice/tools/otherapp/otherapp",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cleaned, err := cleanPOSIXPath(tc.path)
			if err != nil {
				t.Fatalf("cleanPOSIXPath(%q): %v", tc.path, err)
			}
			res := resolveDarwinScope(cleaned)
			if res.Scope != tc.wantScope {
				t.Fatalf("scope=%q want %q (root=%q regex=%q)", res.Scope, tc.wantScope, res.Root, res.Regex)
			}
			if res.Root != tc.wantRoot {
				t.Fatalf("root=%q want %q", res.Root, tc.wantRoot)
			}
			re, err := regexp.Compile(res.Regex)
			if err != nil {
				t.Fatalf("compile regex %q: %v", res.Regex, err)
			}
			for _, m := range tc.matches {
				if !re.MatchString(m) {
					t.Errorf("regex %q did not match %q", res.Regex, m)
				}
			}
			for _, nm := range tc.noMatches {
				if re.MatchString(nm) {
					t.Errorf("regex %q unexpectedly matched %q", res.Regex, nm)
				}
			}
		})
	}
}

func TestCleanPathRejectsInvalidInputs(t *testing.T) {
	badWin := []string{
		"",
		"   ",
		`C:\`,
		`C:\foo\..`,
		`C:relative.exe`,
		`\root-relative.exe`,
		`relative\app.exe`,
		`\\server`,
		`\\server\share`,
		"C:\\Apps\\app\x00.exe",
		"C:\\Apps\\app\n.exe",
	}
	for _, p := range badWin {
		if got, err := cleanWindowsPath(p); err == nil {
			t.Errorf("cleanWindowsPath(%q) succeeded with %q, want error", p, got)
		}
	}

	badPOSIX := []string{
		"",
		"   ",
		"/",
		"/..",
		"relative/bin",
		"/Applications/app\x00",
		"/Applications/app\r",
	}
	for _, p := range badPOSIX {
		if got, err := cleanPOSIXPath(p); err == nil {
			t.Errorf("cleanPOSIXPath(%q) succeeded with %q, want error", p, got)
		}
	}
}

func TestCompileRuleSetWindowsAndDynamicPaths(t *testing.T) {
	cfg := Config{
		Mode: ModeInclusive,
		Apps: []AppEntry{
			{Name: "Chat", Path: `C:\Users\alice\AppData\Local\ExampleChat\app-1.0.9182\ExampleChat.exe`},
			{Name: "SameDirHelper", Path: `c:\users\alice\appdata\local\examplechat\Update.exe`},
			{Name: "Special", Path: `C:\Program Files (x86)\App [1]+(test)\app.exe`},
			{Name: "SystemTool", Path: `C:\Windows\System32\curl.exe`},
		},
	}

	dynamic := []string{
		// Already covered by static ExampleChat regex -> must not duplicate.
		`C:\Users\alice\AppData\Local\ExampleChat\app-1.0.9182\helper.exe`,
		// Out-of-tree child binary -> added as exact match only.
		`D:\Games\ExternalTitle\title.exe`,
		// Duplicate with different casing -> deduplicated.
		`d:\games\externaltitle\TITLE.EXE`,
	}

	raw, err := compileRuleSetForPlatform(cfg, dynamic, platformWindows)
	if err != nil {
		t.Fatalf("compileRuleSetForPlatform: %v", err)
	}

	rs := parseRuleSetJSON(t, raw)
	if len(rs.Rules) != 1 {
		t.Fatalf("rules=%d want 1", len(rs.Rules))
	}
	// Expect 4 unique patterns: ExampleChat root, Special dir, curl.exe exact, external child exact.
	if len(rs.Rules[0].ProcessPathRegex) != 4 {
		t.Fatalf("patterns=%d want 4: %#v", len(rs.Rules[0].ProcessPathRegex), rs.Rules[0].ProcessPathRegex)
	}

	matchers := compileRuleSetMatchers(t, rs)
	shouldMatch := []string{
		`C:\Users\alice\AppData\Local\ExampleChat\app-1.0.9182\ExampleChat.exe`,
		`C:\Users\alice\AppData\Local\ExampleChat\app-1.0.9300\renderer.exe`,
		`C:\Program Files (x86)\App [1]+(test)\sub\worker.exe`,
		`C:\Windows\System32\curl.exe`,
		`D:\Games\ExternalTitle\title.exe`,
	}
	for _, p := range shouldMatch {
		if !matchesAny(matchers, p) {
			t.Errorf("expected rule set to match %q", p)
		}
	}

	shouldNotMatch := []string{
		`C:\Users\alice\AppData\Local\OtherApp\app.exe`,
		`C:\Windows\System32\ping.exe`,
		// Out-of-tree dynamic child must NOT expand its directory.
		`D:\Games\ExternalTitle\other.exe`,
		`C:\Program Files (x86)\App 1+test\app.exe`,
	}
	for _, p := range shouldNotMatch {
		if matchesAny(matchers, p) {
			t.Errorf("expected rule set NOT to match %q", p)
		}
	}
}

func TestCompileRuleSetEmptyAndAllMode(t *testing.T) {
	t.Run("mode all produces empty rules", func(t *testing.T) {
		cfg := Config{
			Mode: ModeAll,
			Apps: []AppEntry{{Name: "App", Path: `C:\Program Files\MyApp\app.exe`}},
		}
		raw, err := compileRuleSetForPlatform(cfg, []string{`D:\Child\child.exe`}, platformWindows)
		if err != nil {
			t.Fatal(err)
		}
		rs := parseRuleSetJSON(t, raw)
		if len(rs.Rules) != 0 {
			t.Fatalf("expected 0 rules in ModeAll, got %+v", rs.Rules)
		}
	})

	t.Run("inclusive with no apps produces empty rules array", func(t *testing.T) {
		cfg := Config{Mode: ModeInclusive, Apps: []AppEntry{}}
		raw, err := compileRuleSetForPlatform(cfg, nil, platformDarwin)
		if err != nil {
			t.Fatal(err)
		}
		rs := parseRuleSetJSON(t, raw)
		if rs.Rules == nil || len(rs.Rules) != 0 {
			t.Fatalf("expected non-nil empty rules slice, got %#v", rs.Rules)
		}
	})

	t.Run("invalid dynamic path returns error", func(t *testing.T) {
		cfg := Config{Mode: ModeExclusive}
		_, err := compileRuleSetForPlatform(cfg, []string{"relative/child"}, platformDarwin)
		if !errors.Is(err, ErrInvalidPath) {
			t.Fatalf("err=%v want ErrInvalidPath", err)
		}
	})
}

func TestWriteRuleSetFileAtomic(t *testing.T) {
	dir := t.TempDir()
	outPath := filepath.Join(dir, "split-apps.json")
	cfg := Config{
		Mode: ModeExclusive,
		Apps: []AppEntry{{Name: "Alpha", Path: sampleHostAppPath("Alpha")}},
	}

	if err := WriteRuleSetFile(outPath, cfg, nil); err != nil {
		t.Fatalf("WriteRuleSetFile: %v", err)
	}

	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	rs := parseRuleSetJSON(t, raw)
	if len(rs.Rules) != 1 || len(rs.Rules[0].ProcessPathRegex) != 1 {
		t.Fatalf("unexpected ruleset: %+v", rs)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "split-apps.json" {
		t.Fatalf("unexpected files in dir: %v", entries)
	}
}

func TestWindowsPhoenixVersionedDirClimbsToAppRoot(t *testing.T) {
	res := resolveScopeForPlatform(`C:\Users\alice\AppData\Local\Discord\phoenix-2.0.101321\Discord.exe`, platformWindows)
	if res.Scope != ScopeDirectory || res.Root != `C:\Users\alice\AppData\Local\Discord` {
		t.Fatalf("got %+v, want ScopeDirectory root C:\\Users\\alice\\AppData\\Local\\Discord", res)
	}
	re := regexp.MustCompile(res.Regex)
	for _, p := range []string{
		`C:\Users\alice\AppData\Local\Discord\phoenix-2.0.101321\Discord.exe`,
		`C:\Users\alice\AppData\Local\Discord\app-1.0.9200\Discord.exe`,
		`C:\Users\alice\AppData\Local\Discord\Update.exe`,
	} {
		if !re.MatchString(p) {
			t.Fatalf("regex %q should match %q", res.Regex, p)
		}
	}
}

func TestDarwinVersionedBundleClimbsToUnblockedAppRoot(t *testing.T) {
	res := resolveScopeForPlatform("/Users/alice/Library/Application Support/discord/phoenix-2.0.101321/Discord.app", platformDarwin)
	if res.Scope != ScopeDirectory || res.Root != "/Users/alice/Library/Application Support/discord" {
		t.Fatalf("got %+v, want ScopeDirectory /Users/alice/Library/Application Support/discord", res)
	}
	re := regexp.MustCompile(res.Regex)
	for _, p := range []string{
		"/Users/alice/Library/Application Support/discord/phoenix-2.0.101321/Discord.app/Contents/MacOS/Discord",
		"/Users/alice/Library/Application Support/discord/app-0.0.425/Discord.app/Contents/Frameworks/Discord Helper.app/Contents/MacOS/Discord Helper",
	} {
		if !re.MatchString(p) {
			t.Fatalf("regex %q should match %q", res.Regex, p)
		}
	}

	// If climbing lands in a blocked shared directory (Application Support itself),
	// keep ScopeBundle instead of broadening to all user apps.
	blocked := resolveScopeForPlatform("/Users/alice/Library/Application Support/app-1.0/Tool.app", platformDarwin)
	if blocked.Scope != ScopeBundle || blocked.Root != "/Users/alice/Library/Application Support/app-1.0/Tool.app" {
		t.Fatalf("expected ScopeBundle when grandparent is blocked, got %+v", blocked)
	}
}

func writeTestInfoPlist(t *testing.T, bundleDir, bundleID string) {
	t.Helper()
	contents := filepath.Join(bundleDir, "Contents")
	if err := os.MkdirAll(contents, 0o755); err != nil {
		t.Fatal(err)
	}
	xmlBody := `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
  <key>CFBundleIdentifier</key>
  <string>` + bundleID + `</string>
</dict>
</plist>`
	if err := os.WriteFile(filepath.Join(contents, "Info.plist"), []byte(xmlBody), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestDarwinSiblingBundleDiscoveryMatchesLauncherStubAndRuntime(t *testing.T) {
	root := t.TempDir()
	stubDir := filepath.Join(root, "Applications", "ChatApp.app")
	writeTestInfoPlist(t, stubDir, "com.example.ChatApp")

	usersRoot := filepath.Join(root, "Users")
	phoenixBundle := filepath.Join(usersRoot, "alice", "Library", "Application Support", "chatapp", "phoenix-2.0.101321", "ChatApp.app")
	writeTestInfoPlist(t, phoenixBundle, "com.example.ChatApp")

	otherBundle := filepath.Join(usersRoot, "alice", "Library", "Application Support", "otherapp", "app-1.0.0", "OtherApp.app")
	writeTestInfoPlist(t, otherBundle, "com.example.OtherApp")

	lookup := darwinBundleLookup{
		usersRoot:   usersRoot,
		posixPrefix: "/Users",
		readID: func(bundleRoot string) string {
			if bundleRoot == "/Applications/ChatApp.app" {
				return readDarwinBundleID(stubDir)
			}
			return readDarwinBundleID(bundleRoot)
		},
	}

	cfg := Config{
		Mode: ModeInclusive,
		Apps: []AppEntry{{Name: "ChatApp", Path: "/Applications/ChatApp.app"}},
	}

	raw, err := compileRuleSetWithLookup(cfg, nil, platformDarwin, lookup)
	if err != nil {
		t.Fatal(err)
	}
	rs := parseRuleSetJSON(t, raw)
	matchers := compileRuleSetMatchers(t, rs)

	m, err := compileMatcherWithLookup(cfg, nil, platformDarwin, lookup)
	if err != nil {
		t.Fatal(err)
	}

	wantMatched := []string{
		"/Applications/ChatApp.app/Contents/MacOS/ChatApp",
		"/Users/alice/Library/Application Support/chatapp/phoenix-2.0.101321/ChatApp.app/Contents/MacOS/ChatApp",
		"/Users/alice/Library/Application Support/chatapp/phoenix-2.0.101321/ChatApp.app/Contents/Frameworks/ChatApp Helper.app/Contents/MacOS/ChatApp Helper",
		"/Users/alice/Library/Application Support/chatapp/app-0.0.425/ChatApp.app/Contents/MacOS/ChatApp",
	}
	for _, p := range wantMatched {
		if !matchesAny(matchers, p) {
			t.Fatalf("ruleset must match sibling runtime path %q; patterns=%v", p, rs.Rules[0].ProcessPathRegex)
		}
		if m.ShouldBypass(p) {
			t.Fatalf("inclusive matcher must NOT bypass sibling runtime path %q", p)
		}
	}

	wantUnmatched := "/Users/alice/Library/Application Support/otherapp/app-1.0.0/OtherApp.app/Contents/MacOS/OtherApp"
	if matchesAny(matchers, wantUnmatched) || !m.ShouldBypass(wantUnmatched) {
		t.Fatalf("unrelated bundle ID must not be matched: %q", wantUnmatched)
	}
}
