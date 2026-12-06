package appservice

import (
	"encoding/xml"
	"fmt"
	"io"
	"strings"
	"testing"
)

func TestDarwinLaunchdOptionsDemandStart(t *testing.T) {
	opt := DarwinLaunchdOptions()
	if v, _ := opt["KeepAlive"].(bool); v {
		t.Fatal("KeepAlive must be false (kardianos default true breaks Stop)")
	}
	if v, _ := opt["RunAtLoad"].(bool); v {
		t.Fatal("RunAtLoad must be false (boot must not start the daemon)")
	}
	if v, _ := opt["UserService"].(bool); v {
		t.Fatal("UserService must be false (LaunchDaemon, not LaunchAgent)")
	}
	tmpl, ok := opt["LaunchdConfig"].(string)
	if !ok || tmpl == "" {
		t.Fatal("LaunchdConfig template must be set for file descriptor limits")
	}
	wantLimit := fmt.Sprintf("<key>NumberOfFiles</key>\n\t\t<integer>%d</integer>", DarwinNumberOfFiles)
	if !strings.Contains(tmpl, "<key>SoftResourceLimits</key>") {
		t.Fatal("LaunchdConfig missing SoftResourceLimits")
	}
	if !strings.Contains(tmpl, "<key>HardResourceLimits</key>") {
		t.Fatal("LaunchdConfig missing HardResourceLimits")
	}
	if strings.Count(tmpl, wantLimit) != 2 {
		t.Fatalf("LaunchdConfig expected NumberOfFiles=%d in both soft and hard limits:\n%s", DarwinNumberOfFiles, tmpl)
	}
	for _, bad := range []string{"{{.Name", "{{.Path", "{{.KeepAlive", "{{.RunAtLoad", "{{.SessionCreate"} {
		if strings.Contains(tmpl, bad) {
			t.Fatalf("LaunchdConfig must use kardianos/service v1.3 bare keys, found %s", bad)
		}
	}
	// Render placeholders as kardianos/service does and verify well-formed XML.
	rendered := strings.NewReplacer(
		"{{if EnvVars}}", "",
		"{{range EnvVars}}{{.}}\n{{end}}", "",
		"{{if ChRoot}}", "",
		"{{if StandardErrorPath}}", "",
		"{{if StandardOutPath}}", "",
		"{{if UserName}}", "",
		"{{if WorkingDirectory}}", "",
		"{{range Arguments}}", "",
		"{{end}}", "",
		"{{KeepAlive}}", "false",
		"{{RunAtLoad}}", "false",
		"{{SessionCreate}}", "false",
		"{{Name | html}}", Name,
		"{{Path | html}}", CanonicalBinary(),
		"{{. | html}}", "",
		"{{ChRoot | html}}", "",
		"{{StandardErrorPath | html}}", "/var/log/offveil-core.err.log",
		"{{StandardOutPath | html}}", "/var/log/offveil-core.out.log",
		"{{UserName | html}}", "",
		"{{WorkingDirectory | html}}", "",
	).Replace(tmpl)
	dec := xml.NewDecoder(strings.NewReader(rendered))
	for {
		if _, err := dec.Token(); err == io.EOF {
			break
		} else if err != nil {
			t.Fatalf("rendered LaunchDaemon plist is not valid XML: %v\n%s", err, rendered)
		}
	}
}

func TestSudoersBodyStartStopOnly(t *testing.T) {
	exe := `/Library/Application Support/offveil/offveil-core`
	body := SudoersBody(exe)
	if !strings.Contains(body, `Application\ Support`) {
		t.Fatalf("sudoers must escape spaces:\n%s", body)
	}
	if !strings.Contains(body, "NOPASSWD") {
		t.Fatal("expected NOPASSWD")
	}
	if !strings.Contains(body, "offveil-core start") {
		t.Fatalf("expected start command:\n%s", body)
	}
	if !strings.Contains(body, "offveil-core stop") {
		t.Fatalf("expected stop command:\n%s", body)
	}
	aliasLine := ""
	for _, line := range strings.Split(body, "\n") {
		if strings.HasPrefix(line, "Cmnd_Alias OFFVEIL_CTL") {
			aliasLine = line
		}
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		for _, forbid := range []string{" setup", " install", " uninstall", " repair", " run"} {
			if strings.Contains(line, "offveil-core"+forbid) {
				t.Fatalf("sudoers must not allow %q:\n%s", forbid, body)
			}
		}
	}
	if aliasLine == "" {
		t.Fatalf("missing Cmnd_Alias:\n%s", body)
	}
	if strings.Contains(body, "Network Extension") {
		t.Fatal("sudoers must not mention Network Extension")
	}
}

func TestElevateScriptAdminShell(t *testing.T) {
	s := ElevateScript(`/Library/Application Support/offveil/offveil-core`, "eray", "setup")
	if !strings.Contains(s, "with administrator privileges") {
		t.Fatalf("missing admin privileges: %s", s)
	}
	if !strings.Contains(s, "OFFVEIL_SETUP_USER=") {
		t.Fatalf("missing setup user: %s", s)
	}
	if !strings.Contains(s, "setup") {
		t.Fatalf("missing action: %s", s)
	}
}

func TestCanonicalBinaryAndPlist(t *testing.T) {
	if !strings.Contains(CanonicalBinary(), "offveil-core") {
		t.Fatalf("CanonicalBinary=%q", CanonicalBinary())
	}
	if LaunchDaemonPlist != "/Library/LaunchDaemons/offveil-core.plist" {
		t.Fatalf("plist=%s", LaunchDaemonPlist)
	}
	if SudoersPath != "/etc/sudoers.d/offveil" {
		t.Fatalf("sudoers=%s", SudoersPath)
	}
	if NeedsInstallPrefix != "needs_install:" {
		t.Fatalf("prefix=%s", NeedsInstallPrefix)
	}
}
