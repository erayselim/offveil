//go:build darwin

package appservice

import (
	"strings"
	"testing"
)

func TestDarwinConfigDemandStart(t *testing.T) {
	cfg := Config()
	if cfg.Name != Name {
		t.Fatalf("Name=%s", cfg.Name)
	}
	if cfg.Executable != CanonicalBinary() {
		t.Fatalf("Executable=%q, want canonical installed path", cfg.Executable)
	}
	if v, _ := cfg.Option["KeepAlive"].(bool); v {
		t.Fatal("KeepAlive must be false")
	}
	if v, _ := cfg.Option["RunAtLoad"].(bool); v {
		t.Fatal("RunAtLoad must be false")
	}
	if v, _ := cfg.Option["UserService"].(bool); v {
		t.Fatal("UserService must be false")
	}
	if tmpl, _ := cfg.Option["LaunchdConfig"].(string); !strings.Contains(tmpl, "<key>SoftResourceLimits</key>") || !strings.Contains(tmpl, "<key>HardResourceLimits</key>") {
		t.Fatal("Darwin Config must include LaunchdConfig resource limits")
	}
	if _, ok := cfg.Option["StartType"]; ok {
		t.Fatal("Darwin Config must not set Windows StartType")
	}
}
