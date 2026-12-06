package desync_test

import (
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/erayselim/offveil/offveil-core/internal/desync"
)

func TestDefaultSafeStrategyDarwinOmitsFakeTTL(t *testing.T) {
	s := desync.DefaultSafeStrategyDarwin()
	if s.ID != "byedpi:darwin-safe" {
		t.Fatalf("id=%s", s.ID)
	}
	want := []string{
		"--no-domain",
		"--timeout", "3",
		"--split", "2",
		"--tlsrec", "1+s",
		"--mod-http", "h,d",
		"--auto", "torst",
		"--split", "2",
		"--tlsrec", "0+sm",
		"--auto", "torst,ssl_err",
		"--oob", "1+s",
	}
	if !reflect.DeepEqual(s.Args, want) {
		t.Fatalf("args=%v want %v", s.Args, want)
	}
	for _, forbid := range []string{"--fake", "--ttl", "--disorder", "--disoob", "--udp-fake", "--def-ttl"} {
		if containsArg(s.Args, forbid) {
			t.Fatalf("darwin strategy must not contain %s: %s", forbid, strings.Join(s.Args, " "))
		}
	}
	win := strings.Join(desync.DefaultSafeStrategy().Args, " ")
	if !strings.Contains(win, "--fake") || !strings.Contains(win, "--ttl") {
		t.Fatal("windows DefaultSafeStrategy lost fake/ttl")
	}
}

func TestScanCandidatesDarwinOmitsFakeTTL(t *testing.T) {
	cands := desync.ScanCandidatesDarwin()
	if len(cands) < 4 {
		t.Fatalf("expected >=4 darwin candidates, got %d", len(cands))
	}
	if cands[0].ID != desync.DefaultSafeStrategyDarwin().ID {
		t.Fatalf("first=%s", cands[0].ID)
	}
	if cands[1].ID != "byedpi:split2-tlsrec" || cands[2].ID != "byedpi:split2-tlsrec-mid" {
		t.Fatalf("expected tlsrec variants first after darwin-safe, got %s, %s", cands[1].ID, cands[2].ID)
	}
	if cands[len(cands)-1].ID != "byedpi:oob" {
		t.Fatalf("expected --oob as last-resort candidate, got %s", cands[len(cands)-1].ID)
	}
	hasOOB := false
	for _, s := range cands {
		if desync.ContainsDarwinUnsupported(s.Args) {
			t.Fatalf("%s uses a TTL operation: %v", s.ID, s.Args)
		}
		if !containsArg(s.Args, "--timeout") {
			t.Fatalf("%s missing --timeout: %v", s.ID, s.Args)
		}
		if containsArg(s.Args, "--oob") {
			hasOOB = true
		}
	}
	if !hasOOB {
		t.Fatal("expected --oob fallback in darwin scan list")
	}

	winHasFake := false
	for _, s := range desync.ScanCandidates() {
		if containsArg(s.Args, "--fake") {
			winHasFake = true
		}
	}
	if !winHasFake {
		t.Fatal("windows ScanCandidates lost fake candidates")
	}
}

func TestDarwinRejectsImplicitTTLFromCachedStrategies(t *testing.T) {
	for _, arg := range []string{"--disorder", "--disorder=3+s", "-d1", "--disoob", "-q1", "--ttl=8", "-t8", "-f-1", "--udp-fake=2", "--def-ttl=4", "-g4"} {
		if !desync.ContainsDarwinUnsupported([]string{arg}) {
			t.Errorf("Darwin accepted %q", arg)
		}
	}
	for _, arg := range []string{"--timeout", "--timeout=3", "-T3"} {
		if desync.ContainsDarwinUnsupported([]string{arg}) {
			t.Errorf("Darwin rejected supported %q", arg)
		}
	}
	for _, s := range desync.ScanCandidatesDarwin() {
		if desync.ContainsDarwinUnsupported(s.Args) {
			t.Errorf("invalid Darwin candidate: %+v", s)
		}
	}
}

func TestNativeSafeStrategy(t *testing.T) {
	s := desync.NativeSafeStrategy()
	if runtime.GOOS == "darwin" {
		if s.ID != desync.DefaultSafeStrategyDarwin().ID {
			t.Fatalf("id=%s", s.ID)
		}
		if desync.ContainsFakeOrTTL(s.Args) {
			t.Fatalf("native darwin leaked fake/ttl: %v", s.Args)
		}
	} else if s.ID != desync.DefaultSafeStrategy().ID {
		t.Fatalf("id=%s", s.ID)
	}
}

func TestNativeScanCandidates(t *testing.T) {
	cands := desync.NativeScanCandidates()
	if len(cands) == 0 {
		t.Fatal("empty")
	}
	if cands[0].ID != desync.NativeSafeStrategy().ID {
		t.Fatalf("first=%s", cands[0].ID)
	}
	if runtime.GOOS == "darwin" {
		hasOOB := false
		for _, s := range cands {
			if desync.ContainsFakeOrTTL(s.Args) {
				t.Fatalf("%s has fake/ttl", s.ID)
			}
			if containsArg(s.Args, "--oob") {
				hasOOB = true
			}
		}
		if !hasOOB {
			t.Fatal("darwin scan needs --oob")
		}
	}
}

func TestUsableOnOSRejectsFakeOnDarwin(t *testing.T) {
	win := desync.DefaultSafeStrategy()
	dar := desync.DefaultSafeStrategyDarwin()
	if !desync.UsableOnOS(dar) {
		t.Fatal("darwin-safe must be usable")
	}
	if runtime.GOOS == "darwin" {
		if desync.UsableOnOS(win) {
			t.Fatal("windows fake/ttl must not be usable on darwin")
		}
	} else if !desync.UsableOnOS(win) {
		t.Fatal("windows-safe must be usable on windows")
	}
}

func TestStrategyByIDDarwinOOB(t *testing.T) {
	s, ok := desync.StrategyByID("byedpi:oob")
	if !ok || !containsArg(s.Args, "--oob") {
		t.Fatalf("oob=%+v ok=%v", s, ok)
	}
	s, ok = desync.StrategyByID("byedpi:darwin-safe")
	if !ok || s.ID != "byedpi:darwin-safe" {
		t.Fatalf("darwin-safe=%+v ok=%v", s, ok)
	}
}

func containsArg(args []string, flag string) bool {
	for _, a := range args {
		if a == flag {
			return true
		}
	}
	return false
}
