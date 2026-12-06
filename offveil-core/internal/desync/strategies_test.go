package desync_test

import (
	"strings"
	"testing"

	"github.com/erayselim/offveil/offveil-core/internal/desync"
)

func TestDefaultSafeStrategy(t *testing.T) {
	s := desync.DefaultSafeStrategy()
	if s.ID != "byedpi:windows-safe" {
		t.Fatalf("id=%s", s.ID)
	}
	joined := strings.Join(s.Args, " ")
	for _, need := range []string{"--no-domain", "--timeout 3", "--split 2", "--tlsrec 1+s", "--disorder 3+s", "--auto torst", "--auto ssl_err", "--fake -1", "--ttl 4"} {
		if !strings.Contains(joined, need) {
			t.Fatalf("strategy missing %q in %s", need, joined)
		}
	}
	if strings.Contains(joined, "--ttl 8") {
		t.Fatalf("default strategy still uses --ttl 8: %s", joined)
	}
	if strings.Index(joined, "--tlsrec") > strings.Index(joined, "--auto torst") {
		t.Fatalf("expected --tlsrec in primary group before --auto torst: %s", joined)
	}
	for _, cand := range desync.ScanCandidates() {
		if strings.Contains(strings.Join(cand.Args, " "), "--ttl 8") {
			t.Fatalf("candidate %s still uses --ttl 8", cand.ID)
		}
	}
}

func TestSafeStrategySet(t *testing.T) {
	set := desync.SafeStrategySet()
	if len(set) < 3 {
		t.Fatalf("expected >=3 named groups, got %d", len(set))
	}
}

func TestStrategyByID(t *testing.T) {
	s, ok := desync.StrategyByID("byedpi:disorder-fake")
	if !ok || len(s.Args) == 0 {
		t.Fatalf("StrategyByID: %+v ok=%v", s, ok)
	}
}

func TestBuildArgs(t *testing.T) {
	s := desync.DefaultSafeStrategy()
	args := desync.BuildArgs("127.0.0.1", 18080, s)
	if args[0] != "--ip" || args[1] != "127.0.0.1" {
		t.Fatalf("args=%v", args)
	}
	if args[2] != "--port" || args[3] != "18080" {
		t.Fatalf("args=%v", args)
	}
	if !desync.UDPEnabled(args) {
		t.Fatal("Discord voice requires UDP ASSOCIATE (no --no-udp)")
	}
}

func TestBuildArgsBindConnIP(t *testing.T) {
	s := desync.DefaultSafeStrategy()
	args := desync.BuildArgsBind("127.0.0.1", 18080, s, "192.168.1.10")
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "--conn-ip 192.168.1.10") {
		t.Fatalf("missing --conn-ip: %v", args)
	}
}

func TestBuildArgsStripsNoUDP(t *testing.T) {
	s := desync.Strategy{
		ID:   "bad",
		Args: []string{"--no-domain", "--no-udp", "-U", "--split", "1"},
	}
	args := desync.BuildArgs("127.0.0.1", 18080, s)
	if !desync.UDPEnabled(args) {
		t.Fatalf("expected --no-udp stripped: %v", args)
	}
	joined := strings.Join(args, " ")
	if strings.Contains(joined, "--no-udp") || strings.Contains(joined, "-U") {
		t.Fatalf("still has no-udp: %v", args)
	}
}

func TestBuildArgsMaxConnDefaultAndOverride(t *testing.T) {
	args := desync.BuildArgs("127.0.0.1", 18080, desync.DefaultSafeStrategy())
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "--max-conn 1024") {
		t.Fatalf("expected default --max-conn 1024: %v", args)
	}

	custom := desync.Strategy{
		ID:   "custom-max-conn",
		Args: []string{"--no-domain", "--max-conn", "2048", "--split", "1"},
	}
	customArgs := desync.BuildArgs("127.0.0.1", 18080, custom)
	if strings.Count(strings.Join(customArgs, " "), "--max-conn") != 1 {
		t.Fatalf("duplicated --max-conn: %v", customArgs)
	}

	short := desync.Strategy{
		ID:   "short-max-conn",
		Args: []string{"--no-domain", "-c", "768", "--split", "1"},
	}
	shortArgs := desync.BuildArgs("127.0.0.1", 18080, short)
	if strings.Contains(strings.Join(shortArgs, " "), "--max-conn") {
		t.Fatalf("added --max-conn alongside -c: %v", shortArgs)
	}
}
