package desync

import (
	"context"
	"os"
	"reflect"
	"runtime"
	"slices"
	"testing"

	"github.com/erayselim/offveil/offveil-core/internal/ruleset"
)

func TestPassThroughFirstKeepsGlobalsAndAddsEmptyGroup(t *testing.T) {
	s := Strategy{ID: "x", Args: []string{"--no-domain", "--timeout", "3", "--split", "1", "--auto", "torst", "--tlsrec", "1+s"}}
	got := PassThroughFirst(s)
	want := []string{"--no-domain", "--timeout", "3", "--auto-mode", "1", "--cache-ttl", "300", "--auto", "torst,ssl_err", "--split", "1", "--auto", "torst", "--tlsrec", "1+s"}
	if !reflect.DeepEqual(got.Args, want) || got.ID != "x+pass" || !IsPassThrough(got) || BaseID(got.ID) != "x" {
		t.Fatalf("chain: %+v", got)
	}
	if again := PassThroughFirst(got); !reflect.DeepEqual(again, got) {
		t.Fatalf("not idempotent: %+v", again)
	}
	stripped := StripPassThrough(got)
	if !reflect.DeepEqual(stripped.Args, s.Args) || stripped.ID != s.ID || IsPassThrough(stripped) {
		t.Fatalf("strip did not restore original: %+v", stripped)
	}
	customTTL := Strategy{ID: "ttl", Args: []string{"--no-domain", "--cache-ttl", "600", "--split", "2", "--tlsrec", "1+s"}}
	gotCustom := PassThroughFirst(customTTL)
	wantCustom := []string{"--no-domain", "--cache-ttl", "600", "--auto-mode", "1", "--auto", "torst,ssl_err", "--split", "2", "--tlsrec", "1+s"}
	if !reflect.DeepEqual(gotCustom.Args, wantCustom) {
		t.Fatalf("custom cache-ttl altered: %+v", gotCustom)
	}
	if !reflect.DeepEqual(StripPassThrough(gotCustom).Args, customTTL.Args) {
		t.Fatalf("strip dropped explicit cache-ttl: %+v", StripPassThrough(gotCustom))
	}
	if only := PassThroughFirst(Strategy{ID: "g", Args: []string{"--no-domain"}}); only.ID != "g" {
		t.Fatalf("strategy without groups must stay as is: %+v", only)
	}
}

func TestTryFirstForHostsScopesStrategyToBlockedTLS(t *testing.T) {
	s := PassThroughFirst(Strategy{ID: "x", Args: []string{"--no-domain", "--split", "1", "--auto", "torst", "--tlsrec", "1+s"}})
	limit := []string{"--proto", "tls", "--hosts", ":a.test b.test"}
	want := slices.Concat([]string{"--no-domain", "--auto-mode", "1", "--cache-ttl", "300"},
		limit, []string{"--split", "1", "--auto", "torst"}, limit, []string{"--tlsrec", "1+s", "--auto", "torst,ssl_err"}, limit,
		[]string{"--auto", "none", "--auto", "torst,ssl_err", "--split", "1", "--auto", "torst", "--tlsrec", "1+s"})
	if got := tryFirstForHosts(s, []string{"a.test", "b.test"}); !reflect.DeepEqual(got.Args, want) || got.ID != s.ID {
		t.Fatalf("got  %v\nwant %v", got.Args, want)
	}
	if got := tryFirstForHosts(s, nil); !reflect.DeepEqual(got, s) {
		t.Fatalf("no measured block must keep the chain: %+v", got)
	}
}

func TestValidateStrategyArgsRejectsUnsafeFlags(t *testing.T) {
	for _, args := range [][]string{
		{"--ip", "0.0.0.0"}, {"--port", "1"}, {"--conn-ip", "1.2.3.4"}, {"--pidfile", "x"},
		{"--fake-data", "x"}, {"--hosts", "list"}, {"--cache-dump", "-"}, {"--split"},
		{"--split", "1;rm"}, {"--no-domain=1"}, {"-D"}, {"--transparent"},
	} {
		if err := ValidateStrategyArgs(args, "windows"); err == nil {
			t.Fatalf("accepted %v", args)
		}
	}
	for _, args := range [][]string{
		{"--disorder", "1", "--fake", "-1", "--ttl", "4", "--fake-tls-mod", "rand"},
		{"--split=1+s", "--oob", "3+s"}, {"--auto", "torst,ssl_err", "--tlsrec", "0+sm"},
		{"--cache-ttl", "300", "--split", "2", "--tlsrec", "1+s"},
	} {
		if err := ValidateStrategyArgs(args, "windows"); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
	}
	if err := ValidateStrategyArgs([]string{"--timeout", "3", "--split", "2", "--tlsrec", "1+s"}, "darwin"); err != nil {
		t.Fatalf("darwin rejected --timeout strategy: %v", err)
	}
	if err := ValidateStrategyArgs([]string{"--fake", "-1", "--ttl", "4"}, "darwin"); err == nil {
		t.Fatal("TTL strategy accepted on darwin")
	}
}

func TestBundledRulesetCandidatesAreValid(t *testing.T) {
	specs := ruleset.MustLoadEmbedded().Doc.Strategies
	got, errs := CandidatesFrom(specs)
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	for _, s := range got {
		if s.Args[0] != "--no-domain" {
			t.Fatalf("%s lacks --no-domain", s.ID)
		}
		if !hasFlag(s.Args, "--timeout") {
			t.Fatalf("%s lacks timeout on %s", s.ID, runtime.GOOS)
		}
	}
	merged := MergeCandidates(NativeScanCandidates(), got, NativeScanCandidates())
	if len(merged) != len(NativeScanCandidates())+len(got) {
		t.Fatalf("merge kept duplicates: %d", len(merged))
	}
}

func TestNativeSidecarAcceptsDeployedChains(t *testing.T) {
	bin := os.Getenv("OFFVEIL_BYEDPI_TEST")
	if bin == "" {
		t.Skip("set OFFVEIL_BYEDPI_TEST to the pinned ByeDPI binary")
	}
	extra, errs := CandidatesFrom(ruleset.MustLoadEmbedded().Doc.Strategies)
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	if err := ValidateNativeArguments(context.Background(), bin, extra...); err != nil {
		t.Fatal(err)
	}
}
