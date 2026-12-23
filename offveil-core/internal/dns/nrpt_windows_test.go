//go:build windows

package dns

import (
	"errors"
	"testing"

	"golang.org/x/sys/windows/registry"

	"github.com/erayselim/offveil/offveil-core/internal/winreg/regtest"
)

const testNRPTParent = "DnsPolicyConfig"

func testNRPTRoot(t *testing.T) registry.Key {
	t.Helper()
	root := regtest.Hive(t)
	key, _, err := registry.CreateKey(root, testNRPTParent, registry.SET_VALUE)
	if err != nil {
		t.Fatal(err)
	}
	_ = key.Close()
	return root
}

func requireRule(t *testing.T, root registry.Key, path, host string) {
	t.Helper()
	key, err := registry.OpenKey(root, path, registry.QUERY_VALUE)
	if err != nil {
		t.Fatal(err)
	}
	defer key.Close()
	names, _, err := key.GetStringsValue("Name")
	if err != nil || len(names) != 1 || names[0] != NRPTCatchAll {
		t.Fatalf("Name=%v err=%v", names, err)
	}
	server, _, err := key.GetStringValue("GenericDNSServers")
	if err != nil || server != host {
		t.Fatalf("GenericDNSServers=%q err=%v", server, err)
	}
	if v, _, err := key.GetIntegerValue("Version"); err != nil || v != 2 {
		t.Fatalf("Version=%d err=%v", v, err)
	}
	if v, _, err := key.GetIntegerValue("ConfigOptions"); err != nil || v != nrptGenericDNS {
		t.Fatalf("ConfigOptions=%d err=%v", v, err)
	}
}

func TestNRPTRuleDoesNotSurvivePowerLoss(t *testing.T) {
	root := testNRPTRoot(t)
	if err := writeNRPTRule(root, testNRPTParent, []string{NRPTCatchAll}, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	requireRule(t, root, testNRPTParent+`\`+nrptRuleName, "127.0.0.1")
	regtest.RequireVolatile(t, root, testNRPTParent+`\`+nrptRuleName)
}

// Opening an existing permanent key ignores the volatile option, so a rule
// left by an older version has to be replaced, not updated.
func TestNRPTRuleReplacesPermanentLeftover(t *testing.T) {
	root := testNRPTRoot(t)
	rule := testNRPTParent + `\` + nrptRuleName
	old, _, err := registry.CreateKey(root, rule, registry.SET_VALUE)
	if err != nil {
		t.Fatal(err)
	}
	if err := old.SetStringValue("Stale", "1"); err != nil {
		t.Fatal(err)
	}
	_ = old.Close()

	if err := writeNRPTRule(root, testNRPTParent, []string{NRPTCatchAll}, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	requireRule(t, root, rule, "127.0.0.1")
	regtest.RequireVolatile(t, root, rule)
	key, err := registry.OpenKey(root, rule, registry.QUERY_VALUE)
	if err != nil {
		t.Fatal(err)
	}
	defer key.Close()
	if _, _, err := key.GetStringValue("Stale"); !errors.Is(err, registry.ErrNotExist) {
		t.Fatalf("leftover value kept: %v", err)
	}
}

func TestNRPTRuleKeepsParentPermanent(t *testing.T) {
	root := testNRPTRoot(t)
	if err := writeNRPTRule(root, testNRPTParent, []string{NRPTCatchAll}, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	sibling, _, err := registry.CreateKey(root, testNRPTParent+`\sibling`, registry.SET_VALUE)
	if err != nil {
		t.Fatalf("parent no longer accepts permanent rules: %v", err)
	}
	_ = sibling.Close()
}
