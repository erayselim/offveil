package engine_test

import (
	"os"
	"path/filepath"
	"testing"
)

// Isolate ASN path cache from the developer machine's ProgramData between tests.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "offveil-engine-policy-*")
	if err != nil {
		panic(err)
	}
	_ = os.Setenv("OFFVEIL_POLICY_CACHE", dir)
	_ = os.Setenv("OFFVEIL_DIAG_DIR", filepath.Join(dir, "diagnostics"))
	_ = os.Setenv("OFFVEIL_NETWORK_BG", "0")
	_ = os.Setenv("OFFVEIL_RULESET_SKIP_UPDATE", "1")
	_ = os.Setenv("OFFVEIL_RULESET_CACHE", filepath.Join(dir, "ruleset-cache"))
	_ = os.Setenv("OFFVEIL_SPLIT_TUNNEL_PATH", filepath.Join(dir, "split-tunnel.json"))
	_ = os.Setenv("OFFVEIL_PROTECTION_PATH", filepath.Join(dir, "protection.json"))
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

// uniquePolicyCache isolates network cache files between fixtures.
func uniquePolicyCache(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("OFFVEIL_POLICY_CACHE", dir)
	// Ensure subdirectory exists for OpenASNPathStore.
	_ = os.MkdirAll(filepath.Join(dir), 0o755)
}
