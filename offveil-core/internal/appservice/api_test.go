package appservice_test

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/erayselim/offveil/offveil-core/internal/appservice"
	"github.com/erayselim/offveil/offveil-core/internal/cleanup"
	"github.com/erayselim/offveil/offveil-core/internal/engine"
	"github.com/erayselim/offveil/offveil-core/internal/ipc"
	"github.com/erayselim/offveil/offveil-core/internal/splittunnel"
)

func sampleAppPath(name string) string {
	if runtime.GOOS == "windows" {
		return `C:\Apps\` + name + `\` + name + `.exe`
	}
	return "/Applications/" + name + ".app"
}

func newTestAPI(t *testing.T) *appservice.API {
	t.Helper()
	store, err := splittunnel.OpenStore(filepath.Join(t.TempDir(), "split-tunnel.json"))
	if err != nil {
		t.Fatal(err)
	}
	eng := engine.New(cleanup.NewRegistry()).WithVPNCheck(nil).WithSplitTunnelStore(store)
	return &appservice.API{Eng: eng}
}

func TestSplitTunnelGetSetAndStatusSummary(t *testing.T) {
	api := newTestAPI(t)

	got, rpcErr := api.Handle("split_tunnel_get", nil)
	if rpcErr != nil {
		t.Fatalf("split_tunnel_get: %+v", rpcErr)
	}
	cfg, ok := got.(ipc.SplitTunnelConfig)
	if !ok {
		t.Fatalf("unexpected type: %T", got)
	}
	if cfg.Mode != "all" || len(cfg.Apps) != 0 {
		t.Fatalf("unexpected default config: %+v", cfg)
	}

	updated, rpcErr := api.Handle("split_tunnel_set", map[string]any{
		"mode": "exclusive",
		"apps": []any{
			map[string]any{
				"name": "Alpha",
				"path": sampleAppPath("Alpha"),
			},
			map[string]any{
				"name": "Beta",
				"path": sampleAppPath("Beta"),
			},
		},
	})
	if rpcErr != nil {
		t.Fatalf("split_tunnel_set: %+v", rpcErr)
	}
	saved, ok := updated.(ipc.SplitTunnelConfig)
	if !ok {
		t.Fatalf("unexpected type: %T", updated)
	}
	if saved.Mode != "exclusive" || len(saved.Apps) != 2 || saved.Apps[0].ID == "" {
		t.Fatalf("unexpected saved config: %+v", saved)
	}

	stRaw, rpcErr := api.Handle("status", nil)
	if rpcErr != nil {
		t.Fatalf("status: %+v", rpcErr)
	}
	st, ok := stRaw.(*ipc.Status)
	if !ok || st.SplitTunnel == nil {
		t.Fatalf("expected SplitTunnel summary in status, got %+v", stRaw)
	}
	if st.SplitTunnel.Mode != "exclusive" || st.SplitTunnel.AppCount != 2 {
		t.Fatalf("unexpected status summary: %+v", st.SplitTunnel)
	}
}

func TestSplitTunnelSetValidation(t *testing.T) {
	api := newTestAPI(t)

	cases := []struct {
		name   string
		params map[string]any
	}{
		{
			name:   "nil params",
			params: nil,
		},
		{
			name:   "missing mode",
			params: map[string]any{"apps": []any{}},
		},
		{
			name:   "invalid mode",
			params: map[string]any{"mode": "unknown", "apps": []any{}},
		},
		{
			name: "unknown field",
			params: map[string]any{
				"mode":  "all",
				"extra": true,
			},
		},
		{
			name: "relative path",
			params: map[string]any{
				"mode": "inclusive",
				"apps": []any{
					map[string]any{"name": "Rel", "path": "relative/app.exe"},
				},
			},
		},
		{
			name: "oversized name",
			params: map[string]any{
				"mode": "inclusive",
				"apps": []any{
					map[string]any{"name": strings.Repeat("a", 300), "path": sampleAppPath("Long")},
				},
			},
		},
		{
			name: "oversized path",
			params: map[string]any{
				"mode": "inclusive",
				"apps": []any{
					map[string]any{"name": "LongPath", "path": sampleAppPath("A") + strings.Repeat("b", 4100)},
				},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, rpcErr := api.Handle("split_tunnel_set", tc.params)
			if rpcErr == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
			if rpcErr.Code != ipc.CodeBadRequest {
				t.Fatalf("expected bad_request, got %+v", rpcErr)
			}
		})
	}
}

func TestFullProtectionSetValidatesAndStores(t *testing.T) {
	path := filepath.Join(t.TempDir(), "protection.json")
	t.Setenv("OFFVEIL_PROTECTION_PATH", path)
	api := newTestAPI(t)
	for _, params := range []map[string]any{nil, {}, {"enabled": "yes"}, {"enabled": nil}} {
		if _, rpcErr := api.Handle("full_protection_set", params); rpcErr == nil || rpcErr.Code != ipc.CodeBadRequest {
			t.Fatalf("params %v: %+v", params, rpcErr)
		}
	}
	if _, err := os.Stat(path); err == nil {
		t.Fatal("a rejected request was stored")
	}
	got, rpcErr := api.Handle("full_protection_set", map[string]any{"enabled": true})
	if reply, ok := got.(map[string]any); rpcErr != nil || !ok || reply["enabled"] != true {
		t.Fatalf("reply=%v err=%+v", got, rpcErr)
	}
	if raw, err := os.ReadFile(path); err != nil || !strings.Contains(string(raw), "true") {
		t.Fatalf("stored=%q err=%v", raw, err)
	}
}
