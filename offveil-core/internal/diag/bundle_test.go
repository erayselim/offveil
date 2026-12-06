package diag_test

import (
	"archive/zip"
	"encoding/json"
	"io"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/erayselim/offveil/offveil-core/internal/diag"
)

func TestErrorClassificationSeparatesTunnelFromTUN(t *testing.T) {
	for _, tc := range []struct{ message, want string }{
		{"tunnel: protected path unavailable (IMVU)", "protected_path_unavailable"},
		{"tunnel: sidecar exited", "engine_failed"},
		{"tunnel: warp config HTTP 403", "engine_failed"},
		{"sing-box: start inbound/tun: create adapter", "tun_failed"},
		{"configure TUN interface: failed", "tun_failed"},
		{"open Wintun adapter: failed", "tun_failed"},
	} {
		if got := diag.ClassifyError(tc.message, ""); got != tc.want {
			t.Errorf("%q classified as %q, want %q", tc.message, got, tc.want)
		}
	}
}

func TestConcurrentBundlesAreDistinctAndReadable(t *testing.T) {
	t.Setenv("OFFVEIL_DIAG_DIR", t.TempDir())
	paths := make(chan string, 8)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			meta, err := diag.WriteZip(diag.Input{})
			if err != nil {
				t.Error(err)
				return
			}
			paths <- meta.Path
		}()
	}
	wg.Wait()
	close(paths)
	seen := map[string]bool{}
	for path := range paths {
		if seen[path] {
			t.Errorf("bundle overwritten: %s", path)
		}
		seen[path] = true
		zr, err := zip.OpenReader(path)
		if err != nil {
			t.Error(err)
			continue
		}
		if len(zr.File) != 3 {
			t.Errorf("incomplete bundle: %s", path)
		}
		_ = zr.Close()
	}
	if len(seen) != 8 {
		t.Fatalf("got %d bundles", len(seen))
	}
}

func TestWriteZipOmitsPublicIPAndScrubs(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("OFFVEIL_DIAG_DIR", dir)

	meta, err := diag.WriteZip(diag.Input{
		Network: diag.NetworkInfo{
			ASN:         "9121",
			ISPHint:     "Turk Telekom",
			Fingerprint: "deadbeefdeadbeef",
		},
		Cascade: diag.CascadeInfo{
			State:        "active",
			Protection:   true,
			Summary:      "Aktif · Discord · desync",
			OutboundHint: "desync",
			Health:       "ok",
			Targets: []diag.TargetRow{
				{ID: "discord", Label: "Discord", Outcome: "ok", Path: "desync"},
			},
			LastError: `tun failed open C:\Users\eray\AppData\Local\Temp\x err 203.82.1.1`,
		},
		Probe: &diag.ProbeInfo{
			ASN: "9121",
			Results: []diag.ProbeRow{
				{Target: "discord.com", Class: "dpi_reset", Path: "desync", OK: true},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if meta.Path == "" || meta.SHA256 == "" {
		t.Fatalf("meta: %+v", meta)
	}
	if _, err := os.Stat(meta.Path); err != nil {
		t.Fatal(err)
	}

	zr, err := zip.OpenReader(meta.Path)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()

	var raw []byte
	for _, f := range zr.File {
		if f.Name == "diagnostics.json" {
			rc, err := f.Open()
			if err != nil {
				t.Fatal(err)
			}
			raw, err = io.ReadAll(rc)
			_ = rc.Close()
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	if len(raw) == 0 {
		t.Fatal("diagnostics.json missing")
	}
	body := string(raw)
	if strings.Contains(body, "eray") {
		t.Fatal("username leaked in bundle")
	}
	if strings.Contains(body, "203.82.1.1") {
		t.Fatal("public/literal IP leaked in bundle")
	}
	if !strings.Contains(body, `"asn": "9121"`) {
		t.Fatal("expected ASN in bundle")
	}
	if strings.Contains(strings.ToLower(body), "public_ip") || strings.Contains(body, "PublicIP") {
		t.Fatal("must not include public IP field")
	}

	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	cascade, _ := m["cascade"].(map[string]any)
	if cascade == nil {
		t.Fatal("cascade missing")
	}
	if ec, _ := cascade["error_class"].(string); ec == "" {
		t.Fatal("expected error_class")
	}
}

func TestScrub(t *testing.T) {
	got := diag.Scrub(`fail C:\Users\eray\secret 8.8.8.8`)
	if strings.Contains(got, "eray") || strings.Contains(got, "8.8.8.8") {
		t.Fatalf("scrub failed: %q", got)
	}
}

func TestScrubTreeSidecarPaths(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("OFFVEIL_DIAG_DIR", dir)

	meta, err := diag.WriteZip(diag.Input{
		Network: diag.NetworkInfo{ASN: "9121", Fingerprint: "fp"},
		Cascade: diag.CascadeInfo{
			State: "active", Protection: true, Summary: "Açık", OutboundHint: "tunnel", Health: "ok",
		},
		Sidecars: map[string]any{
			"capture": map[string]any{
				"dll_path": `C:\Users\eray\offveil\offveil-core\wintun.dll`,
			},
			"tunnel": map[string]any{
				"binary_path": `C:\Users\eray\offveil\offveil-core\third_party\sing-box\sing-box.exe`,
				"config_path": `C:\Users\eray\offveil\offveil-core\data\sing-box-tunnel.json`,
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	zr, err := zip.OpenReader(meta.Path)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	var raw []byte
	for _, f := range zr.File {
		if f.Name != "diagnostics.json" {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		raw, err = io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			t.Fatal(err)
		}
	}
	body := string(raw)
	if strings.Contains(body, "eray") {
		t.Fatalf("username leaked in sidecar paths: %s", body)
	}
	if !strings.Contains(body, `C:\\Users\\_`) && !strings.Contains(body, `C:\Users\_`) {
		t.Fatalf("expected scrubbed path placeholder, got: %s", body)
	}
}

func TestWriteZipIncludesSplitTunnelSummaryOnly(t *testing.T) {
	t.Setenv("OFFVEIL_DIAG_DIR", t.TempDir())

	meta, err := diag.WriteZip(diag.Input{
		Network: diag.NetworkInfo{ASN: "9121", Fingerprint: "fp"},
		Cascade: diag.CascadeInfo{
			State: "active", Protection: true, Summary: "Aktif", OutboundHint: "desync", Health: "ok",
		},
		SplitTunnel: &diag.SplitTunnelSummary{
			Mode:     "exclusive",
			AppCount: 3,
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	zr, err := zip.OpenReader(meta.Path)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()

	var diagJSON []byte
	var summaryMD string
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			t.Fatal(err)
		}
		switch f.Name {
		case "diagnostics.json":
			diagJSON = b
		case "summary.md":
			summaryMD = string(b)
		}
	}

	var doc map[string]any
	if err := json.Unmarshal(diagJSON, &doc); err != nil {
		t.Fatal(err)
	}
	st, ok := doc["split_tunnel"].(map[string]any)
	if !ok {
		t.Fatalf("split_tunnel missing in diagnostics.json: %s", string(diagJSON))
	}
	if st["mode"] != "exclusive" || st["app_count"] != float64(3) || len(st) != 2 {
		t.Fatalf("unexpected split_tunnel object: %+v", st)
	}
	if !strings.Contains(summaryMD, "split_tunnel: exclusive (apps=3)") {
		t.Fatalf("expected split_tunnel summary in summary.md: %s", summaryMD)
	}
}
