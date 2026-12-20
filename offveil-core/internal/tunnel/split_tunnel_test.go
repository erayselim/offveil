package tunnel

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/erayselim/offveil/offveil-core/internal/sidecar"
	"github.com/erayselim/offveil/offveil-core/internal/splittunnel"
	"golang.org/x/net/proxy"
)

func nativeSingBoxBin(t *testing.T) string {
	t.Helper()
	v := strings.TrimSpace(os.Getenv("OFFVEIL_SINGBOX_TEST"))
	if v == "" {
		t.Skip("set OFFVEIL_SINGBOX_TEST=1 or path to sing-box binary")
	}
	if v == "1" || strings.EqualFold(v, "true") {
		if loc, err := sidecar.Locate(sidecar.SingBox); err == nil && loc != "" {
			return loc
		}
		name := "sing-box"
		if runtime.GOOS == "windows" {
			name = "sing-box.exe"
		}
		for _, candidate := range []string{
			filepath.Join("..", "..", name),
			filepath.Join("..", "..", "third_party", "sing-box", name),
		} {
			if abs, err := filepath.Abs(candidate); err == nil {
				if info, statErr := os.Stat(abs); statErr == nil && !info.IsDir() {
					return abs
				}
			}
		}
		t.Fatalf("OFFVEIL_SINGBOX_TEST=%q set but local %s binary not found", v, name)
	}
	return v
}

func TestSelectiveConfigSplitTunnelModesAndPrecedence(t *testing.T) {
	t.Run("all-mode-identical-to-default", func(t *testing.T) {
		baseParams := selectiveParams(nil)
		baseBuild, err := BuildSingBox(baseParams)
		if err != nil {
			t.Fatal(err)
		}
		allParams := selectiveParams(nil)
		allParams.SplitTunnelMode = "all"
		allParams.SplitRuleSetPath = `/tmp/ignored.json`
		allBuild, err := BuildSingBox(allParams)
		if err != nil {
			t.Fatal(err)
		}
		if string(baseBuild.JSON) != string(allBuild.JSON) {
			t.Fatalf("mode=all config diverged from default:\nbase=%s\nall=%s", baseBuild.JSON, allBuild.JSON)
		}
		cfg := decodeConfig(t, allBuild.JSON)
		route := cfg["route"].(map[string]any)
		if _, has := route["find_process"]; has {
			t.Fatal("mode=all must not set find_process")
		}
		if _, has := route["rule_set"]; has {
			t.Fatal("mode=all must not define rule_set")
		}
	})

	t.Run("exclusive-and-inclusive-precedence-and-socks-isolation", func(t *testing.T) {
		for _, mode := range []string{"exclusive", "inclusive"} {
			t.Run(mode, func(t *testing.T) {
				p := selectiveParams(selectiveTestWARP(t))
				p.DesyncFallback = true
				p.QuicRejectAll = true
				p.SplitTunnelMode = mode
				p.SplitRuleSetPath = filepath.Join(t.TempDir(), "split-apps.json")

				build, err := BuildSingBox(p)
				if err != nil {
					t.Fatal(err)
				}
				cfg := decodeConfig(t, build.JSON)
				route := cfg["route"].(map[string]any)
				if route["find_process"] != true {
					t.Fatalf("expected route.find_process=true, got %v", route["find_process"])
				}
				ruleSets, ok := route["rule_set"].([]any)
				if !ok || len(ruleSets) != 1 {
					t.Fatalf("expected 1 rule_set, got %+v", route["rule_set"])
				}
				rs := ruleSets[0].(map[string]any)
				if rs["type"] != "local" || rs["tag"] != splitRuleSetTag || rs["format"] != "source" || rs["path"] != p.SplitRuleSetPath {
					t.Fatalf("unexpected rule_set entry: %+v", rs)
				}

				rules := route["rules"].([]any)
				excludeAt, splitAt, fallbackAt, quicAt, desyncAt := -1, -1, -1, -1, -1
				for i, r := range rules {
					rule := r.(map[string]any)
					if reflect.DeepEqual(rule["domain_suffix"], []any{"games.test"}) && rule["outbound"] == "direct" {
						excludeAt = i
					}
					if mode == "exclusive" &&
						reflect.DeepEqual(rule["inbound"], []any{"tun-in"}) &&
						reflect.DeepEqual(rule["rule_set"], []any{splitRuleSetTag}) &&
						rule["outbound"] == "direct" {
						splitAt = i
					}
					if mode == "inclusive" &&
						rule["type"] == "logical" &&
						rule["mode"] == "and" &&
						rule["outbound"] == "direct" {
						sub, _ := rule["rules"].([]any)
						if len(sub) == 2 {
							r0, _ := sub[0].(map[string]any)
							r1, _ := sub[1].(map[string]any)
							if reflect.DeepEqual(r0["inbound"], []any{"tun-in"}) &&
								reflect.DeepEqual(r1["rule_set"], []any{splitRuleSetTag}) &&
								r1["invert"] == true {
								splitAt = i
							}
						}
					}
					if fallbackAt < 0 && rule["action"] == "route-options" && rule["tls_record_fragment"] == true {
						fallbackAt = i
					}
					if quicAt < 0 && rule["protocol"] == "quic" {
						quicAt = i
					}
					if rule["outbound"] == PathDesync && rule["network"] == "tcp" && rule["domain_suffix"] == nil {
						desyncAt = i
					}
				}
				if excludeAt < 0 || splitAt != excludeAt+1 || fallbackAt <= splitAt || quicAt <= fallbackAt || desyncAt <= quicAt {
					t.Fatalf("invalid rule precedence for %s: exclude=%d split=%d fallback=%d quic=%d desync=%d",
						mode, excludeAt, splitAt, fallbackAt, quicAt, desyncAt)
				}
			})
		}
	})

	t.Run("validation-errors", func(t *testing.T) {
		p := selectiveParams(nil)
		p.SplitTunnelMode = "invalid-mode"
		if _, err := BuildSingBox(p); err == nil {
			t.Fatal("expected unknown split-tunnel mode to fail")
		}
		p.SplitTunnelMode = "exclusive"
		p.SplitRuleSetPath = ""
		if _, err := BuildSingBox(p); err == nil {
			t.Fatal("expected active split-tunnel without SplitRuleSetPath to fail")
		}
	})
}

func TestClashControlSyncSplitConnections(t *testing.T) {
	const secret = "test-secret"
	var (
		mu             sync.Mutex
		closedIDs      []string
		closedAllCount int
		failList       bool
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+secret {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/connections":
			if failList {
				http.Error(w, "boom", http.StatusInternalServerError)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"connections": []map[string]any{
					// Should be closed: tun-in on desync, now should bypass.
					{
						"id":       "conn-close-to-direct",
						"metadata": map[string]any{"type": "tun/tun-in", "processPath": "/Applications/Bypass.app/Contents/MacOS/Bypass (eray)"},
						"chains":   []string{"desync"},
						"rule":     "port=443 => route(desync)",
					},
					// Should stay: tun-in already direct and should bypass.
					{
						"id":       "conn-already-direct",
						"metadata": map[string]any{"type": "tun/tun-in", "processPath": "/Applications/Bypass.app/Contents/MacOS/Bypass (501)"},
						"chains":   []string{"direct"},
						"rule":     "rule_set=split-apps => route(direct)",
					},
					// Should be closed: tun-in currently direct via split rule, now should NOT bypass.
					{
						"id":       "conn-close-to-desync",
						"metadata": map[string]any{"type": "tun/tun-in", "processPath": "/Applications/Tunnel.app/Contents/MacOS/Tunnel (eray)"},
						"chains":   []string{"direct"},
						"rule":     "rule_set=split-apps => route(direct)",
					},
					// A selected app may legitimately use a direct exclusion or UDP.
					{"id": "excluded", "metadata": map[string]any{"type": "tun/tun-in", "processPath": "/Applications/Tunnel.app/Contents/MacOS/Tunnel"}, "chains": []string{"direct"}, "rule": "domain_suffix=example.com => route(direct)"},
					{"id": "direct-udp", "metadata": map[string]any{"type": "tun/tun-in", "processPath": "/Applications/Tunnel.app/Contents/MacOS/Tunnel"}, "chains": []string{"direct"}, "rule": "final"},
					// Should stay: tun-in private IP direct connection.
					{
						"id":       "conn-private-ip",
						"metadata": map[string]any{"type": "tun/tun-in", "processPath": "/Applications/Tunnel.app/Contents/MacOS/Tunnel"},
						"chains":   []string{"direct"},
						"rule":     "ip_is_private=true => route(direct)",
					},
					// Should NEVER be touched: socks-in internal probe connection.
					{
						"id":       "conn-socks-probe",
						"metadata": map[string]any{"type": "socks/socks-in", "processPath": "/Applications/Bypass.app/Contents/MacOS/Bypass"},
						"chains":   []string{"desync"},
						"rule":     "port=443 => route(desync)",
					},
					// Bare UID with no executable path -> normalized to "".
					{
						"id":       "conn-bare-uid",
						"metadata": map[string]any{"type": "tun/tun-in", "processPath": "501"},
						"chains":   []string{"desync"},
						"rule":     "port=443 => route(desync)",
					},
				},
			})
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/connections/"):
			closedIDs = append(closedIDs, strings.TrimPrefix(r.URL.Path, "/connections/"))
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodDelete && r.URL.Path == "/connections":
			closedAllCount++
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	ctrl := &clashControl{
		addr:   strings.TrimPrefix(srv.URL, "http://"),
		secret: secret,
	}
	sess := &selectiveSession{cfg: Config{clash: ctrl}}

	stats, err := sess.SplitStats(context.Background(), func(path string) bool { return strings.Contains(path, "Bypass.app") })
	if err != nil || stats.Active != 7 || stats.Matched != 2 || stats.Unresolved != 1 || stats.MatchedBypassed != 1 {
		t.Fatalf("counts=%+v err=%v", stats, err)
	}
	var seenPaths []string
	err = sess.SyncSplitConnections(context.Background(), func(procPath string) bool {
		seenPaths = append(seenPaths, procPath)
		return strings.HasPrefix(procPath, "/Applications/Bypass.app/")
	})
	if err != nil {
		t.Fatal(err)
	}

	mu.Lock()
	gotClosed := append([]string(nil), closedIDs...)
	gotAll := closedAllCount
	mu.Unlock()

	wantClosed := []string{"conn-close-to-direct", "conn-close-to-desync"}
	if !reflect.DeepEqual(gotClosed, wantClosed) {
		t.Fatalf("closed IDs = %v, want %v (seenPaths=%v)", gotClosed, wantClosed, seenPaths)
	}
	if gotAll != 0 {
		t.Fatalf("expected 0 closeAll fallback calls, got %d", gotAll)
	}
	for _, p := range seenPaths {
		if strings.Contains(p, " (") || p == "501" {
			t.Fatalf("processPath not normalized: %q", p)
		}
	}

	// A control failure must never terminate unrelated traffic.
	mu.Lock()
	failList = true
	mu.Unlock()
	if err := sess.SyncSplitConnections(context.Background(), func(string) bool { return false }); err == nil {
		t.Fatal("expected list failure")
	}
	mu.Lock()
	gotAll = closedAllCount
	mu.Unlock()
	if gotAll != 0 {
		t.Fatalf("unexpected global disconnects: %d", gotAll)
	}
}

func TestNativeSplitTunnelConfigCheck(t *testing.T) {
	bin := nativeSingBoxBin(t)
	dir := t.TempDir()
	emptyRS := filepath.Join(dir, "empty.json")
	if err := splittunnel.WriteRuleSetFile(emptyRS, splittunnel.Config{Mode: splittunnel.ModeInclusive}, nil); err != nil {
		t.Fatal(err)
	}
	appPath := "/Applications/Demo.app"
	if runtime.GOOS == "windows" {
		appPath = `C:\Apps\Demo\demo.exe`
	}
	populatedRS := filepath.Join(dir, "populated.json")
	if err := splittunnel.WriteRuleSetFile(populatedRS, splittunnel.Config{
		Mode: splittunnel.ModeExclusive,
		Apps: []splittunnel.AppEntry{{Name: "Demo", Path: appPath}},
	}, nil); err != nil {
		t.Fatal(err)
	}

	for name, tc := range map[string]struct {
		mode string
		rs   string
		warp *WARPProfile
	}{
		"exclusive-local":       {mode: "exclusive", rs: populatedRS},
		"inclusive-local-empty": {mode: "inclusive", rs: emptyRS},
		"exclusive-with-tunnel": {mode: "exclusive", rs: populatedRS, warp: selectiveTestWARP(t)},
		"inclusive-with-tunnel": {mode: "inclusive", rs: populatedRS, warp: selectiveTestWARP(t)},
	} {
		t.Run(name, func(t *testing.T) {
			p := selectiveParams(tc.warp)
			p.SplitTunnelMode = tc.mode
			p.SplitRuleSetPath = tc.rs
			if tc.warp == nil {
				p.ClashController, p.ClashSecret = "127.0.0.1:19091", "secret"
			}
			build, err := BuildSingBox(p)
			if err != nil {
				t.Fatal(err)
			}
			cfgPath := filepath.Join(t.TempDir(), "sing-box.json")
			if err := os.WriteFile(cfgPath, build.JSON, 0o600); err != nil {
				t.Fatal(err)
			}
			if out, err := exec.Command(bin, "check", "-c", cfgPath).CombinedOutput(); err != nil {
				t.Fatalf("sing-box check failed: %v\n%s", err, out)
			}
		})
	}
}

func TestNativeSplitTunnelLocalRuleSetHotReload(t *testing.T) {
	bin := nativeSingBoxBin(t)
	exePath, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	// Start a local target server; matched processes route via "direct" (succeeds),
	// unmatched processes route via "blocked" (rejected).
	targetLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer targetLn.Close()
	go func() {
		for {
			c, err := targetLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.WriteString(conn, "ok")
			}(c)
		}
	}()

	freePort := func() int {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := ln.Addr().(*net.TCPAddr).Port
		_ = ln.Close()
		return port
	}
	socksPort := freePort()
	dir := t.TempDir()
	rsPath := filepath.Join(dir, "split-apps.json")

	// Start with an empty rule-set: our test binary does NOT match -> blocked.
	if err := splittunnel.WriteRuleSetFile(rsPath, splittunnel.Config{
		Mode: splittunnel.ModeExclusive,
	}, nil); err != nil {
		t.Fatal(err)
	}

	cfgObj := map[string]any{
		"log": map[string]any{"level": "warn"},
		"inbounds": []any{
			map[string]any{"type": "socks", "tag": "socks-in", "listen": "127.0.0.1", "listen_port": socksPort},
		},
		"outbounds": []any{
			map[string]any{"type": "direct", "tag": "direct"},
			map[string]any{"type": "block", "tag": "blocked"},
		},
		"route": map[string]any{
			"find_process": true,
			"final":        "blocked",
			"rule_set": []any{
				map[string]any{"type": "local", "tag": splitRuleSetTag, "format": "source", "path": rsPath},
			},
			"rules": []any{
				map[string]any{"rule_set": []string{splitRuleSetTag}, "outbound": "direct"},
			},
		},
	}
	rawCfg, err := json.MarshalIndent(cfgObj, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "sing-box.json")
	if err := os.WriteFile(cfgPath, rawCfg, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(bin, "check", "-c", cfgPath).CombinedOutput(); err != nil {
		t.Fatalf("sing-box check failed: %v\n%s", err, out)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "run", "-c", cfgPath)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	pid := cmd.Process.Pid
	defer func() {
		cancel()
		_ = cmd.Wait()
	}()

	socksAddr := net.JoinHostPort("127.0.0.1", strings.Split((&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: socksPort}).String(), ":")[1])
	waitReady := time.Now().Add(5 * time.Second)
	for time.Now().Before(waitReady) {
		c, dialErr := net.DialTimeout("tcp4", socksAddr, 100*time.Millisecond)
		if dialErr == nil {
			_ = c.Close()
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	dialTarget := func() bool {
		dialer, err := proxy.SOCKS5("tcp", socksAddr, nil, proxy.Direct)
		if err != nil {
			return false
		}
		conn, err := dialer.Dial("tcp", targetLn.Addr().String())
		if err != nil {
			return false
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
		buf := make([]byte, 2)
		_, err = io.ReadFull(conn, buf)
		return err == nil && string(buf) == "ok"
	}

	if dialTarget() {
		t.Fatal("expected connection to be blocked before test executable is added to split-apps.json")
	}

	// Atomically update split-apps.json with our test executable; fswatch should hot-reload.
	if err := splittunnel.WriteRuleSetFile(rsPath, splittunnel.Config{
		Mode: splittunnel.ModeExclusive,
		Apps: []splittunnel.AppEntry{{Name: "Self", Path: exePath}},
	}, nil); err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(5 * time.Second)
	allowed := false
	for time.Now().Before(deadline) {
		if dialTarget() {
			allowed = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !allowed {
		t.Fatal("LocalRuleSet did not hot-reload added process path")
	}

	// Remove executable again; fswatch should hot-reload back to blocked with the same PID.
	if err := splittunnel.WriteRuleSetFile(rsPath, splittunnel.Config{
		Mode: splittunnel.ModeExclusive,
	}, nil); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(5 * time.Second)
	blockedAgain := false
	for time.Now().Before(deadline) {
		if !dialTarget() {
			blockedAgain = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !blockedAgain {
		t.Fatal("LocalRuleSet did not hot-reload removal of process path")
	}
	if cmd.Process.Pid != pid {
		t.Fatalf("sing-box PID changed unexpectedly: %d -> %d", pid, cmd.Process.Pid)
	}

	// Also verify local-only selective gateway starts Clash API when split tunneling is active
	// and serves SyncSplitConnections without WARP/Reality.
	rsLocal := filepath.Join(dir, "local-selective-split.json")
	if err := splittunnel.WriteRuleSetFile(rsLocal, splittunnel.Config{
		Mode: splittunnel.ModeInclusive,
	}, nil); err != nil {
		t.Fatal(err)
	}
	selSess, err := Start(Config{
		Selective:        true,
		BinaryPath:       bin,
		DataDir:          t.TempDir(),
		ListenIP:         "127.0.0.1",
		ListenPort:       freePort(),
		DesyncSOCKS:      net.JoinHostPort("127.0.0.1", "18198"),
		SplitTunnelMode:  "inclusive",
		SplitRuleSetPath: rsLocal,
	})
	if err != nil {
		t.Fatalf("local-only selective split gateway start: %v", err)
	}
	defer selSess.Close()
	sel := selSess.(SelectiveSession)
	if sel.TunnelAvailable() {
		t.Fatal("local-only split gateway must not report remote tunnel available")
	}
	live := sel.(interface{ ReloadSplitRules(context.Context) error })
	if err := os.WriteFile(rsLocal, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := live.ReloadSplitRules(context.Background()); err == nil {
		t.Fatal("gateway accepted invalid rules")
	}
	if err := splittunnel.WriteRuleSetFile(rsLocal, splittunnel.Config{Mode: splittunnel.ModeInclusive, Apps: []splittunnel.AppEntry{{Path: exePath}}}, nil); err != nil {
		t.Fatal(err)
	}
	if err := live.ReloadSplitRules(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := sel.SyncSplitConnections(context.Background(), func(string) bool { return false }); err != nil {
		t.Fatalf("SyncSplitConnections on local-only split gateway failed: %v", err)
	}
}
