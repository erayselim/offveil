package tunnel

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/proxy"
)

func selectiveTestWARP(t *testing.T) *WARPProfile {
	t.Helper()
	keys, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	peer, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	return &WARPProfile{PrivateKey: keys.Private, PeerPublicKey: peer.Public, AddressIPv4: "172.16.0.2", AddressIPv6: "2606:4700:110::2", EndpointIPv4: "162.159.192.1:2408"}
}

func selectiveParams(warp *WARPProfile) BuildParams {
	p := BuildParams{Selective: true, Provider: ProviderDesync, EnableTUN: true, DNSAddress: "127.0.0.1:53", EgressInterface: "Ethernet",
		Groups:          []GroupRoute{{ID: "chat", DomainSuffix: []string{"chat.test"}}, {ID: "news", DomainSuffix: []string{"news.test"}}},
		GroupPaths:      map[string]string{"news": PathTunnel},
		ExcludeSuffixes: []string{"games.test"}}
	if warp != nil {
		p.Provider, p.WARP = ProviderWARP, warp
		p.ClashController, p.ClashSecret = "127.0.0.1:19090", "secret"
	}
	return p
}

func decodeConfig(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestSelectiveConfigNeverFullTunnels(t *testing.T) {
	for name, warp := range map[string]*WARPProfile{"local": nil, "with-tunnel": selectiveTestWARP(t)} {
		t.Run(name, func(t *testing.T) {
			build, err := BuildSingBox(selectiveParams(warp))
			if err != nil {
				t.Fatal(err)
			}
			cfg := decodeConfig(t, build.JSON)
			route := cfg["route"].(map[string]any)
			if route["final"] != "direct" {
				t.Fatalf("final=%v", route["final"])
			}
			if cfg["dns"].(map[string]any)["strategy"] != "ipv4_only" {
				t.Fatal("selective DNS must stay IPv4-only")
			}
			var tun map[string]any
			for _, in := range cfg["inbounds"].([]any) {
				if m := in.(map[string]any); m["type"] == "tun" {
					tun = m
				}
			}
			if tun == nil || !reflect.DeepEqual(tun["route_address"], []any{"0.0.0.0/1", "128.0.0.0/1"}) || len(tun["address"].([]any)) != 1 {
				t.Fatalf("TUN must capture IPv4 only: %+v", tun)
			}
			for _, raw := range tun["route_exclude_address"].([]any) {
				if strings.Contains(raw.(string), ":") {
					t.Fatalf("IPv6 exclusion on an IPv4-only TUN: %v", raw)
				}
			}
			if int(tun["mtu"].(float64)) != defaultTUNMTU {
				t.Fatalf("mtu=%v", tun["mtu"])
			}
			rules := route["rules"].([]any)
			sniff := rules[0].(map[string]any)
			if sniff["action"] != "sniff" || sniff["timeout"] != "100ms" {
				t.Fatalf("expected 100ms sniff rule first: %+v", sniff)
			}
			excludeAt, desyncAt := -1, -1
			for i, r := range rules {
				rule := r.(map[string]any)
				if reflect.DeepEqual(rule["domain_suffix"], []any{"games.test"}) && rule["outbound"] == "direct" {
					excludeAt = i
				}
				if rule["outbound"] == PathDesync && rule["network"] == "tcp" {
					desyncAt = i
				}
				if rule["protocol"] == "quic" {
					t.Fatalf("QUIC must not be rejected by default: %v", rule)
				}
				if rule["outbound"] == PathTunnel {
					t.Fatalf("no rule may send traffic to the tunnel directly: %v", rule)
				}
			}
			if excludeAt < 0 || desyncAt < excludeAt || desyncAt != len(rules)-1 {
				t.Fatalf("exclude=%d desync=%d rules=%d", excludeAt, desyncAt, len(rules))
			}
			selectors := 0
			for _, o := range cfg["outbounds"].([]any) {
				m := o.(map[string]any)
				if m["type"] == "selector" {
					selectors++
					if m["tag"] == "sel-news-tcp" && m["default"] != PathTunnel || m["tag"] == "sel-chat-tcp" && m["default"] != PathDesync || m["tag"] == "sel-chat-udp" && m["default"] != "direct" {
						t.Fatalf("selector default: %+v", m)
					}
				}
			}
			if warp == nil && (selectors != 0 || cfg["experimental"] != nil || cfg["endpoints"] != nil) {
				t.Fatal("local gateway must not carry tunnel selectors")
			}
			if warp != nil && (selectors != 4 || cfg["experimental"] == nil || cfg["endpoints"] == nil) {
				t.Fatalf("selectors=%d", selectors)
			}
		})
	}
}

func TestSelectiveConfigRejectsUnsafeControl(t *testing.T) {
	p := selectiveParams(selectiveTestWARP(t))
	p.ClashController = "0.0.0.0:9090"
	if _, err := BuildSingBox(p); err == nil {
		t.Fatal("non-loopback selector control accepted")
	}
	p.ClashController, p.ClashSecret = "127.0.0.1:9090", ""
	if _, err := BuildSingBox(p); err == nil {
		t.Fatal("selector control without secret accepted")
	}
}

func TestWARPEndpointCandidatesCoverPortsAndKeepRememberedFirst(t *testing.T) {
	got := WARPEndpointCandidates(&WARPProfile{EndpointIPv4: "162.159.192.9:2408"}, "162.159.193.10:4500")
	if got[0] != "162.159.193.10:4500" || got[1] != "162.159.192.9:2408" {
		t.Fatalf("order: %v", got[:2])
	}
	seen := map[string]bool{}
	for _, endpoint := range got {
		if seen[endpoint] {
			t.Fatalf("duplicate %s", endpoint)
		}
		seen[endpoint] = true
	}
	for _, port := range []string{":2408", ":500", ":1701", ":4500"} {
		if !seen["162.159.192.1"+port] {
			t.Fatalf("missing port %s", port)
		}
	}
}

func TestNativeSelectorSwitchKeepsGatewayRunning(t *testing.T) {
	bin := os.Getenv("OFFVEIL_SINGBOX_TEST")
	if bin == "" {
		t.Skip("set OFFVEIL_SINGBOX_TEST to the pinned sing-box binary")
	}
	warp := selectiveTestWARP(t)
	warp.EndpointIPv4 = "127.0.0.1:9"
	cfg := Config{Selective: true, BinaryPath: bin, DataDir: t.TempDir(), ListenIP: "127.0.0.1", ListenPort: 18197,
		DesyncSOCKS: "127.0.0.1:18198", DNSAddress: "", TunnelProvider: ProviderWARP, WARPProfile: warp,
		Groups:             []GroupRoute{{ID: "chat", DomainSuffix: []string{"chat.test"}}},
		QuicRejectSuffixes: []string{"chat.test"}}
	s, err := Start(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	sel := s.(SelectiveSession)
	pid := s.Info().PID
	if !sel.TunnelAvailable() || sel.GroupPaths()["chat"] != PathDesync {
		t.Fatalf("initial: %+v", s.Info())
	}
	ctx := t.Context()
	if err := sel.SetGroupPath(ctx, "chat", PathTunnel); err != nil {
		t.Fatal(err)
	}
	if err := sel.SetGroupPath(ctx, "chat", PathDesync); err != nil {
		t.Fatal(err)
	}
	if err := sel.SetGroupPath(ctx, "missing", PathTunnel); err == nil {
		t.Fatal("unknown group accepted")
	}
	if info := s.Info(); !info.Up || info.PID != pid || info.GroupPaths["chat"] != PathDesync {
		t.Fatalf("gateway restarted or path lost: %+v", info)
	}
}

func TestSelectiveConfigQuicSelectorsAndNon443GroupTCP(t *testing.T) {
	t.Run("local-only", func(t *testing.T) {
		p := selectiveParams(nil)
		p.QuicRejectSuffixes = []string{"chat.test", "news.test"}
		build, err := BuildSingBox(p)
		if err != nil {
			t.Fatal(err)
		}
		cfg := decodeConfig(t, build.JSON)
		rules := cfg["route"].(map[string]any)["rules"].([]any)
		var sawQuicReject, sawGroupTCP bool
		for _, r := range rules {
			rule := r.(map[string]any)
			if rule["protocol"] == "quic" && rule["action"] == "reject" && rule["method"] == "drop" {
				sawQuicReject = true
			}
			if reflect.DeepEqual(rule["domain_suffix"], []any{"chat.test"}) && rule["network"] == "tcp" && rule["outbound"] == PathDesync {
				sawGroupTCP = true
			}
		}
		if !sawQuicReject || !sawGroupTCP {
			t.Fatalf("local config missing selective QUIC reject (%v) or non-443 group TCP (%v)", sawQuicReject, sawGroupTCP)
		}
	})

	t.Run("with-tunnel", func(t *testing.T) {
		p := selectiveParams(selectiveTestWARP(t))
		p.QuicRejectSuffixes = []string{"chat.test", "news.test"}
		build, err := BuildSingBox(p)
		if err != nil {
			t.Fatal(err)
		}
		cfg := decodeConfig(t, build.JSON)
		var sawBlock bool
		selectors := map[string]map[string]any{}
		for _, o := range cfg["outbounds"].([]any) {
			m := o.(map[string]any)
			if m["type"] == "block" && m["tag"] == quicDropTag {
				sawBlock = true
			}
			if m["type"] == "selector" {
				selectors[m["tag"].(string)] = m
			}
		}
		if !sawBlock {
			t.Fatal("missing quic-drop block outbound")
		}
		if sel := selectors["sel-chat-quic"]; sel == nil || sel["default"] != quicDropTag {
			t.Fatalf("desync group QUIC selector must default to quic-drop: %+v", sel)
		}
		if sel := selectors["sel-news-quic"]; sel == nil || sel["default"] != PathTunnel {
			t.Fatalf("tunneled group QUIC selector must default to tunnel: %+v", sel)
		}
		rules := cfg["route"].(map[string]any)["rules"].([]any)
		excludeAt, chatQuicAt, chatUDPAt := -1, -1, -1
		for i, r := range rules {
			rule := r.(map[string]any)
			if reflect.DeepEqual(rule["domain_suffix"], []any{"games.test"}) && rule["outbound"] == "direct" {
				excludeAt = i
			}
			if rule["protocol"] == "quic" && rule["outbound"] == "sel-chat-quic" {
				chatQuicAt = i
			}
			if rule["network"] == "udp" && rule["outbound"] == "sel-chat-udp" {
				chatUDPAt = i
			}
			if rule["protocol"] == "quic" && rule["action"] == "reject" {
				t.Fatalf("group QUIC must route via selector rather than static reject: %+v", rule)
			}
		}
		if excludeAt < 0 || chatQuicAt <= excludeAt || chatUDPAt <= chatQuicAt {
			t.Fatalf("rule order invalid: exclude=%d quic=%d udp=%d", excludeAt, chatQuicAt, chatUDPAt)
		}
	})
}

func TestSelectiveConfigQuicRejectAllRespectsExclusionsAndTunneledGroups(t *testing.T) {
	t.Run("local-only", func(t *testing.T) {
		p := selectiveParams(nil)
		p.QuicRejectAll = true
		build, err := BuildSingBox(p)
		if err != nil {
			t.Fatal(err)
		}
		cfg := decodeConfig(t, build.JSON)
		rules := cfg["route"].(map[string]any)["rules"].([]any)
		excludeAt, quicAt, desyncAt := -1, -1, -1
		for i, r := range rules {
			rule := r.(map[string]any)
			if reflect.DeepEqual(rule["domain_suffix"], []any{"games.test"}) && rule["outbound"] == "direct" {
				excludeAt = i
			}
			if rule["protocol"] == "quic" && rule["action"] == "reject" && rule["method"] == "drop" && rule["domain_suffix"] == nil && int(rule["ip_version"].(float64)) == 4 {
				quicAt = i
			}
			if rule["outbound"] == PathDesync && rule["network"] == "tcp" && rule["domain_suffix"] == nil {
				desyncAt = i
			}
		}
		if excludeAt < 0 || quicAt <= excludeAt || desyncAt <= quicAt {
			t.Fatalf("invalid general QUIC reject rule order: exclude=%d quic=%d desync=%d", excludeAt, quicAt, desyncAt)
		}
	})

	t.Run("with-tunnel", func(t *testing.T) {
		p := selectiveParams(selectiveTestWARP(t))
		p.QuicRejectAll = true
		build, err := BuildSingBox(p)
		if err != nil {
			t.Fatal(err)
		}
		cfg := decodeConfig(t, build.JSON)
		selectors := map[string]map[string]any{}
		for _, o := range cfg["outbounds"].([]any) {
			m := o.(map[string]any)
			if m["type"] == "selector" {
				selectors[m["tag"].(string)] = m
			}
		}
		if sel := selectors["sel-chat-quic"]; sel == nil || sel["default"] != quicDropTag {
			t.Fatalf("desync group QUIC selector must default to quic-drop: %+v", sel)
		}
		if sel := selectors["sel-news-quic"]; sel == nil || sel["default"] != PathTunnel {
			t.Fatalf("tunneled group QUIC selector must default to tunnel: %+v", sel)
		}
		rules := cfg["route"].(map[string]any)["rules"].([]any)
		excludeAt, newsQuicAt, catchAllQuicAt, desyncAt := -1, -1, -1, -1
		for i, r := range rules {
			rule := r.(map[string]any)
			if reflect.DeepEqual(rule["domain_suffix"], []any{"games.test"}) && rule["outbound"] == "direct" {
				excludeAt = i
			}
			if rule["protocol"] == "quic" && rule["outbound"] == "sel-news-quic" {
				newsQuicAt = i
			}
			if rule["protocol"] == "quic" && rule["action"] == "reject" && rule["method"] == "drop" && rule["domain_suffix"] == nil {
				catchAllQuicAt = i
			}
			if rule["outbound"] == PathDesync && rule["network"] == "tcp" && rule["domain_suffix"] == nil {
				desyncAt = i
			}
		}
		if excludeAt < 0 || newsQuicAt <= excludeAt || catchAllQuicAt <= newsQuicAt || desyncAt <= catchAllQuicAt {
			t.Fatalf("invalid tunnel QUIC rule order: exclude=%d newsQuic=%d catchAll=%d desync=%d", excludeAt, newsQuicAt, catchAllQuicAt, desyncAt)
		}
	})
}

func TestNativeSelectiveConfig(t *testing.T) {
	bin := os.Getenv("OFFVEIL_SINGBOX_TEST")
	if bin == "" {
		t.Skip("set OFFVEIL_SINGBOX_TEST to the pinned sing-box binary")
	}
	for name, tc := range map[string]struct {
		warp         *WARPProfile
		quicAll      bool
		fallback     bool
		peerOverride string
	}{
		"local":                       {warp: nil, quicAll: false},
		"with-tunnel":                 {warp: selectiveTestWARP(t), quicAll: false},
		"local-quic-all":              {warp: nil, quicAll: true},
		"with-tunnel-quic-all":        {warp: selectiveTestWARP(t), quicAll: true},
		"local-desync-fallback":       {warp: nil, fallback: true},
		"with-tunnel-desync-fallback": {warp: selectiveTestWARP(t), fallback: true},
		"with-warp-noise-peer":        {warp: selectiveTestWARP(t), peerOverride: "127.0.0.1:19542"},
	} {
		t.Run(name, func(t *testing.T) {
			p := selectiveParams(tc.warp)
			p.QuicRejectSuffixes = []string{"chat.test", "news.test"}
			p.QuicRejectAll = tc.quicAll
			p.DesyncFallback = tc.fallback
			p.WARPPeerOverride = tc.peerOverride
			build, err := BuildSingBox(p)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "sing-box.json")
			if err = os.WriteFile(path, build.JSON, 0600); err != nil {
				t.Fatal(err)
			}
			if out, err := exec.Command(bin, "check", "-c", path).CombinedOutput(); err != nil {
				t.Fatalf("native config rejected: %v\n%s", err, out)
			}
		})
	}
}

func TestSelectiveConfigDesyncFallbackUsesTLSRecordFragment(t *testing.T) {
	for name, warp := range map[string]*WARPProfile{"local": nil, "with-tunnel": selectiveTestWARP(t)} {
		t.Run(name, func(t *testing.T) {
			p := selectiveParams(warp)
			p.DesyncFallback = true
			build, err := BuildSingBox(p)
			if err != nil {
				t.Fatal(err)
			}
			cfg := decodeConfig(t, build.JSON)
			var desyncOut map[string]any
			for _, o := range cfg["outbounds"].([]any) {
				m := o.(map[string]any)
				if m["tag"] == PathDesync {
					desyncOut = m
				}
			}
			if desyncOut == nil || desyncOut["type"] != "direct" || desyncOut["bind_interface"] != "Ethernet" {
				t.Fatalf("fallback desync outbound must be direct bound to egress: %+v", desyncOut)
			}
			rules := cfg["route"].(map[string]any)["rules"].([]any)
			excludeAt, tlsFragAt, portFragAt, webAt := -1, -1, -1, -1
			for i, r := range rules {
				rule := r.(map[string]any)
				if reflect.DeepEqual(rule["domain_suffix"], []any{"games.test"}) && rule["outbound"] == "direct" {
					excludeAt = i
				}
				if rule["action"] == "route-options" && rule["tls_record_fragment"] == true && rule["protocol"] == "tls" {
					tlsFragAt = i
				}
				if rule["action"] == "route-options" && rule["tls_record_fragment"] == true && rule["port"] == float64(443) {
					portFragAt = i
				}
				if rule["outbound"] == PathDesync && rule["network"] == "tcp" && rule["domain_suffix"] == nil {
					webAt = i
				}
			}
			if excludeAt < 0 || tlsFragAt <= excludeAt || portFragAt <= tlsFragAt || webAt <= portFragAt {
				t.Fatalf("invalid fallback rule order: exclude=%d tlsFrag=%d portFrag=%d web=%d", excludeAt, tlsFragAt, portFragAt, webAt)
			}
		})
	}
}

func TestNativeDesyncFallbackSelectorSwitch(t *testing.T) {
	bin := os.Getenv("OFFVEIL_SINGBOX_TEST")
	if bin == "" {
		t.Skip("set OFFVEIL_SINGBOX_TEST to the pinned sing-box binary")
	}
	warp := selectiveTestWARP(t)
	warp.EndpointIPv4 = "127.0.0.1:9"
	cfg := Config{
		Selective: true, DesyncFallback: true, BinaryPath: bin, DataDir: t.TempDir(),
		ListenIP: "127.0.0.1", ListenPort: 18199, TunnelProvider: ProviderWARP, WARPProfile: warp,
		Groups: []GroupRoute{{ID: "chat", DomainSuffix: []string{"chat.test"}}},
	}
	s, err := Start(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	info := s.Info()
	if !info.Up || !info.DesyncFallback || info.Coverage != "ipv4_tls_fragment" {
		t.Fatalf("fallback gateway info: %+v", info)
	}
	sel := s.(SelectiveSession)
	if err := sel.SetGroupPath(t.Context(), "chat", PathTunnel); err != nil {
		t.Fatal(err)
	}
	if err := sel.SetGroupPath(t.Context(), "chat", PathDesync); err != nil {
		t.Fatal(err)
	}
}

type recordCountingConn struct {
	net.Conn
	mu          sync.Mutex
	buf         []byte
	recordCount int
	clientDone  bool
}

func (c *recordCountingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.mu.Lock()
		if !c.clientDone {
			c.buf = append(c.buf, p[:n]...)
			for len(c.buf) >= 5 {
				recType := c.buf[0]
				recLen := int(binary.BigEndian.Uint16(c.buf[3:5]))
				if len(c.buf) < 5+recLen {
					break
				}
				if recType == 0x16 {
					c.recordCount++
				}
				c.buf = c.buf[5+recLen:]
			}
		}
		c.mu.Unlock()
	}
	return n, err
}

func (c *recordCountingConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.clientDone = true
	c.mu.Unlock()
	return c.Conn.Write(p)
}

func TestNativeTLSRecordFragmentSplitsClientHello(t *testing.T) {
	bin := os.Getenv("OFFVEIL_SINGBOX_TEST")
	if bin == "" {
		t.Skip("set OFFVEIL_SINGBOX_TEST to the pinned sing-box binary")
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "fragment.test"},
		DNSNames:     []string{"fragment.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	tlsCert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}

	rawLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer rawLn.Close()

	recordsCh := make(chan int, 1)
	go func() {
		conn, err := rawLn.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		rc := &recordCountingConn{Conn: conn}
		srv := tls.Server(rc, &tls.Config{Certificates: []tls.Certificate{tlsCert}})
		if err := srv.Handshake(); err == nil {
			_, _ = io.WriteString(srv, "ok")
		}
		rc.mu.Lock()
		recordsCh <- rc.recordCount
		rc.mu.Unlock()
	}()

	// Pick a free loopback SOCKS port for sing-box.
	probeLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	socksPort := probeLn.Addr().(*net.TCPAddr).Port
	_ = probeLn.Close()

	cfgObj := map[string]any{
		"log": map[string]any{"level": "warn"},
		"inbounds": []any{
			map[string]any{"type": "socks", "tag": "socks-in", "listen": "127.0.0.1", "listen_port": socksPort},
		},
		"outbounds": []any{
			map[string]any{"type": "direct", "tag": "desync"},
		},
		"route": map[string]any{
			"final": "desync",
			"rules": []any{
				map[string]any{"action": "sniff", "timeout": "100ms"},
				map[string]any{"ip_version": 4, "network": "tcp", "protocol": "tls", "action": "route-options", "tls_record_fragment": true},
			},
		},
	}
	rawCfg, err := json.MarshalIndent(cfgObj, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(t.TempDir(), "tls-record-fragment.json")
	if err := os.WriteFile(cfgPath, rawCfg, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(bin, "check", "-c", cfgPath).CombinedOutput(); err != nil {
		t.Fatalf("sing-box rejected tls_record_fragment config: %v\n%s", err, out)
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "run", "-c", cfgPath)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cancel()
		_ = cmd.Wait()
	}()

	socksAddr := net.JoinHostPort("127.0.0.1", strings.Split(probeLn.Addr().String(), ":")[1])
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp4", socksAddr, 100*time.Millisecond)
		if err == nil {
			_ = c.Close()
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	dialer, err := proxy.SOCKS5("tcp", socksAddr, nil, proxy.Direct)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := dialer.Dial("tcp", rawLn.Addr().String())
	if err != nil {
		t.Fatalf("socks dial: %v", err)
	}
	defer conn.Close()
	tlsConn := tls.Client(conn, &tls.Config{ServerName: "fragment.test", RootCAs: roots})
	if err := tlsConn.Handshake(); err != nil {
		t.Fatalf("TLS handshake via tls_record_fragment failed: %v", err)
	}
	buf := make([]byte, 2)
	if _, err := io.ReadFull(tlsConn, buf); err != nil || string(buf) != "ok" {
		t.Fatalf("read after handshake: %q %v", buf, err)
	}

	select {
	case count := <-recordsCh:
		if count < 2 {
			t.Fatalf("ClientHello was not split into multiple TLS records: count=%d", count)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for server record count")
	}
}
