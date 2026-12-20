package tunnel

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/erayselim/offveil/offveil-core/internal/proc"
	"github.com/erayselim/offveil/offveil-core/internal/tlshrr"
	"golang.org/x/net/proxy"
)

type hrrRecordObserver struct {
	net.Conn
	mu          sync.Mutex
	serverWrote bool
	buf         []byte
	flight1Recs int
	flight2Recs int
	sawCCS      bool
}

func (c *hrrRecordObserver) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.serverWrote = true
	c.mu.Unlock()
	return c.Conn.Write(p)
}

func (c *hrrRecordObserver) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.mu.Lock()
		c.buf = append(c.buf, p[:n]...)
		for len(c.buf) >= 5 {
			recType := c.buf[0]
			recLen := int(binary.BigEndian.Uint16(c.buf[3:5]))
			if len(c.buf) < 5+recLen {
				break
			}
			switch recType {
			case 0x16:
				if c.serverWrote {
					c.flight2Recs++
				} else {
					c.flight1Recs++
				}
			case 0x14:
				if c.serverWrote {
					c.sawCCS = true
				}
			}
			c.buf = c.buf[5+recLen:]
		}
		c.mu.Unlock()
	}
	return n, err
}

// TestNativeSingBoxTLSRecordFragmentSplitsHRRSecondClientHello verifies that
// sing-box built with singbox-tlsfragment-hrr.patch fragments BOTH ClientHello
// #1 and the retry ClientHello #2 sent after a TLS 1.3 HelloRetryRequest.
func TestNativeSingBoxTLSRecordFragmentSplitsHRRSecondClientHello(t *testing.T) {
	bin := os.Getenv("OFFVEIL_SINGBOX_TEST")
	if bin == "" {
		t.Skip("set OFFVEIL_SINGBOX_TEST to the pinned binary")
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		DNSNames:     []string{"gateway.discord.gg"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}

	target, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()

	type counts struct {
		f1, f2 int
		ccs    bool
	}
	observedCh := make(chan counts, 1)
	go func() {
		conn, err := target.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		obs := &hrrRecordObserver{Conn: conn}
		srv := tls.Server(obs, &tls.Config{
			Certificates:     []tls.Certificate{cert},
			MinVersion:       tls.VersionTLS13,
			MaxVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		})
		_ = srv.Handshake()
		obs.mu.Lock()
		observedCh <- counts{f1: obs.flight1Recs, f2: obs.flight2Recs, ccs: obs.sawCCS}
		obs.mu.Unlock()
	}()

	resv, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	socksPort := resv.Addr().(*net.TCPAddr).Port
	_ = resv.Close()

	cfgDoc := map[string]any{
		"log": map[string]any{"level": "warn"},
		"inbounds": []any{
			map[string]any{
				"type":        "socks",
				"tag":         "socks-in",
				"listen":      "127.0.0.1",
				"listen_port": socksPort,
			},
		},
		"outbounds": []any{
			map[string]any{"type": "direct", "tag": "direct"},
		},
		"route": map[string]any{
			"final": "direct",
			"rules": []any{
				map[string]any{"action": "sniff", "timeout": "100ms"},
				map[string]any{"ip_version": 4, "network": "tcp", "protocol": "tls", "action": "route-options", "tls_record_fragment": true},
			},
		},
	}
	rawCfg, err := json.Marshal(cfgDoc)
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(t.TempDir(), "sing-box-hrr.json")
	if err := os.WriteFile(cfgPath, rawCfg, 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "run", "-c", cfgPath)
	stderr := &proc.TailBuffer{}
	cmd.Stderr = stderr
	proc.PrepareCmd(cmd)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	child := proc.WatchChild(cmd)
	defer child.Close()

	socksAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(socksPort))
	if err := proc.WaitTCPContext(ctx, socksAddr, 6*time.Second, child); err != nil {
		t.Fatalf("sing-box socks not ready: %v; stderr=%s", err, stderr.String())
	}

	dialer, err := proxy.SOCKS5("tcp", socksAddr, nil, &net.Dialer{Timeout: 4 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := dialer.Dial("tcp", target.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	didHRR, err := tlshrr.Probe(ctx, conn, "gateway.discord.gg")
	_ = conn.Close()
	if err != nil {
		t.Fatalf("HRR probe through sing-box tls_record_fragment failed: %v; stderr=%s", err, stderr.String())
	}
	if !didHRR {
		t.Fatal("expected HRR to occur")
	}

	got := <-observedCh
	if got.f1 < 3 {
		t.Fatalf("ClientHello #1 was not split by sing-box tls_record_fragment: %+v", got)
	}
	if !got.ccs {
		t.Fatalf("expected ChangeCipherSpec before ClientHello #2: %+v", got)
	}
	if got.f2 < 3 {
		t.Fatalf("ClientHello #2 after HRR was not split by sing-box tls_record_fragment (singbox-tlsfragment-hrr.patch missing?): %+v", got)
	}
}
