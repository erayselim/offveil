package desync

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/erayselim/offveil/offveil-core/internal/tlshrr"
	"golang.org/x/net/proxy"
)

type flightRecordStats struct {
	flight1HandshakeRecords int
	flight2HandshakeRecords int
	sawCCSBeforeFlight2     bool
}

type tlsRecordObserverConn struct {
	net.Conn
	mu          sync.Mutex
	serverWrote bool
	buf         []byte
	flight1Recs int
	flight2Recs int
	sawCCS      bool
}

func (c *tlsRecordObserverConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.serverWrote = true
	c.mu.Unlock()
	return c.Conn.Write(p)
}

func (c *tlsRecordObserverConn) Read(p []byte) (int, error) {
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
			case 0x16: // Handshake
				if c.serverWrote {
					c.flight2Recs++
				} else {
					c.flight1Recs++
				}
			case 0x14: // ChangeCipherSpec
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

func (c *tlsRecordObserverConn) stats() flightRecordStats {
	c.mu.Lock()
	defer c.mu.Unlock()
	return flightRecordStats{
		flight1HandshakeRecords: c.flight1Recs,
		flight2HandshakeRecords: c.flight2Recs,
		sawCCSBeforeFlight2:     c.sawCCS,
	}
}

func makeFixtureCert(t *testing.T, host string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		DNSNames:              []string{host},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(parsed)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}

func reserveLoopbackPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

// TestNativeByeDPIDesyncsHRRSecondClientHello verifies that our patched ByeDPI
// binary fragments BOTH ClientHello #1 and the post-HelloRetryRequest
// ClientHello #2 (even when preceded by a ChangeCipherSpec record).
func TestNativeByeDPIDesyncsHRRSecondClientHello(t *testing.T) {
	bin := os.Getenv("OFFVEIL_BYEDPI_TEST")
	if bin == "" {
		t.Skip("set OFFVEIL_BYEDPI_TEST to the pinned ByeDPI binary")
	}
	cert, _ := makeFixtureCert(t, "discord.com")
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	statsCh := make(chan flightRecordStats, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		obs := &tlsRecordObserverConn{Conn: conn}
		srv := tls.Server(obs, &tls.Config{
			Certificates:     []tls.Certificate{cert},
			MinVersion:       tls.VersionTLS13,
			MaxVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		})
		_ = srv.Handshake()
		statsCh <- obs.stats()
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	port := reserveLoopbackPort(t)
	sess, err := Start(Config{
		Context:    ctx,
		BinaryPath: bin,
		ListenPort: port,
		Strategy: Strategy{
			ID:   "byedpi:test-tlsrec",
			Args: []string{"--split", "2", "--tlsrec", "1+s"},
		},
		ConnIP: "127.0.0.1",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()

	dialer, err := proxy.SOCKS5("tcp", sess.SocksAddr(), nil, &net.Dialer{Timeout: 4 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := dialer.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	didHRR, err := tlshrr.Probe(ctx, raw, "discord.com")
	_ = raw.Close()
	if err != nil {
		t.Fatalf("HRR probe through patched ByeDPI failed: %v", err)
	}
	if !didHRR {
		t.Fatal("expected local server to trigger HelloRetryRequest")
	}

	stats := <-statsCh
	if stats.flight1HandshakeRecords < 2 {
		t.Fatalf("ClientHello #1 was not TLS-record fragmented: %+v", stats)
	}
	if !stats.sawCCSBeforeFlight2 {
		t.Fatalf("expected ChangeCipherSpec before ClientHello #2: %+v", stats)
	}
	if stats.flight2HandshakeRecords < 2 {
		t.Fatalf("ClientHello #2 after HRR was not TLS-record fragmented (byedpi-hrr-clienthello.patch missing?): %+v", stats)
	}
}

// TestNativeByeDPIClientCloseDoesNotRotateAutoModeCache verifies that clean
// client-initiated closes immediately after TLS handshake (as performed by
// ProbeTLS) do not trigger --auto-mode 1 cache rotation out of Group 0.
func TestNativeByeDPIClientCloseDoesNotRotateAutoModeCache(t *testing.T) {
	bin := os.Getenv("OFFVEIL_BYEDPI_TEST")
	if bin == "" {
		t.Skip("set OFFVEIL_BYEDPI_TEST to the pinned ByeDPI binary")
	}
	cert, pool := makeFixtureCert(t, "discord.com")
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	statsCh := make(chan flightRecordStats, 8)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				obs := &tlsRecordObserverConn{Conn: c}
				srv := tls.Server(obs, &tls.Config{
					Certificates: []tls.Certificate{cert},
					MinVersion:   tls.VersionTLS13,
				})
				if err := srv.Handshake(); err == nil {
					_, _ = io.Copy(io.Discard, srv)
				}
				statsCh <- obs.stats()
			}(conn)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	port := reserveLoopbackPort(t)
	// Group 0 splits TLS records; Group 1 (--auto torst,ssl_err with no desync
	// flags) is pass-through. Under --auto-mode 1, if a clean client close
	// after TLS handshake triggers DETECT_TLS_ERR, connection #2 rotates into
	// Group 1 and arrives unfragmented (1 TLS handshake record).
	sess, err := Start(Config{
		Context:    ctx,
		BinaryPath: bin,
		ListenPort: port,
		Strategy: Strategy{
			ID: "byedpi:test-auto-post-client-fin",
			Args: []string{
				"--auto-mode", "1",
				"--tlsrec", "1+s",
				"--auto", "torst,ssl_err",
			},
		},
		ConnIP: "127.0.0.1",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()

	dialer, err := proxy.SOCKS5("tcp", sess.SocksAddr(), nil, &net.Dialer{Timeout: 4 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	for i := range 5 {
		raw, err := dialer.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatalf("round %d dial: %v", i+1, err)
		}
		tc := tls.Client(raw, &tls.Config{
			ServerName: "discord.com",
			RootCAs:    pool,
			MinVersion: tls.VersionTLS13,
		})
		if err := tc.HandshakeContext(ctx); err != nil {
			_ = raw.Close()
			t.Fatalf("round %d handshake: %v", i+1, err)
		}
		// Immediately close like ProbeTLS (client-initiated close_notify + FIN).
		_ = tc.Close()
		_ = raw.Close()

		stats := <-statsCh
		if stats.flight1HandshakeRecords < 2 {
			t.Fatalf("round %d arrived unfragmented (%+v): client FIN poisoned ByeDPI --auto-mode 1 cache", i+1, stats)
		}
	}
}
