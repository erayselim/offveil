package tunnel

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestWARPBootstrapCannotUseCapturedDefaultTransport(t *testing.T) {
	previous := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = previous })
	captured := 0
	http.DefaultTransport = warpTestTransport(func(*http.Request) (*http.Response, error) {
		captured++
		return nil, errors.New("fixture: default route reaches disconnected TUN")
	})
	resolved := 0
	resolverErr := errors.New("fixture bootstrap resolver reached")
	cfg := Config{Context: context.Background(), DataDir: t.TempDir(),
		Resolve: func(context.Context, string) (netip.Addr, error) {
			resolved++
			return netip.Addr{}, resolverErr
		},
	}
	_, ok, _, err := startOne(cfg, providerAttempt{ID: ProviderWARP})
	if ok || captured != 0 || resolved != 1 || !errors.Is(err, resolverErr) {
		t.Fatalf("provider bootstrap used the captured default path: ok=%t captured=%d resolved=%d err=%v", ok, captured, resolved, err)
	}
}

func TestBootstrapResolutionPreservesTLSIdentityAndIgnoresProxy(t *testing.T) {
	seen := make(chan string, 1)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- r.TLS.ServerName
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	certificate := server.Certificate()
	if len(certificate.DNSNames) == 0 {
		t.Fatal("TLS fixture needs a DNS identity")
	}
	host := certificate.DNSNames[0]
	_, port, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	client := newBootstrapHTTPClient(Config{Resolve: func(ctx context.Context, name string) (netip.Addr, error) {
		if name != host && name != "mismatch.invalid" {
			t.Errorf("unexpected bootstrap hostname: %s", name)
		}
		return netip.MustParseAddr("127.0.0.1"), nil
	}})
	defer client.CloseIdleConnections()
	roots := x509.NewCertPool()
	roots.AddCert(certificate)
	client.Transport.(*http.Transport).TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	response, err := client.Get("https://" + net.JoinHostPort(host, port) + "/")
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusNoContent || <-seen != host {
		t.Fatal("bootstrap changed the TLS hostname or HTTP result")
	}
	if response, err = client.Get("https://" + net.JoinHostPort("mismatch.invalid", port) + "/"); err == nil {
		_ = response.Body.Close()
		t.Fatal("bootstrap skipped certificate hostname verification")
	}
}

func TestBootstrapMissingInterfaceDoesNotUseDefaultRoute(t *testing.T) {
	client := newBootstrapHTTPClient(Config{EgressInterface: "offveil-nonexistent-test-interface"})
	defer client.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	conn, err := client.Transport.(*http.Transport).DialContext(ctx, "tcp4", "127.0.0.1:1")
	if conn != nil {
		_ = conn.Close()
	}
	if err == nil || !strings.Contains(err.Error(), "bootstrap interface") {
		t.Fatalf("missing egress silently used the default route: %v", err)
	}
}

func TestBootstrapResolverSharesRequestDeadline(t *testing.T) {
	client := newBootstrapHTTPClient(Config{Resolve: func(ctx context.Context, _ string) (netip.Addr, error) {
		<-ctx.Done()
		return netip.Addr{}, ctx.Err()
	}})
	defer client.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	request, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://bootstrap.invalid/", nil)
	began := time.Now()
	_, err := client.Do(request)
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(began) > time.Second {
		t.Fatalf("bootstrap escaped request cancellation: %v", err)
	}
}

func TestDirectTLSConfigUsesClassicalSingleSegmentClientHello(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		DNSNames:              []string{"canary.example.test"},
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

	for _, tc := range []struct {
		name        string
		maxVersion  uint16
		wantVersion uint16
	}{
		{"default_tls13_classical", 0, tls.VersionTLS13},
		{"pinned_tls12", tls.VersionTLS12, tls.VersionTLS12},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()

			recCh := make(chan []byte, 1)
			verCh := make(chan uint16, 1)
			go func() {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				defer conn.Close()
				var hdr [5]byte
				if _, err := io.ReadFull(conn, hdr[:]); err != nil {
					return
				}
				n := int(binary.BigEndian.Uint16(hdr[3:5]))
				payload := make([]byte, n)
				if _, err := io.ReadFull(conn, payload); err != nil {
					return
				}
				rec := append(append([]byte(nil), hdr[:]...), payload...)
				recCh <- rec
				replay := &prefixConn{Conn: conn, prefix: rec}
				srv := tls.Server(replay, &tls.Config{
					Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
					MinVersion:   tls.VersionTLS12,
				})
				if err := srv.Handshake(); err == nil {
					verCh <- srv.ConnectionState().Version
				}
			}()

			raw, err := net.DialTimeout("tcp4", ln.Addr().String(), 2*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()

			cfg := directTLSConfig("canary.example.test", tc.maxVersion)
			cfg.RootCAs = pool
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if err := tlsHandshake(ctx, raw, cfg); err != nil {
				t.Fatalf("tlsHandshake(%s): %v", tc.name, err)
			}
			rec := <-recCh
			if len(rec) >= 600 {
				t.Fatalf("direct classification ClientHello too large (%d bytes); post-quantum key share must not be sent", len(rec))
			}
			// 0x11 0xec is X25519MLKEM768; ensure direct classification stays classical.
			if bytes.Contains(rec, []byte{0x11, 0xec}) {
				t.Fatalf("direct classification ClientHello advertised X25519MLKEM768 (%d bytes)", len(rec))
			}
			if got := <-verCh; got != tc.wantVersion {
				t.Fatalf("negotiated version 0x%04x, want 0x%04x", got, tc.wantVersion)
			}
		})
	}
}

type prefixConn struct {
	net.Conn
	prefix []byte
}

func (c *prefixConn) Read(p []byte) (int, error) {
	if len(c.prefix) > 0 {
		n := copy(p, c.prefix)
		c.prefix = c.prefix[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}
