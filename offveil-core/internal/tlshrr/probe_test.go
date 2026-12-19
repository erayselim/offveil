package tlshrr

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"
)

func selfSignedCert(t *testing.T, host string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{host},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func tcpPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	srvCh := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		srvCh <- c
	}()

	cli, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	srv := <-srvCh
	if srv == nil {
		cli.Close()
		t.Fatal("accept returned nil")
	}
	t.Cleanup(func() {
		_ = cli.Close()
		_ = srv.Close()
	})
	return cli, srv
}

func TestProbeTriggersAndCompletesHRRWithGoTLSServer(t *testing.T) {
	tests := []struct {
		name    string
		curves  []tls.CurveID
		wantHRR bool
	}{
		{
			name:    "mlkem768_forces_hrr",
			curves:  []tls.CurveID{tls.X25519MLKEM768},
			wantHRR: true,
		},
		{
			name:    "p256_forces_hrr",
			curves:  []tls.CurveID{tls.CurveP256},
			wantHRR: true,
		},
		{
			name:    "x25519_no_hrr",
			curves:  []tls.CurveID{tls.X25519},
			wantHRR: false,
		},
	}

	cert := selfSignedCert(t, "discord.com")
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			clientConn, serverConn := tcpPair(t)

			srv := tls.Server(serverConn, &tls.Config{
				Certificates:     []tls.Certificate{cert},
				MinVersion:       tls.VersionTLS13,
				MaxVersion:       tls.VersionTLS13,
				CurvePreferences: tc.curves,
			})
			go func() {
				// Probe stops right after verifying ServerHello #2 (before client Finished).
				_ = srv.Handshake()
			}()

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			didHRR, err := Probe(ctx, clientConn, "discord.com")
			if err != nil {
				t.Fatalf("Probe(%s) failed: %v", tc.name, err)
			}
			if didHRR != tc.wantHRR {
				t.Fatalf("Probe(%s) didHRR=%v, want %v", tc.name, didHRR, tc.wantHRR)
			}
		})
	}

	t.Run("tls12_only_server_succeeds_without_hrr", func(t *testing.T) {
		clientConn, serverConn := tcpPair(t)
		srv := tls.Server(serverConn, &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS12,
			MaxVersion:   tls.VersionTLS12,
		})
		go func() { _ = srv.Handshake() }()

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		didHRR, err := Probe(ctx, clientConn, "discord.com")
		if err != nil {
			t.Fatalf("TLS 1.2-only server should not fail HRR probe: %v", err)
		}
		if didHRR {
			t.Fatal("expected didHRR=false for TLS 1.2-only server")
		}
	})
}

func TestProbeDetectsDropOnRetryClientHello(t *testing.T) {
	clientConn, serverConn := tcpPair(t)

	cert := selfSignedCert(t, "discord.com")
	// Wrap serverConn so that after the server writes HRR, the client's retry
	// flight is dropped (simulating DPI resetting unfragmented ClientHello #2).
	intercept := &dropSecondClientWriteConn{Conn: serverConn}
	srv := tls.Server(intercept, &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	})
	go func() {
		_ = srv.Handshake()
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	didHRR, err := Probe(ctx, clientConn, "discord.com")
	if err == nil {
		t.Fatal("expected Probe to fail when ClientHello #2 is closed by DPI")
	}
	if !didHRR {
		t.Fatal("expected didHRR=true before failure on retry flight")
	}
}

type dropSecondClientWriteConn struct {
	net.Conn
	serverWrote bool
}

func (c *dropSecondClientWriteConn) Write(p []byte) (int, error) {
	c.serverWrote = true
	return c.Conn.Write(p)
}

func (c *dropSecondClientWriteConn) Read(p []byte) (int, error) {
	if c.serverWrote {
		_ = c.Conn.Close()
		return 0, net.ErrClosed
	}
	return c.Conn.Read(p)
}
