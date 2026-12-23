package dns

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/erayselim/offveil/offveil-core/internal/capture"
	mdns "github.com/miekg/dns"
)

func testLoopbackTLSConfig(t *testing.T, dnsName string) (serverTLS, clientTLS *tls.Config) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: dnsName},
		DNSNames:              []string{dnsName},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	serverTLS = &tls.Config{
		MinVersion: tls.VersionTLS12,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{der},
			PrivateKey:  key,
		}},
	}
	clientTLS = &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    pool,
		ServerName: dnsName,
	}
	return serverTLS, clientTLS
}

func TestHealthyPrimaryNeverCallsSecondaryOrDoT(t *testing.T) {
	var altCalls, dotCalls atomic.Int32
	c := testDoHClient(t, func(r *http.Request, q *mdns.Msg) (*mdns.Msg, error) {
		if r.URL.Host == "alt.test" {
			altCalls.Add(1)
		}
		return dnsAnswer(q, "203.0.113.10", 60), nil
	})
	c.altEndpoints = []encryptedEndpoint{{
		ID:        "https://alt.test/dns-query",
		URL:       "https://alt.test/dns-query",
		Provider:  "controld",
		Transport: TransportDoHAlt,
	}}
	c.dotEndpoints = []encryptedEndpoint{{
		ID:         "tls://127.0.0.1:853",
		DialIP:     "127.0.0.1",
		Port:       "853",
		ServerName: "dot.test",
		Provider:   "quad9",
		Transport:  TransportDoT,
		IsDoT:      true,
	}}
	c.dotExchange = func(_ context.Context, _ encryptedEndpoint, q *mdns.Msg) (*mdns.Msg, error) {
		dotCalls.Add(1)
		return dnsAnswer(q, "203.0.113.20", 60), nil
	}

	resp, ep, err := c.Exchange(context.Background(), dnsQuestion("fast.example", 1))
	if err != nil {
		t.Fatalf("primary failed: %v", err)
	}
	if ep != c.endpoints[0] || c.Transport() != TransportDoHPrimary {
		t.Fatalf("ep=%q transport=%q", ep, c.Transport())
	}
	if len(resp.Answer) != 1 {
		t.Fatalf("unexpected answer: %v", resp.Answer)
	}
	if altCalls.Load() != 0 || dotCalls.Load() != 0 {
		t.Fatalf("healthy primary triggered lower tiers: alt=%d dot=%d", altCalls.Load(), dotCalls.Load())
	}
}

func TestTier2PinnedIPDoHVerifiesSNIAndAvoidsPlainFallback(t *testing.T) {
	const host = "alt-doh.test"
	serverTLS, clientTLS := testLoopbackTLSConfig(t, host)

	var seenSNI atomic.Value
	mux := http.NewServeMux()
	mux.HandleFunc("/dns-query", func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil {
			seenSNI.Store(r.TLS.ServerName)
		}
		wire, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "read", http.StatusBadRequest)
			return
		}
		q := new(mdns.Msg)
		if err := q.Unpack(wire); err != nil {
			http.Error(w, "unpack", http.StatusBadRequest)
			return
		}
		packed, _ := dnsAnswer(q, "203.0.113.42", 60).Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(packed)
	})

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	tlsLn := tls.NewListener(ln, serverTLS)
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(tlsLn) }()
	t.Cleanup(func() { _ = srv.Close() })

	_, port, _ := net.SplitHostPort(ln.Addr().String())
	altEP := encryptedEndpoint{
		ID:         "https://alt-doh.test/dns-query@127.0.0.1",
		URL:        "https://" + host + "/dns-query",
		DialIP:     "127.0.0.1",
		Port:       port,
		ServerName: host,
		Provider:   "controld",
		Transport:  TransportDoHAlt,
	}

	c := NewDoHClient(DefaultPoisonSet())
	t.Cleanup(c.Close)
	c.endpoints = []string{"https://primary-down.test/dns-query"}
	c.preferred = c.endpoints[0]
	c.client = &http.Client{Transport: dohTransportFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("connect: connection refused")
	})}
	c.altEndpoints = []encryptedEndpoint{altEP}
	c.dotEndpoints = nil

	// Inject the test root CA on the pinned transport while keeping the real
	// pinned-IP DialContext and ServerName verification intact.
	pinned := c.httpClientFor(altEP)
	pinned.Transport.(*http.Transport).TLSClientConfig.RootCAs = clientTLS.RootCAs

	var plainCalls atomic.Int32
	c.plainExchange = func(context.Context, *mdns.Msg) (*mdns.Msg, string, error) {
		plainCalls.Add(1)
		return nil, "", errors.New("unexpected plain fallback")
	}

	addrs, err := c.LookupAWithFallback(context.Background(), "example.test")
	if err != nil {
		t.Fatalf("alt DoH failed: %v", err)
	}
	if len(addrs) != 1 || addrs[0] != netip.MustParseAddr("203.0.113.42") {
		t.Fatalf("addrs=%v", addrs)
	}
	if got, _ := seenSNI.Load().(string); got != host {
		t.Fatalf("SNI=%q want %q", got, host)
	}
	if plainCalls.Load() != 0 {
		t.Fatalf("plain fallback called despite working alt DoH")
	}
	if c.Transport() != TransportDoHAlt || c.PreferredProvider() != "controld" || c.Mode() != "doh" {
		t.Fatalf("transport=%q provider=%q mode=%q", c.Transport(), c.PreferredProvider(), c.Mode())
	}
}

func TestTier3DoTFallbackOverRealTLSWhenAllDoHFails(t *testing.T) {
	const host = "dot.test"
	serverTLS, clientTLS := testLoopbackTLSConfig(t, host)

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	tlsLn := tls.NewListener(ln, serverTLS)
	var seenSNI atomic.Value
	mux := mdns.NewServeMux()
	mux.HandleFunc(".", func(w mdns.ResponseWriter, r *mdns.Msg) {
		if tc, ok := w.(interface{ ConnectionState() *tls.ConnectionState }); ok {
			if st := tc.ConnectionState(); st != nil {
				seenSNI.Store(st.ServerName)
			}
		}
		_ = w.WriteMsg(dnsAnswer(r, "203.0.113.77", 60))
	})
	srv := &mdns.Server{Listener: tlsLn, Net: "tcp-tls", Handler: mux}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })

	_, port, _ := net.SplitHostPort(ln.Addr().String())
	dotEP := encryptedEndpoint{
		ID:         "tls://127.0.0.1:" + port,
		DialIP:     "127.0.0.1",
		Port:       port,
		ServerName: host,
		Provider:   "quad9",
		Transport:  TransportDoT,
		IsDoT:      true,
	}

	c := NewDoHClient(DefaultPoisonSet())
	t.Cleanup(c.Close)
	c.endpoints = []string{"https://primary-down.test/dns-query"}
	c.preferred = c.endpoints[0]
	c.altEndpoints = nil
	c.dotEndpoints = []encryptedEndpoint{dotEP}
	c.client = &http.Client{Transport: dohTransportFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("connect: connection refused")
	})}
	c.dotExchange = func(ctx context.Context, ep encryptedEndpoint, msg *mdns.Msg) (*mdns.Msg, error) {
		cli := &mdns.Client{
			Net:       "tcp-tls",
			Timeout:   2 * time.Second,
			TLSConfig: clientTLS,
		}
		resp, _, err := cli.ExchangeContext(ctx, msg, net.JoinHostPort(ep.DialIP, ep.Port))
		return resp, err
	}

	var plainCalls atomic.Int32
	c.plainExchange = func(context.Context, *mdns.Msg) (*mdns.Msg, string, error) {
		plainCalls.Add(1)
		return nil, "", errors.New("unexpected plain fallback")
	}

	addrs, err := c.LookupAWithFallback(context.Background(), "dot-only.example")
	if err != nil {
		t.Fatalf("DoT fallback failed: %v", err)
	}
	if len(addrs) != 1 || addrs[0] != netip.MustParseAddr("203.0.113.77") {
		t.Fatalf("addrs=%v", addrs)
	}
	if plainCalls.Load() != 0 {
		t.Fatalf("plain UDP used even though DoT succeeded")
	}
	if c.Transport() != TransportDoT || c.PreferredProvider() != "quad9" || c.Mode() != "doh" {
		t.Fatalf("transport=%q provider=%q mode=%q", c.Transport(), c.PreferredProvider(), c.Mode())
	}
}

func TestCircuitNonBlockingRecoveryAndExponentialBackoff(t *testing.T) {
	var nowMu sync.Mutex
	clock := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	advance := func(d time.Duration) {
		nowMu.Lock()
		clock = clock.Add(d)
		nowMu.Unlock()
	}

	var healthy atomic.Bool
	var calls atomic.Int32
	c := testDoHClient(t, func(_ *http.Request, q *mdns.Msg) (*mdns.Msg, error) {
		calls.Add(1)
		if !healthy.Load() {
			return nil, context.DeadlineExceeded
		}
		return dnsAnswer(q, "203.0.113.88", 60), nil
	})
	c.nowFn = func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return clock
	}
	c.skipBase = 10 * time.Second
	c.skipMax = 40 * time.Second

	c.plainExchange = func(_ context.Context, q *mdns.Msg) (*mdns.Msg, string, error) {
		return dnsAnswer(q, "203.0.113.89", 60), "plain-test", nil
	}
	for range dohFailThreshold {
		if _, err := c.LookupAWithFallback(context.Background(), "down.test"); err != nil {
			t.Fatal(err)
		}
		advance(dohFailWindow)
	}
	if c.Mode() != "plain_skip" || c.Transport() != TransportPlain || c.LastErrorClass() != "timeout" {
		t.Fatalf("mode=%q transport=%q class=%q", c.Mode(), c.Transport(), c.LastErrorClass())
	}

	// Expire first cooldown (10s). Triggering query must fail fast (non-blocking)
	// while one background probe runs and extends cooldown to 20s.
	advance(11 * time.Second)
	beforeCalls := calls.Load()
	start := time.Now()
	_, _, err := c.Exchange(context.Background(), dnsQuestion("still-down.test", 10))
	if err == nil {
		t.Fatal("expected circuit skip during background probe")
	}
	if time.Since(start) > 200*time.Millisecond {
		t.Fatalf("query blocked during recovery probe: %v", time.Since(start))
	}

	// Wait for the failed recovery probe to complete.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		c.mu.Lock()
		done := !c.probing && c.skipBackoff == 1
		c.mu.Unlock()
		if done {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	c.mu.Lock()
	gotBackoff := c.skipBackoff
	remaining := c.skipUntil.Sub(clock)
	c.mu.Unlock()
	if calls.Load() <= beforeCalls || gotBackoff != 1 || remaining != 20*time.Second {
		t.Fatalf("backoff not extended: calls=%d->%d backoff=%d remaining=%v", beforeCalls, calls.Load(), gotBackoff, remaining)
	}

	// Now bring encrypted DNS back and advance past the 20s cooldown.
	healthy.Store(true)
	advance(21 * time.Second)
	_, _, _ = c.Exchange(context.Background(), dnsQuestion("trigger-recover.test", 11))

	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if c.Mode() == "doh" {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if c.Mode() != "doh" || c.Transport() != TransportDoHPrimary || c.LastErrorClass() != "" {
		t.Fatalf("did not recover: mode=%q transport=%q class=%q", c.Mode(), c.Transport(), c.LastErrorClass())
	}

	resp, _, err := c.Exchange(context.Background(), dnsQuestion("recovered.test", 12))
	if err != nil || len(resp.Answer) != 1 {
		t.Fatalf("post-recovery exchange failed: resp=%v err=%v", resp, err)
	}
}

func TestBootstrapPrefixesCoverAllDefaultResolvers(t *testing.T) {
	for _, tc := range []struct {
		name     string
		prefixes []netip.Prefix
	}{
		{"dns.BootstrapPrefixes", BootstrapPrefixes()},
		{"capture.BootstrapExcludePrefixes", capture.BootstrapExcludePrefixes()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			contains := func(rawIP string) bool {
				addr, err := netip.ParseAddr(rawIP)
				if err != nil {
					t.Fatalf("invalid resolver ip %q: %v", rawIP, err)
				}
				for _, p := range tc.prefixes {
					if p.Contains(addr) {
						return true
					}
				}
				return false
			}
			for _, raw := range defaultDoHEndpoints {
				u, err := url.Parse(raw)
				if err != nil {
					t.Fatalf("parse %q: %v", raw, err)
				}
				if !contains(u.Hostname()) {
					t.Fatalf("primary DoH IP %s missing from %s", u.Hostname(), tc.name)
				}
			}
			for _, ep := range defaultAltDoHEndpoints {
				if !contains(ep.DialIP) {
					t.Fatalf("alt DoH IP %s missing from %s", ep.DialIP, tc.name)
				}
			}
			for _, ep := range defaultDoTEndpoints {
				if !contains(ep.DialIP) {
					t.Fatalf("DoT IP %s missing from %s", ep.DialIP, tc.name)
				}
			}
			for _, raw := range defaultPlainUDP {
				host, _, err := net.SplitHostPort(raw)
				if err != nil {
					t.Fatalf("split %q: %v", raw, err)
				}
				if !contains(host) {
					t.Fatalf("plain UDP IP %s missing from %s", host, tc.name)
				}
			}
		})
	}
}

func TestErrorClassificationIsSafeAndBounded(t *testing.T) {
	cases := []struct {
		err  error
		want string
	}{
		{context.DeadlineExceeded, "timeout"},
		{&dohStatusError{endpoint: "https://8.8.8.8/dns-query", code: 503}, "http_status"},
		{errors.New("dial tcp 8.8.8.8:443: connectex: connection refused"), "refused"},
		{errors.New("read tcp 1.1.1.1:443: wsarecv: An existing connection was forcibly closed"), "reset"},
		{errors.New("x509: certificate signed by unknown authority"), "tls"},
		{io.ErrUnexpectedEOF, "eof"},
		{errors.New("connect: network is unreachable"), "unreachable"},
		{errors.New("weird internal error"), "other"},
	}
	for _, tc := range cases {
		if got := classifyDNSError(tc.err); got != tc.want {
			t.Fatalf("classifyDNSError(%q)=%q want %q", tc.err, got, tc.want)
		}
	}
}
