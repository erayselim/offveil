package netinfo

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

type fakeDoH struct {
	mu      sync.Mutex
	queries []string
	answers map[string]string
	err     error
}

func (f *fakeDoH) Exchange(_ context.Context, msg *dns.Msg) (*dns.Msg, string, error) {
	q := msg.Question[0].Name
	f.mu.Lock()
	f.queries = append(f.queries, q)
	err := f.err
	ans := f.answers[q]
	f.mu.Unlock()
	if err != nil {
		return nil, "", err
	}
	resp := new(dns.Msg)
	resp.SetReply(msg)
	if ans != "" {
		resp.Answer = []dns.RR{&dns.TXT{
			Hdr: dns.RR_Header{Name: q, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60},
			Txt: []string{ans},
		}}
	}
	return resp, "https://doh.test/dns-query", nil
}

func startLocalTXTServer(t *testing.T, answers map[string]string) (string, func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mux := dns.NewServeMux()
	mux.HandleFunc(".", func(w dns.ResponseWriter, r *dns.Msg) {
		resp := new(dns.Msg)
		resp.SetReply(r)
		if len(r.Question) > 0 {
			q := r.Question[0].Name
			if ans, ok := answers[q]; ok {
				resp.Answer = []dns.RR{&dns.TXT{
					Hdr: dns.RR_Header{Name: q, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60},
					Txt: []string{ans},
				}}
			}
		}
		_ = w.WriteMsg(resp)
	})
	srv := &dns.Server{PacketConn: pc, Handler: mux}
	ready := make(chan struct{})
	srv.NotifyStartedFunc = func() { close(ready) }
	go func() { _ = srv.ActivateAndServe() }()
	<-ready
	return pc.LocalAddr().String(), func() { _ = srv.Shutdown() }
}

func TestCymruASNUsesDoHForOriginAndASName(t *testing.T) {
	doh := &fakeDoH{
		answers: map[string]string{
			"42.113.0.203.origin.asn.cymru.com.": "34984 | 203.0.113.0/24 | TR | ripencc | 2020-01-01",
			"AS34984.asn.cymru.com.":             "34984 | TR | ripencc | 2005-01-01 | SUPERONLINE - Superonline, TR",
		},
	}
	// Plain server points to an invalid port so plain UDP would fail if attempted.
	asn, org, err := cymruASN(context.Background(), "203.0.113.42", Options{DoH: doh}, "127.0.0.1:1")
	if err != nil {
		t.Fatalf("cymruASN via DoH failed: %v", err)
	}
	if asn != "34984" || org != "SUPERONLINE - Superonline, TR" {
		t.Fatalf("got asn=%q org=%q", asn, org)
	}
	if len(doh.queries) != 2 {
		t.Fatalf("expected 2 DoH TXT queries, got %v", doh.queries)
	}
}

func TestCymruASNFallsBackToPlainUDPWhenDoHUnavailableOrFails(t *testing.T) {
	plainAddr, stop := startLocalTXTServer(t, map[string]string{
		"10.2.0.192.origin.asn.cymru.com.": "47524 | 192.0.2.0/24 | TR | ripencc | 2020-01-01",
		"AS47524.asn.cymru.com.":           "47524 | TR | ripencc | 2008-01-01 | TURKSAT, TR",
	})
	defer stop()

	t.Run("nil-doh", func(t *testing.T) {
		asn, org, err := cymruASN(context.Background(), "192.0.2.10", Options{}, plainAddr)
		if err != nil || asn != "47524" || org != "TURKSAT, TR" {
			t.Fatalf("nil-doh fallback got (%q, %q, %v)", asn, org, err)
		}
	})

	t.Run("failing-doh", func(t *testing.T) {
		doh := &fakeDoH{err: errors.New("doh blocked")}
		asn, org, err := cymruASN(context.Background(), "192.0.2.10", Options{DoH: doh}, plainAddr)
		if err != nil || asn != "47524" || org != "TURKSAT, TR" {
			t.Fatalf("failing-doh fallback got (%q, %q, %v)", asn, org, err)
		}
		if len(doh.queries) != 2 {
			t.Fatalf("expected DoH attempted before fallback, queries=%v", doh.queries)
		}
	})
}

func TestPublicIPUsesPhysicalDialContextAndResolver(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("fl=test\nip=198.51.100.7\n"))
	}))
	defer srv.Close()

	_, port, err := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}

	var dialedAddr string
	var resolvedHost string
	opts := Options{
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			dialedAddr = address
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, address)
		},
		Resolve: func(_ context.Context, host string) (netip.Addr, error) {
			resolvedHost = host
			return netip.MustParseAddr("127.0.0.1"), nil
		},
	}
	sources := []ipSource{{
		url: "http://ip-check.test:" + port + "/cdn-cgi/trace",
		parse: func(body string) string {
			for _, line := range strings.Split(body, "\n") {
				if strings.HasPrefix(line, "ip=") {
					return strings.TrimSpace(strings.TrimPrefix(line, "ip="))
				}
			}
			return ""
		},
	}}

	ip, err := publicIP(context.Background(), opts, sources)
	if err != nil {
		t.Fatalf("publicIP failed: %v", err)
	}
	if ip != "198.51.100.7" {
		t.Fatalf("ip=%q want 198.51.100.7", ip)
	}
	if resolvedHost != "ip-check.test" {
		t.Fatalf("resolvedHost=%q want ip-check.test", resolvedHost)
	}
	if dialedAddr != "127.0.0.1:"+port {
		t.Fatalf("dialedAddr=%q want 127.0.0.1:%s", dialedAddr, port)
	}
}
