package dns

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"

	mdns "github.com/miekg/dns"
)

type captureWriter struct{ msg *mdns.Msg }

func (w *captureWriter) LocalAddr() net.Addr         { return &net.UDPAddr{} }
func (w *captureWriter) RemoteAddr() net.Addr        { return &net.UDPAddr{} }
func (w *captureWriter) WriteMsg(m *mdns.Msg) error  { w.msg = m; return nil }
func (w *captureWriter) Write(b []byte) (int, error) { return len(b), nil }
func (w *captureWriter) Close() error                { return nil }
func (w *captureWriter) TsigStatus() error           { return nil }
func (w *captureWriter) TsigTimersOnly(bool)         {}
func (w *captureWriter) Hijack()                     {}

func newPlainOnlyTestClient(t *testing.T, fn func(context.Context, *mdns.Msg) (*mdns.Msg, string, error)) *DoHClient {
	t.Helper()
	client := NewDoHClient(nil)
	t.Cleanup(client.Close)
	client.endpoints = nil
	client.altEndpoints = nil
	client.dotEndpoints = nil
	client.preferred = ""
	client.plainExchange = fn
	return client
}

func TestIPv4OnlyAnswersAAAAWithoutUpstream(t *testing.T) {
	upstream := 0
	client := newPlainOnlyTestClient(t, func(context.Context, *mdns.Msg) (*mdns.Msg, string, error) {
		upstream++
		return nil, "", errors.New("offline")
	})
	stub := NewStub(client, nil)
	stub.SetIPv4Only(true)
	req := new(mdns.Msg)
	req.SetQuestion("blocked.example.", mdns.TypeAAAA)
	w := &captureWriter{}
	stub.handle(w, req)
	if w.msg == nil || w.msg.Rcode != mdns.RcodeSuccess || len(w.msg.Answer) != 0 || w.msg.Id != req.Id || upstream != 0 {
		t.Fatalf("AAAA must be NODATA without upstream: %+v upstream=%d", w.msg, upstream)
	}
	stub.SetIPv4Only(false)
	w = &captureWriter{}
	stub.handle(w, req)
	if w.msg == nil || w.msg.Rcode != mdns.RcodeServerFailure {
		t.Fatalf("AAAA must go upstream when IPv6 is allowed: %+v", w.msg)
	}
}

func TestStripIPv6HintsKeepsOtherParameters(t *testing.T) {
	rr, err := mdns.NewRR(`example.test. 60 IN HTTPS 1 . alpn="h2,h3" ipv4hint="192.0.2.1" ipv6hint="2001:db8::1"`)
	if err != nil {
		t.Fatal(err)
	}
	answer := []mdns.RR{rr}
	stripIPv6Hints(answer)
	text := answer[0].String()
	if strings.Contains(text, "ipv6hint") || !strings.Contains(text, "ipv4hint") || !strings.Contains(text, "alpn") {
		t.Fatalf("hints: %s", text)
	}
}

func TestStripH3ALPNTargetsProtectedSuffixesOnly(t *testing.T) {
	client := newPlainOnlyTestClient(t, func(_ context.Context, req *mdns.Msg) (*mdns.Msg, string, error) {
		qname := req.Question[0].Name
		rr, err := mdns.NewRR(qname + ` 60 IN HTTPS 1 . alpn="h3,h3-29,h2" ipv4hint="192.0.2.1"`)
		if err != nil {
			return nil, "", err
		}
		resp := new(mdns.Msg)
		resp.SetReply(req)
		resp.Answer = []mdns.RR{rr}
		return resp, "test", nil
	})
	stub := NewStub(client, nil)
	stub.SetQUICDropSuffixes([]string{"discord.com"})

	req := new(mdns.Msg)
	req.SetQuestion("updates.discord.com.", mdns.TypeHTTPS)
	w := &captureWriter{}
	stub.handle(w, req)
	if w.msg == nil || len(w.msg.Answer) != 1 {
		t.Fatalf("protected HTTPS answer missing: %+v", w.msg)
	}
	protected := w.msg.Answer[0].String()
	if strings.Contains(protected, "h3") || !strings.Contains(protected, `alpn="h2"`) || !strings.Contains(protected, "ipv4hint") {
		t.Fatalf("h3 was not stripped cleanly: %s", protected)
	}

	reqOther := new(mdns.Msg)
	reqOther.SetQuestion("example.com.", mdns.TypeHTTPS)
	wOther := &captureWriter{}
	stub.handle(wOther, reqOther)
	if wOther.msg == nil || len(wOther.msg.Answer) != 1 {
		t.Fatalf("other HTTPS answer missing: %+v", wOther.msg)
	}
	if !strings.Contains(wOther.msg.Answer[0].String(), "h3") {
		t.Fatalf("unprotected domain lost h3: %s", wOther.msg.Answer[0].String())
	}

	// Verify h3-only ALPN attribute is dropped completely rather than leaving an empty parameter.
	h3Only, err := mdns.NewRR(`discord.com. 60 IN HTTPS 1 . alpn="h3" ipv4hint="192.0.2.1"`)
	if err != nil {
		t.Fatal(err)
	}
	ans := []mdns.RR{h3Only}
	stripH3ALPN(ans)
	if strings.Contains(ans[0].String(), "alpn") || !strings.Contains(ans[0].String(), "ipv4hint") {
		t.Fatalf("empty alpn attribute remained: %s", ans[0].String())
	}
}

func TestPoisonWithExtraAndDoHOrder(t *testing.T) {
	set := DefaultPoisonSet().WithExtra([]string{"203.0.113.7", "::1", "bad"})
	if _, ok := set.Match(netip.MustParseAddr("203.0.113.7")); !ok {
		t.Fatal("ruleset fingerprint missing")
	}
	if _, ok := set.Match(netip.MustParseAddr("195.175.254.2")); !ok {
		t.Fatal("built-in fingerprint lost")
	}
	if _, ok := DefaultPoisonSet().Match(netip.MustParseAddr("203.0.113.7")); ok {
		t.Fatal("WithExtra mutated the default set")
	}
	client := NewDoHClient(set)
	if client.PreferredEndpoint() != "https://8.8.8.8/dns-query" || client.Poison() != set {
		t.Fatalf("preferred=%s", client.PreferredEndpoint())
	}
}

func TestExtraSectionStripsIPv6HintsAAAAAndH3ALPN(t *testing.T) {
	client := newPlainOnlyTestClient(t, func(_ context.Context, req *mdns.Msg) (*mdns.Msg, string, error) {
		ansA, err := mdns.NewRR(`app.example.test. 60 IN A 192.0.2.10`)
		if err != nil {
			return nil, "", err
		}
		extraAAAA, err := mdns.NewRR(`app.example.test. 60 IN AAAA 2001:db8::10`)
		if err != nil {
			return nil, "", err
		}
		extraA, err := mdns.NewRR(`cdn.example.test. 60 IN A 192.0.2.20`)
		if err != nil {
			return nil, "", err
		}
		extraHTTPS, err := mdns.NewRR(`app.example.test. 60 IN HTTPS 1 . alpn="h3,h3-29,h2" ipv4hint="192.0.2.10" ipv6hint="2001:db8::10"`)
		if err != nil {
			return nil, "", err
		}
		resp := new(mdns.Msg)
		resp.SetReply(req)
		resp.SetEdns0(1232, false)
		resp.Answer = []mdns.RR{ansA}
		resp.Extra = append(resp.Extra, extraAAAA, extraA, extraHTTPS)
		return resp, "test", nil
	})
	stub := NewStub(client, nil)
	stub.SetIPv4Only(true)
	stub.SetQUICDropSuffixes([]string{"example.test"})

	req := new(mdns.Msg)
	req.SetQuestion("app.example.test.", mdns.TypeA)
	w := &captureWriter{}
	stub.handle(w, req)
	if w.msg == nil {
		t.Fatal("missing DNS response")
	}

	var sawA, sawHTTPS, sawOPT bool
	for _, rr := range w.msg.Extra {
		switch r := rr.(type) {
		case *mdns.AAAA:
			t.Fatalf("AAAA leaked in Extra under ipv4Only: %s", r.String())
		case *mdns.A:
			sawA = true
		case *mdns.OPT:
			sawOPT = true
		case *mdns.HTTPS:
			sawHTTPS = true
			text := r.String()
			if strings.Contains(text, "ipv6hint") || strings.Contains(text, "h3") || !strings.Contains(text, `alpn="h2"`) || !strings.Contains(text, "ipv4hint") {
				t.Fatalf("Extra HTTPS record not cleaned: %s", text)
			}
		}
	}
	if !sawA || !sawHTTPS || !sawOPT {
		t.Fatalf("expected A, HTTPS, and OPT preserved in Extra: sawA=%v sawHTTPS=%v sawOPT=%v", sawA, sawHTTPS, sawOPT)
	}
}

func TestSetQUICDropAllRespectsExclusions(t *testing.T) {
	client := newPlainOnlyTestClient(t, func(_ context.Context, req *mdns.Msg) (*mdns.Msg, string, error) {
		qname := req.Question[0].Name
		rr, err := mdns.NewRR(qname + ` 60 IN HTTPS 1 . alpn="h3,h2" ipv4hint="192.0.2.1"`)
		if err != nil {
			return nil, "", err
		}
		resp := new(mdns.Msg)
		resp.SetReply(req)
		resp.Answer = []mdns.RR{rr}
		return resp, "test", nil
	})
	stub := NewStub(client, nil)
	stub.SetQUICDropAll(true, []string{"excluded.test", "tunneled.test"})

	query := func(host string) string {
		req := new(mdns.Msg)
		req.SetQuestion(host+".", mdns.TypeHTTPS)
		w := &captureWriter{}
		stub.handle(w, req)
		if w.msg == nil || len(w.msg.Answer) != 1 {
			t.Fatalf("missing HTTPS answer for %s", host)
		}
		return w.msg.Answer[0].String()
	}

	if got := query("general.test"); strings.Contains(got, "h3") || !strings.Contains(got, `alpn="h2"`) {
		t.Fatalf("general domain must strip h3 under quicDropAll: %s", got)
	}
	if got := query("api.excluded.test"); !strings.Contains(got, "h3") {
		t.Fatalf("excluded domain must retain h3: %s", got)
	}
	if got := query("tunneled.test"); !strings.Contains(got, "h3") {
		t.Fatalf("tunneled domain must retain h3: %s", got)
	}

	stub.SetQUICDropAll(false, nil)
	if got := query("general.test"); !strings.Contains(got, "h3") {
		t.Fatalf("disabling quicDropAll must restore h3: %s", got)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestDoHSupportsHTTP3(t *testing.T) {
	cases := []struct {
		name string
		rr   string
		want bool
	}{
		{"h3-advertised", `site.test. 60 IN HTTPS 1 . alpn="h3,h2"`, true},
		{"h3-draft", `site.test. 60 IN HTTPS 1 . alpn="h3-29,h2"`, true},
		{"h2-only", `site.test. 60 IN HTTPS 1 . alpn="h2"`, false},
		{"no-https", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client := NewDoHClient(nil)
			t.Cleanup(client.Close)
			client.endpoints = []string{"https://doh.test/dns-query"}
			client.altEndpoints = nil
			client.dotEndpoints = nil
			client.preferred = "https://doh.test/dns-query"
			client.client.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
				reqMsg := new(mdns.Msg)
				var raw [4096]byte
				n, _ := r.Body.Read(raw[:])
				_ = reqMsg.Unpack(raw[:n])
				resp := new(mdns.Msg)
				resp.SetReply(reqMsg)
				if tc.rr != "" {
					rr, err := mdns.NewRR(tc.rr)
					if err != nil {
						return nil, err
					}
					resp.Answer = []mdns.RR{rr}
				}
				packed, err := resp.Pack()
				if err != nil {
					return nil, err
				}
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"application/dns-message"}},
					Body:       io.NopCloser(bytes.NewReader(packed)),
				}, nil
			})
			got, err := client.SupportsHTTP3(context.Background(), "site.test")
			if err != nil || got != tc.want {
				t.Fatalf("SupportsHTTP3()=(%v, %v), want (%v, nil)", got, err, tc.want)
			}
		})
	}
}
