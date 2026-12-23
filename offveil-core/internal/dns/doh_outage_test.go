package dns

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	mdns "github.com/miekg/dns"
)

const (
	encryptedIP = "203.0.113.10"
	plainIP     = "203.0.113.66" // what an interfering provider would answer
)

var errNoRoute = errors.New("connect: network is unreachable")

// line is a fake network: each hook decides how one attempt ends right now.
type line struct {
	client *DoHClient
	stub   *Stub

	mu        sync.Mutex
	encrypted func(context.Context) error
	plain     func(context.Context) error
}

func (l *line) set(encrypted, plain func(context.Context) error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.encrypted, l.plain = encrypted, plain
}

func (l *line) hooks() (encrypted, plain func(context.Context) error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.encrypted, l.plain
}

func hang(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }
func works(context.Context) error    { time.Sleep(30 * time.Millisecond); return nil }

func newLine(t *testing.T) *line {
	t.Helper()
	l := &line{encrypted: works, plain: works}
	l.client = testDoHClient(t, func(r *http.Request, q *mdns.Msg) (*mdns.Msg, error) {
		encrypted, _ := l.hooks()
		if err := encrypted(r.Context()); err != nil {
			return nil, err
		}
		return dnsAnswer(q, encryptedIP, 60), nil
	})
	l.client.plainExchange = func(ctx context.Context, q *mdns.Msg) (*mdns.Msg, string, error) {
		_, plain := l.hooks()
		if err := plain(ctx); err != nil {
			return nil, "", err
		}
		return dnsAnswer(q, plainIP, 60), "plain-test", nil
	}
	l.stub = NewStub(l.client, nil)
	return l
}

// answer returns the address a program would get, or "" on SERVFAIL.
func (l *line) answer(name string) string {
	reply := ask(l.stub, mdns.Fqdn(name))
	if reply == nil || len(reply.Answer) == 0 {
		return ""
	}
	return reply.Answer[0].(*mdns.A).A.String()
}

func (l *line) burst(prefix string, n int) []string {
	got := make([]string, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() { got[i] = l.answer(fmt.Sprintf("%s%d.example", prefix, i)) })
	}
	wg.Wait()
	return got
}

// Several lookups of one page failing together are one event, not three.
func TestSimultaneousFailuresDoNotOpenCircuit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newLine(t)
		l.set(func(context.Context) error {
			time.Sleep(80 * time.Millisecond)
			return errors.New("connection reset by peer")
		}, works)
		l.burst("page", 8)
		if got := l.client.Mode(); got != "doh" {
			t.Fatalf("one short failure switched to %q", got)
		}
		l.set(works, works)
		if got := l.answer("next.example"); got != encryptedIP {
			t.Fatalf("answer after the hiccup=%q want the encrypted one", got)
		}
	})
}

func TestMissingNetworkNeverOpensCircuit(t *testing.T) {
	for name, fail := range map[string]func(context.Context) error{
		"unreachable": func(context.Context) error { return errNoRoute },
		"silent":      hang,
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				l := newLine(t)
				l.set(fail, fail)
				for i := range 10 {
					l.burst(fmt.Sprintf("offline%d-", i), 3)
					time.Sleep(time.Second)
				}
				if got := l.client.Mode(); got != "doh" {
					t.Fatalf("missing network switched to %q", got)
				}
				l.set(works, works)
				if got := l.answer("back.example"); got != encryptedIP {
					t.Fatalf("first answer after the outage=%q", got)
				}
			})
		})
	}
}

// Lookups keep arriving while the line is down. None of them may end up with
// the provider's answer just because its last attempt started too early.
func TestShortOutageIsNeverAnsweredInPlain(t *testing.T) {
	for _, outage := range []time.Duration{500 * time.Millisecond, 1500 * time.Millisecond, 2300 * time.Millisecond, 4 * time.Second} {
		t.Run(outage.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				l := newLine(t)
				back := time.Now().Add(outage)
				during := func(ctx context.Context) error {
					if time.Now().Before(back) {
						return hang(ctx) // packets sent into the outage are lost
					}
					return works(ctx)
				}
				l.set(during, during)
				var wg sync.WaitGroup
				for i := range 50 {
					wg.Go(func() {
						if got := l.answer(fmt.Sprintf("site%d.example", i)); got == plainIP {
							t.Errorf("lookup started at %dms got the plain answer", i*100)
						}
					})
					time.Sleep(100 * time.Millisecond)
				}
				wg.Wait()
				if got := l.client.Mode(); got != "doh" {
					t.Fatalf("mode=%q", got)
				}
			})
		})
	}
}

// The bounds are what the old three-strikes circuit gave a page load.
func TestBlockedEncryptedDNSFallsBackWithoutExtraDelay(t *testing.T) {
	for name, tc := range map[string]struct {
		fail  func(context.Context) error
		first time.Duration
	}{
		"dropped": {hang, 2550 * time.Millisecond},
		"reset": {func(context.Context) error {
			time.Sleep(40 * time.Millisecond)
			return errors.New("connection reset by peer")
		}, 200 * time.Millisecond},
	} {
		for _, parallel := range []int{1, 3, 10} {
			t.Run(fmt.Sprintf("%s/%d", name, parallel), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					l := newLine(t)
					l.set(tc.fail, works)
					start := time.Now()
					for _, got := range l.burst("first", parallel) {
						if got != plainIP {
							t.Errorf("first answer=%q", got)
						}
					}
					if took := time.Since(start); took > tc.first {
						t.Errorf("first page waited %v, limit %v", took, tc.first)
					}
					start = time.Now()
					l.burst("second", parallel)
					if took := time.Since(start); took > 200*time.Millisecond {
						t.Errorf("second page waited %v", took)
					}
					for i := range 20 {
						l.answer(fmt.Sprintf("more%d.example", i))
						time.Sleep(200 * time.Millisecond)
					}
					if got := l.client.Mode(); got == "doh" {
						t.Error("circuit still closed on a blocked line")
					}
				})
			})
		}
	}
}

func TestCircuitRetriesSoonThenBacksOff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newLine(t)
		l.set(hang, works)
		for i := range 4 {
			l.answer(fmt.Sprintf("blocked%d.example", i))
		}
		if got := l.client.Mode(); got != "plain_skip" {
			t.Fatalf("mode=%q", got)
		}
		wait := func() time.Duration {
			l.client.mu.Lock()
			defer l.client.mu.Unlock()
			return time.Until(l.client.skipUntil)
		}
		previous := wait()
		if previous > 10*time.Second {
			t.Fatalf("first pause=%v", previous)
		}
		for i := range 8 {
			time.Sleep(wait() + time.Millisecond)
			l.answer(fmt.Sprintf("probe%d.example", i))
			time.Sleep(dohExchangeBudget)
			synctest.Wait()
			next := wait() + dohExchangeBudget
			if next < previous || next > dohSkipMaxCooldown+dohExchangeBudget {
				t.Fatalf("pause %d went from %v to %v", i, previous, next)
			}
			previous = next
		}
		if previous < 4*time.Minute {
			t.Fatalf("a permanent block is still retried every %v", previous)
		}
		l.set(works, works)
		time.Sleep(wait() + time.Millisecond)
		l.answer("trigger.example")
		time.Sleep(time.Second)
		if got := l.answer("restored.example"); got != encryptedIP || l.client.Mode() != "doh" {
			t.Fatalf("answer=%q mode=%q", got, l.client.Mode())
		}
	})
}

// A failure long ago says nothing about the current one.
func TestOldFailureDoesNotCountTowardsCircuit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newLine(t)
		reset := func(context.Context) error {
			time.Sleep(20 * time.Millisecond)
			return errors.New("connection reset by peer")
		}
		l.set(reset, works)
		l.answer("one.example")
		time.Sleep(10 * time.Minute)
		l.answer("two.example")
		if got := l.client.Mode(); got != "doh" {
			t.Fatalf("two unrelated hiccups switched to %q", got)
		}
	})
}

// After an outage the kept HTTP/2 connection is dead while the line works.
func TestDeadConnectionAfterOutageDoesNotCauseFallback(t *testing.T) {
	const host = "doh.test"
	serverTLS, clientTLS := testLoopbackTLSConfig(t, host)
	backend, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{TLSConfig: serverTLS, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wire, _ := io.ReadAll(r.Body)
		q := new(mdns.Msg)
		if q.Unpack(wire) != nil {
			return
		}
		packed, _ := dnsAnswer(q, encryptedIP, 60).Pack()
		_, _ = w.Write(packed)
	})}
	go func() { _ = server.ServeTLS(backend, "", "") }()
	t.Cleanup(func() { _ = server.Close() })

	// The relay can stop forwarding on connections that already exist.
	relay, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = relay.Close() })
	var generation atomic.Int32
	go func() {
		for {
			in, err := relay.Accept()
			if err != nil {
				return
			}
			out, err := net.Dial("tcp4", backend.Addr().String())
			if err != nil {
				_ = in.Close()
				continue
			}
			mine := generation.Load()
			pump := func(dst, src net.Conn) {
				defer dst.Close()
				buf := make([]byte, 16<<10)
				for {
					n, err := src.Read(buf)
					if err != nil {
						return
					}
					if generation.Load() == mine {
						_, _ = dst.Write(buf[:n])
					}
				}
			}
			go pump(out, in)
			go pump(in, out)
		}
	}()

	_, port, _ := net.SplitHostPort(relay.Addr().String())
	ep := encryptedEndpoint{ID: "https://doh.test/dns-query", URL: "https://doh.test/dns-query", DialIP: "127.0.0.1",
		Port: port, ServerName: host, Provider: "controld", Transport: TransportDoHAlt}
	c := NewDoHClient(nil)
	t.Cleanup(c.Close)
	c.endpoints, c.dotEndpoints = nil, nil
	c.altEndpoints, c.preferred = []encryptedEndpoint{ep}, ep.ID
	c.httpClientFor(ep).Transport.(*http.Transport).TLSClientConfig.RootCAs = clientTLS.RootCAs
	c.plainExchange = func(_ context.Context, q *mdns.Msg) (*mdns.Msg, string, error) {
		return dnsAnswer(q, plainIP, 60), "plain-test", nil
	}
	l := &line{client: c, stub: NewStub(c, nil)}
	if got := l.answer("before.example"); got != encryptedIP {
		t.Fatalf("before=%q", got)
	}
	generation.Add(1)
	if got := l.answer("after.example"); got != encryptedIP {
		t.Fatalf("answer over the dead connection=%q mode=%q", got, c.Mode())
	}
}

func TestCircuitStateUnderConcurrentResetAndFailures(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newLine(t)
		var phase atomic.Int32
		l.set(func(ctx context.Context) error {
			switch phase.Load() % 3 {
			case 0:
				return works(ctx)
			case 1:
				return hang(ctx)
			}
			return errNoRoute
		}, works)
		var wg sync.WaitGroup
		for i := range 200 {
			wg.Go(func() { l.answer(fmt.Sprintf("race%d.example", i)) })
			switch i % 10 {
			case 3:
				phase.Add(1)
			case 7:
				wg.Go(l.client.ResetCache)
			}
			time.Sleep(50 * time.Millisecond)
		}
		wg.Wait()
		phase.Store(0)
		l.client.ResetCache()
		if got := l.answer("settled.example"); got != encryptedIP || l.client.Mode() != "doh" {
			t.Fatalf("answer=%q mode=%q", got, l.client.Mode())
		}
	})
}
