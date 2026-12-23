package desync

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/proxy"
)

// tlsArrival is one ClientHello seen by the fixture server.
type tlsArrival struct {
	host  string
	split bool // the ClientHello spans more than one TLS record
}

// silentLine is an owned TLS server behind a simulated middlebox. drop decides
// whether a connection is acknowledged but never answered.
type silentLine struct {
	addr     string
	roots    *x509.CertPool
	mu       sync.Mutex
	arrivals []tlsArrival
}

func (l *silentLine) seen() []tlsArrival {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]tlsArrival(nil), l.arrivals...)
}

type replayConn struct {
	net.Conn
	r io.Reader
}

func (c replayConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// readHello collects a whole ClientHello and reports its record layout.
func readHello(conn net.Conn) (raw []byte, arrival tlsArrival, err error) {
	var hello []byte
	records := 0
	for len(hello) < 4 || len(hello) < 4+int(hello[1])<<16+int(binary.BigEndian.Uint16(hello[2:4])) {
		header := make([]byte, 5)
		if _, err = io.ReadFull(conn, header); err != nil {
			return
		}
		body := make([]byte, binary.BigEndian.Uint16(header[3:5]))
		if _, err = io.ReadFull(conn, body); err != nil {
			return
		}
		raw = append(append(raw, header...), body...)
		hello = append(hello, body...)
		records++
	}
	arrival.split = records > 1
	_ = tls.Server(replayConn{Conn: discardConn{}, r: bytes.NewReader(raw)}, &tls.Config{
		GetConfigForClient: func(info *tls.ClientHelloInfo) (*tls.Config, error) {
			arrival.host = info.ServerName
			return nil, io.EOF
		},
	}).Handshake()
	return
}

type discardConn struct{ net.Conn }

func (discardConn) Write(p []byte) (int, error) { return len(p), nil }

func newSilentLine(t *testing.T, drop func(n int, a tlsArrival) bool, delay time.Duration, handler http.Handler) *silentLine {
	t.Helper()
	cert, roots := makeFixtureCert(t, "*.example.test")
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	line := &silentLine{addr: ln.Addr().String(), roots: roots}
	ready := make(chan net.Conn)
	done := make(chan struct{})
	server := &http.Server{Handler: handler}
	go func() { _ = server.Serve(&chanListener{Listener: ln, conns: ready, done: done}) }()
	t.Cleanup(func() { close(done); _ = server.Close(); _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				raw, arrival, err := readHello(conn)
				if err != nil {
					_ = conn.Close()
					return
				}
				line.mu.Lock()
				line.arrivals = append(line.arrivals, arrival)
				n := len(line.arrivals)
				line.mu.Unlock()
				if drop != nil && drop(n, arrival) {
					_, _ = io.Copy(io.Discard, conn)
					_ = conn.Close()
					return
				}
				time.Sleep(delay)
				tc := tls.Server(replayConn{Conn: conn, r: io.MultiReader(bytes.NewReader(raw), conn)}, &tls.Config{Certificates: []tls.Certificate{cert}})
				select {
				case ready <- tc:
				case <-done:
					_ = conn.Close()
				}
			}()
		}
	}()
	return line
}

type chanListener struct {
	net.Listener
	conns chan net.Conn
	done  chan struct{}
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.conns:
		return conn, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func okHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") })
}

func startNative(t *testing.T, cfg Config) proxy.ContextDialer {
	t.Helper()
	cfg.BinaryPath = os.Getenv("OFFVEIL_BYEDPI_TEST")
	if cfg.BinaryPath == "" {
		t.Skip("set OFFVEIL_BYEDPI_TEST to the pinned ByeDPI binary")
	}
	cfg.Context, cfg.ListenPort, cfg.ConnIP = t.Context(), reserveLoopbackPort(t), "127.0.0.1"
	sess, err := Start(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sess.Close() })
	dialer, err := proxy.SOCKS5("tcp", sess.SocksAddr(), nil, &net.Dialer{Timeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return dialer.(proxy.ContextDialer)
}

func splitRecordStrategy() Strategy {
	for _, s := range NativeScanCandidates() {
		if s.ID == "byedpi:split2-tlsrec" {
			return s
		}
	}
	return NativeSafeStrategy()
}

func request(dialer proxy.ContextDialer, line *silentLine, host, method string, budget time.Duration) (time.Duration, error) {
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	start := time.Now()
	raw, err := dialer.DialContext(ctx, "tcp", line.addr)
	if err != nil {
		return time.Since(start), err
	}
	defer raw.Close()
	_ = raw.SetDeadline(start.Add(budget))
	tc := tls.Client(raw, &tls.Config{RootCAs: line.roots, ServerName: host})
	if err := tc.HandshakeContext(ctx); err != nil {
		return time.Since(start), err
	}
	handshake := time.Since(start)
	if _, err := fmt.Fprintf(tc, "%s / HTTP/1.1\r\nHost: %s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", method, host); err != nil {
		return handshake, err
	}
	resp, err := http.ReadResponse(bufio.NewReader(tc), nil)
	if err != nil {
		return handshake, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64))
	if err == nil && string(body) != "ok" {
		err = fmt.Errorf("unexpected body %q", body)
	}
	return handshake, err
}

// keepBusy moves small packets through the helper so its event loop never
// idles. A response timer must not depend on a quiet proxy.
func keepBusy(t *testing.T, dialer proxy.ContextDialer) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.Copy(conn, conn)
	}()
	conn, err := dialer.DialContext(t.Context(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(); _ = ln.Close() })
	go func() { _, _ = io.Copy(io.Discard, conn) }()
	go func() {
		for {
			if _, err := conn.Write([]byte("tick")); err != nil {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
	}()
}

func dropWhole(_ int, a tlsArrival) bool { return !a.split }

// A middlebox that acknowledges the ClientHello and then stays silent never
// fails a retransmission, so only a response timer can start the strategy.
func TestNativeSilentServerStartsStrategy(t *testing.T) {
	t.Parallel()
	for _, busy := range []bool{false, true} {
		t.Run(fmt.Sprintf("busy=%t", busy), func(t *testing.T) {
			dialer := startNative(t, Config{Strategy: PassThroughFirst(splitRecordStrategy())})
			if busy {
				keepBusy(t, dialer)
			}
			line := newSilentLine(t, dropWhole, 0, okHandler())
			for i := range 3 {
				took, err := request(dialer, line, "a.example.test", "GET", 6*time.Second)
				t.Logf("connection %d: %s err=%v", i+1, took.Round(time.Millisecond), err)
				if err != nil {
					t.Fatalf("connection %d stayed silent: %v; arrivals=%+v", i+1, err, line.seen())
				}
			}
		})
	}
}

// Only the wait for the first TLS answer is timed. A page that thinks for
// longer than the timer must be served by the original connection, once.
func TestNativeSlowRequestIsProcessedOnce(t *testing.T) {
	t.Parallel()
	const think = 5 * time.Second
	var posts atomic.Int32
	slow := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		posts.Add(1)
		time.Sleep(think)
		_, _ = io.WriteString(w, "ok")
	})
	dialer := startNative(t, Config{Strategy: PassThroughFirst(NativeSafeStrategy())})
	t.Run("https", func(t *testing.T) {
		posts.Store(0)
		line := newSilentLine(t, nil, 0, slow)
		if _, err := request(dialer, line, "a.example.test", "POST", 9*time.Second); err != nil {
			t.Fatal(err)
		}
		if got := line.seen(); posts.Load() != 1 || len(got) != 1 || got[0].split {
			t.Fatalf("posts=%d arrivals=%+v", posts.Load(), got)
		}
	})
	t.Run("http", func(t *testing.T) {
		posts.Store(0)
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		server := &http.Server{Handler: slow}
		go func() { _ = server.Serve(ln) }()
		defer server.Close()
		client := &http.Client{Timeout: 9 * time.Second, Transport: &http.Transport{DialContext: dialer.DialContext, DisableKeepAlives: true}}
		resp, err := client.Post("http://"+ln.Addr().String()+"/", "text/plain", strings.NewReader("order"))
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if posts.Load() != 1 {
			t.Fatalf("POST processed %d times", posts.Load())
		}
	})
}

// A server whose handshake itself is slower than the timer still opens: the
// last strategy group waits instead of dropping the connection, and the next
// connection goes straight to the group that answered.
func TestNativeSlowHandshakeStillOpens(t *testing.T) {
	t.Parallel()
	const delay = 5 * time.Second
	dialer := startNative(t, Config{Strategy: PassThroughFirst(splitRecordStrategy())})
	line := newSilentLine(t, nil, delay, okHandler())
	first, err := request(dialer, line, "a.example.test", "GET", 15*time.Second)
	if err != nil {
		t.Fatalf("slow server lost after %s: %v", first, err)
	}
	second, err := request(dialer, line, "a.example.test", "GET", 15*time.Second)
	if err != nil {
		t.Fatalf("slow server lost on the second connection after %s: %v", second, err)
	}
	t.Logf("first=%s second=%s", first.Round(time.Millisecond), second.Round(time.Millisecond))
	if second > delay+2*time.Second {
		t.Fatalf("second connection repeated the search: %s", second)
	}
}

// If every group stays silent the cached choice is dropped once the client
// gives up, so a line that recovers starts again with the untouched attempt.
func TestNativeSilentLineIsForgotten(t *testing.T) {
	t.Parallel()
	dialer := startNative(t, Config{Strategy: PassThroughFirst(splitRecordStrategy())})
	var open atomic.Bool
	line := newSilentLine(t, func(int, tlsArrival) bool { return !open.Load() }, 0, okHandler())
	if _, err := request(dialer, line, "a.example.test", "GET", 7*time.Second); err == nil {
		t.Fatal("fixture must stay silent")
	}
	time.Sleep(200 * time.Millisecond)
	open.Store(true)
	before := len(line.seen())
	if _, err := request(dialer, line, "a.example.test", "GET", 6*time.Second); err != nil {
		t.Fatal(err)
	}
	if got := line.seen()[before:]; len(got) != 1 || got[0].split {
		t.Fatalf("recovered line did not restart untouched: %+v", got)
	}
}

// Hosts measured as blocked get the strategy on their first connection, while
// other hosts on the same address keep their untouched first attempt.
func TestNativeBlockedHostsSkipUntouchedAttempt(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		strategy Strategy
	}{{"single", splitRecordStrategy()}, {"safe", NativeSafeStrategy()}} {
		t.Run(tc.name, func(t *testing.T) {
			line := newSilentLine(t, func(_ int, a tlsArrival) bool {
				return strings.HasSuffix(a.host, "blocked.example.test") && !a.split
			}, 0, okHandler())
			cfg := Config{Strategy: PassThroughFirst(tc.strategy)}
			before, err := request(startNative(t, cfg), line, "blocked.example.test", "GET", 8*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			cfg.BlockedHosts = []string{"other.test", "blocked.example.test"}
			dialer := startNative(t, cfg)
			seen := len(line.seen())
			after, err := request(dialer, line, "blocked.example.test", "GET", 8*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			open, err := request(dialer, line, "open.example.test", "GET", 8*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("first blocked connection: before=%s after=%s; open host=%s",
				before.Round(time.Millisecond), after.Round(time.Millisecond), open.Round(time.Millisecond))
			got := line.seen()[seen:]
			if after > time.Second || open > time.Second || len(got) != 2 || !got[0].split || got[1].split {
				t.Fatalf("after=%s open=%s arrivals=%+v", after, open, got)
			}
		})
	}
}

// A host inside a blocked group that rejects the strategy still opens.
func TestNativeBlockedHostFallsBackToUntouched(t *testing.T) {
	t.Parallel()
	dialer := startNative(t, Config{Strategy: PassThroughFirst(splitRecordStrategy()), BlockedHosts: []string{"example.test"}})
	line := newSilentLine(t, func(_ int, a tlsArrival) bool { return a.split }, 0, okHandler())
	if took, err := request(dialer, line, "a.example.test", "GET", 6*time.Second); err != nil {
		t.Fatalf("after %s: %v; arrivals=%+v", took, err, line.seen())
	}
}

// Many timers expiring together, mixed with answered and abandoned
// connections, must neither lose a client nor stop the helper.
func TestNativeSilentServerUnderLoad(t *testing.T) {
	t.Parallel()
	dialer := startNative(t, Config{Strategy: PassThroughFirst(splitRecordStrategy())})
	silent := newSilentLine(t, dropWhole, 0, okHandler())
	open := newSilentLine(t, nil, 0, okHandler())
	var wg sync.WaitGroup
	for i := range 120 {
		wg.Go(func() {
			time.Sleep(time.Duration(i%20) * 5 * time.Millisecond)
			switch i % 3 {
			case 0:
				_, _ = request(dialer, silent, "a.example.test", "GET", 500*time.Millisecond)
			case 1:
				if took, err := request(dialer, open, "a.example.test", "GET", 5*time.Second); err != nil {
					t.Errorf("open server after %s: %v", took, err)
				}
			default:
				if took, err := request(dialer, silent, "a.example.test", "GET", 9*time.Second); err != nil {
					t.Errorf("silent server after %s: %v", took, err)
				}
			}
		})
	}
	wg.Wait()
	if _, err := request(dialer, open, "a.example.test", "GET", 5*time.Second); err != nil {
		t.Fatalf("helper did not survive: %v", err)
	}
}

// A reset can arrive after the server has already acted on a request. Only
// requests without side effects may be sent again with the next group.
func TestNativeResetPostIsNotReplayed(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		method string
		want   int32
	}{{"POST", 1}, {"PUT", 1}, {"GET", 2}} {
		t.Run(tc.method, func(t *testing.T) {
			dialer := startNative(t, Config{Strategy: PassThroughFirst(splitRecordStrategy())})
			ln, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			var got atomic.Int32
			go func() {
				for {
					conn, err := ln.Accept()
					if err != nil {
						return
					}
					if n, _ := conn.Read(make([]byte, 4096)); n > 0 {
						got.Add(1)
					}
					time.Sleep(200 * time.Millisecond)
					_ = conn.(*net.TCPConn).SetLinger(0)
					_ = conn.Close()
				}
			}()
			conn, err := dialer.DialContext(t.Context(), "tcp", ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_, _ = fmt.Fprintf(conn, "%s / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 5\r\n\r\norder", tc.method)
			_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
			_, _ = conn.Read(make([]byte, 1))
			time.Sleep(300 * time.Millisecond)
			if got.Load() != tc.want {
				t.Fatalf("%s reached the server %d times, want %d", tc.method, got.Load(), tc.want)
			}
		})
	}
}
