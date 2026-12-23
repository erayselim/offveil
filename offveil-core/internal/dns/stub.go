package dns

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	mdns "github.com/miekg/dns"
)

// Stub is a local UDP/TCP DNS server that answers via DoH (plain UDP fallback).
type Stub struct {
	client  *DoHClient
	poison  *PoisonSet
	onQuery QueryObserver
	// steering answers the session's own check queries.
	steering atomic.Pointer[steeringProbe]
	// lan answers names of the attached networks. Set before Serve.
	lan *localNames

	mu          sync.Mutex
	closed      bool
	udpConn     net.PacketConn
	tcpListener net.Listener
	udpServer   *mdns.Server
	tcpServer   *mdns.Server

	queries          atomic.Uint64
	fallbacks        atomic.Uint64
	ipv4Only         atomic.Bool
	quicDropAll      atomic.Bool
	quicDropSuffixes atomic.Pointer[[]string]
	quicDropExcept   atomic.Pointer[[]string]
	lastPoisonID     atomic.Value // string
	lastPoisonHost   atomic.Value // string
}

// NewStub creates a DoH-backed stub (not yet listening).
func NewStub(client *DoHClient, poison *PoisonSet) *Stub {
	if poison == nil {
		poison = DefaultPoisonSet()
	}
	if client == nil {
		client = NewDoHClient(poison)
	}
	s := &Stub{client: client, poison: poison}
	s.lastPoisonID.Store("")
	s.lastPoisonHost.Store("")
	return s
}

// Listen binds UDP+TCP on addr. Caller should then Serve.
func (s *Stub) Listen(addr string) (udp net.PacketConn, tcp net.Listener, err error) {
	udp, err = net.ListenPacket("udp", addr)
	if err != nil {
		return nil, nil, fmt.Errorf("dns stub udp listen %s: %w", addr, err)
	}
	tcp, err = net.Listen("tcp", addr)
	if err != nil {
		_ = udp.Close()
		return nil, nil, fmt.Errorf("dns stub tcp listen %s: %w", addr, err)
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = udp.Close()
		_ = tcp.Close()
		return nil, nil, fmt.Errorf("dns stub already closed")
	}
	s.udpConn = udp
	s.tcpListener = tcp
	s.mu.Unlock()
	return udp, tcp, nil
}

// listenLoopback binds addr or, when another program holds its port, the same
// port on another loopback address. It returns the address it got.
func (s *Stub) listenLoopback(addr string) (string, net.PacketConn, net.Listener, error) {
	udp, tcp, first := s.Listen(addr)
	if first == nil {
		return addr, udp, tcp, nil
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", nil, nil, first
	}
	for _, other := range append([]string{defaultStubIP}, loopbackAlternatives...) {
		if other == host || len(loopbackAlternatives) == 0 {
			continue
		}
		next := net.JoinHostPort(other, port)
		if udp, tcp, err := s.Listen(next); err == nil {
			slog.Warn("dns: port is taken, using another loopback address", "wanted", addr, "listen", next)
			return next, udp, tcp, nil
		}
	}
	return "", nil, nil, &PortBusyError{Port: port, Program: portOwner(host, port), Err: first}
}

// PortBusyError means no loopback address had the DNS port free.
type PortBusyError struct {
	Port    string
	Program string // file name of the holder; empty when unknown
	Err     error
}

func (e *PortBusyError) Error() string {
	if e.Program == "" {
		return e.Err.Error()
	}
	return fmt.Sprintf("port %s is in use by %s", e.Port, e.Program)
}

func (e *PortBusyError) Unwrap() error { return e.Err }

// Serve starts UDP+TCP handlers. Blocks until the first server exits.
func (s *Stub) Serve(addr string, udp net.PacketConn, tcp net.Listener) error {
	mux := mdns.NewServeMux()
	mux.HandleFunc(".", s.handle)

	udpSrv := &mdns.Server{
		Addr:         addr,
		Net:          "udp",
		PacketConn:   udp,
		Handler:      mux,
		UDPSize:      1232,
		ReadTimeout:  3 * time.Second,
		WriteTimeout: 3 * time.Second,
	}
	tcpSrv := &mdns.Server{
		Addr:         addr,
		Net:          "tcp",
		Listener:     tcp,
		Handler:      mux,
		ReadTimeout:  3 * time.Second,
		WriteTimeout: 3 * time.Second,
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = udp.Close()
		_ = tcp.Close()
		return nil
	}
	s.udpServer = udpSrv
	s.tcpServer = tcpSrv
	s.udpConn = nil
	s.tcpListener = nil
	s.mu.Unlock()

	errCh := make(chan error, 2)
	go func() { errCh <- udpSrv.ActivateAndServe() }()
	go func() { errCh <- tcpSrv.ActivateAndServe() }()
	return <-errCh
}

// Shutdown stops the stub, closing bound sockets even if Serve has not started yet.
func (s *Stub) Shutdown() error {
	s.mu.Lock()
	s.closed = true
	udpSrv := s.udpServer
	tcpSrv := s.tcpServer
	udpConn := s.udpConn
	tcpListener := s.tcpListener
	s.udpServer = nil
	s.tcpServer = nil
	s.udpConn = nil
	s.tcpListener = nil
	s.mu.Unlock()

	var first error
	if udpSrv != nil {
		if err := udpSrv.Shutdown(); err != nil {
			first = err
		}
	} else if udpConn != nil {
		if err := udpConn.Close(); err != nil {
			first = err
		}
	}
	if tcpSrv != nil {
		if err := tcpSrv.Shutdown(); err != nil && first == nil {
			first = err
		}
	} else if tcpListener != nil {
		if err := tcpListener.Close(); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// SetQueryObserver registers a host observer. Safe before Serve.
func (s *Stub) SetQueryObserver(fn QueryObserver) {
	s.onQuery = fn
}

// SetIPv4Only answers AAAA with NODATA and drops IPv6 hints from HTTPS
// records. Protected web traffic then uses IPv4, where the gateway runs.
func (s *Stub) SetIPv4Only(on bool) { s.ipv4Only.Store(on) }

// IPv4Only reports the current AAAA policy.
func (s *Stub) IPv4Only() bool { return s.ipv4Only.Load() }

// SetQUICDropSuffixes removes HTTP/3 (h3) ALPN advertisements from HTTPS/SVCB
// answers for listed suffixes so clients immediately use TCP/443 instead of
// attempting blocked QUIC first.
func (s *Stub) SetQUICDropSuffixes(suffixes []string) {
	norm := normalizeSuffixes(suffixes)
	if len(norm) == 0 {
		s.quicDropSuffixes.Store(nil)
		return
	}
	s.quicDropSuffixes.Store(&norm)
}

// SetQUICDropAll removes HTTP/3 (h3) ALPN advertisements from all HTTPS/SVCB
// answers except listed suffixes (exclusions and tunneled groups).
func (s *Stub) SetQUICDropAll(on bool, exceptSuffixes []string) {
	s.quicDropAll.Store(on)
	if !on {
		s.quicDropExcept.Store(nil)
		return
	}
	norm := normalizeSuffixes(exceptSuffixes)
	if len(norm) == 0 {
		s.quicDropExcept.Store(nil)
		return
	}
	s.quicDropExcept.Store(&norm)
}

func normalizeSuffixes(suffixes []string) []string {
	if len(suffixes) == 0 {
		return nil
	}
	norm := make([]string, 0, len(suffixes))
	for _, raw := range suffixes {
		v := strings.Trim(strings.ToLower(strings.TrimSpace(raw)), ".")
		v = strings.TrimPrefix(v, "*.")
		v = strings.TrimLeft(v, ".")
		if v != "" {
			norm = append(norm, v)
		}
	}
	return norm
}

func hostMatchesSuffixes(host string, suffixes []string) bool {
	for _, suffix := range suffixes {
		if host == suffix || strings.HasSuffix(host, "."+suffix) {
			return true
		}
	}
	return false
}

func (s *Stub) shouldDropH3(qname string) bool {
	host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(qname)), ".")
	if host == "" {
		return false
	}
	if s.quicDropAll.Load() {
		if except := s.quicDropExcept.Load(); except != nil && hostMatchesSuffixes(host, *except) {
			return false
		}
		return true
	}
	ptr := s.quicDropSuffixes.Load()
	if ptr == nil || len(*ptr) == 0 {
		return false
	}
	return hostMatchesSuffixes(host, *ptr)
}

func stripH3ALPN(answer []mdns.RR) {
	for _, rr := range answer {
		var values *[]mdns.SVCBKeyValue
		switch record := rr.(type) {
		case *mdns.HTTPS:
			values = &record.Value
		case *mdns.SVCB:
			values = &record.Value
		default:
			continue
		}
		kept := (*values)[:0]
		for _, value := range *values {
			alpn, ok := value.(*mdns.SVCBAlpn)
			if !ok {
				kept = append(kept, value)
				continue
			}
			filtered := make([]string, 0, len(alpn.Alpn))
			for _, proto := range alpn.Alpn {
				low := strings.ToLower(proto)
				if low == "h3" || strings.HasPrefix(low, "h3-") {
					continue
				}
				filtered = append(filtered, proto)
			}
			if len(filtered) > 0 {
				kept = append(kept, &mdns.SVCBAlpn{Alpn: filtered})
			}
		}
		*values = kept
	}
}

func stripIPv6Hints(answer []mdns.RR) {
	for _, rr := range answer {
		var values *[]mdns.SVCBKeyValue
		switch record := rr.(type) {
		case *mdns.HTTPS:
			values = &record.Value
		case *mdns.SVCB:
			values = &record.Value
		default:
			continue
		}
		kept := (*values)[:0]
		for _, value := range *values {
			if _, hint := value.(*mdns.SVCBIPv6Hint); !hint {
				kept = append(kept, value)
			}
		}
		*values = kept
	}
}

func stripAAAA(records []mdns.RR) []mdns.RR {
	if len(records) == 0 {
		return records
	}
	kept := records[:0]
	for _, rr := range records {
		if _, isAAAA := rr.(*mdns.AAAA); !isAAAA {
			kept = append(kept, rr)
		}
	}
	return kept
}

func (s *Stub) handle(w mdns.ResponseWriter, r *mdns.Msg) {
	if len(r.Question) > 0 && s.steering.Load().answer(w, r) {
		return
	}
	s.queries.Add(1)
	if len(r.Question) == 0 {
		m := new(mdns.Msg)
		m.SetRcode(r, mdns.RcodeRefused)
		_ = w.WriteMsg(m)
		return
	}

	q := r.Question[0]
	msg := new(mdns.Msg)
	msg.SetQuestion(q.Name, q.Qtype)
	msg.RecursionDesired = true
	if opt := r.IsEdns0(); opt != nil {
		msg.SetEdns0(opt.UDPSize(), opt.Do())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()

	var lan *mdns.Msg
	if servers, onlyLocal := s.lan.route(q.Name, s.client.networkGeneration()); onlyLocal || len(servers) > 0 {
		lan = exchangeLAN(ctx, msg, servers)
		if onlyLocal || lan != nil && trustedForSuffix(lan, q.Qtype) {
			if lan != nil {
				lan.Question = r.Question
			}
			s.reply(w, r, lan, viaLAN)
			return
		}
	}

	if s.onQuery != nil {
		host := strings.TrimSuffix(strings.ToLower(q.Name), ".")
		if host != "" {
			s.onQuery(host)
		}
	}
	if q.Qtype == mdns.TypeAAAA && s.ipv4Only.Load() {
		m := new(mdns.Msg)
		m.SetReply(r)
		m.RecursionAvailable = true
		_ = w.WriteMsg(m)
		return
	}

	// The answer is a private *mdns.Msg copy, so we can adjust header fields and
	// strip records in place without cloning again.
	out, ep, plain, err := s.client.exchangeWithFallback(ctx, msg)
	via := "doh"
	if plain {
		via = "plain"
		s.fallbacks.Add(1)
	}
	if err != nil {
		slog.Debug("dns stub: no answer", "q", q.Name, "err", err)
		s.reply(w, r, nil, via)
		return
	}
	if !plain && out.Rcode == mdns.RcodeNameError && lan != nil && len(lan.Answer) > 0 {
		out = lan // a company host with a public address that only its own DNS lists
	}
	if s.ipv4Only.Load() {
		stripIPv6Hints(out.Answer)
		stripIPv6Hints(out.Extra)
		out.Extra = stripAAAA(out.Extra)
	}
	if s.shouldDropH3(q.Name) {
		stripH3ALPN(out.Answer)
		stripH3ALPN(out.Extra)
	}
	s.reply(w, r, out, via+":"+ep)
}

const viaLAN = "lan"

// reply sends out, or a failure when there is no answer. Known censorship
// addresses never leave the stub.
func (s *Stub) reply(w mdns.ResponseWriter, r, out *mdns.Msg, via string) {
	if out == nil {
		m := new(mdns.Msg)
		m.SetRcode(r, mdns.RcodeServerFailure)
		_ = w.WriteMsg(m)
		return
	}
	out.Id = r.Id
	out.Response = true
	out.RecursionAvailable = true
	q := r.Question[0]
	clean, poisonID, poisoned := filterPoisonAnswers(s.poison, out.Answer)
	out.Answer = clean
	if poisoned {
		out.Rcode = mdns.RcodeServerFailure
		out.Answer = nil
	}
	if poisoned && via != viaLAN { // names of the user's network are not recorded
		s.lastPoisonID.Store(poisonID)
		s.lastPoisonHost.Store(mdns.Fqdn(q.Name))
		slog.Warn("dns stub: poison answer blocked", "q", q.Name, "id", poisonID, "via", via)
	}
	_ = w.WriteMsg(out)
}

// Stats returns query / poison counters for Info.
func (s *Stub) Stats() (queries uint64, lastID, lastHost string) {
	queries = s.queries.Load()
	if v, ok := s.lastPoisonID.Load().(string); ok {
		lastID = v
	}
	if v, ok := s.lastPoisonHost.Load().(string); ok {
		lastHost = v
	}
	return
}

// FallbackHits is how many queries used plain UDP after DoH failure.
func (s *Stub) FallbackHits() uint64 { return s.fallbacks.Load() }
