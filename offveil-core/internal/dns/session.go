package dns

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync"
	"sync/atomic"
)

// session is the live DoH stub + optional Windows DNS leak guard.
type session struct {
	mu sync.Mutex

	cfg                   Config
	client                *DoHClient
	stub                  *Stub
	guard                 *leakGuard
	nrpt                  *nrptGuard
	restorePendingOnClose bool
	listen                string

	system      systemSteering
	steering    atomic.Value // string
	cancelCheck context.CancelFunc
	vpn         bool // a full-tunnel VPN of another program is connected
	closed      bool

	serving atomic.Bool
	errCh   chan error
}

// Start brings up the local DoH stub and optional leak guard.
func Start(cfg Config) (Session, error) {
	if cfg.Context != nil {
		if err := cfg.Context.Err(); err != nil {
			return nil, err
		}
	}
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = "127.0.0.1:53"
	}
	poison := DefaultPoisonSet()
	client := cfg.Client
	if client == nil {
		client = NewDoHClient(poison)
	} else if client.Poison() != nil {
		poison = client.Poison()
	}
	stub := NewStub(client, poison)
	stub.lan = &localNames{read: readLANAdapters, protected: normalizeSuffixes(cfg.PublicSuffixes)}
	if cfg.lan != nil {
		stub.lan.read = cfg.lan
	}
	if cfg.OnQuery != nil {
		stub.SetQueryObserver(cfg.OnQuery)
	}

	// From here on ListenAddr is the address in use. The system rule, its check,
	// the gateway and a later restart all take it from here.
	var udp net.PacketConn
	var tcp net.Listener
	var err error
	cfg.ListenAddr, udp, tcp, err = stub.listenLoopback(cfg.ListenAddr)
	if err != nil {
		return nil, err
	}

	s := &session{
		cfg:    cfg,
		client: client,
		stub:   stub,
		listen: cfg.ListenAddr,
		system: osSteering(),
		errCh:  make(chan error, 1),
	}
	if cfg.system != nil {
		s.system = *cfg.system
	}
	s.steering.Store("")

	s.serving.Store(true)
	go func() {
		err := stub.Serve(cfg.ListenAddr, udp, tcp)
		s.serving.Store(false)
		if err != nil {
			select {
			case s.errCh <- err:
			default:
			}
		}
	}()

	if cfg.Context != nil {
		if err := cfg.Context.Err(); err != nil {
			_ = s.CloseWithoutSystemRestore()
			return nil, err
		}
	}

	if cfg.ApplyLeakGuard {
		if cfg.TunLUID == 0 {
			_ = s.CloseWithoutSystemRestore()
			return nil, fmt.Errorf("dns leak guard requires TunLUID")
		}
		g, err := newLeakGuard(cfg.ListenAddr, cfg.TunLUID, cfg.EgressLUID)
		if err != nil {
			_ = s.CloseWithoutSystemRestore()
			return nil, err
		}
		if err := g.Apply(); err != nil {
			_ = s.CloseWithoutSystemRestore()
			return nil, err
		}
		s.guard = g
		slog.Info("dns: leak guard applied",
			"stub", cfg.ListenAddr,
			"tun", cfg.TunLUID,
			"egress", cfg.EgressLUID,
		)
	}

	if cfg.Context != nil {
		if err := cfg.Context.Err(); err != nil {
			_ = s.Close()
			return nil, err
		}
	}

	if len(cfg.NRPTSuffixes) > 0 {
		n, err := s.system.apply(cfg.ListenAddr, cfg.NRPTSuffixes)
		if err != nil && s.system.present() {
			// A prior crash or partial stop left a pending DNS undo snapshot.
			// Restore it first so we can capture the real DNS cleanly instead of
			// starting with s.nrpt == nil and blackholing DNS on Stop.
			if rerr := s.system.remove(); rerr == nil {
				n, err = s.system.apply(cfg.ListenAddr, cfg.NRPTSuffixes)
			} else {
				slog.Warn("dns: pending restore cleanup before apply failed", "err", rerr)
			}
		}
		if err != nil {
			slog.Warn("dns: NRPT apply failed (stub still up; ISP DNS may poison queries)", "err", err)
			s.steering.Store(SteeringFailed)
			if s.system.present() {
				// System DNS is still steered to our stub from a prior session;
				// make sure Close() attempts restoration instead of stranding it.
				s.restorePendingOnClose = true
			}
		} else {
			s.nrpt = n
			if n.applied {
				s.steering.Store(SteeringChecking)
				s.startCheckLocked(s.checkSteering) // nobody else has the session yet
			}
		}
	}

	slog.Info("dns: stub up", "listen", cfg.ListenAddr, "doh", client.endpoints, "nrpt", s.nrpt != nil)
	return s, nil
}

func splitHostPortDefault(addr, defaultPort string) (host, port string, err error) {
	if addr == "" {
		return "", "", fmt.Errorf("empty address")
	}
	if !strings.Contains(addr, ":") {
		return addr, defaultPort, nil
	}
	// Handle bare IPv6 in brackets via net.SplitHostPort.
	h, p, err := net.SplitHostPort(addr)
	if err != nil {
		return "", "", err
	}
	return h, p, nil
}

func (s *session) Client() *DoHClient { return s.client }

// SetIPv4Only changes the stub's AAAA policy while it serves.
func (s *session) SetIPv4Only(on bool) { s.stub.SetIPv4Only(on) }

// SetQUICDropSuffixes changes which suffixes strip h3 from HTTPS/SVCB answers.
func (s *session) SetQUICDropSuffixes(suffixes []string) { s.stub.SetQUICDropSuffixes(suffixes) }

// SetQUICDropAll strips h3 from all HTTPS/SVCB answers except listed suffixes.
func (s *session) SetQUICDropAll(on bool, exceptSuffixes []string) {
	s.stub.SetQUICDropAll(on, exceptSuffixes)
}

func (s *session) Info() Info {
	s.mu.Lock()
	defer s.mu.Unlock()
	q, lastID, lastHost := s.stub.Stats()
	return Info{
		ListenAddr:     s.listen,
		DoHEndpoints:   append([]string{}, s.client.endpoints...),
		StubUp:         s.serving.Load(),
		LeakGuard:      s.guard != nil,
		NRPT:           s.nrpt != nil && s.nrpt.applied,
		Steering:       s.steering.Load().(string),
		PoisonHits:     s.client.PoisonHits(),
		PreferredDoH:   s.client.PreferredEndpoint(),
		IPv4Only:       s.stub.IPv4Only(),
		Queries:        q,
		PlainFallbacks: s.stub.FallbackHits(),
		DoHMode:        s.client.Mode(),
		Transport:      s.client.Transport(),
		LastErrorClass: s.client.LastErrorClass(),
		LastPoisonID:   lastID,
		LastPoisonHost: lastHost,
	}
}

func (s *session) startCheckLocked(check func(context.Context)) {
	s.stopCheckLocked()
	ctx, cancel := context.WithCancel(context.Background())
	s.cancelCheck = cancel
	go check(ctx)
}

func (s *session) stopCheckLocked() {
	if s.cancelCheck != nil {
		s.cancelCheck()
		s.cancelCheck = nil
	}
}

func (s *session) Close() error {
	defer s.client.Close()
	s.mu.Lock()
	s.closed = true
	s.stopCheckLocked()
	guard := s.guard
	s.guard = nil
	nrpt := s.nrpt
	s.nrpt = nil
	restorePending := s.restorePendingOnClose
	s.restorePendingOnClose = false
	stub := s.stub
	s.mu.Unlock()

	var first error
	if nrpt != nil {
		if err := nrpt.Close(); err != nil {
			first = err
		}
	} else if restorePending {
		if err := s.system.remove(); err != nil {
			first = err
		}
	}
	if guard != nil {
		if err := guard.Close(); err != nil && first == nil {
			first = err
		}
	}
	if stub != nil {
		if err := stub.Shutdown(); err != nil && first == nil {
			first = err
		}
	}
	slog.Info("dns: stub down")
	return first
}

// CloseWithoutSystemRestore tears down only the local stub and DoH client,
// without reverting OS-wide NRPT/networksetup state owned by a newer session.
func (s *session) CloseWithoutSystemRestore() error {
	defer s.client.Close()
	s.mu.Lock()
	s.closed = true
	s.stopCheckLocked()
	s.guard = nil
	s.nrpt = nil
	s.restorePendingOnClose = false
	stub := s.stub
	s.mu.Unlock()

	if stub != nil {
		return stub.Shutdown()
	}
	return nil
}

// FakeSession is an in-memory Session for unit tests.
type FakeSession struct {
	info             Info
	client           *DoHClient
	closed           atomic.Bool
	ipv4Only         atomic.Bool
	quicDropAll      atomic.Bool
	quicDropSuffixes atomic.Pointer[[]string]
	quicDropExcept   atomic.Pointer[[]string]
}

// NewFakeSession returns a no-op DNS session.
func NewFakeSession(info Info) *FakeSession {
	if info.ListenAddr == "" {
		info.ListenAddr = "127.0.0.1:53"
	}
	info.StubUp = true
	return &FakeSession{info: info, client: NewDoHClient(DefaultPoisonSet())}
}

func (f *FakeSession) Info() Info {
	info := f.info
	info.StubUp = info.StubUp && !f.closed.Load()
	return info
}
func (f *FakeSession) Client() *DoHClient { return f.client }

// OpenCircuit puts the client into its plain DNS pause.
func (f *FakeSession) OpenCircuit() {
	c := f.client
	c.mu.Lock()
	defer c.mu.Unlock()
	c.skipUntil, c.mode = c.now().Add(dohSkipMaxCooldown), "plain_skip"
}

// SetIPv4Only records the requested AAAA policy for assertions.
func (f *FakeSession) SetIPv4Only(on bool) { f.ipv4Only.Store(on) }

// IPv4Only reports the last requested AAAA policy.
func (f *FakeSession) IPv4Only() bool { return f.ipv4Only.Load() }

// SetQUICDropSuffixes records the requested h3-strip suffix list for assertions.
func (f *FakeSession) SetQUICDropSuffixes(suffixes []string) {
	if len(suffixes) == 0 {
		f.quicDropSuffixes.Store(nil)
		return
	}
	cp := append([]string(nil), suffixes...)
	f.quicDropSuffixes.Store(&cp)
}

// QUICDropSuffixes reports the last requested h3-strip suffix list.
func (f *FakeSession) QUICDropSuffixes() []string {
	ptr := f.quicDropSuffixes.Load()
	if ptr == nil {
		return nil
	}
	return append([]string(nil), (*ptr)...)
}

// SetQUICDropAll records the requested general h3-strip policy for assertions.
func (f *FakeSession) SetQUICDropAll(on bool, exceptSuffixes []string) {
	f.quicDropAll.Store(on)
	if !on || len(exceptSuffixes) == 0 {
		f.quicDropExcept.Store(nil)
		return
	}
	cp := append([]string(nil), exceptSuffixes...)
	f.quicDropExcept.Store(&cp)
}

// QUICDropAll reports whether general h3 stripping is enabled.
func (f *FakeSession) QUICDropAll() bool { return f.quicDropAll.Load() }

// QUICDropExcept reports the suffix exemptions for general h3 stripping.
func (f *FakeSession) QUICDropExcept() []string {
	ptr := f.quicDropExcept.Load()
	if ptr == nil {
		return nil
	}
	return append([]string(nil), (*ptr)...)
}
func (f *FakeSession) Close() error {
	f.closed.Store(true)
	return nil
}
