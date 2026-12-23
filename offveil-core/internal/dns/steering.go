package dns

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net"
	"runtime"
	"strings"
	"sync"
	"time"

	mdns "github.com/miekg/dns"
)

// Info.Steering values: whether the OS resolver really asks the local stub.
const (
	SteeringChecking  = "checking"
	SteeringOK        = "ok"
	SteeringFailed    = "failed"    // the OS rule could not be written
	SteeringUnreached = "unreached" // written, but queries do not arrive
	SteeringPolicy    = "policy"    // written, but Group Policy rules replace it
	SteeringVPN       = "vpn"       // taken back: a VPN blocks the way to the stub
)

const (
	steeringTries   = 3
	steeringTimeout = 3 * time.Second
	steeringPause   = time.Second
	// A start without a network cannot tell an ignored rule from a missing
	// line, so a failed check is repeated until one query arrives.
	steeringRecheck = 30 * time.Second
	// Next to a VPN a blocked stub means that no name resolves at all.
	vpnSteeringTries   = 2
	vpnSteeringRecheck = 5 * time.Second
)

// systemSteering is the OS side of DNS steering, replaced in tests.
type systemSteering struct {
	apply         func(stubAddr string, domains []string) (*nrptGuard, error)
	present       func() bool
	remove        func() error
	policyPresent func() bool
	lookup        func(ctx context.Context, name string)
	yieldToVPN    bool // the rule is taken back when a VPN blocks the stub
}

func osSteering() systemSteering {
	return systemSteering{
		apply:         newNRPTGuard,
		present:       NRPTPresent,
		remove:        RemoveNRPT,
		policyPresent: nrptPolicyPresent,
		yieldToVPN:    runtime.GOOS == "windows",
		lookup: func(ctx context.Context, name string) {
			_, _ = net.DefaultResolver.LookupNetIP(ctx, "ip4", name)
		},
	}
}

// steeringProbe recognizes our own check queries at the stub. example.com is
// reserved, so a check that leaks to another resolver names nobody's site.
type steeringProbe struct {
	suffix string
	seen   chan struct{}
	once   sync.Once
}

func newSteeringProbe() *steeringProbe {
	var token [8]byte
	_, _ = rand.Read(token[:])
	return &steeringProbe{
		suffix: ".offveil-" + hex.EncodeToString(token[:]) + ".example.com.",
		seen:   make(chan struct{}),
	}
}

// name is new for every attempt: resolvers cache negative answers.
func (p *steeringProbe) name(attempt int) string { return fmt.Sprintf("check%d%s", attempt, p.suffix) }

// answer handles r when it is a check query.
func (p *steeringProbe) answer(w mdns.ResponseWriter, r *mdns.Msg) bool {
	if p == nil || !strings.HasSuffix(strings.ToLower(r.Question[0].Name), p.suffix) {
		return false
	}
	p.once.Do(func() { close(p.seen) })
	m := new(mdns.Msg)
	m.SetRcode(r, mdns.RcodeNameError)
	m.RecursionAvailable = true
	_ = w.WriteMsg(m)
	return true
}

// arrives looks the name up through the OS and reports whether the stub saw it.
func (p *steeringProbe) arrives(ctx context.Context, lookup func(context.Context, string), name string) bool {
	ctx, cancel := context.WithTimeout(ctx, steeringTimeout)
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		lookup(ctx, name)
	}()
	select {
	case <-p.seen:
		return true
	case <-done:
	case <-ctx.Done():
	}
	select {
	case <-p.seen:
		return true
	default:
		return false
	}
}

// checkSteering keeps s.steering current until a check query arrives.
func (s *session) checkSteering(ctx context.Context) {
	probe := newSteeringProbe()
	s.stub.steering.Store(probe)
	for attempt := 1; ; attempt++ {
		if probe.arrives(ctx, s.system.lookup, probe.name(attempt)) {
			s.steering.Store(SteeringOK)
			slog.Info("dns: system resolver reaches the stub", "attempt", attempt)
			return
		}
		pause := steeringPause
		if attempt >= steeringTries {
			pause = steeringRecheck
			state := SteeringUnreached
			if s.system.policyPresent() {
				state = SteeringPolicy
			}
			if ctx.Err() == nil && s.steering.Swap(state) != state {
				slog.Warn("dns: system resolver does not reach the stub", "state", state)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-probe.seen: // A slow resolver can deliver after its attempt ended.
		case <-time.After(pause):
		}
	}
}

// FollowVPN tells the session whether a full-tunnel VPN of another program is
// connected. Some of them block port 53 to every address but their own DNS
// servers, loopback included (WireGuard for Windows does with a /0 tunnel and a
// DNS line). The system rule would then stop every name, so it is taken back
// and the DNS of the VPN answers until the VPN is gone.
func (s *session) FollowVPN(connected bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.system.yieldToVPN || s.closed || s.vpn == connected {
		return
	}
	s.vpn = connected
	if connected {
		if s.nrpt != nil && s.nrpt.applied {
			s.startCheckLocked(s.watchStubNextToVPN)
		}
		return
	}
	s.stopCheckLocked()
	if s.steering.Load() == SteeringVPN {
		n, err := s.system.apply(s.listen, s.cfg.NRPTSuffixes)
		if err != nil {
			slog.Warn("dns: system rule could not return after the VPN", "err", err)
			s.steering.Store(SteeringFailed)
			return
		}
		s.nrpt = n
		s.steering.Store(SteeringChecking)
	}
	if s.nrpt != nil && s.nrpt.applied {
		s.startCheckLocked(s.checkSteering)
	}
}

// watchStubNextToVPN keeps looking: the block can come after the routes.
func (s *session) watchStubNextToVPN(ctx context.Context) {
	for {
		reached := s.reachesStub(ctx)
		if ctx.Err() != nil {
			return
		}
		switch {
		case reached:
			s.steering.Store(SteeringOK)
		case s.system.policyPresent():
			s.steering.Store(SteeringPolicy)
		case s.yieldToVPN(ctx):
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(vpnSteeringRecheck):
		}
	}
}

func (s *session) reachesStub(ctx context.Context) bool {
	probe := newSteeringProbe()
	s.stub.steering.Store(probe)
	for attempt := 1; ; attempt++ {
		if probe.arrives(ctx, s.system.lookup, probe.name(attempt)) {
			return true
		}
		if attempt == vpnSteeringTries {
			return false
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(steeringPause):
		}
	}
}

func (s *session) yieldToVPN(ctx context.Context) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ctx.Err() != nil {
		return true
	}
	if err := s.system.remove(); err != nil {
		slog.Warn("dns: system rule could not be taken back next to the VPN", "err", err)
		return false
	}
	s.nrpt = nil
	s.steering.Store(SteeringVPN)
	slog.Info("dns: a VPN blocks the stub; its own DNS answers until it disconnects")
	return true
}
