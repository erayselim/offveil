package dns

import (
	"context"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// lineWithVPN is an OS resolver next to a VPN. WireGuard for Windows blocks
// port 53 to every address but its own DNS servers, loopback included, while a
// /0 tunnel with a DNS line is up.
type lineWithVPN struct {
	mu            sync.Mutex
	rule, blocked bool
	applied       int
}

func (l *lineWithVPN) set(blocked bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.blocked = blocked
}

// resolves: without the rule names go to the DNS servers of the VPN.
func (l *lineWithVPN) resolves() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return !l.rule || !l.blocked
}

func (l *lineWithVPN) steered() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.rule
}

func sessionNextToVPN(t *testing.T, policy bool) (*session, *lineWithVPN) {
	t.Helper()
	l := &lineWithVPN{rule: true}
	s := checkOnly(t, policy, func(stub *Stub, name string) {
		l.mu.Lock()
		reaches := l.rule && !l.blocked
		l.mu.Unlock()
		if reaches {
			ask(stub, name)
		}
	})
	s.client = s.stub.client
	s.nrpt = &nrptGuard{applied: true}
	s.system.yieldToVPN = true
	s.system.present = l.steered
	s.system.remove = func() error {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.rule = false
		return nil
	}
	s.system.apply = func(string, []string) (*nrptGuard, error) {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.rule = true
		l.applied++
		return &nrptGuard{applied: true}, nil
	}
	t.Cleanup(func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.stopCheckLocked()
	})
	return s, l
}

func settle(d time.Duration) {
	time.Sleep(d)
	synctest.Wait()
}

func TestNamesResolveWhenTheVPNBlocksTheStub(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, line := sessionNextToVPN(t, false)
		line.set(true)
		s.FollowVPN(true)
		settle(10 * time.Second)
		if !line.resolves() {
			t.Fatal("every name still goes to the blocked stub: no site opens")
		}
		if info := s.Info(); info.Steering != SteeringVPN || info.NRPT {
			t.Fatalf("info=%+v", info)
		}
		line.set(false)
		s.FollowVPN(false)
		settle(time.Second)
		if !line.steered() || s.Info().Steering != SteeringOK {
			t.Fatalf("protection did not return: %+v", s.Info())
		}
	})
}

// Most VPNs leave loopback alone; encrypted DNS must survive them. The block
// can also arrive after the routes did.
func TestVPNThatLeavesTheStubAloneKeepsEncryptedDNS(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, line := sessionNextToVPN(t, false)
		s.FollowVPN(true)
		settle(10 * time.Minute)
		if !line.steered() || s.Info().Steering != SteeringOK {
			t.Fatalf("info=%+v", s.Info())
		}
		line.set(true)
		settle(15 * time.Second)
		if !line.resolves() {
			t.Fatal("a block that came later was missed")
		}
	})
}

func TestVPNRepeatsAndClosing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, line := sessionNextToVPN(t, false)
		line.set(true)
		for range 5 { // the engine repeats its answer on every look
			s.FollowVPN(true)
			settle(2 * time.Second)
		}
		if line.steered() {
			t.Fatal("repeating the answer restarted the check")
		}
		s.mu.Lock()
		s.closed = true
		s.mu.Unlock()
		s.FollowVPN(false)
		settle(time.Second)
		if line.steered() || line.applied != 0 {
			t.Fatal("a closed session wrote the system rule")
		}
	})
}

// Group Policy rules replace ours, so removing ours would change nothing.
func TestVPNNextToGroupPolicy(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, line := sessionNextToVPN(t, true)
		line.set(true)
		s.FollowVPN(true)
		settle(time.Minute)
		if !line.steered() || s.Info().Steering != SteeringPolicy {
			t.Fatalf("info=%+v", s.Info())
		}
	})
}

func TestVPNRuleThatCannotReturnIsReported(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, line := sessionNextToVPN(t, false)
		line.set(true)
		s.FollowVPN(true)
		settle(10 * time.Second)
		s.system.apply = func(string, []string) (*nrptGuard, error) { return nil, context.DeadlineExceeded }
		s.FollowVPN(false)
		if got := s.Info().Steering; got != SteeringFailed {
			t.Fatalf("steering=%q", got)
		}
	})
}
