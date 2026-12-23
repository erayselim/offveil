package dns

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	mdns "github.com/miekg/dns"
)

func startSteeringSession(t *testing.T, system systemSteering) *session {
	t.Helper()
	client := newPlainOnlyTestClient(t, func(context.Context, *mdns.Msg) (*mdns.Msg, string, error) {
		return nil, "", errors.New("offline")
	})
	system.present = func() bool { return false }
	system.remove = func() error { return nil }
	sess, err := Start(Config{ListenAddr: freeStubAddr(t), Client: client, NRPTSuffixes: []string{NRPTCatchAll}, system: &system})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sess.Close() })
	return sess.(*session)
}

func freeStubAddr(t *testing.T) string {
	t.Helper()
	// Windows reserves long port ranges per protocol and hands out numbers in
	// order, so each protocol in turn picks the number the other must accept.
	for try := range 200 {
		addr := "127.0.0.1:0"
		var udp net.PacketConn
		var tcp net.Listener
		var udpErr, tcpErr error
		if try%2 == 0 {
			if udp, udpErr = net.ListenPacket("udp4", addr); udpErr == nil {
				addr = udp.LocalAddr().String()
				tcp, tcpErr = net.Listen("tcp4", addr)
			}
		} else if tcp, tcpErr = net.Listen("tcp4", addr); tcpErr == nil {
			addr = tcp.Addr().String()
			udp, udpErr = net.ListenPacket("udp4", addr)
		}
		if udp != nil {
			_ = udp.Close()
		}
		if tcp != nil {
			_ = tcp.Close()
		}
		if udpErr == nil && tcpErr == nil {
			return addr
		}
	}
	t.Fatal("no port is free for both UDP and TCP")
	return ""
}

func TestSteeringReportsRuleThatWasNotApplied(t *testing.T) {
	s := startSteeringSession(t, systemSteering{
		apply: func(string, []string) (*nrptGuard, error) { return nil, errors.New("access denied") },
	})
	if info := s.Info(); info.Steering != SteeringFailed || info.NRPT || !info.StubUp {
		t.Fatalf("info=%+v", info)
	}
}

// checkOnly runs the check loop against a stub without touching OS state.
func checkOnly(t *testing.T, policy bool, lookup func(*Stub, string)) *session {
	t.Helper()
	stub := NewStub(newPlainOnlyTestClient(t, nil), nil)
	s := &session{stub: stub, system: systemSteering{
		policyPresent: func() bool { return policy },
		lookup:        func(_ context.Context, name string) { lookup(stub, name) },
	}}
	s.steering.Store(SteeringChecking)
	return s
}

func ask(stub *Stub, name string) *mdns.Msg {
	req := new(mdns.Msg)
	req.SetQuestion(name, mdns.TypeA)
	w := &captureWriter{}
	stub.handle(w, req)
	return w.msg
}

func TestSteeringConfirmedByArrivingQuery(t *testing.T) {
	observed := 0
	s := checkOnly(t, false, func(stub *Stub, name string) {
		stub.SetQueryObserver(func(string) { observed++ })
		if reply := ask(stub, name); reply == nil || reply.Rcode != mdns.RcodeNameError {
			t.Errorf("check reply=%v", reply)
		}
	})
	s.checkSteering(context.Background())
	if got := s.steering.Load(); got != SteeringOK {
		t.Fatalf("steering=%v", got)
	}
	if queries, _, _ := s.stub.Stats(); queries != 0 || observed != 0 {
		t.Fatalf("own check counted as user traffic: queries=%d observed=%d", queries, observed)
	}
}

func TestSteeringNamesTheReasonQueriesDoNotArrive(t *testing.T) {
	for want, policy := range map[string]bool{SteeringUnreached: false, SteeringPolicy: true} {
		t.Run(want, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := checkOnly(t, policy, func(*Stub, string) {})
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				go s.checkSteering(ctx)
				time.Sleep(steeringPause)
				synctest.Wait()
				if got := s.steering.Load(); got != SteeringChecking {
					t.Fatalf("one lost query already reported as %v", got)
				}
				time.Sleep(steeringTries * (steeringTimeout + steeringPause))
				synctest.Wait()
				if got := s.steering.Load(); got != want {
					t.Fatalf("steering=%v want %v", got, want)
				}
			})
		})
	}
}

// Starting offline fails the check although the rule is fine.
func TestSteeringRecoversWhenQueriesArriveLater(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var online atomic.Bool
		s := checkOnly(t, false, func(stub *Stub, name string) {
			if online.Load() {
				ask(stub, name)
			}
		})
		go s.checkSteering(t.Context())
		time.Sleep(steeringTries * (steeringTimeout + steeringPause))
		online.Store(true)
		time.Sleep(steeringRecheck)
		synctest.Wait()
		if got := s.steering.Load(); got != SteeringOK {
			t.Fatalf("steering=%v", got)
		}
	})
}
