package engine

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/erayselim/offveil/offveil-core/internal/capture"
	"github.com/erayselim/offveil/offveil-core/internal/desync"
	offdns "github.com/erayselim/offveil/offveil-core/internal/dns"
	"github.com/erayselim/offveil/offveil-core/internal/netinfo"
	"github.com/erayselim/offveil/offveil-core/internal/ruleset"
	"github.com/erayselim/offveil/offveil-core/internal/splittunnel"
)

// vpnEngine is a protectionEngine whose computer can have a full-tunnel VPN.
func vpnEngine(t *testing.T, dpi string, connected bool) (*Engine, *gatewayLog, *atomic.Bool) {
	t.Helper()
	e, log := protectionEngine(t, dpi)
	vpn := &atomic.Bool{}
	vpn.Store(connected)
	e.detectVPN = func() (bool, error) { return vpn.Load(), nil }
	return e, log, vpn
}

// The gateway sends what it captures out of the physical interface
// (TestGatewayTakesTrafficOutOfAFullTunnelVPN), so it must not open.
func TestStartNextToVPNKeepsTheGatewayClosed(t *testing.T) {
	for _, full := range []bool{false, true} {
		for _, dpi := range []string{DPINone, DPIPresent, DPIOffline, DPIUnknown} {
			e, log, _ := vpnEngine(t, dpi, true)
			if err := e.SetFullProtection(full); err != nil {
				t.Fatal(err)
			}
			startProtection(t, e)
			if len(log.sessions) != 0 {
				t.Errorf("full=%v dpi=%s: a gateway opened next to the VPN", full, dpi)
			}
		}
	}
}

func TestVPNThatConnectsLaterClosesTheGateway(t *testing.T) {
	e, log, vpn := vpnEngine(t, DPIPresent, false)
	startProtection(t, e)
	requireLayer(t, e, log, layerSelective)
	vpn.Store(true)
	tick(e)
	requireLayer(t, e, log, layerDNS)
	requireVPNStatus(t, e, true)
}

// tick is one round of the component watchdog.
func tick(e *Engine) {
	e.mu.Lock()
	generation := e.sessionGeneration
	e.mu.Unlock()
	e.recoverComponent(generation, time.Now())
}

// monitor is the round the monitor runs after it was woken.
func monitor(e *Engine) {
	e.mu.Lock()
	generation := e.sessionGeneration
	e.mu.Unlock()
	e.checkNetworkSession(generation, time.Now())
}

func requireVPNStatus(t *testing.T, e *Engine, active bool) {
	t.Helper()
	st := e.Status()
	network := st.Network.(*NetworkHealth)
	if !st.Protection || st.State != StateActive || st.LastError != nil || st.Transition != "" {
		t.Fatalf("status=%+v", st)
	}
	if active != (network.Reason == ReasonVPN) || active != (st.Summary == "Sınırlı koruma") || active && network.Mode != layerDNS {
		t.Fatalf("active=%v reason=%q mode=%q summary=%q", active, network.Reason, network.Mode, st.Summary)
	}
}

func TestVPNThatDisconnectsBringsTheLayerBack(t *testing.T) {
	for _, tc := range []struct {
		full bool
		dpi  string
		want string
	}{{false, DPIPresent, layerSelective}, {false, DPINone, layerDNS}, {true, DPINone, layerSelective}} {
		e, log, vpn := vpnEngine(t, tc.dpi, true)
		if err := e.SetFullProtection(tc.full); err != nil {
			t.Fatal(err)
		}
		startProtection(t, e)
		requireVPNStatus(t, e, true)
		vpn.Store(false)
		tick(e)
		monitor(e)
		requireLayer(t, e, log, layerDNS) // one miss may be a reconnection
		vpn.Store(true)
		tick(e)
		vpn.Store(false)
		tick(e)
		requireVPNStatus(t, e, true) // and the count starts again
		tick(e)
		if tc.want == layerDNS {
			requireVPNStatus(t, e, false)
		}
		monitor(e)
		requireLayer(t, e, log, tc.want)
		requireVPNStatus(t, e, false)
	}
}

func TestFullProtectionWaitsForTheVPN(t *testing.T) {
	e, log, vpn := vpnEngine(t, DPINone, false)
	startProtection(t, e)
	vpn.Store(true)
	// The setting arrives before the watchdog has seen the VPN.
	if err := e.SetFullProtection(true); err != nil {
		t.Fatal(err)
	}
	requireVPNStatus(t, e, true)
	if len(log.sessions) != 0 || !loadFullProtection() {
		t.Fatal("the layer opened next to the VPN, or the choice was lost")
	}
	if err := e.SetFullProtection(false); err != nil {
		t.Fatal(err)
	}
	requireVPNStatus(t, e, true)
	if len(log.sessions) != 0 {
		t.Fatal("a setting opened the gateway next to the VPN")
	}
}

// A VPN with a kill switch blocks the physical interface. Measuring there
// would call a working connection offline.
func TestNothingIsMeasuredNextToAVPN(t *testing.T) {
	e, _, _ := vpnEngine(t, DPINone, true)
	measured := 0
	e.classify = func(context.Context, DirectProbe, DirectProbe, []string, []ruleset.CanaryGroup) Classification {
		measured++
		return Classification{DPI: DPIOffline}
	}
	startProtection(t, e)
	monitor(e)
	if measured != 0 {
		t.Fatalf("measured %d times", measured)
	}
	requireVPNStatus(t, e, true)
}

func TestCrashedGatewayDoesNotReturnNextToAVPN(t *testing.T) {
	e, log, vpn := vpnEngine(t, DPIPresent, false)
	startProtection(t, e)
	_ = log.sessions[0].Close()
	vpn.Store(true)
	for range 3 {
		tick(e)
	}
	requireLayer(t, e, log, layerDNS)
	if len(log.sessions) != 1 {
		t.Fatal("recovery opened a gateway next to the VPN")
	}
	requireVPNStatus(t, e, true)
}

func TestNetworkRebuildNextToAVPN(t *testing.T) {
	e, log, vpn := vpnEngine(t, DPIPresent, false)
	startProtection(t, e)
	vpn.Store(true) // connecting a VPN also looks like a network change
	e.lookupNet = func(context.Context) netinfo.Info { return netinfo.Info{ASN: "64500", Fingerprint: "elsewhere"} }
	e.takeSnapshot = func() (*capture.Snapshot, error) {
		return &capture.Snapshot{Egress: &capture.EgressInfo{Name: "Other", IPv4: "192.0.2.9"}}, nil
	}
	e.SelfHeal("network_change")
	if e.healCount != 1 {
		t.Fatal("fixture did not rebuild")
	}
	requireLayer(t, e, log, layerDNS)
	requireVPNStatus(t, e, true)
}

func TestFailedVPNCheckKeepsTheLastAnswer(t *testing.T) {
	for _, connected := range []bool{false, true} {
		e, log, _ := vpnEngine(t, DPIPresent, connected)
		startProtection(t, e)
		e.detectVPN = func() (bool, error) { return !connected, errors.New("no table") }
		for range vpnGoneChecks + 1 {
			tick(e)
		}
		requireVPNStatus(t, e, connected)
		if gateways := len(log.open()); connected == (gateways == 1) {
			t.Fatalf("connected=%v gateways=%d", connected, gateways)
		}
	}
}

// blockableDNS stands for a resolver that a VPN cuts off.
type blockableDNS struct {
	*offdns.FakeSession
	told []bool
}

func (d *blockableDNS) FollowVPN(connected bool) { d.told = append(d.told, connected) }

func (d *blockableDNS) Info() offdns.Info {
	info := d.FakeSession.Info()
	if len(d.told) > 0 && d.told[len(d.told)-1] {
		info.Steering = offdns.SteeringVPN
	}
	return info
}

func TestResolverFollowsTheVPN(t *testing.T) {
	e, _, vpn := vpnEngine(t, DPINone, false)
	var sessions []*blockableDNS
	e.startDNS = func(offdns.Config) (offdns.Session, error) {
		s := &blockableDNS{FakeSession: offdns.NewFakeSession(offdns.Info{})}
		sessions = append(sessions, s)
		return s, nil
	}
	startProtection(t, e)
	requireReason := func(want, layer string) {
		t.Helper()
		network := e.Status().Network.(*NetworkHealth)
		if network.Reason != want || network.Layers.DNS != layer {
			t.Fatalf("reason=%q dns=%q", network.Reason, network.Layers.DNS)
		}
	}
	requireReason("", "up")
	vpn.Store(true)
	tick(e)
	requireReason(ReasonVPNDNS, "bypassed")

	// A restarted resolver writes the rule again and has to hear of the VPN.
	_ = sessions[0].Close()
	tick(e)
	tick(e)
	if len(sessions) != 2 || len(sessions[1].told) == 0 {
		t.Fatalf("resolvers=%d", len(sessions))
	}
	requireReason(ReasonVPNDNS, "bypassed")

	vpn.Store(false)
	for range vpnGoneChecks {
		tick(e)
	}
	requireReason("", "up")
}

// A VPN that comes and goes while everything else moves the gateway too.
func TestVPNUnderRace(t *testing.T) {
	e, log, vpn := vpnEngine(t, DPIPresent, false)
	e.scanDesync = func(context.Context, desync.ScanConfig) desync.ScanResult { return desync.ScanResult{Reason: "none"} }
	startProtection(t, e)
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		var wg sync.WaitGroup
		wg.Go(func() {
			for i := range 60 {
				vpn.Store(i%2 == 0)
				tick(e)
				tick(e)
				monitor(e)
			}
		})
		wg.Go(func() {
			for i := range 25 {
				_ = e.SetFullProtection(i%2 == 0)
			}
		})
		wg.Go(func() {
			modes := []splittunnel.Mode{splittunnel.ModeAll, splittunnel.ModeInclusive, splittunnel.ModeExclusive}
			for i := range 25 {
				_, _ = e.SetSplitTunnel(splitConfig(modes[i%3], "Alpha"))
			}
		})
		wg.Go(func() {
			for i := range 40 {
				e.mu.Lock()
				if i%3 == 0 && e.tun != nil && !e.strategySwitching {
					_ = e.tun.Close()
				}
				generation := e.sessionGeneration
				e.mu.Unlock()
				e.recoverDesyncStrategySession(generation, "discord")
				_ = e.Status()
			}
		})
		wg.Go(func() {
			for range 3 {
				time.Sleep(5 * time.Millisecond)
				_, _ = e.Stop()
				_, _ = e.Start("auto")
			}
		})
		wg.Wait()
	}()
	select {
	case <-finished:
	case <-time.After(60 * time.Second):
		t.Fatal("gateway owners deadlocked")
	}
	vpn.Store(true)
	tick(e)
	requireLayer(t, e, log, layerDNS)
	requireVPNStatus(t, e, true)
	if err := e.SetFullProtection(true); err != nil {
		t.Fatal(err)
	}
	vpn.Store(false)
	for range vpnGoneChecks {
		tick(e)
	}
	e.mu.Lock()
	e.lastPathCheck = time.Time{}
	e.mu.Unlock()
	monitor(e)
	requireLayer(t, e, log, layerSelective)
	requireSingleGateway(t, e, log, e.SplitTunnel().Mode)
}
