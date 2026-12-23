package engine

import (
	"errors"
	"testing"
	"time"

	offdns "github.com/erayselim/offveil/offveil-core/internal/dns"
	"github.com/erayselim/offveil/offveil-core/internal/ipc"
	"github.com/erayselim/offveil/offveil-core/internal/tunnel"
)

// While the resolver restarts another program can take its address.
func TestGatewayFollowsResolverToItsNewAddress(t *testing.T) {
	t.Setenv("OFFVEIL_DIAG_DIR", t.TempDir())
	e := activeBackgroundEngine(t)
	dead := offdns.NewFakeSession(offdns.Info{ListenAddr: "127.0.0.1:53"})
	_ = dead.Close()
	e.dns, e.dnsConfig = dead, &offdns.Config{ListenAddr: "127.0.0.1:53"}
	e.startDNS = func(offdns.Config) (offdns.Session, error) {
		return offdns.NewFakeSession(offdns.Info{ListenAddr: "127.0.0.2:53"}), nil
	}
	old := tunnel.NewFakeSession(tunnel.Info{Up: true, Healthy: true})
	e.tun, e.tunnelConfig = old, &tunnel.Config{DNSAddress: "127.0.0.1:53"}
	open := 0
	var addresses []string
	e.startTunnel = func(cfg tunnel.Config) (tunnel.Session, error) {
		open++
		addresses = append(addresses, cfg.DNSAddress)
		if open == 1 {
			return nil, errors.New("adapter still busy") // the retry must not go back to the old address
		}
		return tunnel.NewFakeSession(tunnel.Info{Up: true, Healthy: true}), nil
	}
	e.recoverComponent(e.sessionGeneration, time.Now())
	if len(addresses) == 0 {
		t.Fatal("gateway still asks the address the resolver left")
	}
	for _, addr := range addresses {
		if addr != "127.0.0.2:53" {
			t.Fatalf("gateway started with %v", addresses)
		}
	}
	if old.Info().Up || e.tun == nil || !e.tun.Info().Up || e.tunnelConfig.DNSAddress != "127.0.0.2:53" || e.dnsConfig.ListenAddr != "127.0.0.2:53" {
		t.Fatalf("gateway=%+v resolver=%+v", e.tunnelConfig, e.dnsConfig)
	}
}

func TestResolverRestartOnSameAddressKeepsGateway(t *testing.T) {
	t.Setenv("OFFVEIL_DIAG_DIR", t.TempDir())
	e := activeBackgroundEngine(t)
	dead := offdns.NewFakeSession(offdns.Info{ListenAddr: "127.0.0.2:53"})
	_ = dead.Close()
	e.dns, e.dnsConfig = dead, &offdns.Config{ListenAddr: "127.0.0.2:53"}
	e.startDNS = func(cfg offdns.Config) (offdns.Session, error) {
		return offdns.NewFakeSession(offdns.Info{ListenAddr: cfg.ListenAddr}), nil
	}
	e.tunnelConfig = &tunnel.Config{DNSAddress: "127.0.0.2:53"}
	e.startTunnel = func(tunnel.Config) (tunnel.Session, error) {
		t.Error("gateway was rebuilt")
		return nil, errors.New("unexpected")
	}
	e.recoverComponent(e.sessionGeneration, time.Now())
	if got := e.dns.Info(); !got.StubUp || got.ListenAddr != "127.0.0.2:53" {
		t.Fatalf("resolver=%+v", got)
	}
}

func TestSessionUsesTheAddressTheResolverGot(t *testing.T) {
	e := startedNetworkFixture(t, func(offdns.Config) (offdns.Session, error) {
		return offdns.NewFakeSession(offdns.Info{ListenAddr: "127.0.0.2:53"}), nil
	})
	if e.dnsConfig.ListenAddr != "127.0.0.2:53" {
		t.Fatalf("a restart would use %q", e.dnsConfig.ListenAddr)
	}
	if e.tunnelConfig != nil && e.tunnelConfig.DNSAddress != "127.0.0.2:53" {
		t.Fatalf("gateway uses %q", e.tunnelConfig.DNSAddress)
	}
}

func TestBusyDNSPortReportsItsHolder(t *testing.T) {
	e := startedNetworkFixture(t, func(offdns.Config) (offdns.Session, error) {
		return offdns.NewFakeSession(offdns.Info{}), nil
	})
	if _, err := e.Stop(); err != nil {
		t.Fatal(err)
	}
	e.startDNS = func(offdns.Config) (offdns.Session, error) {
		return nil, &offdns.PortBusyError{Port: "53", Program: "resolver.exe", Err: errors.New("bind")}
	}
	st, rpcErr := e.Start("auto")
	if rpcErr == nil || rpcErr.Code != ipc.CodeDNSPortBusy || rpcErr.Message != "dns: port 53 is in use by resolver.exe" || st.Protection {
		t.Fatalf("status=%+v err=%+v", st, rpcErr)
	}
}
