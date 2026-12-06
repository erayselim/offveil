package engine_test

import (
	"archive/zip"
	"context"
	"errors"
	"io"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/erayselim/offveil/offveil-core/internal/capture"
	"github.com/erayselim/offveil/offveil-core/internal/desync"
	"github.com/erayselim/offveil/offveil-core/internal/engine"
	"github.com/erayselim/offveil/offveil-core/internal/netinfo"
	"github.com/erayselim/offveil/offveil-core/internal/tunnel"
)

func TestDiagnosticsBundle(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("OFFVEIL_DIAG_DIR", dir)
	t.Setenv("OFFVEIL_POLICY_CACHE", t.TempDir())
	eng := newTestEngine(t)
	if _, err := eng.Start("auto"); err != nil {
		t.Fatal(err)
	}
	defer eng.Stop()

	meta, err := eng.Diagnostics()
	if err != nil {
		t.Fatal(err)
	}
	if meta.Path == "" || meta.SHA256 == "" {
		t.Fatalf("%+v", meta)
	}
	st := eng.Status()
	if st.Heal == nil {
		t.Fatal("expected heal status while watching")
	}
}

func TestDiagnosticsKeepsLastSessionAfterStop(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("OFFVEIL_DIAG_DIR", dir)
	t.Setenv("OFFVEIL_POLICY_CACHE", t.TempDir())
	eng := newTestEngine(t)
	if _, err := eng.Start("auto"); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.Stop(); err != nil {
		t.Fatal(err)
	}
	meta, err := eng.Diagnostics()
	if err != nil {
		t.Fatal(err)
	}
	zr, err := zip.OpenReader(meta.Path)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	var raw []byte
	for _, f := range zr.File {
		if f.Name != "diagnostics.json" {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		raw, err = io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			t.Fatal(err)
		}
	}
	body := string(raw)
	if !strings.Contains(body, `"outbound_hint"`) {
		t.Fatal("expected frozen cascade in stopped diagnostics")
	}
	if !strings.Contains(body, "last active session") {
		t.Fatal("expected note about last active session")
	}
	// Must not be the empty stopped-only package.
	if strings.Contains(body, `"sidecars": {}`) && !strings.Contains(body, `"capture"`) {
		t.Fatal("expected frozen sidecars after stop")
	}
}

func TestSelfHealOnFingerprintChange(t *testing.T) {
	t.Setenv("OFFVEIL_DIAG_DIR", t.TempDir())
	eng := newTestEngine(t)

	var fp atomic.Value
	fp.Store("fp-aaaa")
	eng.WithNetInfo(func(ctx context.Context) netinfo.Info {
		return netinfo.Info{
			ASN:         "64512",
			ISPHint:     "Fixture network",
			Fingerprint: fp.Load().(string),
		}
	})

	if _, err := eng.Start("auto"); err != nil {
		t.Fatal(err)
	}
	defer eng.Stop()

	fp.Store("fp-bbbb")
	eng.SelfHeal("network_change")

	st := eng.Status()
	if !st.Protection {
		t.Fatal("expected protection after heal")
	}
	heal, ok := st.Heal.(*engine.HealInfo)
	if !ok || heal.Count != 1 || heal.LastReason != "network_change" || !heal.Watching {
		t.Fatalf("heal bookkeeping: %+v", st.Heal)
	}
	requireNetworkTargets(t, st, "desync", "direct")
}

func TestSameInterfaceNetworkChangeKeepsGateway(t *testing.T) {
	t.Setenv("OFFVEIL_DIAG_DIR", t.TempDir())
	var fp atomic.Value
	fp.Store("fp-aaaa")
	gateways, helpers := 0, 0
	var connIPs []string
	eng := newTestEngine(t).
		WithNetInfo(func(context.Context) netinfo.Info { return netinfo.Info{ASN: "64512", Fingerprint: fp.Load().(string)} }).
		WithTunnelStart(func(tunnel.Config) (tunnel.Session, error) { gateways++; return gatewaySession(), nil }).
		WithDesyncStart(func(cfg desync.Config) (desync.Session, error) {
			helpers++
			connIPs = append(connIPs, cfg.ConnIP)
			return desync.NewFakeSession(desync.Info{}), nil
		}).
		WithSnapshot(func() (*capture.Snapshot, error) {
			return &capture.Snapshot{Egress: &capture.EgressInfo{Name: "Ethernet", IPv4: "192.0.2.77"}}, nil
		})
	if _, err := eng.Start("auto"); err != nil {
		t.Fatal(err)
	}
	fp.Store("fp-bbbb")
	eng.SelfHeal("network_change")
	st := eng.Status()
	if gateways != 1 || helpers != 2 || connIPs[1] != "192.0.2.77" || !st.Protection || st.Transition != "" {
		t.Fatalf("soft rebind: gateways=%d helpers=%d ips=%v status=%+v", gateways, helpers, connIPs, st)
	}
	if heal := st.Heal.(*engine.HealInfo); heal.Count != 1 {
		t.Fatalf("heal count: %+v", heal)
	}
}

func TestPowerResumeSkipsHealWhenHealthy(t *testing.T) {
	t.Setenv("OFFVEIL_DIAG_DIR", t.TempDir())
	gateways, helpers := 0, 0
	eng := newTestEngine(t).
		WithNetInfo(func(context.Context) netinfo.Info {
			return netinfo.Info{ASN: "64512", Fingerprint: "fp-same"}
		}).
		WithTunnelStart(func(tunnel.Config) (tunnel.Session, error) {
			gateways++
			return gatewaySession(), nil
		}).
		WithDesyncStart(func(desync.Config) (desync.Session, error) {
			helpers++
			return desync.NewFakeSession(desync.Info{}), nil
		}).
		WithSnapshot(func() (*capture.Snapshot, error) {
			return &capture.Snapshot{Egress: &capture.EgressInfo{Name: "Ethernet", IPv4: "192.0.2.10"}}, nil
		})
	if _, err := eng.Start("auto"); err != nil {
		t.Fatal(err)
	}

	eng.SelfHeal("power_resume")
	st := eng.Status()
	if gateways != 1 || helpers != 1 || !st.Protection {
		t.Fatalf("dark wake triggered unnecessary heal: gateways=%d helpers=%d status=%+v", gateways, helpers, st)
	}
	if heal := st.Heal.(*engine.HealInfo); heal.Count != 0 {
		t.Fatalf("expected heal count 0 after healthy power_resume, got %+v", heal)
	}
}

func TestPowerResumeHealsWhenControlProbeFails(t *testing.T) {
	t.Setenv("OFFVEIL_DIAG_DIR", t.TempDir())
	gateways := 0
	eng := newTestEngine(t).
		WithNetInfo(func(context.Context) netinfo.Info {
			return netinfo.Info{ASN: "64512", Fingerprint: "fp-same"}
		}).
		WithTunnelStart(func(tunnel.Config) (tunnel.Session, error) {
			gateways++
			return gatewaySession().WithProbe(func(string, string) tunnel.FailClass {
				return tunnel.FailTimeout
			}), nil
		}).
		WithSnapshot(func() (*capture.Snapshot, error) {
			return &capture.Snapshot{Egress: &capture.EgressInfo{Name: "Ethernet", IPv4: "192.0.2.10"}}, nil
		})
	if _, err := eng.Start("auto"); err != nil {
		t.Fatal(err)
	}

	eng.SelfHeal("power_resume")
	st := eng.Status()
	if !st.Protection {
		t.Fatalf("expected protection after heal: %+v", st)
	}
	if heal := st.Heal.(*engine.HealInfo); heal.Count != 1 || heal.LastReason != "power_resume" {
		t.Fatalf("failed control probe should not skip power_resume heal: %+v", heal)
	}
}

func TestPowerResumeHealsWhenEgressIPChanges(t *testing.T) {
	t.Setenv("OFFVEIL_DIAG_DIR", t.TempDir())
	var currentIP atomic.Value
	currentIP.Store("192.0.2.10")
	helpers := 0
	var connIPs []string
	eng := newTestEngine(t).
		WithNetInfo(func(context.Context) netinfo.Info {
			return netinfo.Info{ASN: "64512", Fingerprint: "fp-same"}
		}).
		WithDesyncStart(func(cfg desync.Config) (desync.Session, error) {
			helpers++
			connIPs = append(connIPs, cfg.ConnIP)
			return desync.NewFakeSession(desync.Info{}), nil
		}).
		WithSnapshot(func() (*capture.Snapshot, error) {
			return &capture.Snapshot{Egress: &capture.EgressInfo{Name: "Ethernet", IPv4: currentIP.Load().(string)}}, nil
		})
	if _, err := eng.Start("auto"); err != nil {
		t.Fatal(err)
	}

	currentIP.Store("192.0.2.99")
	eng.SelfHeal("power_resume")
	st := eng.Status()
	if helpers != 2 || len(connIPs) != 2 || connIPs[1] != "192.0.2.99" || !st.Protection {
		t.Fatalf("egress IP change after wake did not rebind helper: helpers=%d ips=%v status=%+v", helpers, connIPs, st)
	}
	if heal := st.Heal.(*engine.HealInfo); heal.Count != 1 {
		t.Fatalf("expected heal count 1, got %+v", heal)
	}
}

func TestSoftRebindDesyncFailureFallsBackToFullRebuild(t *testing.T) {
	t.Setenv("OFFVEIL_DIAG_DIR", t.TempDir())
	var fp atomic.Value
	fp.Store("fp-aaaa")
	gateways, helpers := 0, 0
	eng := newTestEngine(t).
		WithNetInfo(func(context.Context) netinfo.Info {
			return netinfo.Info{ASN: "64512", Fingerprint: fp.Load().(string)}
		}).
		WithTunnelStart(func(tunnel.Config) (tunnel.Session, error) {
			gateways++
			return gatewaySession(), nil
		}).
		WithDesyncStart(func(cfg desync.Config) (desync.Session, error) {
			helpers++
			if helpers == 2 {
				return nil, errors.New("transient rebind failure")
			}
			return desync.NewFakeSession(desync.Info{}), nil
		}).
		WithSnapshot(func() (*capture.Snapshot, error) {
			return &capture.Snapshot{Egress: &capture.EgressInfo{Name: "Ethernet", IPv4: "192.0.2.77"}}, nil
		})
	if _, err := eng.Start("auto"); err != nil {
		t.Fatal(err)
	}

	fp.Store("fp-bbbb")
	eng.SelfHeal("network_change")
	st := eng.Status()
	if gateways != 2 || helpers != 3 || !st.Protection || st.State != engine.StateActive {
		t.Fatalf("failed soft rebind must fall back to full rebuild: gateways=%d helpers=%d status=%+v", gateways, helpers, st)
	}
	desInfo, ok := st.Desync.(*desync.Info)
	if !ok || !desInfo.Up {
		t.Fatalf("desync must be up after fallback rebuild: %+v", st.Desync)
	}
	if heal := st.Heal.(*engine.HealInfo); heal.Count != 1 {
		t.Fatalf("expected heal count 1, got %+v", heal)
	}
}
