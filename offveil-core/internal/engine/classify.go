package engine

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/erayselim/offveil/offveil-core/internal/appdir"
	offdns "github.com/erayselim/offveil/offveil-core/internal/dns"
	"github.com/erayselim/offveil/offveil-core/internal/ruleset"
	"github.com/erayselim/offveil/offveil-core/internal/tunnel"
)

// DPI classes for the current physical network.
const (
	DPINone    = "none"    // persistent canaries open directly: DNS layer is enough
	DPIPresent = "present" // a persistent canary is reset, dropped or throttled
	DPIOffline = "offline" // neutral controls fail directly: no usable internet
	DPIUnknown = "unknown"
)

// slowHandshake marks throttling: a TLS handshake this slow on an otherwise
// healthy line is how SNI throttling shows up (OONI, 2023 and 2025 reports).
const slowHandshake = 3 * time.Second

const classifyBudget = 7 * time.Second

// forceLayerFlag is a diagnostics switch: when a file with this name exists in
// the machine data root, the TCP layer starts even on a network that measures
// as unfiltered. CI uses it to exercise the TUN path on runners without DPI.
// It only ever adds protection, so a spoofed flag cannot weaken anything.
const forceLayerFlag = "force-tcp-layer"

func forcedTCPLayer() bool {
	_, err := os.Stat(filepath.Join(appdir.Root(), forceLayerFlag))
	return err == nil
}

// HostCheck is one measured destination. Only ruleset hosts appear here.
type HostCheck struct {
	Host  string `json:"host"`
	Group string `json:"group,omitempty"`
	Path  string `json:"path"`
	Class string `json:"class"`
	MS    int64  `json:"ms"`
}

// Classification is the network's filtering verdict.
type Classification struct {
	DPI          string      `json:"dpi"`
	QUICFiltered bool        `json:"quic_filtered,omitempty"`
	CheckedAt    string      `json:"checked_at"`
	Checks       []HostCheck `json:"checks,omitempty"`
	QUICChecks   []HostCheck `json:"quic_checks,omitempty"`
}

// DirectProbe measures one host on the physical interface.
type DirectProbe func(ctx context.Context, host string) tunnel.FailSignal

// ClassifyFunc lets tests replace physical measurements.
type ClassifyFunc func(ctx context.Context, probe, quicProbe DirectProbe, controls []string, groups []ruleset.CanaryGroup) Classification

func newDirectProbe(egress string, resolve func(context.Context, string) (netip.Addr, error)) DirectProbe {
	return func(ctx context.Context, host string) tunnel.FailSignal {
		return tunnel.ProbeDirectTLS(ctx, egress, resolve, host)
	}
}

// newDirectQUICProbe checks DNS HTTPS/SVCB for h3 support via DoH first so
// TCP-only hosts are skipped (FailConfig) instead of causing false positives.
func newDirectQUICProbe(egress string, doh *offdns.DoHClient, resolve func(context.Context, string) (netip.Addr, error)) DirectProbe {
	return func(ctx context.Context, host string) tunnel.FailSignal {
		now := time.Now().UTC()
		if doh == nil || resolve == nil {
			return tunnel.FailSignal{Target: host, ProviderID: "direct_quic", Class: tunnel.FailConfig, Detail: "resolver unavailable", At: now}
		}
		h3Ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		supportsH3, err := doh.SupportsHTTP3(h3Ctx, host)
		cancel()
		if err != nil || !supportsH3 {
			return tunnel.FailSignal{Target: host, ProviderID: "direct_quic", Class: tunnel.FailConfig, Detail: "no_h3", At: time.Now().UTC()}
		}
		return tunnel.ProbeDirectQUIC(ctx, egress, resolve, host)
	}
}

func measure(ctx context.Context, probe DirectProbe, host, group string) HostCheck {
	start := time.Now()
	sig := probe(ctx, host)
	took := time.Since(start)
	class := string(sig.Class)
	if sig.Class == tunnel.FailOK && took >= slowHandshake {
		class = "slow"
	}
	return HostCheck{Host: host, Group: group, Path: "direct", Class: class, MS: took.Milliseconds()}
}

func measureQUIC(ctx context.Context, probe DirectProbe, host, group string) HostCheck {
	start := time.Now()
	sig := probe(ctx, host)
	took := time.Since(start)
	return HostCheck{Host: host, Group: group, Path: "direct_quic", Class: string(sig.Class), MS: took.Milliseconds()}
}

// filtered reports a canary result that looks like censorship rather than an
// unrelated outage. Certificate errors are included: they follow DNS or
// transparent-proxy tampering on the physical path.
func filtered(class string) bool {
	switch class {
	case string(tunnel.FailOK), string(tunnel.FailConfig):
		return false
	}
	return true
}

// classifyNetwork probes neutral controls and the first host of each group in
// parallel on the physical interface, measuring both TLS and QUIC Initial
// filtering without hardcoding any application or site.
func classifyNetwork(ctx context.Context, probe, quicProbe DirectProbe, controls []string, groups []ruleset.CanaryGroup) Classification {
	ctx, cancel := context.WithTimeout(ctx, classifyBudget)
	defer cancel()
	type job struct{ host, group string }
	var jobs []job
	for _, host := range controls {
		jobs = append(jobs, job{host, ""})
	}
	for _, group := range groups {
		if len(group.ProbeHosts) > 0 {
			jobs = append(jobs, job{group.ProbeHosts[0], group.ID})
		}
	}
	checks := make([]HostCheck, len(jobs))
	var quicRaw []HostCheck
	if quicProbe != nil {
		quicRaw = make([]HostCheck, len(jobs))
	}
	var wg sync.WaitGroup
	for i, j := range jobs {
		wg.Go(func() { checks[i] = measure(ctx, probe, j.host, j.group) })
		if quicProbe != nil {
			wg.Go(func() { quicRaw[i] = measureQUIC(ctx, quicProbe, j.host, j.group) })
		}
	}
	wg.Wait()
	out := Classification{DPI: DPIUnknown, CheckedAt: time.Now().UTC().Format(time.RFC3339), Checks: checks}
	controlsOK, canaries, blocked := 0, 0, 0
	tlsOK := make(map[string]bool, len(checks))
	for _, check := range checks {
		if check.Class == string(tunnel.FailOK) {
			tlsOK[check.Host] = true
		}
		if check.Group == "" {
			if check.Class == string(tunnel.FailOK) {
				controlsOK++
			}
			continue
		}
		canaries++
		if filtered(check.Class) {
			blocked++
		}
	}
	switch {
	case len(controls) >= 2 && controlsOK < 2:
		out.DPI = DPIOffline
	case canaries == 0:
		out.DPI = DPIUnknown
	case blocked > 0:
		out.DPI = DPIPresent
	default:
		out.DPI = DPINone
	}
	if quicProbe != nil {
		for _, qc := range quicRaw {
			if qc.Class == string(tunnel.FailConfig) {
				continue
			}
			out.QUICChecks = append(out.QUICChecks, qc)
			if out.DPI == DPIOffline || !filtered(qc.Class) {
				continue
			}
			// A control host's QUIC failure counts only when its TCP/TLS check
			// succeeded, ruling out an origin outage. A canary host's QUIC
			// failure counts whenever the network is online.
			if qc.Group != "" || tlsOK[qc.Host] {
				out.QUICFiltered = true
			}
		}
	}
	return out
}
