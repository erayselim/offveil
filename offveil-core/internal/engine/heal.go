package engine

import (
	"context"
	"log/slog"
	"maps"
	"time"

	"github.com/erayselim/offveil/offveil-core/internal/capture"
	"github.com/erayselim/offveil/offveil-core/internal/desync"
	"github.com/erayselim/offveil/offveil-core/internal/diag"
	offdns "github.com/erayselim/offveil/offveil-core/internal/dns"
	"github.com/erayselim/offveil/offveil-core/internal/netinfo"
	"github.com/erayselim/offveil/offveil-core/internal/netwatch"
	"github.com/erayselim/offveil/offveil-core/internal/power"
	"github.com/erayselim/offveil/offveil-core/internal/probe"
	"github.com/erayselim/offveil/offveil-core/internal/splittunnel"
	"github.com/erayselim/offveil/offveil-core/internal/tunnel"
)

const (
	healMinInterval         = 8 * time.Second
	healSettleDelay         = 1500 * time.Millisecond
	powerResumeProbeTimeout = 4 * time.Second
)

// Bounded offline-settle timings when wake/network events fire before Wi-Fi
// finishes re-associating. Package vars so unit tests can keep runs fast.
var (
	healOfflineWaitMax      = 12 * time.Second
	healOfflinePollInterval = time.Second
)

// HealInfo is reliability diagnostics (status.heal; UI may ignore).
type HealInfo struct {
	LastReason string `json:"last_reason,omitempty"` // network_change | power_resume
	LastAt     string `json:"last_at,omitempty"`
	Count      int    `json:"count"`
	Watching   bool   `json:"watching"`
}

// startReliabilityLocked starts netwatch + power-resume self-heal (caller holds e.mu).
func (e *Engine) startReliabilityLocked() {
	e.stopReliabilityLocked()
	ctx, cancel := context.WithCancel(e.sessionContextLocked())
	e.reliabilityCancel = cancel
	e.healWatching = true
	session := e.sessionGeneration

	netwatch.Start(ctx, netwatch.DefaultInterval, nil, func(prev, next string) {
		slog.Info("engine: network change detected", "from", prev, "to", next)
		e.requestSessionHeal("network_change", session)
	})
	go power.Watch(ctx, func() {
		e.requestSessionHeal("power_resume", session)
	})
	go e.watchComponents(ctx, session)
}

func (e *Engine) stopReliabilityLocked() {
	if e.reliabilityCancel != nil {
		e.reliabilityCancel()
		e.reliabilityCancel = nil
	}
	e.healWatching = false
}

func (e *Engine) requestSessionHeal(reason string, session uint64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.currentSessionLocked(session) {
		e.requestHealLocked(reason)
	}
}

func (e *Engine) requestHealLocked(reason string) {
	go e.selfHeal(reason, e.lifecycleGeneration, e.sessionGeneration)
}

// SelfHeal silently rebuilds the protection stack after network change or wake.
// Debounced; no-op when protection is off. Matches UI “Yenile” (stop+start)
// so TUN routes / sidecars rebind after Windows rebuilds the route table.
func (e *Engine) SelfHeal(reason string) {
	e.mu.Lock()
	generation := e.lifecycleGeneration
	session := e.sessionGeneration
	e.mu.Unlock()
	e.selfHeal(reason, generation, session)
}

func (e *Engine) selfHeal(reason string, generation, session uint64) {
	e.healMu.Lock()
	defer e.healMu.Unlock()

	if reason == "" {
		reason = "unknown"
	}

	e.mu.Lock()
	if generation != e.lifecycleGeneration || !e.currentSessionLocked(session) {
		e.mu.Unlock()
		return
	}
	if reason == "network_change" {
		e.resetDNSCacheLocked()
	}
	delay := healSettleDelay
	if !e.lastHealAt.IsZero() {
		// A second real network change must wait for the cooldown instead of
		// being lost after policy already adopted that network identity.
		if remaining := healMinInterval - time.Since(e.lastHealAt); remaining > delay {
			delay = remaining
		}
	}
	ctx := e.sessionContextLocked()
	e.mu.Unlock()

	// Settle after Wi-Fi association / DHCP.
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return
	case <-timer.C:
	}

	e.mu.Lock()
	if generation != e.lifecycleGeneration || !e.currentSessionLocked(session) {
		e.mu.Unlock()
		return
	}
	netFn := e.networkLookupLocked(true)
	takeSnapshot := e.takeSnapshot
	e.mu.Unlock()

	ni, online := e.waitForOnlineNetwork(ctx, generation, session, netFn, takeSnapshot)

	e.mu.Lock()
	if generation != e.lifecycleGeneration || !e.currentSessionLocked(session) {
		e.mu.Unlock()
		return
	}
	if !online {
		// Never tear down the session while no physical egress exists:
		// stopLocked() would kill netwatch and strand protection in StateStopped.
		// Keep watchers alive and let netwatch trigger recovery once Wi-Fi/NIC returns.
		e.healDeferredOffline = true
		e.classification = &Classification{DPI: DPIOffline, CheckedAt: time.Now().UTC().Format(time.RFC3339)}
		e.recordFailureLocked(diag.Failure{
			Component:         "engine",
			Event:             "heal_deferred_offline",
			Reason:            reason,
			FingerprintBefore: e.networkFingerprint,
			FingerprintAfter:  ni.Fingerprint,
		})
		e.refreshNetworkStatusLocked()
		e.publishOperationLocked("")
		e.mu.Unlock()
		slog.Info("engine: self-heal deferred (still offline after wake/change)", "reason", reason, "fp", ni.Fingerprint)
		return
	}
	previousASN := "unknown"
	if e.policy != nil {
		previousASN = e.policy.ASN()
		e.policy.ObserveNetwork(ni)
	}
	deferred := e.healDeferredOffline
	// Revalidate after settling: a reverted change or a relay ASN update must
	// not tear down a working physical binding. On power_resume (or after an
	// earlier deferred-offline wake), skip rebuilding only when network
	// identity, egress binding, components, and a quick control probe are all healthy.
	changed := e.physicalNetworkChangedLocked(ni.Fingerprint)
	if changed && reason == "network_change" && !deferred && e.sameLineLocked(previousASN) {
		e.networkFingerprint, changed = ni.Fingerprint, false
	}
	if reason != "power_resume" && !changed && !deferred {
		// Lookups that failed while the line was settling say nothing about it.
		e.resetDNSCacheLocked()
		e.mu.Unlock()
		slog.Info("engine: self-heal skipped (network identity unchanged)", "reason", reason)
		return
	}
	if (reason == "power_resume" || deferred) && !changed {
		e.mu.Unlock()
		if e.powerResumeHealthy(ctx, generation, session, ni.Fingerprint) {
			e.mu.Lock()
			if generation == e.lifecycleGeneration && e.currentSessionLocked(session) {
				e.healDeferredOffline = false
				if e.classification != nil && e.classification.DPI == DPIOffline {
					e.classification.DPI = DPIPresent
					e.reclassify = true
					e.refreshNetworkStatusLocked()
				}
			}
			e.mu.Unlock()
			slog.Info("engine: self-heal skipped (power resume healthy)", "reason", reason)
			return
		}
		e.mu.Lock()
		if generation != e.lifecycleGeneration || !e.currentSessionLocked(session) {
			e.mu.Unlock()
			return
		}
	}
	e.healDeferredOffline = false
	if reason == "power_resume" {
		e.resetDNSCacheLocked()
	}
	slog.Info("engine: self-heal begin", "reason", reason, "asn", ni.ASN, "fp", ni.Fingerprint)
	if e.softRebindLocked(reason, ni.Fingerprint) {
		e.mu.Unlock()
		go e.checkNetworkSession(session, time.Now())
		return
	}
	e.recordFailureLocked(diag.Failure{Component: "engine", Event: "network_rebind", Reason: reason,
		FingerprintBefore: e.networkFingerprint, FingerprintAfter: ni.Fingerprint})
	e.healing = true

	if _, err := e.stopLocked(); err != nil {
		e.healing = false
		e.mu.Unlock()
		slog.Warn("engine: self-heal stop", "err", err.Message)
		return
	}
	stoppedSession := e.sessionGeneration
	e.mu.Unlock()
	time.Sleep(400 * time.Millisecond)
	e.mu.Lock()
	defer e.mu.Unlock()
	defer func() {
		e.healing = false
		e.publishOperationLocked("")
	}()
	if generation != e.lifecycleGeneration || stoppedSession != e.sessionGeneration || e.state != StateStopped {
		return
	}
	st, err := e.startLocked("auto")
	e.lastHealAt = time.Now().UTC()
	e.healCount++
	e.healReason = reason
	at := e.lastHealAt.Format(time.RFC3339)
	e.healAt = at

	if err != nil {
		// The network watchers stopped with the old session.
		e.recoveryFailed = true
		slog.Warn("engine: self-heal start failed", "reason", reason, "err", err.Message)
		return
	}
	if st != nil {
		slog.Info("engine: self-heal done", "reason", reason, "state", st.State, "hint", st.OutboundHint)
	}
}

func hasUsableEgressSnapshot(takeSnapshot func() (*capture.Snapshot, error)) bool {
	if takeSnapshot == nil {
		return true
	}
	snap, err := takeSnapshot()
	return err == nil && snap != nil && snap.Egress != nil && snap.Egress.Name != "" && snap.Egress.IPv4 != ""
}

// waitForOnlineNetwork probes network identity and physical egress, waiting up
// to healOfflineWaitMax when the OS reports offline right after wake/roam.
func (e *Engine) waitForOnlineNetwork(ctx context.Context, generation, session uint64, netFn NetInfoFunc, takeSnapshot func() (*capture.Snapshot, error)) (netinfo.Info, bool) {
	probeOnce := func() (netinfo.Info, bool) {
		nctx, ncancel := context.WithTimeout(ctx, 5*time.Second)
		ni := netFn(nctx)
		ncancel()
		if ni.Fingerprint == "offline" {
			return ni, false
		}
		if !hasUsableEgressSnapshot(takeSnapshot) {
			return ni, false
		}
		return ni, true
	}

	ni, online := probeOnce()
	if online {
		return ni, true
	}
	deadline := time.Now().Add(healOfflineWaitMax)
	poll := healOfflinePollInterval
	if poll <= 0 {
		poll = 50 * time.Millisecond
	}
	for time.Now().Before(deadline) {
		timer := time.NewTimer(poll)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ni, false
		case <-timer.C:
		}
		e.mu.Lock()
		alive := generation == e.lifecycleGeneration && e.currentSessionLocked(session)
		e.mu.Unlock()
		if !alive {
			return ni, false
		}
		ni, online = probeOnce()
		if online {
			return ni, true
		}
	}
	return ni, false
}

func (e *Engine) requiredComponentsUpLocked() bool {
	if e.dns == nil {
		return false
	}
	di := e.dns.Info()
	e.dnsInfo = &di
	if !di.StubUp {
		return false
	}
	if e.layer == layerSelective {
		if e.tun == nil {
			return false
		}
		ti := e.tun.Info()
		e.tunnelInfo = &ti
		if !ti.Up {
			return false
		}
		if !e.desyncFallback {
			if e.des == nil {
				return false
			}
			dsi := e.des.Info()
			e.desyncInfo = &dsi
			if !dsi.Up {
				return false
			}
		}
	}
	failed, _, _, _ := e.failedComponentLocked()
	return failed == ""
}

// powerResumeHealthy returns true when a wake notification can be ignored:
// physical fingerprint and egress interface/IPv4 are unchanged, every required
// component is running, and a bounded control probe reaches quorum.
func (e *Engine) powerResumeHealthy(ctx context.Context, generation, session uint64, fingerprint string) bool {
	e.mu.Lock()
	if generation != e.lifecycleGeneration || !e.currentSessionLocked(session) {
		e.mu.Unlock()
		return false
	}
	if !knownFingerprint(e.networkFingerprint) || e.networkFingerprint != fingerprint {
		e.mu.Unlock()
		return false
	}
	if !e.requiredComponentsUpLocked() {
		e.mu.Unlock()
		return false
	}
	if e.takeSnapshot == nil || e.captureInfo == nil || e.captureInfo.Egress == nil ||
		e.captureInfo.Egress.Name == "" || e.captureInfo.Egress.IPv4 == "" {
		e.mu.Unlock()
		return false
	}
	prevEgress := *e.captureInfo.Egress
	takeSnapshot := e.takeSnapshot
	controls := e.controlHostsLocked()
	layer := e.layer
	tunSession := e.tun
	directProbe := e.directProbe
	e.mu.Unlock()

	if len(controls) < 2 {
		return false
	}
	snap, err := takeSnapshot()
	if err != nil || snap == nil || snap.Egress == nil ||
		snap.Egress.Name != prevEgress.Name || snap.Egress.IPv4 != prevEgress.IPv4 {
		return false
	}

	pctx, cancel := context.WithTimeout(ctx, powerResumeProbeTimeout)
	defer cancel()

	var results map[string]tunnel.FailSignal
	if layer == layerSelective {
		if tunSession == nil {
			return false
		}
		done := make(chan map[string]tunnel.FailSignal, 1)
		go func() {
			done <- probeHosts(tunSession.ProbeTLS, controls)
		}()
		select {
		case results = <-done:
		case <-pctx.Done():
			return false
		}
	} else {
		if directProbe == nil {
			return false
		}
		results = probeHosts(func(host string) tunnel.FailSignal { return directProbe(pctx, host) }, controls)
	}
	if !quorum(results, controls) {
		return false
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	if generation != e.lifecycleGeneration || !e.currentSessionLocked(session) {
		return false
	}
	return e.requiredComponentsUpLocked()
}

// softRebindLocked keeps the TUN across a network change when the physical
// interface is the same: only the helper's source address and the
// measurements are refreshed. It reports false when a full rebuild is needed.
func (e *Engine) softRebindLocked(reason, fingerprint string) bool {
	line := e.lineIDLocked()
	adopt := func(egress capture.EgressInfo) {
		info := *e.captureInfo
		info.Egress = &egress
		e.captureInfo = &info
	}
	rebind := func(mode string) {
		e.recordFailureLocked(diag.Failure{Component: "engine", Event: "network_rebind", Reason: reason, Stage: mode,
			FingerprintBefore: e.networkFingerprint, FingerprintAfter: fingerprint})
		e.networkFingerprint = fingerprint
		e.reclassify, e.lastPathCheck = true, time.Time{}
		e.resetRecoveryLocked()
		for _, g := range e.groups {
			g.Failures, g.Unreachable = 0, false
			g.RecentFailures, g.RetryAfter = 0, time.Time{}
			if e.lineIDLocked() != line {
				g.LastScan = time.Time{} // it said nothing about this line
			}
		}
		e.recheckAt = time.Time{}
		e.lastHealAt = time.Now().UTC()
		e.healCount++
		e.healReason, e.healAt = reason, e.lastHealAt.Format(time.RFC3339)
		e.refreshNetworkStatusLocked()
		e.publishOperationLocked("")
	}
	if e.layer != layerSelective {
		if e.captureInfo != nil && e.captureInfo.Egress != nil {
			if e.takeSnapshot == nil {
				return false
			}
			snap, err := e.takeSnapshot()
			if err != nil || snap == nil || snap.Egress == nil || snap.Egress.Name != e.captureInfo.Egress.Name || snap.Egress.IPv4 != e.captureInfo.Egress.IPv4 {
				return false
			}
			adopt(*snap.Egress)
		}
		rebind("measure")
		return true
	}
	if e.takeSnapshot == nil || e.captureInfo == nil || e.captureInfo.Egress == nil || e.tun == nil {
		return false
	}
	if !e.tun.Info().Up {
		return false
	}
	if !e.desyncFallback {
		if e.desyncConfig == nil || e.des == nil || e.startDesync == nil || !e.des.Info().Up {
			return false
		}
	}
	snap, err := e.takeSnapshot()
	if err != nil || snap == nil || snap.Egress == nil || snap.Egress.Name != e.captureInfo.Egress.Name {
		return false
	}
	previous := e.captureInfo.Egress.IPv4
	adopt(*snap.Egress)
	if snap.Egress.IPv4 != previous {
		rebound := func(cfg desync.Config) desync.Config {
			cfg.ConnIP, cfg.BlockedHosts = snap.Egress.IPv4, nil // blocked groups were measured on the old line
			if learned, ok := e.lookupCachedStrategyLocked(); ok {
				cfg.Strategy = desync.PassThroughFirst(learned)
			}
			return cfg
		}
		if e.desyncFallback {
			if e.desyncConfig != nil {
				next := rebound(*e.desyncConfig)
				e.desyncConfig = &next
			}
		} else {
			next := rebound(*e.desyncConfig)
			_ = e.des.Close()
			des, err := e.startDesync(next)
			if err != nil || des == nil || !des.Info().Up {
				if des != nil {
					_ = des.Close()
				}
				e.des, e.desyncInfo, e.desyncConfig = nil, nil, &next
				e.recordFailureLocked(diag.Failure{Component: "desync", Event: "rebind_failed"})
				return false
			}
			info := des.Info()
			e.des, e.desyncConfig, e.desyncInfo = des, &next, &info
		}
	}
	rebind("soft")
	return true
}

func (e *Engine) healInfoLocked() *HealInfo {
	if !e.healWatching && e.healCount == 0 {
		return nil
	}
	return &HealInfo{
		LastReason: e.healReason,
		LastAt:     e.healAt,
		Count:      e.healCount,
		Watching:   e.healWatching,
	}
}

func (e *Engine) resetDNSCacheLocked() {
	if e.doh != nil {
		e.doh.ResetCache()
	}
	if e.dns != nil {
		if client := e.dns.Client(); client != nil && client != e.doh {
			client.ResetCache()
		}
	}
}

// Diagnostics builds a PII-safe zip under ProgramData/offveil/diagnostics.
func (e *Engine) Diagnostics() (*diag.BundleMeta, error) {
	if !e.mu.TryLock() {
		if snapshot := e.operation.Load(); snapshot != nil {
			return snapshot.writeDiagnostics()
		}
		e.mu.Lock()
	}
	in := e.diagnosticsInputLocked()
	live, ok := e.tun.(interface {
		SplitStats(context.Context, func(string) bool) (tunnel.SplitStats, error)
	})
	var matcher *splittunnel.Matcher
	var dynamic []string
	if ok && e.protection && e.splitTracker != nil {
		dynamic = e.splitTracker.DynamicPaths()
		matcher, _ = splittunnel.CompileMatcher(e.splitTunnelConfigLocked(), dynamic)
	}
	e.mu.Unlock()
	if matcher != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 750*time.Millisecond)
		defer cancel()
		in.Sidecars = maps.Clone(in.Sidecars)
		stats, err := live.SplitStats(ctx, matcher.MatchesApp)
		if err == nil {
			stats.DynamicPaths = len(dynamic)
			in.Sidecars["split_activity"] = stats
		} else {
			in.Sidecars["split_activity"] = map[string]bool{"available": false}
		}
	}
	return writeDiagnostics(in)
}

func (e *Engine) diagnosticsInputLocked() diag.Input {
	if e.protection {
		e.freezeSupportLocked()
	}
	if e.lastSupport != nil {
		in := *e.lastSupport
		in.System = map[string]any{"protection_state": protectionState(e.protection)}
		in.CreatedAt = time.Now().UTC().Format(time.RFC3339)
		if !e.protection && in.Cascade.Protection {
			in.Notes = append(append([]string{}, in.Notes...),
				"Protection is currently off; cascade/sidecars are from the last active session.")
		}
		if e.policy != nil {
			if a := e.policy.ASN(); a != "" {
				in.Network.ASN = a
			}
			if h := e.policy.ISPHint(); h != "" {
				in.Network.ISPHint = h
			}
			if fp := e.policy.Fingerprint(); fp != "" {
				in.Network.Fingerprint = fp
			}
		}
		splitSummary := e.splitTunnelSummaryLocked()
		in.SplitTunnel = &diag.SplitTunnelSummary{
			Mode:     string(splitSummary.Mode),
			AppCount: splitSummary.AppCount,
		}
		return in
	}
	return e.buildDiagInputLocked()
}

func writeDiagnostics(in diag.Input) (*diag.BundleMeta, error) {
	// OS inspection and ZIP I/O must not hold the engine lifecycle lock.
	in.Failures = diag.ReadFailures()
	in.Notes = append(in.Notes, offdns.RelayDiagNotes()...)
	return diag.WriteZip(in)
}

func (e *Engine) freezeSupportLocked() {
	in := e.buildDiagInputLocked()
	e.lastSupport = &in
}

func (e *Engine) buildDiagInputLocked() diag.Input {
	st := e.statusLocked()
	// When stopped, prefer frozen sidecars/targets from lastSupport if building fresh
	// would be empty - freezeSupport always calls this while still active.
	in := diag.Input{
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
		Network: diag.NetworkInfo{
			ASN:         e.policy.ASN(),
			ISPHint:     e.policy.ISPHint(),
			Fingerprint: e.policy.Fingerprint(),
		},
		Cascade: diag.CascadeInfo{
			State:        st.State,
			Protection:   st.Protection,
			Summary:      st.Summary,
			OutboundHint: st.OutboundHint,
			Health:       st.Health,
		},
		Sidecars: map[string]any{},
		System:   map[string]any{"protection_state": protectionState(e.protection)},
	}
	for _, t := range st.Targets {
		in.Cascade.Targets = append(in.Cascade.Targets, diag.TargetRow{
			ID: t.ID, Label: t.Label, Outcome: t.Outcome, Path: t.Path,
		})
	}
	if st.LastError != nil {
		in.Cascade.LastError = *st.LastError
	}
	if e.lastProbe != nil {
		in.Probe = probeToDiag(e.lastProbe)
	}
	if st.Capture != nil {
		in.Sidecars["capture"] = scrubSidecar(st.Capture)
	}
	if st.DNS != nil {
		in.Sidecars["dns"] = scrubSidecar(st.DNS)
		if e.doh != nil {
			in.Sidecars["doh_provider"] = e.doh.PreferredProvider()
		}
	}
	if st.Desync != nil {
		in.Sidecars["desync"] = scrubSidecar(st.Desync)
	}
	if st.Tunnel != nil {
		in.Sidecars["tunnel"] = scrubSidecar(st.Tunnel)
		if e.tun != nil && e.layer == layerSelective && e.tun.SocksAddr() == "127.0.0.1:18081" {
			in.Sidecars["local_gateway"] = true
		}
	}
	if e.tunnelFallback != nil {
		in.Sidecars["tunnel_fallback"] = scrubSidecar(e.tunnelFallback)
	}
	if e.desyncScan != nil {
		in.Sidecars["desync_scan"] = scrubSidecar(e.desyncScan)
	}
	if st.UDP != nil {
		in.Sidecars["udp"] = st.UDP
	}
	if st.Network != nil {
		in.Sidecars["network"] = st.Network
	}
	if e.classification != nil {
		in.Sidecars["classification"] = e.classification
	}
	if e.layer != "" {
		in.Sidecars["layer"] = map[string]any{"mode": e.layer, "reason": e.layerReason, "retries": e.layerRetries, "always_full": e.fullProtection, "vpn": e.vpn, "adapter_wait": e.attachTook}
	}
	if len(e.tunnelTrials) > 0 {
		in.Sidecars["warp_endpoints"] = e.tunnelTrials
	}
	if st.Expand != nil {
		in.Sidecars["expand"] = st.Expand
	}
	if st.Ruleset != nil {
		if m, ok := st.Ruleset.(map[string]any); ok {
			in.Ruleset = m
		}
	}
	if h := e.healInfoLocked(); h != nil {
		in.Heal = map[string]any{
			"last_reason": h.LastReason,
			"last_at":     h.LastAt,
			"count":       h.Count,
			"watching":    h.Watching,
		}
	}
	if st.SplitTunnel != nil {
		in.SplitTunnel = &diag.SplitTunnelSummary{
			Mode:     st.SplitTunnel.Mode,
			AppCount: st.SplitTunnel.AppCount,
		}
	}
	return in
}

func protectionState(on bool) string {
	if on {
		return "on"
	}
	return "off"
}

func probeToDiag(rep *probe.Report) *diag.ProbeInfo {
	if rep == nil {
		return nil
	}
	out := &diag.ProbeInfo{ASN: rep.ASN, ISPHint: rep.ISPHint}
	for _, r := range rep.Results {
		out.Results = append(out.Results, diag.ProbeRow{
			Target: r.Target,
			Class:  string(r.Class),
			Path:   r.Path,
			OK:     r.OK,
		})
	}
	return out
}

func scrubSidecar(v any) any {
	return diag.ScrubTree(v)
}
