package engine

import (
	"context"
	"math/bits"
	"sync"
	"time"

	"github.com/erayselim/offveil/offveil-core/internal/diag"
	offdns "github.com/erayselim/offveil/offveil-core/internal/dns"
	"github.com/erayselim/offveil/offveil-core/internal/ipc"
	"github.com/erayselim/offveil/offveil-core/internal/policy"
	"github.com/erayselim/offveil/offveil-core/internal/ruleset"
	"github.com/erayselim/offveil/offveil-core/internal/tunnel"
)

const (
	networkCheckInterval   = 30 * time.Second
	recheckDelay           = 5 * time.Second // between a first failure and the look that confirms it
	minCheckDelay          = time.Second
	transportRetryInterval = 2 * time.Minute
	reclassifyInterval     = 5 * time.Minute
	groupProbeBudget       = 16 * time.Second
)

// Network reasons the UI distinguishes. Only "broken" ones set state=degraded.
const (
	ReasonOffline          = "offline"
	ReasonDNSOnly          = "dns_only_fallback"
	ReasonDesyncFallback   = "desync_fallback"
	ReasonDNSPlainFallback = "dns_plain_fallback"
	ReasonDNSNotSteered    = "dns_not_steered"
	ReasonDNSPolicy        = "dns_policy_override"
	ReasonVPN              = "vpn_active"
	ReasonVPNDNS           = "vpn_dns"
	ReasonGroup            = "group_unreachable"
	ReasonRecovering       = "recovering"
	ReasonComponent        = "component_unavailable"
	ReasonDNSUnavailable   = "dns_unavailable"
)

// LayerStatus shows each protection layer separately.
type LayerStatus struct {
	DNS    string `json:"dns"`
	TCP    string `json:"tcp"`
	Tunnel string `json:"tunnel"`
}

// NetworkHealth describes the active layers, the measured filtering and the
// canary groups. Process liveness and endpoint diagnostics stay separate.
type NetworkHealth struct {
	Mode           string        `json:"mode"`
	Coverage       string        `json:"coverage"`
	DPI            string        `json:"dpi,omitempty"`
	Layers         LayerStatus   `json:"layers"`
	Groups         []GroupHealth `json:"groups,omitempty"`
	TCPPath        string        `json:"tcp_path"`
	UDPPath        string        `json:"udp_path"`
	IPv4           bool          `json:"ipv4"`
	IPv6           bool          `json:"ipv6"`
	Healthy        bool          `json:"healthy"`
	CheckedAt      string        `json:"checked_at,omitempty"`
	Reason         string        `json:"reason,omitempty"`
	BypassFamilies []string      `json:"bypass_families"`
}

func networkTargets(path string, healthy bool) []ipc.TargetStatus {
	outcome := "unknown"
	if healthy {
		outcome = "ok"
	}
	return []ipc.TargetStatus{
		{ID: "tcp", Label: "TCP", Path: path, Outcome: outcome},
		{ID: "udp", Label: "UDP", Path: policy.PathDirect, Outcome: outcome},
	}
}

func (e *Engine) networkModeLocked() string {
	if e.layer == "" {
		return "unavailable"
	}
	return e.layer
}

// Caller holds mu. The helper and gateway are required only in the TCP layer;
// when tls_record_fragment fallback is active, the helper is optional.
func (e *Engine) componentRequiredLocked(component string) bool {
	switch component {
	case "dns":
		return true
	case "desync":
		return e.layer == layerSelective && !e.desyncFallback
	case "tunnel":
		return e.layer == layerSelective
	}
	return false
}

func (e *Engine) refreshNetworkStatusLocked() {
	if !e.protection {
		return
	}
	network := &NetworkHealth{Mode: e.networkModeLocked(), IPv4: true, Groups: e.groupHealthLocked(),
		Layers: LayerStatus{DNS: "up", TCP: "off", Tunnel: "off"}, UDPPath: policy.PathDirect, TCPPath: policy.PathDirect}
	if e.classification != nil {
		network.DPI, network.CheckedAt = e.classification.DPI, e.classification.CheckedAt
	}
	if e.dnsInfo != nil && !e.dnsInfo.StubUp {
		network.Layers.DNS = "down"
	} else if e.dnsBypassReasonLocked() != "" {
		network.Layers.DNS = "bypassed"
	} else if e.dnsPlainFallbackLocked() {
		network.Layers.DNS = "plain_fallback"
		if !e.dnsPlainFallbackLogged {
			e.dnsPlainFallbackLogged = true
			e.recordFailureLocked(diag.Failure{
				Component: "dns",
				Event:     "plain_fallback",
				Class:     e.dnsInfo.LastErrorClass,
			})
		}
	} else if e.dnsPlainFallbackLogged && e.dnsInfo != nil && e.dnsInfo.StubUp && e.dnsInfo.DoHMode == "doh" {
		e.dnsPlainFallbackLogged = false
		e.recordFailureLocked(diag.Failure{
			Component: "dns",
			Event:     "encrypted_restored",
			Reason:    e.dnsInfo.Transport,
		})
	}
	e.recordDNSSteeringLocked()
	switch e.layer {
	case layerSelective:
		if e.desyncFallback {
			network.Coverage, network.TCPPath, network.Layers.TCP = "dns_web_tls_fragment", "tls_record_fragment", "fallback"
		} else {
			network.Coverage, network.TCPPath, network.Layers.TCP = "dns_web_desync", policy.PathDesync, "up"
		}
		network.BypassFamilies = []string{"ipv4"}
		if e.tun != nil {
			info := e.tun.Info()
			e.tunnelInfo = &info
			if !info.Up {
				network.Layers.TCP = "down"
			}
			if info.TunnelAvailable {
				network.Layers.Tunnel = "ready"
				for _, path := range info.GroupPaths {
					if path == tunnel.PathTunnel {
						network.Layers.Tunnel = "up"
						if e.desyncFallback {
							network.Coverage = "dns_web_tls_fragment_tunnel"
						} else {
							network.Coverage = "dns_web_desync_tunnel"
						}
					}
				}
			}
		} else {
			network.Layers.TCP = "down"
		}
	case layerFallback:
		network.Coverage, network.Layers.TCP = "dns", "failed"
	default:
		network.Coverage = "dns"
	}
	if e.lastPathCheck.After(time.Time{}) {
		network.CheckedAt = e.lastPathCheck.UTC().Format(time.RFC3339)
	}
	e.networkCheck = network
	component, failed, _, _ := e.failedComponentLocked()
	switch {
	case component == "dns":
		network.Reason = ReasonDNSUnavailable
		e.state, e.summary, e.lastError = StateDegraded, "Bozuldu", &failed
	case component != "" && e.componentRequiredLocked(component) && e.recoveryExhaustedLocked(component):
		network.Reason = ReasonComponent
		e.state, e.summary, e.lastError = StateDegraded, "Bozuldu", &failed
	case component != "" && e.componentRequiredLocked(component):
		network.Reason = ReasonRecovering
		e.state, e.summary, e.lastError = StateActive, "Yeniden bağlanıyor", nil
	case !e.vpn && e.classification != nil && e.classification.DPI == DPIOffline:
		network.Reason = ReasonOffline
		e.state, e.summary, e.lastError = StateActive, "Bağlantı yok", nil
	case e.dnsBypassReasonLocked() != "":
		network.Reason = e.dnsBypassReasonLocked()
		e.state, e.summary, e.lastError = StateActive, "Sınırlı koruma", nil
	case e.vpn:
		network.Reason = ReasonVPN
		e.state, e.summary, e.lastError = StateActive, "Sınırlı koruma", nil
	case e.layer == layerFallback:
		network.Reason = ReasonDNSOnly
		e.state, e.summary, e.lastError = StateActive, "Sınırlı koruma", nil
	case e.desyncFallback:
		network.Reason = ReasonDesyncFallback
		e.state, e.summary, e.lastError = StateActive, "Sınırlı koruma", nil
	case e.persistentUnreachableLocked():
		network.Reason = ReasonGroup
		e.state, e.summary, e.lastError = StateActive, "Sınırlı koruma", nil
	case e.dnsPlainFallbackLocked():
		network.Reason = ReasonDNSPlainFallback
		e.state, e.summary, e.lastError = StateActive, "Sınırlı koruma", nil
	default:
		e.state, e.summary, e.lastError = StateActive, "Açık", nil
	}
	network.Healthy = network.Reason == ""
	e.targets = networkTargets(network.TCPPath, network.Healthy)
	if network.Reason == ReasonComponent || network.Reason == ReasonDNSUnavailable {
		for i := range e.targets {
			e.targets[i].Outcome = "failed"
		}
	}
}

// dnsBypassReasonLocked is set while the stub runs but the OS resolver does
// not use it, so names are still answered by the provider's DNS.
func (e *Engine) dnsBypassReasonLocked() string {
	if e.dnsInfo == nil || !e.dnsInfo.StubUp {
		return ""
	}
	switch e.dnsInfo.Steering {
	case offdns.SteeringFailed, offdns.SteeringUnreached:
		return ReasonDNSNotSteered
	case offdns.SteeringPolicy:
		return ReasonDNSPolicy
	case offdns.SteeringVPN:
		return ReasonVPNDNS
	}
	return ""
}

// recordDNSSteeringLocked journals each change once.
func (e *Engine) recordDNSSteeringLocked() {
	bypassed := ""
	if e.dnsBypassReasonLocked() != "" {
		bypassed = e.dnsInfo.Steering
	}
	if bypassed == e.dnsBypassLogged {
		return
	}
	event := "steering_failed"
	if bypassed == "" {
		event = "steering_restored"
	}
	e.dnsBypassLogged = bypassed
	e.recordFailureLocked(diag.Failure{Component: "dns", Event: event, Reason: bypassed})
}

func (e *Engine) dnsPlainFallbackLocked() bool {
	return e.dnsInfo != nil && e.dnsInfo.StubUp && e.dnsInfo.DoHMode == "plain_skip"
}

func (e *Engine) persistentUnreachableLocked() bool {
	for _, g := range e.groups {
		if g.Kind == ruleset.CanaryPersistent && g.Unreachable {
			return true
		}
	}
	return false
}

func (e *Engine) controlHostsLocked() []string {
	if len(e.extraProbeHosts) > 0 {
		return append([]string(nil), e.extraProbeHosts...)
	}
	if e.rulesetSnap != nil {
		return e.rulesetSnap.Doc.ProbeHosts()
	}
	return ruleset.DefaultControlHosts()
}

func (e *Engine) monitorNetworkSession(generation uint64) {
	e.mu.Lock()
	if !e.currentSessionLocked(generation) {
		e.mu.Unlock()
		return
	}
	ctx := e.sessionContextLocked()
	e.mu.Unlock()
	for {
		e.checkNetworkSession(generation, time.Now())
		e.mu.Lock()
		delay := e.nextCheckLocked(time.Now())
		e.mu.Unlock()
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-e.monitorWake:
			timer.Stop()
		case <-timer.C:
		}
	}
}

// nextCheckLocked is how long the monitor may sleep.
func (e *Engine) nextCheckLocked(now time.Time) time.Duration {
	next := e.lastPathCheck.Add(networkCheckInterval)
	if !e.recheckAt.IsZero() && e.recheckAt.Before(next) {
		next = e.recheckAt
	}
	return max(minCheckDelay, min(networkCheckInterval, next.Sub(now)))
}

// recheckLocked asks for another look at the failing groups before the next
// regular round.
func (e *Engine) recheckLocked(at time.Time) {
	e.recheckAt = at
	e.wakeMonitorLocked()
}

func (e *Engine) wakeMonitorLocked() {
	select {
	case e.monitorWake <- struct{}{}:
	default: // a pending wake-up covers this one
	}
}

func quorum(results map[string]tunnel.FailSignal, hosts []string) bool {
	passed := 0
	for _, host := range hosts {
		if results[host].Class == tunnel.FailOK {
			passed++
		}
	}
	return len(hosts) >= 2 && passed >= 2
}

func probeHosts(probe func(string) tunnel.FailSignal, hosts []string) map[string]tunnel.FailSignal {
	out := make(map[string]tunnel.FailSignal, len(hosts))
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, host := range hosts {
		wg.Go(func() {
			sig := probe(host)
			mu.Lock()
			out[host] = sig
			mu.Unlock()
		})
	}
	wg.Wait()
	return out
}

// checkNetworkSession runs one monitor round outside the lifecycle lock:
// either a regular one or, sooner, a second look at the failing groups.
func (e *Engine) checkNetworkSession(generation uint64, now time.Time) {
	e.mu.Lock()
	regular := e.lastPathCheck.IsZero() || now.Sub(e.lastPathCheck) >= networkCheckInterval
	confirm := !regular && e.layer == layerSelective && !e.recheckAt.IsZero() && !now.Before(e.recheckAt)
	if !e.currentSessionLocked(generation) || e.strategySwitching || e.groupWork || !regular && !confirm {
		e.mu.Unlock()
		return
	}
	e.recheckAt = time.Time{}
	e.lastPathCheck = now
	e.checkSeq++
	if regular {
		e.monitorRound++
	}
	switch e.layer {
	case layerDNS, layerFallback:
		e.checkDNSLayerLocked(generation, now)
	case layerSelective:
		e.checkSelectiveLocked(generation, now, confirm)
	default:
		e.mu.Unlock()
	}
}

// checkDNSLayerLocked re-measures the network and turns on the TCP layer
// when filtering appears or the user always wants it. Next to a full-tunnel
// VPN there is nothing to measure or turn on.
// Caller holds mu; the function releases it.
func (e *Engine) checkDNSLayerLocked(generation uint64, now time.Time) {
	retry := e.layer == layerFallback && e.layerRetries < layerRetryBudget && now.Sub(e.lastLayerTry) >= layerRetryInterval
	due := e.reclassify || e.lastClassify.IsZero() || now.Sub(e.lastClassify) >= reclassifyInterval
	if e.vpn || !retry && !due {
		e.mu.Unlock()
		return
	}
	measure, canMeasure := e.classifierLocked(), e.directProbe != nil
	e.mu.Unlock()
	var result *Classification
	if due && canMeasure {
		value := measure()
		result = &value
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.currentSessionLocked(generation) || e.layer == layerSelective || e.strategySwitching || e.vpn {
		return // a running recovery goes first; the next round measures again
	}
	if result != nil {
		e.applyClassificationLocked(*result)
	}
	reason := "user"
	if e.classification != nil && !e.fullProtection {
		reason = e.classification.DPI
	}
	escalate := e.layer == layerDNS && (e.fullProtection || reason == DPIPresent)
	if escalate || retry {
		if retry {
			e.layerRetries++
		}
		e.raiseLayerLocked(reason)
	}
	e.refreshNetworkStatusLocked()
	e.publishOperationLocked("")
}

// checkSelectiveLocked probes groups and controls through the gateway, then
// starts at most one repair: strategy scan, tunnel escalation or revert.
// A confirming round looks only at groups that just failed.
// Caller holds mu; the function releases it.
func (e *Engine) checkSelectiveLocked(generation uint64, now time.Time, confirm bool) {
	session, seq, started := e.tun, e.checkSeq, time.Now()
	if session == nil || !session.Info().Up {
		e.mu.Unlock()
		return
	}
	var due []*groupState
	var targets []groupProbeTarget
	for _, g := range e.groups {
		if len(g.Hosts) == 0 || confirm && (g.Failures == 0 || now.Before(g.RetryAfter)) {
			continue
		}
		if g.Kind == ruleset.CanaryPersistent || e.monitorRound%crisisEvery == 1 || g.Failures > 0 {
			if g.Unreachable && g.RetryAfter.IsZero() && now.Sub(g.LastEscalation) < groupRetryInterval {
				continue
			}
			due = append(due, g)
			targets = append(targets, probeTarget(g))
		}
	}
	if confirm && len(due) == 0 {
		e.mu.Unlock()
		return
	}
	controls, ctx, probe := e.controlHostsLocked(), e.sessionContextLocked(), e.directProbe
	recheck := e.reclassify && probe != nil && !confirm
	measure := e.classifierLocked()
	fingerprint, helper := e.networkFingerprint, e.des
	e.mu.Unlock()

	var measured *Classification
	if recheck {
		if result := measure(); result.DPI != DPIOffline {
			measured = &result
		}
	}

	ctx, cancel := context.WithTimeout(ctx, groupProbeBudget)
	defer cancel()
	round := session
	if bounded, ok := session.(interface {
		WithProbeContext(context.Context) tunnel.Session
	}); ok {
		round = bounded.WithProbeContext(ctx)
	}
	// Controls must have a chance to run even if a whole group times out.
	controlsDone := make(chan map[string]tunnel.FailSignal, 1)
	go func() { controlsDone <- probeHosts(round.ProbeTLS, controls) }()
	groupResults := probeGroups(round, targets)
	gatewayControls := <-controlsDone
	offline := false
	if !quorum(gatewayControls, controls) && probe != nil {
		direct := probeHosts(func(host string) tunnel.FailSignal { return probe(ctx, host) }, controls)
		offline = ctx.Err() == nil && !quorum(direct, controls)
	}

	e.mu.Lock()
	if !e.currentSessionLocked(generation) || e.tun != session || e.strategySwitching || fingerprint != e.networkFingerprint || seq != e.checkSeq {
		e.mu.Unlock()
		return
	}
	if measured != nil && !offline {
		// Never advertise a DNS policy that the live gateway did not accept.
		if cfg := e.tunnelConfig; cfg != nil && cfg.QuicRejectAll != measured.QUICFiltered {
			next := *cfg
			next.QuicRejectAll = measured.QUICFiltered
			next.GroupPaths = e.groupPathsLocked()
			if !e.rebuildGatewayLocked(next) {
				e.refreshNetworkStatusLocked()
				e.mu.Unlock()
				return
			}
			e.applyClassificationLocked(*measured)
			e.refreshNetworkStatusLocked()
			e.publishOperationLocked("")
			e.mu.Unlock()
			return
		}
		e.applyClassificationLocked(*measured)
	}
	if offline {
		e.classification = &Classification{DPI: DPIOffline, QUICFiltered: e.quicFilteredLocked(), CheckedAt: now.UTC().Format(time.RFC3339)}
	} else {
		if e.classification != nil && e.classification.DPI == DPIOffline {
			e.classification.DPI, e.reclassify = DPIPresent, true
		}
		if e.healDeferredOffline {
			e.requestHealLocked("network_change")
		}
	}
	// Controls failing only through the gateway point at our own path, not
	// at the line. Journal it once per episode for support exports.
	controlsFailed := !quorum(gatewayControls, controls)
	if !offline && controlsFailed {
		e.networkFailures++
		if e.networkFailures == groupFailureThreshold {
			e.recordFailureLocked(diag.Failure{Component: "tunnel", Event: "gateway_controls_failed"})
		}
	} else {
		e.networkFailures = 0
	}
	stamp := now.UTC().Format(time.RFC3339)
	var action func()
	for _, g := range due {
		res, ok := groupResults[g.ID]
		if !ok {
			continue
		}
		g.Checked, g.Class, g.FailedHost, g.FailedMode, g.TLS12Class, g.HRRClass, g.CheckedAt = true, string(res.Class), res.FailedHost, res.FailedMode, string(res.TLS12Class), string(res.HRRClass), stamp
		if !offline && !confirm { // a second look is not another round
			g.RecentFailures = (g.RecentFailures << 1) & 31
			if res.Class != tunnel.FailOK {
				g.RecentFailures |= 1
			}
		}
		if res.Class == tunnel.FailOK {
			if g.Failures > 0 || g.Unreachable {
				e.recordFailureLocked(diag.Failure{Component: "network", Event: "group_recovered", Target: g.ID})
			}
			g.OK, g.Failures, g.Unreachable = true, 0, false
			g.RetryAfter = time.Time{}
			continue
		}
		g.OK = false
		// An early second look blames the group only while other sites open;
		// otherwise a short outage of the line would start a scan.
		if offline || confirm && controlsFailed {
			continue
		}
		g.Failures++
		if action != nil || now.Before(g.RetryAfter) {
			continue
		}
		if g.Failures < groupFailureThreshold {
			// A repeating failure can justify a scan, never a tunnel switch by itself.
			if bits.OnesCount8(g.RecentFailures) < 3 || g.Path != tunnel.PathDesync || e.desyncFallback || now.Sub(g.LastScan) < groupRetryInterval || e.desyncScan != nil {
				e.recheckLocked(now.Add(time.Since(started) + recheckDelay))
				continue
			}
		}
		g.RetryAfter = time.Time{}
		id := g.ID
		switch {
		case g.Path == tunnel.PathDesync && !e.desyncFallback && now.Sub(g.LastScan) >= groupRetryInterval && e.desyncScan == nil:
			g.LastScan = now
			action = func() { e.recoverDesyncStrategySession(generation, id) }
		case g.Path == tunnel.PathDesync:
			action = func() { e.escalateGroupSession(generation, id) }
		case g.Path == tunnel.PathTunnel:
			action = func() { e.revertGroupSession(generation, id) }
		}
	}
	if !offline {
		e.confirmStrategyLocked(helper, groupResults)
	}
	if action != nil {
		e.groupWork = true
	}
	e.refreshNetworkStatusLocked()
	e.publishOperationLocked("")
	e.mu.Unlock()
	if action != nil {
		action()
	}
}

// revertGroupSession tries desync again for a group whose tunnel failed.
func (e *Engine) revertGroupSession(generation uint64, id string) {
	e.mu.Lock()
	e.awaitSwitchLocked()
	g := e.groupLocked(id)
	session, ctx := e.tun, e.sessionContextLocked()
	selective, ok := session.(tunnel.SelectiveSession)
	if !e.currentSessionLocked(generation) || g == nil || !ok {
		e.endGroupWorkLocked(generation)
		e.mu.Unlock()
		return
	}
	g.LastEscalation = time.Now()
	target := probeTarget(g)
	e.mu.Unlock()
	err := selective.SetGroupPath(ctx, id, tunnel.PathDesync)
	res := groupProbeResult{Class: tunnel.FailConfig}
	if err == nil {
		res = probeGroup(session, target)
	}
	if err == nil && res.Class != tunnel.FailOK {
		_ = selective.SetGroupPath(ctx, id, tunnel.PathTunnel)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	owned := e.ownsGatewayLocked(generation, session)
	e.endGroupWorkLocked(generation)
	if !owned {
		return
	}
	g.Class, g.FailedHost, g.FailedMode, g.TLS12Class, g.HRRClass = string(res.Class), res.FailedHost, res.FailedMode, string(res.TLS12Class), string(res.HRRClass)
	if err == nil && res.Class == tunnel.FailOK {
		g.Path, g.OK, g.Failures, g.Unreachable = tunnel.PathDesync, true, 0, false
		e.recordFailureLocked(diag.Failure{Component: "tunnel", Event: "group_desync_restored", Target: id})
	} else {
		g.Unreachable = true
		e.recordFailureLocked(diag.Failure{Component: "tunnel", Event: "group_unreachable", Target: id, Class: string(res.Class)})
	}
	if e.tunnelConfig != nil {
		e.tunnelConfig.GroupPaths = e.groupPathsLocked()
	}
	e.syncDNSQUICDropLocked()
	e.refreshNetworkStatusLocked()
	e.publishOperationLocked("")
}
