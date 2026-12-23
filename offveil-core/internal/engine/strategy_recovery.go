package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"sync"
	"time"

	"github.com/erayselim/offveil/offveil-core/internal/desync"
	"github.com/erayselim/offveil/offveil-core/internal/diag"
	"github.com/erayselim/offveil/offveil-core/internal/ruleset"
	"github.com/erayselim/offveil/offveil-core/internal/tunnel"
)

// lineIDLocked names the physical line by its gateway. Unlike the fingerprint
// it survives a new DHCP lease and a rotated IPv6 address. Empty when unknown.
func (e *Engine) lineIDLocked() string {
	if e.captureInfo == nil || e.captureInfo.Egress == nil || e.captureInfo.Egress.Gateway == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(e.captureInfo.Egress.Gateway))
	return hex.EncodeToString(sum[:8])
}

// strategyScopeLocked is the cache key of the current line.
func (e *Engine) strategyScopeLocked() string {
	return "line-v1|" + e.policy.ASN() + "|" + e.lineIDLocked()
}

// strategyScopesLocked lists the cache keys that apply now, best first. Only
// a key with both provider and gateway is this line. The others hold what last
// worked at the same provider, or behind the same gateway address while the
// provider is unknown. Those are a first guess, not a learned result.
func (e *Engine) strategyScopesLocked() []string {
	asn, line := e.policy.ASN(), e.lineIDLocked()
	switch {
	case asn != "unknown" && line != "":
		return []string{e.strategyScopeLocked(), "asn-v1|" + asn}
	case asn != "unknown":
		return []string{"asn-v1|" + asn}
	case line != "":
		return []string{"gateway-v1|" + line}
	}
	return nil
}

func (e *Engine) lookupCachedStrategyLocked() (desync.Strategy, bool) {
	if e.strategyStore == nil {
		return desync.Strategy{}, false
	}
	for _, scope := range e.strategyScopesLocked() {
		if cached, found := e.strategyStore.Lookup(scope); found && desync.UsableOnOS(cached) {
			return cached, true
		}
	}
	return desync.Strategy{}, false
}

// saveCachedStrategyLocked stores a strategy that has just been seen working
// on the current line.
func (e *Engine) saveCachedStrategyLocked(strategy desync.Strategy, reason string) {
	if e.strategyStore == nil {
		return
	}
	scopes := e.strategyScopesLocked()
	if line := e.lineIDLocked(); len(scopes) == 2 {
		scopes = append(scopes, "gateway-v1|"+line)
	}
	base := strategyForCache(strategy)
	for _, scope := range scopes {
		_ = e.strategyStore.Put(scope, base, reason)
	}
}

// confirmStrategyLocked adopts a strategy taken from another line once it
// opens every checked group that this line blocks.
func (e *Engine) confirmStrategyLocked(helper desync.Session, results map[string]groupProbeResult) {
	// Until the line is measured again, the list of blocked groups is an old one.
	if e.strategyStore == nil || e.classification == nil || e.reclassify || e.desyncFallback || e.desyncConfig == nil || helper == nil || e.des != helper {
		return
	}
	base := strategyForCache(e.desyncConfig.Strategy)
	if base.ID == desync.NativeSafeStrategy().ID {
		return // the default needs no learning
	}
	scopes := e.strategyScopesLocked()
	if len(scopes) == 0 {
		return
	}
	if known, ok := e.strategyStore.Lookup(scopes[0]); ok && known.ID == base.ID {
		return
	}
	proven := false
	for _, check := range e.classification.Checks {
		g := e.groupLocked(check.Group)
		if g == nil || g.Path != tunnel.PathDesync || !filtered(check.Class) {
			continue
		}
		res, checked := results[g.ID]
		if checked && res.Class != tunnel.FailOK {
			return
		}
		proven = proven || checked
	}
	if proven {
		e.saveCachedStrategyLocked(base, "confirmed")
	}
}

func helperHostsPass(session desync.Session, hosts, tls12Hosts, hrrHosts []string) bool {
	for _, host := range hosts {
		if session.ProbeTLS(host).Class != desync.FailOK {
			return false
		}
	}
	for _, host := range tls12Hosts {
		if session.ProbeTLS12(host).Class != desync.FailOK {
			return false
		}
	}
	for _, host := range hrrHosts {
		if session.ProbeTLSHRR(host).Class != desync.FailOK {
			return false
		}
	}
	return true
}

func helperControlQuorum(session desync.Session, hosts []string) bool {
	var wg sync.WaitGroup
	var mu sync.Mutex
	passed := 0
	for _, host := range hosts {
		wg.Go(func() {
			if session.ProbeTLS(host).Class == desync.FailOK {
				mu.Lock()
				passed++
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	return len(hosts) >= 2 && passed >= 2
}

// scanCandidatesLocked prioritizes TTL-independent tlsrec variants and signed
// ruleset candidates ahead of non-tlsrec built-in fallbacks.
func (e *Engine) scanCandidatesLocked() []desync.Strategy {
	var extra []desync.Strategy
	if e.rulesetSnap != nil {
		var errs []error
		extra, errs = desync.CandidatesFrom(e.rulesetSnap.Doc.Strategies)
		for _, err := range errs {
			e.recordFailureLocked(diag.Failure{Component: "desync", Event: "strategy_rejected", Reason: diag.Scrub(err.Error())})
		}
	}
	return desync.PrioritizeCandidates(extra, desync.NativeScanCandidates())
}

// healthyDesyncSiblingsLocked returns the first probe host and gateway targets
// for other canary groups that are currently healthy on desync.
func (e *Engine) healthyDesyncSiblingsLocked(excludeID string) ([]string, []groupProbeTarget) {
	var hosts []string
	var targets []groupProbeTarget
	for _, other := range e.groups {
		if other.ID == excludeID || other.Path != tunnel.PathDesync || !other.OK || len(other.Hosts) == 0 {
			continue
		}
		firstHost := other.Hosts[0]
		hosts = append(hosts, firstHost)
		var tls12 []string
		if len(other.TLS12Hosts) > 0 {
			tls12 = []string{other.TLS12Hosts[0]}
		}
		var hrr []string
		if other.Kind == ruleset.CanaryPersistent {
			hrr = []string{firstHost}
		}
		targets = append(targets, groupProbeTarget{id: other.ID, hosts: []string{firstHost}, tls12Hosts: tls12, hrrHosts: hrr})
	}
	return hosts, targets
}

func appendUniqueStrings(dst []string, items ...string) []string {
	seen := make(map[string]bool, len(dst))
	for _, s := range dst {
		seen[s] = true
	}
	for _, s := range items {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		dst = append(dst, s)
	}
	return dst
}

// recoverDesyncStrategySession searches for a strategy that opens the failing
// group's canary without breaking neutral controls or already-healthy desync
// groups. Candidates are scanned directly and the winner is adopted only after
// PassThroughFirst(winner) passes on both the live helper and the gateway.
func (e *Engine) recoverDesyncStrategySession(generation uint64, groupID string) {
	e.mu.Lock()
	g := e.groupLocked(groupID)
	if !e.currentSessionLocked(generation) || g == nil || e.strategySwitching || e.layer != layerSelective || e.desyncScan != nil ||
		e.desyncConfig == nil || e.des == nil || e.tun == nil || !e.tun.Info().Up {
		e.endGroupWorkLocked(generation)
		e.mu.Unlock()
		return
	}
	hosts := e.controlHostsLocked()
	siblingHosts, siblingTargets := e.healthyDesyncSiblingsLocked(g.ID)
	required := appendUniqueStrings(append([]string(nil), g.Hosts...), siblingHosts...)
	requiredTLS12 := append([]string(nil), g.TLS12Hosts...)
	target := probeTarget(g)
	requiredHRR := append([]string(nil), target.hrrHosts...)
	for _, st := range siblingTargets {
		requiredHRR = appendUniqueStrings(requiredHRR, st.hrrHosts...)
		requiredTLS12 = appendUniqueStrings(requiredTLS12, st.tls12Hosts...)
	}
	// Allow more waves of parallel checks on high-latency networks,
	// while retaining the total scan deadline.
	perTrial := desync.ScanPerStrategyTimeout
	if e.classification != nil {
		for _, check := range e.classification.Checks {
			if check.Group == "" && check.Class == string(tunnel.FailOK) && check.MS >= 1000 {
				perTrial += min(4*time.Second, time.Duration(check.MS)*time.Millisecond*2)
				break
			}
		}
	}
	original, dataplane, cfg, line := e.des, e.tun, *e.desyncConfig, e.lineIDLocked()
	ctx, start, scan := e.sessionContextLocked(), e.startDesync, e.scanDesync
	if start == nil {
		start = desync.Start
	}
	if scan == nil {
		scan = desync.Scan
	}
	candidates := e.scanCandidatesLocked()
	pending := &desync.ScanResult{Reason: "running"}
	e.desyncScan = pending
	e.publishOperationLocked("desync_scan")
	e.mu.Unlock()
	result := scan(ctx, desync.ScanConfig{
		Required: required, RequiredTLS12: requiredTLS12, RequiredHRR: requiredHRR,
		VerifyHosts: hosts, VerifyQuorum: 2, Candidates: candidates,
		Timeout: desync.ScanEnvTimeout(), PerStrategy: perTrial, VerifyWrapped: true,
		SkipIDs: map[string]struct{}{desync.BaseID(cfg.Strategy.ID): {}},
		Start:   desync.StartFunc(start), Resolve: cfg.Resolve, AssignJob: cfg.AssignJob,
		BinaryPath: cfg.BinaryPath, ConnIP: cfg.ConnIP, BindInterface: cfg.BindInterface,
	})
	e.mu.Lock()
	finish := func() {
		e.endGroupWorkLocked(generation)
		e.mu.Unlock()
	}
	if !e.currentSessionLocked(generation) || e.desyncScan != pending {
		finish()
		return
	}
	if ctx.Err() != nil || e.des != original || e.tun != dataplane || e.strategySwitching || e.layer != layerSelective || e.lineIDLocked() != line {
		e.desyncScan = nil
		finish()
		return
	}
	e.desyncScan = &result
	for _, tried := range result.Tried {
		e.recordFailureLocked(diag.Failure{Component: "desync", Event: "strategy_trial", Strategy: tried.StrategyID, Reason: string(tried.Class), Target: groupID})
	}
	e.recordFailureLocked(diag.Failure{Component: "desync", Event: "strategy_scan", Reason: result.Reason, Target: groupID})
	if !result.OK || !desync.UsableOnOS(result.Strategy) || len(result.Strategy.Args) == 0 {
		// Leave the group failing; one more look escalates it to the tunnel.
		g.Failures = groupFailureThreshold
		e.desyncScan = nil
		e.recheckLocked(time.Now())
		finish()
		return
	}
	e.strategySwitching = true
	e.publishOperationLocked("desync_verify")
	if err := original.Close(); err != nil {
		e.desyncScan.OK, e.desyncScan.Reason = false, "cleanup_failed"
		e.endSwitchLocked()
		finish()
		return
	}
	e.des = nil
	winner := cfg
	winner.Strategy, winner.ProbeHost, winner.ProbeTimeout = desync.PassThroughFirst(result.Strategy), "", perTrial
	e.mu.Unlock()
	next, err := start(winner)
	verified := err == nil && next != nil && next.Info().Up && ctx.Err() == nil
	var gatewayCheck groupProbeResult
	if verified {
		verified = helperHostsPass(next, required, requiredTLS12, requiredHRR) && helperControlQuorum(next, hosts)
		if verified {
			gatewayCheck = probeGroup(dataplane, target)
			verified = gatewayCheck.Class == tunnel.FailOK
		}
		if verified && len(siblingTargets) > 0 {
			for _, res := range probeGroups(dataplane, siblingTargets) {
				if res.Class != tunnel.FailOK {
					verified = false
					break
				}
			}
		}
	}
	e.mu.Lock()
	if !e.currentSessionLocked(generation) || ctx.Err() != nil || e.tun != dataplane {
		if e.currentSessionLocked(generation) { // a newer session owns its own switch
			e.endSwitchLocked()
			e.endGroupWorkLocked(generation)
		}
		e.mu.Unlock()
		if next != nil {
			_ = next.Close()
		}
		return
	}
	if verified {
		e.des, e.desyncConfig = next, &winner
		info := next.Info()
		e.desyncInfo = &info
		e.saveCachedStrategyLocked(winner.Strategy, "canary:"+groupID)
		g.OK, g.Failures, g.Unreachable = true, 0, false
		g.Class, g.FailedHost, g.FailedMode, g.TLS12Class, g.HRRClass = string(gatewayCheck.Class), "", "", string(gatewayCheck.TLS12Class), string(gatewayCheck.HRRClass)
		e.desyncScan = nil
		e.endSwitchLocked()
		e.recordFailureLocked(diag.Failure{Component: "desync", Event: "strategy_recovered", Strategy: winner.Strategy.ID, Target: groupID})
		e.refreshNetworkStatusLocked()
		finish()
		return
	}
	if next != nil {
		_ = next.Close()
	}
	e.desyncScan.OK, e.desyncScan.Reason = false, "verification_failed"
	cfg.ProbeHost = ""
	e.mu.Unlock()
	restored, restoreErr := start(cfg)
	e.mu.Lock()
	if !e.currentSessionLocked(generation) || ctx.Err() != nil || e.tun != dataplane {
		if e.currentSessionLocked(generation) { // a newer session owns its own switch
			e.endSwitchLocked()
			e.endGroupWorkLocked(generation)
		}
		e.mu.Unlock()
		if restored != nil {
			_ = restored.Close()
		}
		return
	}
	e.des = restored
	e.endSwitchLocked()
	if restored != nil {
		info := restored.Info()
		e.desyncInfo = &info
	}
	if restoreErr != nil {
		e.recordFailureLocked(diag.Failure{Component: "desync", Event: "rollback_failed"})
	}
	g.Failures, e.desyncScan = groupFailureThreshold, nil
	e.recheckLocked(time.Now())
	e.refreshNetworkStatusLocked()
	finish()
}

// strategyForCache stores the candidate itself; startup re-applies the
// pass-through-first wrapper.
func strategyForCache(s desync.Strategy) desync.Strategy {
	return desync.StripPassThrough(s)
}
