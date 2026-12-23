package engine

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/erayselim/offveil/offveil-core/internal/capture"
	"github.com/erayselim/offveil/offveil-core/internal/desync"
	"github.com/erayselim/offveil/offveil-core/internal/diag"
	"github.com/erayselim/offveil/offveil-core/internal/tunnel"
)

// Protection layers. DNS is always on while protection is on.
const (
	layerDNS       = "dns_only"  // no filtering measured: no TUN, no helper
	layerSelective = "selective" // TUN + local desync, groups may use a tunnel
	layerFallback  = "fallback"  // filtering measured but the TUN failed: DNS only
)

const (
	layerRetryInterval = 2 * time.Minute
	layerRetryBudget   = 3
)

type ipv4OnlySetter interface{ SetIPv4Only(bool) }
type quicDropSetter interface{ SetQUICDropSuffixes([]string) }
type quicDropAllSetter interface{ SetQUICDropAll(bool, []string) }

func (e *Engine) quicFilteredLocked() bool {
	return e.classification != nil && e.classification.QUICFiltered
}

func (e *Engine) flushResolverCacheLocked() {
	if e.flushDNS != nil {
		e.flushDNS()
	}
}

func (e *Engine) applyIPv4OnlyLocked(on bool) bool {
	if e.dns == nil {
		return false
	}
	setter, ok := e.dns.(ipv4OnlySetter)
	if !ok {
		return false
	}
	changed := e.dnsIPv4Only != on
	e.dnsIPv4Only = on
	setter.SetIPv4Only(on)
	return changed
}

func (e *Engine) setIPv4OnlyLocked(on bool) {
	if e.applyIPv4OnlyLocked(on) {
		e.flushResolverCacheLocked()
	}
}

func (e *Engine) canarySuffixesLocked() []string {
	seen := map[string]bool{}
	var out []string
	for _, g := range e.groups {
		for _, s := range g.Suffixes {
			if s != "" && !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
	}
	return out
}

// blockedSuffixesLocked lists the domains of groups measured as filtered on
// the physical path of the current network.
func (e *Engine) blockedSuffixesLocked() []string {
	if e.classification == nil {
		return nil
	}
	var out []string
	for _, check := range e.classification.Checks {
		if g := e.groupLocked(check.Group); g != nil && filtered(check.Class) {
			out = appendUniqueStrings(out, g.Suffixes...)
		}
	}
	return out
}

func (e *Engine) quicDropExceptSuffixesLocked() []string {
	seen := map[string]bool{}
	var out []string
	add := func(list []string) {
		for _, s := range list {
			if s != "" && !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
	}
	if e.rulesetSnap != nil {
		add(e.rulesetSnap.Doc.ExcludeSuffixes())
	}
	for _, g := range e.groups {
		if g.Path == tunnel.PathTunnel {
			add(g.Suffixes)
		}
	}
	slices.Sort(out)
	return out
}

func (e *Engine) desyncGroupSuffixesLocked() []string {
	seen := map[string]bool{}
	var out []string
	for _, g := range e.groups {
		if g.Path != tunnel.PathDesync {
			continue
		}
		for _, s := range g.Suffixes {
			if s != "" && !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
	}
	slices.Sort(out)
	return out
}

func (e *Engine) applyDNSQUICDropLocked(active bool) bool {
	if e.dns == nil {
		return false
	}
	suffixSetter, hasSuffix := e.dns.(quicDropSetter)
	allSetter, hasAll := e.dns.(quicDropAllSetter)
	if !hasSuffix && !hasAll {
		return false
	}
	var dropAll bool
	var suffixes, except []string
	if active {
		if e.quicFilteredLocked() && hasAll {
			dropAll = true
			except = e.quicDropExceptSuffixesLocked()
		} else {
			suffixes = e.desyncGroupSuffixesLocked()
		}
	}
	changed := e.dnsQUICDropAll != dropAll ||
		!slices.Equal(e.dnsQUICDropSuffixes, suffixes) ||
		!slices.Equal(e.dnsQUICDropExcept, except)
	e.dnsQUICDropAll = dropAll
	e.dnsQUICDropSuffixes = suffixes
	e.dnsQUICDropExcept = except
	if hasAll {
		allSetter.SetQUICDropAll(dropAll, except)
	}
	if hasSuffix {
		suffixSetter.SetQUICDropSuffixes(suffixes)
	}
	return changed
}

func (e *Engine) syncDNSQUICDropLocked() {
	if e.applyDNSQUICDropLocked(e.layer == layerSelective) {
		e.flushResolverCacheLocked()
	}
}

// reapplyDNSPolicyLocked re-syncs IPv4-only and QUIC h3-stripping onto a
// freshly restarted DNS stub and flushes cached OS records.
func (e *Engine) reapplyDNSPolicyLocked() {
	active := e.layer == layerSelective
	e.applyIPv4OnlyLocked(active)
	e.applyDNSQUICDropLocked(active)
	e.flushResolverCacheLocked()
}

func (e *Engine) recordStartupFailuresLocked(err error) {
	var startup *tunnel.StartupError
	if errors.As(err, &startup) {
		e.recordTunnelFailuresLocked("startup_attempt_failed", startup.Failures)
	}
}

// startLayer1Locked starts the helper, cleans a stale adapter, starts the
// selective gateway and waits for its adapter. Any failure leaves no helper
// or gateway behind so the caller can keep DNS-only protection.
func (e *Engine) startLayer1Locked(publish func(string)) error {
	e.lastLayerTry = time.Now()
	if publish == nil {
		publish = func(string) {}
	}
	capInfo := capture.Info{}
	if e.captureInfo != nil {
		capInfo = *e.captureInfo
	}
	resolve := e.resolveLocked()
	desCfg := desync.DefaultConfig()
	desCfg.Context, desCfg.ProbeHost, desCfg.Resolve = e.sessionContextLocked(), "", resolve
	strategy := desync.NativeSafeStrategy()
	if cached, found := e.lookupCachedStrategyLocked(); found {
		strategy = cached
	}
	desCfg.Strategy = desync.PassThroughFirst(strategy)
	desCfg.BlockedHosts = e.blockedSuffixesLocked()
	if e.job != nil {
		desCfg.AssignJob = e.job.Assign
	}
	desCfg.ConnIP = egressIPv4(&capInfo)
	if capInfo.Egress != nil {
		desCfg.BindInterface = capInfo.Egress.Name
	}
	publish("desync")
	e.desyncConfig = &desCfg
	fallback := false
	des, err := e.startDesync(desCfg)
	if err != nil || des == nil || !des.Info().Up {
		if des != nil {
			_ = des.Close()
		}
		e.des, e.desyncInfo = nil, nil
		e.recordFailureLocked(diag.Failure{Component: "desync", Event: "unavailable", Reason: "startup"})
		fallback = true
	} else {
		desInfo := des.Info()
		e.des, e.desyncInfo = des, &desInfo
	}

	tunCfg := tunnel.DefaultConfig()
	tunCfg.Selective, tunCfg.EnableTUN, tunCfg.DesyncFallback = true, true, fallback
	tunCfg.Context, tunCfg.Resolve = e.sessionContextLocked(), resolve
	if e.job != nil {
		tunCfg.AssignJob = e.job.Assign
	}
	tunCfg.ProbeHost, tunCfg.TunnelDomains, tunCfg.DirectDomains = "", nil, nil
	tunCfg.ControlHosts, tunCfg.ControlQuorum = e.controlHostsLocked(), 2
	tunCfg.TUNInterface, tunCfg.TUNAddress = capture.AdapterName, capture.TunIPv4
	tunCfg.Groups, tunCfg.GroupPaths = e.groupRoutesLocked(), e.groupPathsLocked()
	tunCfg.QuicRejectSuffixes = e.canarySuffixesLocked()
	tunCfg.QuicRejectAll = e.quicFilteredLocked()
	if e.rulesetSnap != nil {
		tunCfg.ExcludeSuffixes = e.rulesetSnap.Doc.ExcludeSuffixes()
	}
	if !fallback && des != nil {
		tunCfg.DesyncSOCKS = des.SocksAddr()
	}
	if capInfo.Egress != nil {
		tunCfg.EgressInterface = capInfo.Egress.Name
	}
	if e.dnsInfo != nil && e.dnsInfo.StubUp {
		tunCfg.DNSAddress = e.dnsInfo.ListenAddr
	}
	// A tunnel survives a gateway restart only if a group already uses it.
	if e.tunnelConfig != nil && e.tunnelConfig.TunnelProvider != "" {
		tunCfg.TunnelProvider, tunCfg.WARPProfile = e.tunnelConfig.TunnelProvider, e.tunnelConfig.WARPProfile
	}
	splitCfg, splitPath, err := e.prepareSplitTunnelConfigLocked(&tunCfg)
	if err != nil {
		e.stopLayer1Locked()
		return err
	}
	publish("tunnel")
	session, err := e.startAndAttachGatewayLocked(tunCfg, publish)
	if err != nil {
		e.stopLayer1Locked()
		return err
	}
	e.tun, e.tunnelConfig = session, &tunCfg
	info := session.Info()
	e.tunnelInfo = &info
	e.syncSplitTrackerLocked(splitCfg, splitPath)
	if !e.layerCleanup {
		e.layerCleanup = true
		e.cleanup.Register("layer", func() error {
			e.stopLayer1Locked()
			return nil
		})
	}
	e.layer = layerSelective
	if fallback {
		e.desyncFallback = true
		e.lastDesyncRetry = e.nowLocked()
		e.layerReason = "desync_fallback"
		e.recordFailureLocked(diag.Failure{Component: "desync", Event: "tls_record_fragment_fallback", Reason: "startup"})
	} else {
		e.desyncFallback = false
		e.lastDesyncRetry = time.Time{}
		e.layerReason = ""
	}
	changed := e.applyIPv4OnlyLocked(true)
	if e.applyDNSQUICDropLocked(true) {
		changed = true
	}
	if changed {
		e.flushResolverCacheLocked()
	}
	return nil
}

func isTransientAttachReason(reason string) bool {
	switch reason {
	case "tun_setup", "adapter_exists", "adapter_removing", "adapter_busy", "adapter_timeout":
		return true
	}
	return false
}

// startAndAttachGatewayLocked starts the gateway and waits for its adapter.
// If the gateway exits during attach with a transient Wintun setup failure, it
// cleans the orphan adapter and retries once before falling back to DNS-only.
func (e *Engine) startAndAttachGatewayLocked(tunCfg tunnel.Config, publish func(string)) (tunnel.Session, error) {
	ctx := e.sessionContextLocked()
	for attempt := 1; attempt <= 2; attempt++ {
		e.cleanOrphanLocked()
		session, err := e.startTunnel(tunCfg)
		if err != nil || session == nil || !session.Info().Up {
			if session != nil {
				_ = session.Close()
			}
			e.recordStartupFailuresLocked(err)
			if err == nil {
				err = fmt.Errorf("gateway not ready")
			}
			e.recordFailureLocked(diag.Failure{Component: "engine", Event: "layer_failed", Stage: "gateway_startup", Class: failureClass(err)})
			return nil, err
		}
		publish("adapter_attach")
		attachErr := e.attachLocked(session)
		if attachErr == nil {
			return session, nil
		}
		gatewayExited := !session.Info().Up
		reason := ""
		if s, ok := session.(tunnel.SelectiveSession); ok {
			reason = s.StderrClass()
		}
		_ = session.Close()
		if attempt == 1 && gatewayExited && isTransientAttachReason(reason) && ctx.Err() == nil {
			e.cleanOrphanLocked()
			timer := time.NewTimer(250 * time.Millisecond)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, fmt.Errorf("adapter readiness: %w", ctx.Err())
			case <-timer.C:
			}
			publish("tunnel")
			continue
		}
		return nil, fmt.Errorf("adapter readiness: %w", attachErr)
	}
	return nil, fmt.Errorf("gateway not ready")
}

// stopLayer1Locked closes the gateway and helper; DNS stays up.
func (e *Engine) stopLayer1Locked() {
	e.stopSplitTrackerLocked()
	if e.tun != nil {
		_ = e.tun.Close()
	}
	if e.des != nil {
		_ = e.des.Close()
	}
	e.tun, e.des = nil, nil
	e.tunnelInfo, e.desyncInfo = nil, nil
	e.tunnelConfig, e.desyncConfig = nil, nil
	e.desyncFallback, e.lastDesyncRetry = false, time.Time{}
	e.recheckAt = time.Time{}
	changed := e.applyIPv4OnlyLocked(false)
	if e.applyDNSQUICDropLocked(false) {
		changed = true
	}
	if changed {
		e.flushResolverCacheLocked()
	}
}

// fallbackLocked keeps DNS protection when the TCP layer cannot start.
func (e *Engine) fallbackLocked(err error) {
	e.stopLayer1Locked()
	e.layer, e.layerReason = layerFallback, "tun_unavailable"
	e.recordFailureLocked(diag.Failure{Component: "engine", Event: "dns_only_fallback", Class: failureClass(err)})
}

func failureClass(err error) string {
	switch {
	case err == nil:
		return ""
	case isPrivilegeErr(err):
		return "permission"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	}
	return "other"
}

// resolveLocked resolves public IPv4 endpoints through the session's DoH client.
func (e *Engine) resolveLocked() func(context.Context, string) (netip.Addr, error) {
	doh := e.doh
	return func(ctx context.Context, host string) (netip.Addr, error) {
		if doh == nil {
			return netip.Addr{}, fmt.Errorf("resolver unavailable")
		}
		addrs, err := doh.LookupAWithFallback(ctx, host)
		if err != nil {
			return netip.Addr{}, err
		}
		for _, addr := range addrs {
			if addr.Is4() {
				return addr, nil
			}
		}
		return netip.Addr{}, fmt.Errorf("no public A record for endpoint")
	}
}
