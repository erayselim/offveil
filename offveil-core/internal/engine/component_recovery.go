package engine

import (
	"fmt"
	"github.com/erayselim/offveil/offveil-core/internal/capture"
	"time"

	"github.com/erayselim/offveil/offveil-core/internal/desync"
	"github.com/erayselim/offveil/offveil-core/internal/diag"
	offdns "github.com/erayselim/offveil/offveil-core/internal/dns"
	"github.com/erayselim/offveil/offveil-core/internal/tunnel"
)

// Restart work never owns the lifecycle lock. Stop can cancel a slow provider
// or resolver restart and the late session is closed instead of being adopted.
func (e *Engine) recoverComponent(generation uint64, now time.Time) {
	e.mu.Lock()
	if !e.currentSessionLocked(generation) || e.strategySwitching {
		e.mu.Unlock()
		return
	}
	e.followVPNLocked()
	e.statusLocked()
	component, _, pid, exit := e.failedComponentLocked()
	e.observeRecoveryHealthLocked(now, component)
	if component == "" {
		if e.shouldRetryDesyncFromFallbackLocked(now) {
			e.retryDesyncFromFallbackLocked(generation, now)
			return
		}
		e.mu.Unlock()
		return
	}
	key := fmt.Sprintf("%s:%d", component, pid)
	if e.failureKey != key {
		e.failureKey = key
		e.recordFailureLocked(diag.Failure{Component: component, Event: "unavailable", Exit: exit})
	}
	st := e.recoveryStateLocked(component)
	e.pruneRecoveryLocked(st, now)
	st.healthySince = time.Time{}
	if e.recoveryExhaustedAtLocked(component, now) {
		if !st.exhaustedLogged {
			if component == "desync" && e.activateDesyncFallbackLocked(now, "recovery_exhausted", len(st.attempts)) {
				e.publishOperationLocked("")
				e.mu.Unlock()
				return
			}
			e.recordFailureLocked(diag.Failure{Component: component, Event: "recovery_exhausted", Attempt: len(st.attempts)})
			st.exhaustedLogged = true
		}
		e.refreshNetworkStatusLocked()
		e.mu.Unlock()
		return
	}
	if len(st.attempts) > 0 {
		last := st.attempts[len(st.attempts)-1]
		if now.Sub(last) < recoveryBackoff(len(st.attempts)) {
			e.mu.Unlock()
			return
		}
	}
	if component == "desync" && (e.desyncConfig == nil || e.startDesync == nil) || component == "tunnel" && (e.tunnelConfig == nil || e.startTunnel == nil) || component == "dns" && (e.dnsConfig == nil || e.startDNS == nil) {
		e.mu.Unlock()
		return
	}
	st.attempts = append(st.attempts, now)
	attempt := len(st.attempts)
	e.strategySwitching = true
	oldDes, oldTun, oldDNS := e.des, e.tun, e.dns
	captureSession, sessionCtx, closeOrphan := e.cap, e.sessionContextLocked(), e.closeOrphan
	startDes, startTun, startDNS := e.startDesync, e.startTunnel, e.startDNS
	var desCfg desync.Config
	var tunCfg tunnel.Config
	var dnsCfg offdns.Config
	if e.desyncConfig != nil {
		desCfg = *e.desyncConfig
		desCfg.ProbeHost = ""
	}
	if e.tunnelConfig != nil {
		tunCfg = *e.tunnelConfig
	}
	if e.dnsConfig != nil {
		dnsCfg = *e.dnsConfig
		dnsCfg.Context = sessionCtx
	}
	if component == "tunnel" {
		e.stopSplitTrackerLocked() // it confirms rules with the dead gateway
	}
	e.publishOperationLocked("recovery_" + component)
	e.mu.Unlock()
	var nextDes desync.Session
	var nextTun tunnel.Session
	var nextDNS offdns.Session
	var err error
	event := "restart_failed"
	switch component {
	case "desync":
		if oldDes != nil {
			err = oldDes.Close()
		}
		if err == nil {
			nextDes, err = startDes(desCfg)
		} else {
			event = "cleanup_failed"
		}
	case "tunnel":
		if oldTun != nil {
			err = oldTun.Close()
		}
		if err == nil {
			if closeOrphan != nil {
				_ = closeOrphan()
			}
			nextTun, err = startTun(tunCfg)
			if err == nil && nextTun != nil && nextTun.Info().Up && captureSession != nil {
				err = attachCaptureAdapter(sessionCtx, captureSession, capture.AdapterName, nextTun)
			}
		} else {
			event = "cleanup_failed"
		}
	case "dns":
		if oldDNS != nil {
			err = oldDNS.Close()
		}
		if err == nil {
			nextDNS, err = startDNS(dnsCfg)
		} else {
			event = "cleanup_failed"
		}
	}
	if err != nil {
		if nextDes != nil {
			_ = nextDes.Close()
		}
		if nextTun != nil {
			_ = nextTun.Close()
		}
		if nextDNS != nil {
			_ = nextDNS.Close()
		}
	}
	e.mu.Lock()
	if !e.currentSessionLocked(generation) {
		keepSystemDNS := e.dns != nil
		e.mu.Unlock()
		if nextDes != nil {
			_ = nextDes.Close()
		}
		if nextTun != nil {
			_ = nextTun.Close()
		}
		if nextDNS != nil {
			if keepSystemDNS {
				if stubCloser, ok := nextDNS.(interface{ CloseWithoutSystemRestore() error }); ok {
					_ = stubCloser.CloseWithoutSystemRestore()
				}
			} else {
				_ = nextDNS.Close()
			}
		}
		return
	}
	e.endSwitchLocked()
	if component == "tunnel" && e.tun != oldTun {
		// Another gateway took over; two of them must never stay open.
		e.publishOperationLocked("")
		e.mu.Unlock()
		if nextTun != nil {
			_ = nextTun.Close()
		}
		return
	}
	restored := false
	if err == nil {
		switch component {
		case "desync":
			if nextDes != nil {
				e.des = nextDes
				restored = nextDes.Info().Up
			}
		case "tunnel":
			if nextTun != nil {
				e.tun = nextTun
				info := nextTun.Info()
				restored = info.Up
				e.networkCheck = &NetworkHealth{Healthy: info.Healthy, CheckedAt: now.UTC().Format(time.RFC3339)}
				if info.Healthy {
					e.networkFailures = 0
				}
			}
		case "dns":
			if nextDNS != nil {
				e.dns = nextDNS
				restored = nextDNS.Info().StubUp
			}
		}
	}
	if restored {
		if component == "tunnel" {
			e.refreshCaptureInfoLocked()
			e.syncSplitTrackerForTunnelLocked(tunCfg)
		}
		if component == "dns" {
			e.reapplyDNSPolicyLocked()
			e.followResolverLocked(nextDNS.Info().ListenAddr)
		}
		e.recoveryStateLocked(component).healthySince = now
		e.failureKey = ""
		e.statusLocked()
		e.refreshNetworkStatusLocked()
		e.recordFailureLocked(diag.Failure{Component: component, Event: "recovered", Attempt: attempt})
	} else {
		if event == "cleanup_failed" {
			e.recoveryStateLocked(component).lockedOut = true
		}
		e.recordFailureLocked(diag.Failure{Component: component, Event: event, Attempt: attempt})
		if component == "desync" && e.recoveryExhaustedAtLocked("desync", now) {
			st := e.recoveryStateLocked("desync")
			if !e.activateDesyncFallbackLocked(now, "recovery_exhausted", attempt) && !st.exhaustedLogged {
				e.recordFailureLocked(diag.Failure{Component: component, Event: "recovery_exhausted", Attempt: attempt})
				st.exhaustedLogged = true
			}
		}
		e.refreshNetworkStatusLocked()
		if err == nil {
			err = fmt.Errorf("component returned no healthy session")
		}
	}
	e.publishOperationLocked("")
	e.mu.Unlock()
}

// followResolverLocked points the gateway at the resolver's address. A restart
// can end up on another one when a program took the old address meanwhile.
func (e *Engine) followResolverLocked(addr string) {
	if e.dnsConfig != nil {
		next := *e.dnsConfig
		next.ListenAddr = addr
		e.dnsConfig = &next
	}
	if e.tunnelConfig == nil || e.tunnelConfig.DNSAddress == "" || e.tunnelConfig.DNSAddress == addr {
		return
	}
	// Stored first: neither a failed rebuild nor a later recovery may return
	// to the address that now belongs to someone else.
	next := *e.tunnelConfig
	next.DNSAddress = addr
	e.tunnelConfig = &next
	if e.layer == layerSelective && e.tun != nil && e.tun.Info().Up {
		e.rebuildGatewayLocked(next)
	}
}

// activateDesyncFallbackLocked switches the selective gateway to sing-box's
// built-in TLS record fragmentation when ByeDPI cannot recover. Caller holds mu.
func (e *Engine) activateDesyncFallbackLocked(now time.Time, reason string, attempt int) bool {
	if e.layer != layerSelective || e.desyncFallback || e.tunnelConfig == nil || e.startTunnel == nil {
		return false
	}
	next := *e.tunnelConfig
	next.DesyncFallback = true
	next.DesyncSOCKS = ""
	next.GroupPaths = e.groupPathsLocked()
	if !e.rebuildGatewayLocked(next) {
		return false
	}
	if e.des != nil {
		_ = e.des.Close()
	}
	e.des, e.desyncInfo = nil, nil
	e.desyncFallback = true
	e.lastDesyncRetry = now
	e.layerReason = "desync_fallback"
	e.failureKey = ""
	e.recordFailureLocked(diag.Failure{Component: "desync", Event: "tls_record_fragment_fallback", Reason: reason, Attempt: attempt})
	e.refreshNetworkStatusLocked()
	return true
}

func (e *Engine) shouldRetryDesyncFromFallbackLocked(now time.Time) bool {
	if e.layer != layerSelective || !e.desyncFallback || e.groupWork || e.strategySwitching {
		return false
	}
	if e.desyncConfig == nil || e.startDesync == nil || e.tunnelConfig == nil || e.startTunnel == nil {
		return false
	}
	if st := e.recovery["desync"]; st != nil && st.lockedOut {
		return false
	}
	if !e.lastDesyncRetry.IsZero() && now.Sub(e.lastDesyncRetry) < desyncFallbackRetryInterval {
		return false
	}
	return true
}

// retryDesyncFromFallbackLocked tries to restart ByeDPI off-lock and restore
// the selective gateway from tls_record_fragment fallback. Caller holds mu and
// this method always releases it.
func (e *Engine) retryDesyncFromFallbackLocked(generation uint64, now time.Time) {
	e.lastDesyncRetry = now
	e.strategySwitching = true
	desCfg := *e.desyncConfig
	desCfg.ProbeHost = ""
	startDes := e.startDesync
	oldTun := e.tun
	e.publishOperationLocked("recovery_desync")
	e.mu.Unlock()

	nextDes, err := startDes(desCfg)

	e.mu.Lock()
	if !e.currentSessionLocked(generation) || !e.desyncFallback || e.tun != oldTun {
		if e.currentSessionLocked(generation) {
			e.endSwitchLocked()
			e.publishOperationLocked("")
		}
		e.mu.Unlock()
		if nextDes != nil {
			_ = nextDes.Close()
		}
		return
	}
	if err != nil || nextDes == nil || !nextDes.Info().Up {
		e.endSwitchLocked()
		e.publishOperationLocked("")
		e.mu.Unlock()
		if nextDes != nil {
			_ = nextDes.Close()
		}
		return
	}
	nextTunCfg := *e.tunnelConfig
	nextTunCfg.DesyncFallback = false
	nextTunCfg.DesyncSOCKS = nextDes.SocksAddr()
	nextTunCfg.GroupPaths = e.groupPathsLocked()
	rebuilt := e.rebuildGatewayLocked(nextTunCfg)
	if !rebuilt {
		e.refreshNetworkStatusLocked()
		e.publishOperationLocked("")
		e.mu.Unlock()
		_ = nextDes.Close()
		return
	}
	desInfo := nextDes.Info()
	e.des, e.desyncInfo = nextDes, &desInfo
	e.desyncFallback = false
	e.layerReason = ""
	e.failureKey = ""
	st := e.recoveryStateLocked("desync")
	st.attempts = nil
	st.lockedOut = false
	st.exhaustedLogged = false
	st.healthySince = now
	e.recordFailureLocked(diag.Failure{Component: "desync", Event: "recovered_from_fallback"})
	e.refreshNetworkStatusLocked()
	e.publishOperationLocked("")
	e.mu.Unlock()
}
