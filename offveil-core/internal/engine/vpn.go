package engine

import (
	"log/slog"
	"time"

	"github.com/erayselim/offveil/offveil-core/internal/diag"
)

// vpnGoneChecks is how many looks in a row must miss the VPN before the TCP
// layer may return. A VPN that reconnects can lose its routes for a moment.
const vpnGoneChecks = 2

// followVPNLocked looks for a full-tunnel VPN of another program and reports
// whether one is connected. The gateway's routes are longer than a VPN's and
// its traffic leaves over the physical interface, so next to a VPN it would
// carry the user's traffic around it. Only the DNS layer stays on then.
//
// It closes a running TCP layer at once and lets the monitor bring it back.
// The caller holds mu and nobody else is replacing the gateway.
func (e *Engine) followVPNLocked() bool {
	if e.detectVPN == nil {
		return false
	}
	connected, err := e.detectVPN()
	if err != nil {
		slog.Debug("engine: VPN check", "err", err)
		return e.vpn // the last answer stands
	}
	if connected {
		e.vpnMissed = 0
		entered := !e.vpn
		e.vpn = true
		e.tellDNSAboutVPNLocked() // on every look: the resolver may have restarted
		if entered {
			e.enterVPNLocked()
		}
		return true
	}
	if !e.vpn {
		return false
	}
	if e.vpnMissed++; e.vpnMissed < vpnGoneChecks {
		return true
	}
	e.vpn, e.vpnMissed = false, 0
	e.tellDNSAboutVPNLocked()
	e.recordFailureLocked(diag.Failure{Component: "network", Event: "vpn_disconnected"})
	// Nothing was measured meanwhile. The next round decides about the layer.
	e.reclassify, e.lastPathCheck = true, time.Time{}
	e.refreshNetworkStatusLocked()
	e.publishOperationLocked("")
	e.wakeMonitorLocked()
	return false
}

// tellDNSAboutVPNLocked lets the resolver step aside when the VPN blocks it.
func (e *Engine) tellDNSAboutVPNLocked() {
	if follower, ok := e.dns.(interface{ FollowVPN(bool) }); ok {
		follower.FollowVPN(e.vpn)
		info := e.dns.Info()
		e.dnsInfo = &info
	}
}

func (e *Engine) enterVPNLocked() {
	if e.layer != layerDNS {
		e.stopLayer1Locked()
		e.layer, e.layerReason, e.layerRetries = layerDNS, "", 0
		if e.rulesetSnap != nil {
			e.initGroupsLocked(e.rulesetSnap.Doc)
		}
	}
	// A VPN may block the physical interface, which would measure as offline.
	e.classification = nil
	e.recordFailureLocked(diag.Failure{Component: "network", Event: "vpn_connected"})
	e.refreshNetworkStatusLocked()
	if e.protection {
		e.publishOperationLocked("")
	}
}
