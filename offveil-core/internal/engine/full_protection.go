package engine

import (
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/erayselim/offveil/offveil-core/internal/appdir"
	"github.com/erayselim/offveil/offveil-core/internal/diag"
)

// protectionFile is the user's choice between automatic layering and always
// running the TCP layer. It is independent of the force-tcp-layer diagnostics
// flag: the choice does not change what the network measures as.
type protectionFile struct {
	Full bool `json:"full"`
}

func protectionPath() string {
	if p := os.Getenv("OFFVEIL_PROTECTION_PATH"); p != "" {
		return p
	}
	return filepath.Join(appdir.Root(), "protection.json")
}

// loadFullProtection treats a missing or unreadable choice as automatic.
func loadFullProtection() bool {
	path := protectionPath()
	var stored protectionFile
	err := appdir.RejectReparsePoint(path)
	if err == nil {
		var raw []byte
		if raw, err = os.ReadFile(path); err == nil {
			err = json.Unmarshal(raw, &stored)
		}
	}
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			slog.Warn("engine: protection choice", "err", err)
		}
		return false
	}
	return stored.Full
}

func saveFullProtection(on bool) error {
	raw, err := json.Marshal(protectionFile{Full: on})
	if err != nil {
		return err
	}
	return appdir.WriteFileAtomic(protectionPath(), append(raw, '\n'), 0o644)
}

// SetFullProtection stores the choice and applies it to a running session
// before it returns. Like a split-tunnel change it waits for a running gateway
// recovery, and waiting changes apply in arrival order.
func (e *Engine) SetFullProtection(on bool) error {
	e.fullMu.Lock()
	defer e.fullMu.Unlock()
	e.mu.Lock()
	defer e.mu.Unlock()
	e.awaitSwitchLocked()
	if loadFullProtection() == on {
		return nil
	}
	if err := saveFullProtection(on); err != nil {
		return err
	}
	e.fullProtection = on
	if !e.protection {
		return nil // the next start reads it
	}
	e.layerRetries = 0
	switch {
	case on && e.layer != layerSelective:
		e.raiseLayerLocked("user")
	case !on && e.layer != layerDNS:
		e.lowerLayerLocked()
	}
	e.refreshNetworkStatusLocked()
	e.publishOperationLocked("")
	return nil
}

// raiseLayerLocked starts the TCP layer in a running session. If it cannot
// start, protection continues with DNS only and reports itself as limited.
// Next to a full-tunnel VPN the layer stays off.
func (e *Engine) raiseLayerLocked(reason string) {
	if e.followVPNLocked() {
		return
	}
	e.strategySwitching = true
	e.publishOperationLocked("transport_recovery")
	err := e.startLayer1Locked(nil)
	e.endSwitchLocked()
	if err != nil {
		e.fallbackLocked(err)
		return
	}
	e.recordFailureLocked(diag.Failure{Component: "engine", Event: "layer_started", Reason: reason})
	// Look at the groups through the new gateway now, not in the next round.
	e.lastPathCheck = time.Time{}
	e.wakeMonitorLocked()
}

// lowerLayerLocked returns to automatic layering: the TCP layer stays only if
// the network filters. It releases mu while it measures.
func (e *Engine) lowerLayerLocked() {
	generation := e.sessionGeneration
	e.strategySwitching = true
	e.publishOperationLocked("classify")
	var result Classification
	for {
		fingerprint, measure := e.networkFingerprint, e.classifierLocked()
		e.mu.Unlock()
		result = measure()
		e.mu.Lock()
		if !e.currentSessionLocked(generation) {
			return // a newer session owns its own switch
		}
		if fingerprint == e.networkFingerprint {
			break
		}
	}
	e.endSwitchLocked()
	if result.DPI != DPINone || e.forceLayer() {
		e.reclassify = true // the monitor applies it together with the gateway's QUIC policy
		return
	}
	e.stopLayer1Locked()
	e.layer, e.layerReason = layerDNS, ""
	e.initGroupsLocked(e.rulesetSnap.Doc)
	e.applyClassificationLocked(result)
	e.recordFailureLocked(diag.Failure{Component: "engine", Event: "layer_stopped", Reason: result.DPI})
}
