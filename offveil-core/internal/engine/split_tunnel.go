package engine

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"time"

	"github.com/erayselim/offveil/offveil-core/internal/appdir"
	"github.com/erayselim/offveil/offveil-core/internal/splittunnel"
	"github.com/erayselim/offveil/offveil-core/internal/tunnel"
)

const splitSyncTimeout = 3 * time.Second

func (e *Engine) ensureSplitStoreLocked() *splittunnel.Store {
	if e.splitStore != nil {
		return e.splitStore
	}
	store, err := splittunnel.OpenStore("")
	if err != nil {
		slog.Warn("engine: open split-tunnel store", "err", err)
		return nil
	}
	e.splitStore = store
	return store
}

func (e *Engine) splitTunnelConfigLocked() splittunnel.Config {
	if store := e.ensureSplitStoreLocked(); store != nil {
		return store.Get()
	}
	return splittunnel.DefaultConfig()
}

func (e *Engine) splitTunnelSummaryLocked() splittunnel.Summary {
	if store := e.ensureSplitStoreLocked(); store != nil {
		return store.Summary()
	}
	return splittunnel.DefaultConfig().Summary()
}

func (e *Engine) splitRuleSetPathLocked(mode splittunnel.Mode) string {
	// Stage opposite modes separately so a live watcher can never load a
	// replacement list with the old rule's inverted meaning.
	name := "split-apps.json"
	if mode == splittunnel.ModeExclusive {
		name = "split-excluded.json"
	}
	if e.splitStore != nil && e.splitStore.Path() != "" {
		return filepath.Join(filepath.Dir(e.splitStore.Path()), name)
	}
	return filepath.Join(appdir.Root(), name)
}

// prepareSplitTunnelConfigLocked writes the local rule set when split tunneling
// is active and populates tunCfg accordingly. Caller holds e.mu.
func (e *Engine) prepareSplitTunnelConfigLocked(tunCfg *tunnel.Config) (splittunnel.Config, string, error) {
	cfg := e.splitTunnelConfigLocked()
	if cfg.Mode == "" || cfg.Mode == splittunnel.ModeAll {
		tunCfg.SplitTunnelMode = ""
		tunCfg.SplitRuleSetPath = ""
		return cfg, "", nil
	}
	ruleSetPath := e.splitRuleSetPathLocked(cfg.Mode)
	if err := splittunnel.WriteRuleSetFile(ruleSetPath, cfg, nil); err != nil {
		return splittunnel.Config{}, "", err
	}
	tunCfg.SplitTunnelMode = string(cfg.Mode)
	tunCfg.SplitRuleSetPath = ruleSetPath
	return cfg, ruleSetPath, nil
}

func (e *Engine) syncSplitTrackerForTunnelLocked(tunCfg tunnel.Config) {
	if tunCfg.SplitTunnelMode == "" || tunCfg.SplitTunnelMode == string(splittunnel.ModeAll) || tunCfg.SplitRuleSetPath == "" {
		e.stopSplitTrackerLocked()
		return
	}
	cfg := e.splitTunnelConfigLocked()
	if string(cfg.Mode) != tunCfg.SplitTunnelMode {
		// A failed mode change is restoring the previous gateway. Its caller
		// will restart tracking with the previous list after rollback.
		e.stopSplitTrackerLocked()
		return
	}
	e.syncSplitTrackerLocked(cfg, tunCfg.SplitRuleSetPath)
}

func (e *Engine) syncSplitTrackerLocked(cfg splittunnel.Config, ruleSetPath string) {
	e.stopSplitTrackerLocked()
	if cfg.Mode == "" || cfg.Mode == splittunnel.ModeAll || ruleSetPath == "" {
		return
	}
	ctx := e.sessionContextLocked()
	selective, _ := e.tun.(tunnel.SelectiveSession)
	var confirm func(context.Context) error
	if live, ok := e.tun.(interface{ ReloadSplitRules(context.Context) error }); ok {
		confirm = live.ReloadSplitRules
	}
	tracker, err := splittunnel.NewTracker(splittunnel.TrackerOptions{
		RuleSetPath: ruleSetPath,
		Config:      cfg,
		Scanner:     e.splitScanner,
		Confirm:     confirm,
		OnChange: func(updated splittunnel.Config, dynamicPaths []string) {
			if selective == nil {
				return
			}
			matcher, err := splittunnel.CompileMatcher(updated, dynamicPaths)
			if err != nil {
				return
			}
			syncCtx, cancel := context.WithTimeout(ctx, splitSyncTimeout)
			defer cancel()
			if err := selective.SyncSplitConnections(syncCtx, matcher.ShouldBypass); err != nil && !errors.Is(err, context.Canceled) {
				slog.Warn("engine: sync split connections", "err", err)
			}
		},
	})
	if err != nil {
		slog.Warn("engine: start split-tunnel tracker", "err", err)
		return
	}
	tracker.Start(e.sessionContextLocked())
	e.splitTracker = tracker
}

func (e *Engine) stopSplitTrackerLocked() {
	if e.splitTracker != nil {
		tracker := e.splitTracker
		e.splitTracker = nil
		tracker.Stop()
	}
}

// SplitTunnel returns the current persisted per-app split-tunnel configuration.
func (e *Engine) SplitTunnel() splittunnel.Config {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.splitTunnelConfigLocked()
}

// SetSplitTunnel validates, persists, and applies cfg.
// When protection is stopped or DNS-only, cfg is saved for the next session.
// When the selective gateway is active, mode transitions rebuild the gateway
// cleanly while same-mode app list updates hot-reload the rule set and sync
// open connections without tearing down the TUN adapter. A change that arrives
// during a recovery waits for it, so the stored mode is always the running one.
func (e *Engine) SetSplitTunnel(cfg splittunnel.Config) (splittunnel.Config, error) {
	e.splitMu.Lock()
	defer e.splitMu.Unlock()
	e.mu.Lock()
	e.awaitSwitchLocked()
	store := e.ensureSplitStoreLocked()
	if store == nil {
		opened, err := splittunnel.OpenStore("")
		if err != nil {
			e.mu.Unlock()
			return splittunnel.Config{}, err
		}
		e.splitStore = opened
		store = opened
	}
	prevCfg := store.Get()
	if err := store.Set(cfg); err != nil {
		e.mu.Unlock()
		return splittunnel.Config{}, err
	}
	nextCfg := store.Get()
	rollback := func(cause error) (splittunnel.Config, error) {
		err := errors.Join(cause, store.Set(prevCfg))
		e.publishOperationLocked("")
		e.mu.Unlock()
		return prevCfg, err
	}

	if !e.protection || e.layer != layerSelective || e.tunnelConfig == nil {
		e.publishOperationLocked("")
		e.mu.Unlock()
		return nextCfg, nil
	}

	activeMode := splittunnel.Mode(e.tunnelConfig.SplitTunnelMode)
	if activeMode == "" {
		activeMode = splittunnel.ModeAll
	}

	if activeMode != nextCfg.Mode {
		e.stopSplitTrackerLocked()
		nextTunCfg := *e.tunnelConfig
		nextTunCfg.GroupPaths = e.groupPathsLocked()
		if nextCfg.Mode == splittunnel.ModeAll {
			nextTunCfg.SplitTunnelMode = ""
			nextTunCfg.SplitRuleSetPath = ""
		} else {
			ruleSetPath := e.splitRuleSetPathLocked(nextCfg.Mode)
			if err := splittunnel.WriteRuleSetFile(ruleSetPath, nextCfg, nil); err != nil {
				e.syncSplitTrackerLocked(prevCfg, e.tunnelConfig.SplitRuleSetPath)
				return rollback(err)
			}
			nextTunCfg.SplitTunnelMode = string(nextCfg.Mode)
			nextTunCfg.SplitRuleSetPath = ruleSetPath
		}
		rebuilt := e.rebuildGatewayLocked(nextTunCfg)
		if !rebuilt {
			if e.tun != nil && e.tunnelConfig != nil {
				e.syncSplitTrackerLocked(prevCfg, e.tunnelConfig.SplitRuleSetPath)
			}
			return rollback(fmt.Errorf("gateway rebuild failed"))
		}
		e.refreshNetworkStatusLocked()
		e.publishOperationLocked("")
		e.mu.Unlock()
		return nextCfg, nil
	}

	if nextCfg.Mode == splittunnel.ModeAll {
		e.publishOperationLocked("")
		e.mu.Unlock()
		return nextCfg, nil
	}

	ruleSetPath := e.tunnelConfig.SplitRuleSetPath
	if ruleSetPath == "" {
		ruleSetPath = e.splitRuleSetPathLocked(nextCfg.Mode)
		e.tunnelConfig.SplitRuleSetPath = ruleSetPath
	}

	gatewayUp := func() bool { return e.tun != nil && e.tun.Info().Up }
	if gatewayUp() {
		if e.splitTracker == nil {
			e.syncSplitTrackerLocked(prevCfg, ruleSetPath)
		}
		if e.splitTracker == nil {
			return rollback(fmt.Errorf("split tracker unavailable"))
		}
		_, err := e.splitTracker.UpdateConfig(e.sessionContextLocked(), nextCfg)
		if err != nil && gatewayUp() {
			return rollback(err)
		}
	}
	if !gatewayUp() {
		// Nobody can confirm the list now; the recovered gateway loads it.
		e.stopSplitTrackerLocked()
		if err := splittunnel.WriteRuleSetFile(ruleSetPath, nextCfg, nil); err != nil {
			return rollback(err)
		}
	}

	e.publishOperationLocked("")
	e.mu.Unlock()
	return nextCfg, nil
}
