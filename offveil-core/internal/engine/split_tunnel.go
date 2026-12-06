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

func (e *Engine) splitRuleSetPathLocked() string {
	if e.splitStore != nil && e.splitStore.Path() != "" {
		return filepath.Join(filepath.Dir(e.splitStore.Path()), "split-apps.json")
	}
	return filepath.Join(appdir.Root(), "split-apps.json")
}

// prepareSplitTunnelConfigLocked writes split-apps.json when split tunneling
// is active and populates tunCfg accordingly. Caller holds e.mu.
func (e *Engine) prepareSplitTunnelConfigLocked(tunCfg *tunnel.Config) (splittunnel.Config, string, error) {
	cfg := e.splitTunnelConfigLocked()
	if cfg.Mode == "" || cfg.Mode == splittunnel.ModeAll {
		tunCfg.SplitTunnelMode = ""
		tunCfg.SplitRuleSetPath = ""
		return cfg, "", nil
	}
	ruleSetPath := e.splitRuleSetPathLocked()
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
		cfg.Mode = splittunnel.Mode(tunCfg.SplitTunnelMode)
	}
	e.syncSplitTrackerLocked(cfg, tunCfg.SplitRuleSetPath)
}

func (e *Engine) syncSplitTrackerLocked(cfg splittunnel.Config, ruleSetPath string) {
	e.stopSplitTrackerLocked()
	if cfg.Mode == "" || cfg.Mode == splittunnel.ModeAll || ruleSetPath == "" {
		return
	}
	generation := e.sessionGeneration
	tracker, err := splittunnel.NewTracker(splittunnel.TrackerOptions{
		RuleSetPath: ruleSetPath,
		Config:      cfg,
		Scanner:     e.splitScanner,
		OnChange: func(updated splittunnel.Config, dynamicPaths []string) {
			go e.onSplitTrackerChange(generation, updated, dynamicPaths)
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

func (e *Engine) onSplitTrackerChange(generation uint64, cfg splittunnel.Config, dynamicPaths []string) {
	matcher, err := splittunnel.CompileMatcher(cfg, dynamicPaths)
	if err != nil {
		return
	}
	e.mu.Lock()
	if !e.currentSessionLocked(generation) || e.layer != layerSelective || e.tun == nil {
		e.mu.Unlock()
		return
	}
	selective, ok := e.tun.(tunnel.SelectiveSession)
	ctx := e.sessionContextLocked()
	e.mu.Unlock()
	if !ok {
		return
	}
	syncCtx, cancel := context.WithTimeout(ctx, splitSyncTimeout)
	defer cancel()
	if err := selective.SyncSplitConnections(syncCtx, matcher.ShouldBypass); err != nil && !errors.Is(err, context.Canceled) {
		slog.Warn("engine: sync split connections after tracker update", "err", err)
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
// cleanly while same-mode app list updates hot-reload split-apps.json and sync
// open connections without tearing down the TUN adapter.
func (e *Engine) SetSplitTunnel(cfg splittunnel.Config) (splittunnel.Config, error) {
	e.mu.Lock()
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

	if !e.protection || e.layer != layerSelective || e.tun == nil || e.tunnelConfig == nil {
		e.publishOperationLocked("")
		e.mu.Unlock()
		return nextCfg, nil
	}

	activeMode := splittunnel.Mode(e.tunnelConfig.SplitTunnelMode)
	if activeMode == "" {
		activeMode = splittunnel.ModeAll
	}

	if activeMode != nextCfg.Mode {
		nextTunCfg := *e.tunnelConfig
		nextTunCfg.GroupPaths = e.groupPathsLocked()
		if nextCfg.Mode == splittunnel.ModeAll {
			nextTunCfg.SplitTunnelMode = ""
			nextTunCfg.SplitRuleSetPath = ""
		} else {
			ruleSetPath := e.splitRuleSetPathLocked()
			if err := splittunnel.WriteRuleSetFile(ruleSetPath, nextCfg, nil); err != nil {
				e.mu.Unlock()
				return nextCfg, err
			}
			nextTunCfg.SplitTunnelMode = string(nextCfg.Mode)
			nextTunCfg.SplitRuleSetPath = ruleSetPath
		}
		rebuilt := e.rebuildGatewayLocked(nextTunCfg)
		if !rebuilt {
			if prevCfg.Mode != splittunnel.ModeAll && e.tunnelConfig != nil && e.tunnelConfig.SplitRuleSetPath != "" {
				_ = splittunnel.WriteRuleSetFile(e.tunnelConfig.SplitRuleSetPath, prevCfg, nil)
				e.syncSplitTrackerLocked(prevCfg, e.tunnelConfig.SplitRuleSetPath)
			}
			e.publishOperationLocked("")
			e.mu.Unlock()
			return nextCfg, fmt.Errorf("gateway rebuild failed")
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
		ruleSetPath = e.splitRuleSetPathLocked()
		e.tunnelConfig.SplitRuleSetPath = ruleSetPath
	}

	ctx := e.sessionContextLocked()
	var dynPaths []string
	var writeErr error
	if e.splitTracker != nil {
		dynPaths, writeErr = e.splitTracker.UpdateConfig(ctx, nextCfg)
	} else {
		writeErr = splittunnel.WriteRuleSetFile(ruleSetPath, nextCfg, nil)
		if writeErr == nil {
			e.syncSplitTrackerLocked(nextCfg, ruleSetPath)
		}
	}
	if writeErr != nil {
		e.mu.Unlock()
		return nextCfg, writeErr
	}

	session := e.tun
	e.publishOperationLocked("")
	e.mu.Unlock()

	matcher, err := splittunnel.CompileMatcher(nextCfg, dynPaths)
	if err == nil {
		if selective, ok := session.(tunnel.SelectiveSession); ok {
			syncCtx, cancel := context.WithTimeout(ctx, splitSyncTimeout)
			if syncErr := selective.SyncSplitConnections(syncCtx, matcher.ShouldBypass); syncErr != nil && !errors.Is(syncErr, context.Canceled) {
				slog.Warn("engine: sync split connections", "err", syncErr)
			}
			cancel()
		}
	}
	return nextCfg, nil
}
