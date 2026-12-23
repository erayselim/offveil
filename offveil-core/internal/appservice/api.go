package appservice

import (
	"bytes"
	"encoding/json"
	"errors"
	"runtime/debug"
	"sync/atomic"
	"testing"

	"github.com/erayselim/offveil/offveil-core/internal/engine"
	"github.com/erayselim/offveil/offveil-core/internal/ipc"
	"github.com/erayselim/offveil/offveil-core/internal/splittunnel"
	"github.com/erayselim/offveil/offveil-core/internal/version"
)

var reclaimInFlight atomic.Bool

// reclaimMemoryAsync returns temporary startup/teardown heap spikes (probes,
// TLS handshakes, JSON parsing) to the OS without adding latency to the RPC.
func reclaimMemoryAsync() {
	if testing.Testing() || !reclaimInFlight.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer reclaimInFlight.Store(false)
		debug.FreeOSMemory()
	}()
}

// API implements ipc.Handler against the Engine.
type API struct {
	Eng *engine.Engine
	// Shutdown stops protection and asks the service manager to stop the
	// process (UI quit: Windows SCM / Darwin launchd unload, no elevation).
	// Optional; nil in unit tests.
	Shutdown func()
}

func (a *API) Handle(method string, params map[string]any) (any, *ipc.RPCError) {
	switch method {
	case "ping", "health":
		return ipc.PingResult{
			Version:          version.Version,
			ContractsVersion: version.ContractsVersion,
			Service:          Name,
		}, nil

	case "status":
		return a.Eng.Status(), nil

	case "start":
		mode := "auto"
		if params != nil {
			if v, ok := params["mode"].(string); ok && v != "" {
				mode = v
			}
		}
		st, err := a.Eng.Start(mode)
		reclaimMemoryAsync()
		if err != nil {
			return st, err
		}
		return st, nil

	case "stop":
		st, err := a.Eng.Stop()
		reclaimMemoryAsync()
		if err != nil {
			return st, err
		}
		return st, nil

	case "restart":
		// UI “Yenile”: stop (if running) then start - avoids already_running.
		if st := a.Eng.Status(); st.Protection || st.State != engine.StateStopped {
			if _, err := a.Eng.Stop(); err != nil && err.Code != ipc.CodeNotRunning {
				return nil, err
			}
		}
		st, err := a.Eng.Start("auto")
		reclaimMemoryAsync()
		if err != nil {
			return st, err
		}
		return st, nil

	case "shutdown":
		// UI exit: tear down protection, then stop the demand-start service
		// (Windows SCM / Darwin launchd unload). Already privileged; no UAC.
		if st := a.Eng.Status(); st.Protection || st.State != engine.StateStopped {
			if _, err := a.Eng.Stop(); err != nil && err.Code != ipc.CodeNotRunning {
				return nil, err
			}
		}
		if a.Shutdown != nil {
			a.Shutdown()
		}
		return map[string]any{"ok": true}, nil

	case "test":
		var hosts []string
		if params != nil {
			if raw, ok := params["targets"].([]any); ok {
				for _, v := range raw {
					if s, ok := v.(string); ok && s != "" {
						hosts = append(hosts, s)
					}
				}
			}
		}
		rep, err := a.Eng.Test(hosts)
		if err != nil {
			return nil, err
		}
		out := ipc.TestReport{
			ASN:     rep.ASN,
			ISPHint: rep.ISPHint,
			Results: make([]ipc.TestResult, 0, len(rep.Results)),
		}
		for _, r := range rep.Results {
			out.Results = append(out.Results, ipc.TestResult{
				Target: r.Target,
				Class:  string(r.Class),
				Path:   r.Path,
				OK:     r.OK,
			})
		}
		return out, nil

	case "diagnostics":
		meta, err := a.Eng.Diagnostics()
		if err != nil {
			return nil, &ipc.RPCError{Code: ipc.CodeInternal, Message: err.Error()}
		}
		return ipc.DiagnosticsBundle{
			Path:      meta.Path,
			CreatedAt: meta.CreatedAt,
			SHA256:    meta.SHA256,
			Version:   meta.Version,
			Note:      meta.Note,
			Report:    meta.Report,
		}, nil

	case "repair":
		res, err := a.Eng.Repair()
		reclaimMemoryAsync()
		if err != nil {
			return res, err
		}
		return res, nil

	case "split_tunnel_get":
		return splitTunnelToIPC(a.Eng.SplitTunnel()), nil

	case "split_tunnel_set":
		cfg, rpcErr := decodeSplitTunnelParams(params)
		if rpcErr != nil {
			return nil, rpcErr
		}
		saved, err := a.Eng.SetSplitTunnel(cfg)
		if err != nil {
			if isSplitTunnelBadRequest(err) {
				return nil, &ipc.RPCError{Code: ipc.CodeBadRequest, Message: err.Error()}
			}
			return nil, &ipc.RPCError{Code: ipc.CodeEngineFailed, Message: err.Error()}
		}
		return splitTunnelToIPC(saved), nil

	case "full_protection_set":
		enabled, ok := params["enabled"].(bool)
		if !ok {
			return nil, &ipc.RPCError{Code: ipc.CodeBadRequest, Message: "full_protection_set needs enabled: true or false"}
		}
		if err := a.Eng.SetFullProtection(enabled); err != nil {
			return nil, &ipc.RPCError{Code: ipc.CodeEngineFailed, Message: err.Error()}
		}
		reclaimMemoryAsync()
		return map[string]any{"enabled": enabled}, nil

	default:
		return nil, &ipc.RPCError{Code: ipc.CodeBadRequest, Message: "unknown method: " + method}
	}
}

const (
	maxSplitTunnelNameBytes = 256
	maxSplitTunnelPathBytes = 4096
)

func decodeSplitTunnelParams(params map[string]any) (splittunnel.Config, *ipc.RPCError) {
	if params == nil {
		return splittunnel.Config{}, &ipc.RPCError{Code: ipc.CodeBadRequest, Message: "missing split_tunnel config"}
	}
	raw, err := json.Marshal(params)
	if err != nil {
		return splittunnel.Config{}, &ipc.RPCError{Code: ipc.CodeBadRequest, Message: "invalid split_tunnel config"}
	}
	if len(raw) > ipc.MaxRequestBytes {
		return splittunnel.Config{}, &ipc.RPCError{Code: ipc.CodeBadRequest, Message: "payload too large"}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var in ipc.SplitTunnelConfig
	if err := dec.Decode(&in); err != nil {
		return splittunnel.Config{}, &ipc.RPCError{Code: ipc.CodeBadRequest, Message: "invalid split_tunnel config: " + err.Error()}
	}
	if in.Mode == "" {
		return splittunnel.Config{}, &ipc.RPCError{Code: ipc.CodeBadRequest, Message: "missing split_tunnel mode"}
	}
	if len(in.Apps) > splittunnel.MaxApps {
		return splittunnel.Config{}, &ipc.RPCError{Code: ipc.CodeBadRequest, Message: splittunnel.ErrTooManyApps.Error()}
	}
	apps := make([]splittunnel.AppEntry, 0, len(in.Apps))
	for _, app := range in.Apps {
		if len(app.Name) > maxSplitTunnelNameBytes {
			return splittunnel.Config{}, &ipc.RPCError{Code: ipc.CodeBadRequest, Message: splittunnel.ErrInvalidName.Error()}
		}
		if app.Path == "" || len(app.Path) > maxSplitTunnelPathBytes {
			return splittunnel.Config{}, &ipc.RPCError{Code: ipc.CodeBadRequest, Message: splittunnel.ErrInvalidPath.Error()}
		}
		apps = append(apps, splittunnel.AppEntry{
			ID:         app.ID,
			Name:       app.Name,
			Path:       app.Path,
			MatchScope: splittunnel.MatchScope(app.MatchScope),
		})
	}
	return splittunnel.Config{
		Version: in.Version,
		Mode:    splittunnel.Mode(in.Mode),
		Apps:    apps,
	}, nil
}

func isSplitTunnelBadRequest(err error) bool {
	return errors.Is(err, splittunnel.ErrInvalidMode) ||
		errors.Is(err, splittunnel.ErrInvalidPath) ||
		errors.Is(err, splittunnel.ErrInvalidName) ||
		errors.Is(err, splittunnel.ErrTooManyApps)
}

func splitTunnelToIPC(cfg splittunnel.Config) ipc.SplitTunnelConfig {
	apps := make([]ipc.SplitTunnelApp, 0, len(cfg.Apps))
	for _, app := range cfg.Apps {
		apps = append(apps, ipc.SplitTunnelApp{
			ID:         app.ID,
			Name:       app.Name,
			Path:       app.Path,
			MatchScope: string(app.MatchScope),
		})
	}
	return ipc.SplitTunnelConfig{
		Version: cfg.Version,
		Mode:    string(cfg.Mode),
		Apps:    apps,
	}
}
