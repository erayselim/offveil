package ipc

import "encoding/json"

// Request is the UI → core JSON envelope (docs/contracts.md §2.1).
type Request struct {
	ID     string         `json:"id"`
	Method string         `json:"method"`
	Params map[string]any `json:"params,omitempty"`
}

// Response is the core → UI JSON envelope.
type Response struct {
	ID     string    `json:"id"`
	OK     bool      `json:"ok"`
	Result any       `json:"result,omitempty"`
	Error  *RPCError `json:"error,omitempty"`
}

// RPCError matches contracts.md error shape.
type RPCError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Status is contracts.md §2.3.
type Status struct {
	State string `json:"state"`
	// Transition distinguishes automatic reconnection from an explicit stop.
	Transition string `json:"transition,omitempty"`
	// RecoveryFailed means protection was lost and core will not retry by itself.
	RecoveryFailed bool           `json:"recovery_failed,omitempty"`
	Protection     bool           `json:"protection"`
	Summary        string         `json:"summary"`
	OutboundHint   string         `json:"outbound_hint,omitempty"`
	Since          *string        `json:"since"`
	Targets        []TargetStatus `json:"targets"`
	LastError      *string        `json:"last_error"`
	Health         string         `json:"health"`
	Version        string         `json:"version,omitempty"`
	ContractsVer   int            `json:"contracts_version,omitempty"`
	// Capture is TUN diagnostics (optional; UI may ignore).
	Capture any `json:"capture,omitempty"`
	// DNS is DoH stub / leak-guard diagnostics.
	DNS any `json:"dns,omitempty"`
	// Desync is ByeDPI SOCKS outbound diagnostics.
	Desync any `json:"desync,omitempty"`
	// Tunnel is selective WARP/Reality outbound diagnostics.
	Tunnel any `json:"tunnel,omitempty"`
	// Ruleset is signed package diagnostics (optional; UI may ignore).
	Ruleset any `json:"ruleset,omitempty"`
	// Expand is legacy CDN / half-load domain expansion (optional).
	Expand any `json:"expand,omitempty"`
	// UDP describes the generic datagram and QUIC routing policy.
	UDP any `json:"udp,omitempty"`
	// Network separates transport coverage from process and endpoint health.
	Network any `json:"network,omitempty"`
	// Heal is network-change / power-resume self-heal (optional; UI may ignore).
	Heal any `json:"heal,omitempty"`
	// SplitTunnel is the privacy-safe per-app split-tunnel summary.
	SplitTunnel *SplitTunnelSummary `json:"split_tunnel,omitempty"`
}

// SplitTunnelSummary is the PII-free split-tunnel state exposed in Status.
type SplitTunnelSummary struct {
	Mode     string `json:"mode"`
	AppCount int    `json:"app_count"`
}

// SplitTunnelApp is one application entry in split-tunnel IPC payloads.
type SplitTunnelApp struct {
	ID         string `json:"id,omitempty"`
	Name       string `json:"name"`
	Path       string `json:"path"`
	MatchScope string `json:"match_scope,omitempty"`
}

// SplitTunnelConfig is the split_tunnel_get / split_tunnel_set IPC payload.
type SplitTunnelConfig struct {
	Version int              `json:"version,omitempty"`
	Mode    string           `json:"mode"`
	Apps    []SplitTunnelApp `json:"apps"`
}

// TargetStatus is one curated package outcome.
type TargetStatus struct {
	ID      string `json:"id"`
	Label   string `json:"label"`
	Outcome string `json:"outcome"`
	Path    string `json:"path"`
}

// PingResult is the ping method result.
type PingResult struct {
	Version          string `json:"version"`
	ContractsVersion int    `json:"contracts_version"`
	Service          string `json:"service"`
}

// TestReport is contracts.md §4.3 (connection test).
type TestReport struct {
	ASN     string       `json:"asn"`
	ISPHint string       `json:"isp_hint,omitempty"`
	Results []TestResult `json:"results"`
}

// TestResult is one target row in TestReport.
type TestResult struct {
	Target string `json:"target"`
	Class  string `json:"class"`
	Path   string `json:"path"`
	OK     bool   `json:"ok"`
}

// DiagnosticsBundle is contracts.md §2.2 diagnostics result.
type DiagnosticsBundle struct {
	Path      string `json:"path"`
	CreatedAt string `json:"created_at"`
	SHA256    string `json:"sha256"`
	Version   string `json:"version"`
	Note      string `json:"note,omitempty"`
	// Report is the redacted diagnostics.json; collectors prefer it to Path.
	Report json.RawMessage `json:"report,omitempty"`
}

// RepairResult is contracts.md §2.2 repair / "Revert changes".
type RepairResult struct {
	Status *Status      `json:"status"`
	Steps  []RepairStep `json:"steps,omitempty"`
}

// RepairStep is one best-effort restore action.
type RepairStep struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail,omitempty"`
}

// Error codes from contracts.md §2.4.
const (
	CodeNotRunning     = "not_running"
	CodeAlreadyRunning = "already_running"
	CodePrivilege      = "privilege"
	CodeTunFailed      = "tun_failed"
	CodeEngineFailed   = "engine_failed"
	CodeDNSPortBusy    = "dns_port_busy"
	CodeInternal       = "internal"
	CodeBadRequest     = "bad_request"
)
