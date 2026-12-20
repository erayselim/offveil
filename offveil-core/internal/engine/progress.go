package engine

import (
	"encoding/json"
	"time"

	"github.com/erayselim/offveil/offveil-core/internal/capture"
	"github.com/erayselim/offveil/offveil-core/internal/desync"
	"github.com/erayselim/offveil/offveil-core/internal/diag"
	offdns "github.com/erayselim/offveil/offveil-core/internal/dns"
	"github.com/erayselim/offveil/offveil-core/internal/ipc"
	"github.com/erayselim/offveil/offveil-core/internal/tunnel"
	"github.com/erayselim/offveil/offveil-core/internal/udp"
)

// Serialized copies cannot alias mutable session state. Readers never call
// sidecars or wait for the lifecycle lock to get a startup support snapshot.
type operationSnapshot struct {
	status []byte
	diag   []byte
}

type typedStatusFields struct {
	Capture *capture.Info  `json:"capture,omitempty"`
	DNS     *offdns.Info   `json:"dns,omitempty"`
	Desync  *desync.Info   `json:"desync,omitempty"`
	Tunnel  *tunnel.Info   `json:"tunnel,omitempty"`
	Ruleset map[string]any `json:"ruleset,omitempty"`
	Expand  *ExpandInfo    `json:"expand,omitempty"`
	UDP     *udp.Info      `json:"udp,omitempty"`
	Network *NetworkHealth `json:"network,omitempty"`
	Heal    *HealInfo      `json:"heal,omitempty"`
}

func (e *Engine) publishOperationLocked(stage string) {
	in := e.buildDiagInputLocked()
	in.Notes = append(in.Notes, "snapshot_created_at="+in.CreatedAt)
	if stage != "" {
		in.Notes = append(in.Notes, "Engine operation in progress; startup_stage="+stage)
	}
	status, statusErr := json.Marshal(e.statusLocked())
	support, diagErr := json.Marshal(in)
	if statusErr == nil && diagErr == nil {
		e.operation.Store(&operationSnapshot{status: status, diag: support})
	}
}

func (s *operationSnapshot) statusCopy() *ipc.Status {
	var st ipc.Status
	_ = json.Unmarshal(s.status, &st) // Stored only after successful encoding.
	var typed typedStatusFields
	if err := json.Unmarshal(s.status, &typed); err == nil {
		if typed.Capture != nil {
			st.Capture = typed.Capture
		}
		if typed.DNS != nil {
			st.DNS = typed.DNS
		}
		if typed.Desync != nil {
			st.Desync = typed.Desync
		}
		if typed.Tunnel != nil {
			st.Tunnel = typed.Tunnel
		}
		if typed.Ruleset != nil {
			st.Ruleset = typed.Ruleset
		}
		if typed.Expand != nil {
			st.Expand = typed.Expand
		}
		if typed.UDP != nil {
			st.UDP = *typed.UDP
		}
		if typed.Network != nil {
			st.Network = typed.Network
		}
		if typed.Heal != nil {
			st.Heal = typed.Heal
		}
	}
	return &st
}

func (s *operationSnapshot) writeDiagnostics() (*diag.BundleMeta, error) {
	var in diag.Input
	if err := json.Unmarshal(s.diag, &in); err != nil {
		return nil, err
	}
	in.CreatedAt = time.Now().UTC().Format(time.RFC3339)
	in.Notes = append(in.Notes,
		"Engine is busy; this is the last published snapshot. Pending stages may not be included.")
	return writeDiagnostics(in)
}
