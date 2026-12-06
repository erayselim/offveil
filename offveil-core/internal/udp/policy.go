// Package udp describes transport policy independently of applications or hosts.
package udp

import "strings"

type QuicPolicy string

const (
	QuicDrop                QuicPolicy = "drop"
	QuicPass                QuicPolicy = "pass"
	QuicDropForDesyncGroups QuicPolicy = "drop_for_desync_groups"
)

type UDPPath string

const (
	PathDirect UDPPath = "direct"
	PathTunnel UDPPath = "tunnel"
)

// Info separates ordinary UDP transport from QUIC fallback policy. Local TLS
// desynchronization cannot protect opaque datagrams; they remain direct.
type Info struct {
	Path                 UDPPath    `json:"path"`
	Quic                 QuicPolicy `json:"quic"`
	Note                 string     `json:"note,omitempty"`
	QuicFallbackFamilies []string   `json:"quic_fallback_families,omitempty"`
}

func ForOutbound(path string) Info {
	switch strings.ToLower(strings.TrimSpace(path)) {
	case "tunnel", "warp", "reality", "remote":
		return Info{Path: PathTunnel, Quic: QuicPass, Note: "Public UDP and QUIC use the verified remote transport."}
	case "direct":
		return Info{Path: PathDirect, Quic: QuicPass, Note: "UDP and QUIC use the physical network."}
	default:
		// Strict ISPs inspect QUIC Initial packets for filtered groups;
		// dropping QUIC on desync-only canary groups forces clients onto
		// TCP/443 desync, while general UDP/QUIC stays direct and tunneled
		// groups carry their own UDP/QUIC through the tunnel.
		return Info{
			Path: PathDirect,
			Quic: QuicDropForDesyncGroups,
			Note: "UDP uses the physical network; QUIC is dropped for desync-only canary groups so clients use TCP, and tunneled groups carry their own UDP/QUIC.",
		}
	}
}

// ForSelective reports UDP/QUIC posture for the selective gateway, switching
// to general QUIC drop outside exclusions when QUIC filtering is measured.
func ForSelective(path string, quicFiltered bool) Info {
	info := ForOutbound(path)
	if quicFiltered && info.Quic == QuicDropForDesyncGroups {
		info.Quic = QuicDrop
		info.Note = "UDP uses the physical network; QUIC is dropped outside exclusions so clients fall back to TCP, and tunneled groups carry their own UDP/QUIC."
	}
	return info
}

// QuicRejectRule matches the protocol, never a UDP port or application identity.
func QuicRejectRule() map[string]any {
	return map[string]any{"protocol": "quic", "action": "reject", "method": "drop"}
}
