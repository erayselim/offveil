package tunnel

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"syscall"
	"time"

	"github.com/erayselim/offveil/offveil-core/internal/netbind"
)

// classicalDirectCurves keeps direct DPI-classification ClientHellos in one TCP
// segment. Post-quantum X25519MLKEM768 ClientHellos (~1.5 KB) naturally span
// two TCP segments and can trip stateless middleboxes into failing open,
// hiding DPI that still blocks classical TLS 1.2/1.3 handshakes.
var classicalDirectCurves = []tls.CurveID{tls.X25519, tls.CurveP256}

// ProbeDirectTLS measures a certificate-verified TLS handshake on the physical
// interface, outside the gateway. It is how the engine tells "this network
// filters this destination" apart from "our path is broken".
func ProbeDirectTLS(ctx context.Context, egress string, resolve func(context.Context, string) (netip.Addr, error), host string) FailSignal {
	return probeDirectTLSVersion(ctx, egress, resolve, host, 0)
}

// ProbeDirectTLS12 measures a certificate-verified TLS 1.2 handshake on the
// physical interface so DPI that blocks classical TLS 1.2 (or plaintext server
// certificates) is detected during classification even if TLS 1.3 passes.
func ProbeDirectTLS12(ctx context.Context, egress string, resolve func(context.Context, string) (netip.Addr, error), host string) FailSignal {
	return probeDirectTLSVersion(ctx, egress, resolve, host, tls.VersionTLS12)
}

func directTLSConfig(host string, maxVersion uint16) *tls.Config {
	return &tls.Config{
		ServerName:       host,
		MinVersion:       tls.VersionTLS12,
		MaxVersion:       maxVersion,
		CurvePreferences: classicalDirectCurves,
	}
}

func probeDirectTLSVersion(ctx context.Context, egress string, resolve func(context.Context, string) (netip.Addr, error), host string, maxVersion uint16) FailSignal {
	sig := FailSignal{Target: host, ProviderID: "direct", At: time.Now().UTC()}
	if resolve == nil {
		sig.Class, sig.Detail = FailConfig, "resolver unavailable"
		return sig
	}
	start := time.Now()
	addr, err := resolve(ctx, host)
	sig.Stages = &DirectTimings{DNSMillis: time.Since(start).Milliseconds()}
	if err != nil {
		sig.Class, sig.Detail = classifyDialErr(err), "resolve"
		return sig
	}
	start = time.Now()
	raw, err := bootstrapDialer(egress, 5*time.Second).DialContext(ctx, "tcp4", net.JoinHostPort(addr.String(), "443"))
	sig.Stages.TCPMillis = time.Since(start).Milliseconds()
	if err != nil {
		sig.Class, sig.Detail = classifyDialErr(err), "dial"
		return sig
	}
	defer raw.Close()
	start = time.Now()
	err = tlsHandshake(ctx, raw, directTLSConfig(host, maxVersion))
	sig.Stages.TLSMillis = time.Since(start).Milliseconds()
	if err != nil {
		sig.Class, sig.Detail = classifyDialErr(err), "tls"
		return sig
	}
	sig.Class = FailOK
	return sig
}

// PhysicalDialer dials on the named interface, outside the gateway's routes.
// It needs no privileges; an empty name returns a plain dialer.
func PhysicalDialer(egress string, timeout time.Duration) *net.Dialer {
	return bootstrapDialer(egress, timeout)
}

func bootstrapDialer(egress string, timeout time.Duration) *net.Dialer {
	dialer := &net.Dialer{Timeout: timeout}
	if egress != "" {
		dialer.Control = func(network, _ string, raw syscall.RawConn) error {
			iface, err := net.InterfaceByName(egress)
			if err != nil {
				return fmt.Errorf("bootstrap interface: %w", err)
			}
			var bindErr error
			if err := raw.Control(func(fd uintptr) {
				bindErr = netbind.Socket(fd, network, iface.Index)
			}); err != nil {
				return err
			}
			return bindErr
		}
	}
	return dialer
}

// Provider orchestration must work even while the active remote dataplane is
// broken. Resolve outside that dataplane and bind sockets to its physical
// egress; a source address alone does not constrain route selection on every OS.
func newBootstrapHTTPClient(cfg Config) *http.Client {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	if cfg.EgressInterface != "" {
		dialer.Control = func(network, _ string, raw syscall.RawConn) error {
			iface, err := net.InterfaceByName(cfg.EgressInterface)
			if err != nil {
				return fmt.Errorf("bootstrap interface: %w", err)
			}
			var bindErr error
			if err := raw.Control(func(fd uintptr) {
				bindErr = netbind.Socket(fd, network, iface.Index)
			}); err != nil {
				return err
			}
			return bindErr
		}
	}
	transport := &http.Transport{
		// Do not inherit environment proxies or a transport routed via TUN.
		Proxy: nil,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			if _, err := netip.ParseAddr(host); err != nil && cfg.Resolve != nil {
				addr, err := cfg.Resolve(ctx, host)
				if err != nil {
					return nil, fmt.Errorf("bootstrap DNS: %w", err)
				}
				if !addr.IsValid() || addr.IsUnspecified() {
					return nil, fmt.Errorf("bootstrap DNS returned no address")
				}
				address = net.JoinHostPort(addr.String(), port)
			}
			return dialer.DialContext(ctx, network, address)
		},
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 8 * time.Second,
		IdleConnTimeout:       10 * time.Second,
		MaxIdleConns:          2,
	}
	// Transport retains the URL hostname for TLS/SNI and verifies certificates
	// normally even though DialContext connects to the resolved literal address.
	return &http.Client{Transport: transport, Timeout: 20 * time.Second}
}
