package desync

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/erayselim/offveil/offveil-core/internal/neterr"
	"github.com/erayselim/offveil/offveil-core/internal/tlshrr"
	"golang.org/x/net/proxy"
)

// ProbeTLS connects to host:443 through the desync SOCKS and classifies the outcome.
// Classification mirrors ByeDPI --auto triggers: torst → timeout|reset, ssl_err, ok.
func (s *session) ProbeTLS(host string) FailSignal {
	return s.probeTLSVersion(host, 0)
}

// ProbeTLS12 connects to host:443 through the desync SOCKS pinned to TLS 1.2
// so DPI that inspects plaintext TLS 1.2 server certificates is detected.
func (s *session) ProbeTLS12(host string) FailSignal {
	return s.probeTLSVersion(host, tls.VersionTLS12)
}

// ProbeTLSHRR connects to host:443 through the desync SOCKS and exercises a
// TLS 1.3 HelloRetryRequest retry ClientHello (X25519 -> X25519MLKEM768).
func (s *session) ProbeTLSHRR(host string) FailSignal {
	return s.probeSOCKS(host, func(ctx context.Context, raw net.Conn) error {
		_, err := tlshrr.Probe(ctx, raw, host)
		return err
	})
}

func (s *session) probeTLSVersion(host string, maxVersion uint16) FailSignal {
	return s.probeSOCKS(host, func(ctx context.Context, raw net.Conn) error {
		if deadline, ok := ctx.Deadline(); ok {
			_ = raw.SetDeadline(deadline)
		}
		cfg := &tls.Config{
			ServerName: host,
			MinVersion: tls.VersionTLS12,
			MaxVersion: maxVersion,
		}
		tc := tls.Client(raw, cfg)
		if err := tc.HandshakeContext(ctx); err != nil {
			return err
		}
		_ = tc.Close()
		return nil
	})
}

func (s *session) probeSOCKS(host string, handshake func(context.Context, net.Conn) error) FailSignal {
	at := time.Now().UTC()
	sig := FailSignal{
		Target:     host,
		StrategyID: s.strategy.ID,
		At:         at,
	}
	if host == "" {
		sig.Class = FailTimeout
		sig.Detail = "empty host"
		s.recordProbe(sig)
		return sig
	}

	timeout := s.cfg.ProbeTimeout
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	parent := s.cfg.Context
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()

	dialHost := host
	if s.cfg.Resolve != nil {
		addr, rerr := s.cfg.Resolve(ctx, host)
		if rerr != nil {
			sig.Class = FailTimeout
			sig.Detail = "resolve: " + rerr.Error()
			s.recordProbe(sig)
			return sig
		}
		dialHost = addr.String()
	}

	err := dialViaSOCKS(ctx, s.socks, dialHost, handshake)
	if err == nil {
		sig.Class = FailOK
		s.recordProbe(sig)
		return sig
	}
	sig.Class = classifyDialErr(err)
	sig.Detail = err.Error()
	s.recordProbe(sig)
	return sig
}

// dialViaSOCKS dials dialHost:443 via SOCKS and runs handshake on the raw stream.
func dialViaSOCKS(ctx context.Context, socksAddr, dialHost string, handshake func(context.Context, net.Conn) error) error {
	d, err := proxy.SOCKS5("tcp", socksAddr, nil, &net.Dialer{Timeout: 5 * time.Second})
	if err != nil {
		return fmt.Errorf("socks dialer: %w", err)
	}

	type dialerCtx interface {
		DialContext(context.Context, string, string) (net.Conn, error)
	}

	target := net.JoinHostPort(dialHost, "443")
	var raw net.Conn
	if dc, ok := d.(dialerCtx); ok {
		raw, err = dc.DialContext(ctx, "tcp", target)
	} else {
		raw, err = d.Dial("tcp", target)
	}
	if err != nil {
		return err
	}
	defer raw.Close()

	return handshake(ctx, raw)
}

// classifyDialErr maps net/tls errors to FailClass for policy.
func classifyDialErr(err error) FailClass {
	if err == nil {
		return FailOK
	}
	if neterr.IsTimeout(err) {
		return FailTimeout
	}
	if neterr.IsReset(err) {
		return FailReset
	}

	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "i/o timeout"),
		strings.Contains(msg, "deadline exceeded"),
		strings.Contains(msg, "timed out"):
		return FailTimeout
	case strings.Contains(msg, "connection reset"),
		strings.Contains(msg, "forcibly closed"),
		strings.Contains(msg, "connection aborted"),
		strings.Contains(msg, "broken pipe"):
		return FailReset
	case strings.Contains(msg, "tls:"),
		strings.Contains(msg, "handshake"),
		strings.Contains(msg, "certificate"),
		strings.Contains(msg, "first record"),
		strings.Contains(msg, "server hello"):
		return FailSSLErr
	}

	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		// Early close after ClientHello ≈ DPI reset (ByeDPI torst).
		return FailReset
	}
	// Unknown transport failure → timeout for cascade (desync → tunnel).
	return FailTimeout
}

// ReportFail notifies the configured Sink (and updates counters).
func (s *session) ReportFail(target string, class FailClass, detail string) {
	sig := FailSignal{
		Target:     target,
		Class:      class,
		StrategyID: s.strategy.ID,
		Detail:     detail,
		At:         time.Now().UTC(),
	}
	s.recordProbe(sig)
	if s.cfg.Sink != nil && class != FailOK {
		s.cfg.Sink.OnDesyncFail(sig)
	}
}
