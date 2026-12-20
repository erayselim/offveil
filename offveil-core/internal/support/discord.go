package support

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/erayselim/offveil/offveil-core/internal/diag"
	"github.com/erayselim/offveil/offveil-core/internal/tunnel"
	"golang.org/x/net/proxy"
	"golang.org/x/net/websocket"
)

// Only the built-in loopback listener is eligible. Never dial an address
// supplied by a retained or imported diagnostics report.
func liveGateway(in diag.Input) bool {
	gateway, _ := in.Sidecars["tunnel"].(map[string]any)
	return in.System["collection_mode"] == "live" && in.System["protection_state"] == "on" &&
		gateway["up"] == true && gateway["selective"] == true &&
		in.Sidecars["local_gateway"] == true
}

type dialContext func(context.Context, string, string) (net.Conn, error)

func diagnosticDial(in diag.Input) (string, dialContext, error) {
	base := &net.Dialer{Timeout: 4 * time.Second}
	if !liveGateway(in) {
		return "current", base.DialContext, nil
	}
	cfg := tunnel.DefaultConfig()
	socks, err := proxy.SOCKS5("tcp", fmt.Sprintf("127.0.0.1:%d", cfg.ListenPort), nil, base)
	if err != nil {
		return "gateway", nil, err
	}
	return "gateway", socks.(proxy.ContextDialer).DialContext, nil
}

func publicIPv4(ctx context.Context, host string) ([]netip.Addr, error) {
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
	if err != nil {
		return nil, err
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("no IPv4 answer")
	}
	for _, addr := range addrs {
		if !publicNetworkAddress(addr.Unmap()) {
			return nil, fmt.Errorf("non-public address")
		}
	}
	return addrs, nil
}

type DiscordCheck struct {
	Route   string   `json:"route"`
	API     []string `json:"api"`
	Gateway string   `json:"gateway"`
}

// CheckDiscord runs only during a requested support check. Use fixed public
// endpoints, never follow redirects or a URL received in a response. Stop at
// Hello, before Identify. No token, event contents, IP or URL is exported.
func CheckDiscord(parent context.Context, in diag.Input) DiscordCheck {
	ctx, cancel := context.WithTimeout(parent, 8*time.Second)
	defer cancel()
	route, dial, err := diagnosticDial(in)
	result := DiscordCheck{Route: route, Gateway: "unavailable"}
	if err != nil {
		return result
	}
	gateway := make(chan string, 1)
	go func() { gateway <- checkGateway(ctx, dial) }()
	addrs, err := publicIPv4(ctx, "discord.com")
	if err != nil {
		result.API = []string{"dns_error"}
	} else {
		for _, addr := range addrs[:min(2, len(addrs))] {
			outcome := checkAPI(ctx, dial, addr.Unmap())
			result.API = append(result.API, outcome)
			if outcome == "http_429" || ctx.Err() != nil {
				break
			}
		}
	}
	result.Gateway = <-gateway
	return result
}

func checkAPI(ctx context.Context, dial dialContext, addr netip.Addr) string {
	transport := &http.Transport{ForceAttemptHTTP2: true, DisableKeepAlives: true, MaxResponseHeaderBytes: 32 << 10,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dial(ctx, "tcp", net.JoinHostPort(addr.String(), "443"))
		}}
	defer transport.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://discord.com/api/v10/gateway", nil)
	if err != nil {
		return "request"
	}
	resp, err := transport.RoundTrip(req)
	if err != nil {
		return networkErrorClass(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Sprintf("http_%d", resp.StatusCode)
	}
	return gatewayBody(resp.Body)
}

func gatewayBody(r io.Reader) string {
	var data struct {
		URL string `json:"url"`
	}
	body, err := io.ReadAll(io.LimitReader(r, 4097))
	if err != nil {
		return networkErrorClass(err)
	}
	if len(body) > 4096 || json.Unmarshal(body, &data) != nil || strings.TrimSuffix(data.URL, "/") != "wss://gateway.discord.gg" {
		return "invalid_body"
	}
	return "ok"
}

func checkGateway(ctx context.Context, dial dialContext) string {
	const host = "gateway.discord.gg"
	addrs, err := publicIPv4(ctx, host)
	if err != nil {
		return "dns_error"
	}
	raw, err := dial(ctx, "tcp", net.JoinHostPort(addrs[0].Unmap().String(), "443"))
	if err != nil {
		return networkErrorClass(err)
	}
	defer raw.Close()
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	defer stop()
	if deadline, ok := ctx.Deadline(); ok {
		_ = raw.SetDeadline(deadline)
	}
	conn := tls.Client(raw, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
	if err = conn.HandshakeContext(ctx); err != nil {
		return networkErrorClass(err)
	}
	cfg, err := websocket.NewConfig("wss://gateway.discord.gg/?v=10&encoding=json", "https://discord.com")
	if err != nil {
		return "config"
	}
	ws, err := websocket.NewClient(cfg, conn)
	if err != nil {
		return "upgrade_failed"
	}
	defer ws.Close()
	return gatewayHello(ws)
}

func gatewayHello(ws *websocket.Conn) string {
	ws.MaxPayloadBytes = 8192
	var hello struct {
		Op int `json:"op"`
	}
	if err := websocket.JSON.Receive(ws, &hello); err != nil {
		return networkErrorClass(err)
	}
	if hello.Op != 10 {
		return "unexpected_event"
	}
	return "ok"
}
