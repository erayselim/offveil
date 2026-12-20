package support

import (
	"context"
	"net"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/erayselim/offveil/offveil-core/internal/diag"
	"golang.org/x/net/websocket"
)

func TestGatewayBodyIsBounded(t *testing.T) {
	for body, want := range map[string]string{
		`{"url":"wss://gateway.discord.gg/"}`:                            "ok",
		`{"url":"wss://gateway.discord.gg.other.test"}`:                  "invalid_body",
		`{"url":"wss://gateway.discord.gg"`:                              "invalid_body",
		`{"url":"wss://gateway.discord.gg"}` + strings.Repeat(" ", 4096): "invalid_body",
	} {
		if got := gatewayBody(strings.NewReader(body)); got != want {
			t.Errorf("got %s, want %s", got, want)
		}
	}
}

func TestGatewayChecksOnlyHello(t *testing.T) {
	for message, want := range map[string]string{`{"op":10,"d":{"heartbeat_interval":42000}}`: "ok", `{"op":9}`: "unexpected_event"} {
		srv := httptest.NewServer(websocket.Handler(func(c *websocket.Conn) { _ = websocket.Message.Send(c, message) }))
		ws, err := websocket.Dial("ws"+strings.TrimPrefix(srv.URL, "http"), "", "https://discord.com")
		if err != nil {
			srv.Close()
			t.Fatal(err)
		}
		_ = ws.SetDeadline(time.Now().Add(time.Second))
		got := gatewayHello(ws)
		ws.Close()
		srv.Close()
		if got != want {
			t.Fatalf("got %s want %s", got, want)
		}
	}
}

func TestSupportNeverUsesRetainedGateway(t *testing.T) {
	in := diag.Input{System: map[string]any{"collection_mode": "live", "protection_state": "on"}, Sidecars: map[string]any{"tunnel": map[string]any{"up": true, "selective": true}, "local_gateway": true}}
	if !liveGateway(in) {
		t.Fatal("missing live gateway")
	}
	in.System["protection_state"] = "off"
	if liveGateway(in) {
		t.Fatal("stale gateway")
	}
	in.System["protection_state"] = "on"
	in.System["collection_mode"] = "offline"
	if liveGateway(in) {
		t.Fatal("offline gateway")
	}
}

func TestThroughputCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	dial := func(ctx context.Context, _, _ string) (net.Conn, error) { return nil, context.Canceled }
	got := sampleDownload(ctx, "test", dial, 1024)
	if got.Bytes != 0 || got.ErrorClass != "cancelled" {
		t.Fatalf("cancelled download: %+v", got)
	}
}
