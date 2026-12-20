package support

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/erayselim/offveil/offveil-core/internal/diag"
	"github.com/erayselim/offveil/offveil-core/internal/tunnel"
)

// throughputURL serves a fixed-size body with no account or cookie.
const (
	throughputURL   = "https://speed.cloudflare.com/__down?bytes=%d"
	throughputBytes = 4_000_000
	throughputLimit = 12 * time.Second
)

// ThroughputSample compares the current route with the physical interface.
// Only sizes, durations and an error class are recorded.
type ThroughputSample struct {
	Route         string  `json:"route"`
	Bytes         int64   `json:"bytes"`
	Millis        int64   `json:"ms"`
	Mbps          float64 `json:"mbps"`
	Protocol      string  `json:"protocol,omitempty"`
	HeadersMillis int64   `json:"headers_ms,omitempty"`
	BodyMillis    int64   `json:"body_ms,omitempty"`
	BodyMbps      float64 `json:"body_mbps,omitempty"`
	ErrorClass    string  `json:"error_class,omitempty"`
}

// Throughput downloads a small fixed body once over the current OS route and,
// when egress is known, once bound to the physical interface.
func Throughput(ctx context.Context, egress string) []ThroughputSample {
	out := []ThroughputSample{sample(ctx, "current", &net.Dialer{Timeout: 5 * time.Second})}
	if egress != "" {
		out = append(out, sample(ctx, "physical", tunnel.PhysicalDialer(egress, 5*time.Second)))
	}
	return out
}

// EgressName reads the physical interface from a live daemon report.
func EgressName(in diag.Input) string {
	capture, _ := in.Sidecars["capture"].(map[string]any)
	egress, _ := capture["egress"].(map[string]any)
	name, _ := egress["name"].(string)
	return name
}

func sample(parent context.Context, route string, dialer *net.Dialer) ThroughputSample {
	return sampleDownload(parent, route, dialer.DialContext, throughputBytes)
}

// CompareRoutes pins every sample to one public IPv4 address. The OS route
// belongs to the collector. Only the gateway route forces local proxying.
func CompareRoutes(parent context.Context, in diag.Input) []ThroughputSample {
	ctx, cancel := context.WithTimeout(parent, 40*time.Second)
	defer cancel()
	addrs, err := publicIPv4(ctx, "speed.cloudflare.com")
	if err != nil {
		return []ThroughputSample{{Route: "dns", ErrorClass: networkErrorClass(err)}}
	}
	target := net.JoinHostPort(addrs[0].Unmap().String(), "443")
	var out []ThroughputSample
	measure := func(route string, dial dialContext) {
		pinned := func(ctx context.Context, _, _ string) (net.Conn, error) { return dial(ctx, "tcp", target) }
		out = append(out, sampleDownload(ctx, route, pinned, 16_000_000))
	}
	measure("current", (&net.Dialer{Timeout: 5 * time.Second}).DialContext)
	if egress := EgressName(in); egress != "" {
		measure("physical", tunnel.PhysicalDialer(egress, 5*time.Second).DialContext)
	}
	if route, dial, err := diagnosticDial(in); err == nil && route == "gateway" {
		measure(route, dial)
	}
	return out
}

func sampleDownload(parent context.Context, route string, dial dialContext, size int64) ThroughputSample {
	result := ThroughputSample{Route: route}
	ctx, cancel := context.WithTimeout(parent, throughputLimit)
	defer cancel()
	client := &http.Client{Transport: &http.Transport{Proxy: nil, DialContext: dial, ForceAttemptHTTP2: true,
		TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 5 * time.Second, DisableKeepAlives: true}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf(throughputURL, size), nil)
	if err != nil {
		result.ErrorClass = "request"
		return result
	}
	start := time.Now()
	resp, err := client.Transport.RoundTrip(req)
	if err != nil {
		result.ErrorClass = networkErrorClass(err)
		return result
	}
	defer resp.Body.Close()
	headers := time.Now()
	result.HeadersMillis = headers.Sub(start).Milliseconds()
	result.Protocol = resp.Proto
	if resp.StatusCode != http.StatusOK {
		result.ErrorClass = "http_status"
		return result
	}
	n, err := io.Copy(io.Discard, io.LimitReader(resp.Body, size))
	bodyTime := time.Since(headers)
	result.BodyMillis = bodyTime.Milliseconds()
	if bodyTime >= time.Millisecond {
		result.BodyMbps = float64(int(float64(n)*8/bodyTime.Seconds()/1e4)) / 100
	}
	if err == nil && n != size {
		err = io.ErrUnexpectedEOF
	}
	elapsed := time.Since(start)
	result.Bytes, result.Millis = n, elapsed.Milliseconds()
	if elapsed > 0 {
		result.Mbps = float64(int(float64(n)*8/elapsed.Seconds()/1e4)) / 100
	}
	if err != nil {
		result.ErrorClass = networkErrorClass(err)
	}
	return result
}
