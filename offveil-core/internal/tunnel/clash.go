package tunnel

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// clashControl is sing-box's loopback selector API. The secret is per gateway
// and also stands in that gateway's config file, which lives in the protected
// data directory until the process exits; other local users cannot read it or
// switch group paths.
type clashControl struct {
	addr   string
	secret string
}

func newClashControl() (*clashControl, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("selector port: %w", err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	var b [24]byte
	if _, err := rand.Read(b[:]); err != nil {
		return nil, err
	}
	return &clashControl{addr: addr, secret: hex.EncodeToString(b[:])}, nil
}

func (c *clashControl) address() string {
	if c == nil {
		return ""
	}
	return c.addr
}

func (c *clashControl) token() string {
	if c == nil {
		return ""
	}
	return c.secret
}

var clashHTTP = &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{Proxy: nil}}

// selectOutbound switches one selector and reads it back.
func (c *clashControl) selectOutbound(ctx context.Context, selector, outbound string) error {
	if c == nil {
		return fmt.Errorf("selector control unavailable")
	}
	endpoint := "http://" + c.addr + "/proxies/" + url.PathEscape(selector)
	body, _ := json.Marshal(map[string]string{"name": outbound})
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.secret)
	req.Header.Set("Content-Type", "application/json")
	resp, err := clashHTTP.Do(req)
	if err != nil {
		return fmt.Errorf("selector %s: %w", selector, err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK {
		return fmt.Errorf("selector %s: HTTP %d", selector, resp.StatusCode)
	}
	now, err := c.current(ctx, selector)
	if err != nil {
		return err
	}
	if now != outbound {
		return fmt.Errorf("selector %s stayed on %s", selector, now)
	}
	return nil
}

func (c *clashControl) current(ctx context.Context, selector string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+c.addr+"/proxies/"+url.PathEscape(selector), nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+c.secret)
	resp, err := clashHTTP.Do(req)
	if err != nil {
		return "", fmt.Errorf("selector %s: %w", selector, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("selector %s: HTTP %d", selector, resp.StatusCode)
	}
	var out struct {
		Now string `json:"now"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&out); err != nil {
		return "", err
	}
	return out.Now, nil
}

type clashConnectionMetadata struct {
	Network     string `json:"network"`
	Type        string `json:"type"`
	ProcessPath string `json:"processPath"`
}

type clashConnection struct {
	ID       string                  `json:"id"`
	Metadata clashConnectionMetadata `json:"metadata"`
	Chains   []string                `json:"chains"`
	Rule     string                  `json:"rule"`
}

func (c *clashControl) listConnections(ctx context.Context) ([]clashConnection, error) {
	if c == nil {
		return nil, fmt.Errorf("clash control unavailable")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+c.addr+"/connections", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.secret)
	resp, err := clashHTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("list connections: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("list connections: HTTP %d", resp.StatusCode)
	}
	var snapshot struct {
		Connections []clashConnection `json:"connections"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&snapshot); err != nil {
		return nil, fmt.Errorf("decode connections: %w", err)
	}
	return snapshot.Connections, nil
}

func (c *clashControl) closeConnection(ctx context.Context, id string) error {
	if c == nil {
		return fmt.Errorf("clash control unavailable")
	}
	if strings.TrimSpace(id) == "" {
		return nil
	}
	endpoint := "http://" + c.addr + "/connections/" + url.PathEscape(id)
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, endpoint, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.secret)
	resp, err := clashHTTP.Do(req)
	if err != nil {
		return fmt.Errorf("close connection %s: %w", id, err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK {
		return fmt.Errorf("close connection %s: HTTP %d", id, resp.StatusCode)
	}
	return nil
}

func (c *clashControl) reloadSplitRules(ctx context.Context) error {
	if c == nil {
		return fmt.Errorf("clash control unavailable")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, "http://"+c.addr+"/offveil/split-apps", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.secret)
	resp, err := clashHTTP.Do(req)
	if err != nil {
		return fmt.Errorf("reload split rules: %w", err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("reload split rules: HTTP %d", resp.StatusCode)
	}
	return nil
}

// normalizeClashProcessPath strips the trailing " (<user>)" / " (<uid>)" suffix
// that sing-box appends to Clash API processPath values on Unix/macOS and drops
// bare UID strings when no executable path was resolved.
func normalizeClashProcessPath(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if strings.HasSuffix(s, ")") {
		if idx := strings.LastIndex(s, " ("); idx > 0 {
			inner := s[idx+2 : len(s)-1]
			if inner != "" && !strings.ContainsAny(inner, `/\`) {
				s = s[:idx]
			}
		}
	}
	if !looksLikeAbsolutePath(s) {
		return ""
	}
	return s
}

func looksLikeAbsolutePath(s string) bool {
	if strings.HasPrefix(s, "/") || strings.HasPrefix(s, `\\`) {
		return true
	}
	if len(s) >= 3 && ((s[0] >= 'A' && s[0] <= 'Z') || (s[0] >= 'a' && s[0] <= 'z')) && s[1] == ':' && (s[2] == '\\' || s[2] == '/') {
		return true
	}
	return false
}
