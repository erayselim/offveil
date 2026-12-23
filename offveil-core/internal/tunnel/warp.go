package tunnel

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"time"

	"github.com/erayselim/offveil/offveil-core/internal/appdir"
)

// Cloudflare consumer WARP API (wgcf-compatible). Undocumented; may break.
// Sources: ViRb3/wgcf OpenAPI (api v536), warp-reg official-warp-api.txt.
const (
	warpAPIBase = "https://api.cloudflareclient.com/v0a536"
	warpTOSURL  = "https://www.cloudflare.com/application/terms/"
	// Cloudflare WARP peer public key (stable across free WARP).
	warpPeerPublicKey = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="

	// warpRefreshTimeout applies when a saved profile can stand in for the API;
	// the endpoint preflight that follows shares the caller's deadline.
	warpRefreshTimeout = 5 * time.Second
)

// WARPAccount is persisted device registration.
type WARPAccount struct {
	DeviceID    string `json:"device_id"`
	AccessToken string `json:"access_token"`
	PrivateKey  string `json:"private_key"`
	License     string `json:"license,omitempty"`
	CreatedAt   string `json:"created_at"`
	// Config is the last usable answer of the API, for starts without it.
	Config *warpConfigBody `json:"config,omitempty"`
}

// WARPProfile is enough to build a selective WireGuard endpoint.
type WARPProfile struct {
	PrivateKey    string
	AddressIPv4   string
	AddressIPv6   string
	PeerPublicKey string
	EndpointHost  string // host:port or host
	EndpointIPv4  string
	ClientID      string
	Reserved      [3]byte
	// Noise enables the local pre-handshake UDP noise relay before WireGuard
	// Handshake Initiation packets.
	Noise bool
}

type warpRegResponse struct {
	ID      string `json:"id"`
	Token   string `json:"token"`
	Account struct {
		License string `json:"license"`
	} `json:"account"`
	Config      warpConfigBody `json:"config"`
	WarpEnabled bool           `json:"warp_enabled"`
}

type warpConfigBody struct {
	ClientID  string `json:"client_id"`
	Interface struct {
		Addresses struct {
			V4 string `json:"v4"`
			V6 string `json:"v6"`
		} `json:"addresses"`
	} `json:"interface"`
	Peers []struct {
		PublicKey string       `json:"public_key"`
		Endpoint  warpEndpoint `json:"endpoint"`
	} `json:"peers"`
}

// warpEndpoint accepts both object {host,v4,v6} and bare string forms from CF API.
type warpEndpoint struct {
	Host string `json:"host"`
	V4   string `json:"v4"`
	V6   string `json:"v6"`
}

func (e *warpEndpoint) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if len(b) == 0 || string(b) == "null" {
		return nil
	}
	if b[0] == '"' {
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		e.Host = s
		return nil
	}
	type alias warpEndpoint
	var a alias
	if err := json.Unmarshal(b, &a); err != nil {
		return err
	}
	*e = warpEndpoint(a)
	return nil
}

// LoadOrRegisterWARP loads cached credentials or registers a new free WARP device.
func LoadOrRegisterWARP(dataDir string, client *http.Client) (*WARPAccount, *WARPProfile, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return loadOrRegisterWARP(ctx, dataDir, client)
}

func loadOrRegisterWARP(ctx context.Context, dataDir string, client *http.Client) (*WARPAccount, *WARPProfile, error) {
	if client == nil {
		client = &http.Client{Timeout: 20 * time.Second}
	}
	path := filepath.Join(dataDir, warpAccountFile)

	if acc, err := loadWARPAccount(path); err == nil && acc.DeviceID != "" && acc.PrivateKey != "" {
		saved := acc.Config
		fetchCtx, cancel := ctx, context.CancelFunc(func() {})
		if saved != nil {
			fetchCtx, cancel = context.WithTimeout(ctx, warpRefreshTimeout)
		}
		prof, err := fetchWARPProfile(fetchCtx, client, acc)
		cancel()
		if err == nil {
			if !reflect.DeepEqual(saved, acc.Config) {
				if err := saveWARPAccount(path, acc); err != nil {
					slog.Warn("warp: profile not saved", "err", err)
				}
			}
			return acc, prof, nil
		}
		var status *warpHTTPError
		if !errors.As(err, &status) || (status.code != http.StatusUnauthorized && status.code != http.StatusNotFound) {
			if saved == nil || ctx.Err() != nil {
				return acc, nil, err
			}
			prof, savedErr := profileFromConfig(acc.PrivateKey, *saved)
			if savedErr != nil {
				return acc, nil, err
			}
			slog.Warn("warp: API unavailable, using the saved profile", "reason", providerFailureReason(err))
			return acc, prof, nil
		}
		// Only a rejected token or missing device warrants another registration.
		// Network errors, rate limits and server failures preserve the account.
	}

	acc, prof, err := registerWARP(ctx, client)
	if err != nil {
		return nil, nil, err
	}
	if err := saveWARPAccount(path, acc); err != nil {
		return acc, prof, fmt.Errorf("warp: save account: %w", err)
	}
	return acc, prof, nil
}

func loadWARPAccount(path string) (*WARPAccount, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var acc WARPAccount
	if err := json.Unmarshal(b, &acc); err != nil {
		return nil, err
	}
	return &acc, nil
}

func saveWARPAccount(path string, acc *WARPAccount) error {
	b, err := json.MarshalIndent(acc, "", "  ")
	if err != nil {
		return err
	}
	return appdir.WriteFileAtomic(path, b, 0o600)
}

func registerWARP(ctx context.Context, client *http.Client) (*WARPAccount, *WARPProfile, error) {
	kp, err := GenerateKeyPair()
	if err != nil {
		return nil, nil, err
	}
	tos := time.Now().UTC().Format(time.RFC3339)
	body := map[string]any{
		"install_id": "",
		"tos":        tos,
		"key":        kp.Public,
		"fcm_token":  "",
		"type":       "Android",
		"model":      "PC",
		"locale":     "en_US",
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return nil, nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, warpAPIBase+"/reg", bytes.NewReader(raw))
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Content-Type", "application/json; charset=UTF-8")
	req.Header.Set("User-Agent", "okhttp/3.12.1")
	req.Header.Set("CF-Client-Version", "a-6.30-536")

	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, fmt.Errorf("warp register: %w", err)
	}
	defer resp.Body.Close()
	payload, _ := io.ReadAll(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, nil, &warpHTTPError{code: resp.StatusCode, operation: "register"}
	}
	var reg warpRegResponse
	if err := json.Unmarshal(payload, &reg); err != nil {
		return nil, nil, fmt.Errorf("warp register decode: %w", err)
	}
	if reg.ID == "" || reg.Token == "" {
		return nil, nil, fmt.Errorf("warp register: missing id/token")
	}

	acc := &WARPAccount{
		DeviceID:    reg.ID,
		AccessToken: reg.Token,
		PrivateKey:  kp.Private,
		License:     reg.Account.License,
		CreatedAt:   time.Now().UTC().Format(time.RFC3339),
	}

	// Enable WARP on the device (best-effort; some API versions already enable).
	_ = enableWARP(ctx, client, acc)

	prof, err := profileFromConfig(acc.PrivateKey, reg.Config)
	if err != nil {
		// Fetch fresh config.
		prof, err = fetchWARPProfile(ctx, client, acc)
		if err != nil {
			return acc, nil, err
		}
	} else {
		acc.Config = &reg.Config
	}
	return acc, prof, nil
}

func enableWARP(ctx context.Context, client *http.Client, acc *WARPAccount) error {
	raw, _ := json.Marshal(map[string]any{"warp_enabled": true})
	req, err := http.NewRequestWithContext(ctx, http.MethodPatch, warpAPIBase+"/reg/"+acc.DeviceID, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json; charset=UTF-8")
	req.Header.Set("Authorization", "Bearer "+acc.AccessToken)
	req.Header.Set("User-Agent", "okhttp/3.12.1")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return nil
}

type warpHTTPError struct {
	code      int
	operation string
}

func (e *warpHTTPError) Error() string {
	op := e.operation
	if op == "" {
		op = "config"
	}
	return fmt.Sprintf("warp %s HTTP %d", op, e.code)
}

// fetchWARPProfile keeps the answer in acc.Config when it is usable.
func fetchWARPProfile(ctx context.Context, client *http.Client, acc *WARPAccount) (*WARPProfile, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, warpAPIBase+"/reg/"+acc.DeviceID, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+acc.AccessToken)
	req.Header.Set("User-Agent", "okhttp/3.12.1")
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("warp config: %w", err)
	}
	defer resp.Body.Close()
	payload, _ := io.ReadAll(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, &warpHTTPError{code: resp.StatusCode}
	}
	var reg warpRegResponse
	if err := json.Unmarshal(payload, &reg); err != nil {
		return nil, err
	}
	prof, err := profileFromConfig(acc.PrivateKey, reg.Config)
	if err != nil {
		return nil, err
	}
	acc.Config = &reg.Config
	return prof, nil
}

func profileFromConfig(privateKey string, cfg warpConfigBody) (*WARPProfile, error) {
	if cfg.Interface.Addresses.V4 == "" || len(cfg.Peers) == 0 {
		return nil, fmt.Errorf("warp: incomplete config")
	}
	peer := cfg.Peers[0]
	pub := peer.PublicKey
	if pub == "" {
		pub = warpPeerPublicKey
	}
	reserved, err := ReservedFromClientID(cfg.ClientID)
	if err != nil {
		reserved = [3]byte{}
	}
	host := peer.Endpoint.Host
	if host == "" {
		host = "engage.cloudflareclient.com:2408"
	}
	return &WARPProfile{
		PrivateKey:    privateKey,
		AddressIPv4:   cfg.Interface.Addresses.V4,
		AddressIPv6:   cfg.Interface.Addresses.V6,
		PeerPublicKey: pub,
		EndpointHost:  host,
		EndpointIPv4:  peer.Endpoint.V4,
		ClientID:      cfg.ClientID,
		Reserved:      reserved,
	}, nil
}
