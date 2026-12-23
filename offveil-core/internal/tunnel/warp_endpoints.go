package tunnel

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/erayselim/offveil/offveil-core/internal/appdir"
)

// Consumer WARP WireGuard ingress and its documented fallback ports:
// https://developers.cloudflare.com/cloudflare-one/team-and-resources/devices/cloudflare-one-client/deployment/firewall/
var (
	warpEndpointHosts = []string{"162.159.192.1", "162.159.193.10", "162.159.192.7", "162.159.193.4"}
	warpEndpointPorts = []int{2408, 500, 1701, 4500}
)

const (
	warpPlainPreflightBudget = 22 * time.Second
	warpNoisePreflightBudget = 22 * time.Second
	warpPreflightPort        = 18130
	warpNoisePortOffset      = 64
	warpEndpointFile         = "warp-endpoint.json"
)

// EndpointTrial is one WARP ingress attempt. Only Cloudflare addresses appear.
type EndpointTrial struct {
	Endpoint string    `json:"endpoint"`
	Noise    bool      `json:"noise,omitempty"`
	Class    FailClass `json:"class"`
	Stage    string    `json:"stage,omitempty"`
}

type savedWARPEndpoint struct {
	Endpoint string `json:"endpoint"`
	Noise    bool   `json:"noise,omitempty"`
}

// warpTrialFunc runs one preflight candidate attempt (overridable in tests).
var warpTrialFunc = runWARPTrial

func runWARPTrial(ctx context.Context, cfg Config, pinned WARPProfile, port int) (bool, EndpointTrial) {
	trialCfg := cfg
	trialCfg.Selective, trialCfg.NetworkMode, trialCfg.providerOnly = false, true, true
	trialCfg.EnableTUN, trialCfg.WARPProfile, trialCfg.NetworkRoutes = false, &pinned, nil
	trialCfg.ListenPort, trialCfg.ProbeTimeout = port, 5*time.Second
	attempt, stop := context.WithTimeout(ctx, 10*time.Second)
	trialCfg.Context, trialCfg.startupContext = attempt, attempt
	s, ok, class, err := startOne(trialCfg, providerAttempt{ID: ProviderWARP})
	stop()
	trial := EndpointTrial{Endpoint: pinned.EndpointIPv4, Noise: pinned.Noise, Class: class}
	if s != nil {
		_ = s.Close()
	}
	if ok {
		trial.Class = FailOK
		return true, trial
	}
	if f := providerFailure(s, ProviderWARP, class, err); f.Stage != "" {
		trial.Stage = f.Stage
	}
	return false, trial
}

// WARPEndpointCandidates puts the remembered endpoint first, then the profile's
// own address, then every documented host and port.
func WARPEndpointCandidates(profile *WARPProfile, remembered string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(endpoint string) {
		if endpoint == "" || seen[endpoint] {
			return
		}
		if _, _, err := net.SplitHostPort(endpoint); err != nil {
			return
		}
		seen[endpoint] = true
		out = append(out, endpoint)
	}
	add(remembered)
	hosts := append([]string(nil), warpEndpointHosts...)
	if profile != nil && profile.EndpointIPv4 != "" {
		host, _ := splitHostPort(profile.EndpointIPv4, 2408)
		hosts = append([]string{host}, hosts...)
	}
	for _, port := range warpEndpointPorts {
		for _, host := range hosts {
			add(net.JoinHostPort(host, strconv.Itoa(port)))
		}
	}
	return out
}

// PrepareWARP loads or registers the device over the physical interface. It
// is called only when a group actually needs the tunnel.
func PrepareWARP(ctx context.Context, cfg Config) (*WARPProfile, error) {
	dataDir, err := resolveDataDir(cfg.DataDir)
	if err != nil {
		return nil, err
	}
	client := newBootstrapHTTPClient(cfg)
	defer client.CloseIdleConnections()
	_, profile, err := loadOrRegisterWARP(ctx, dataDir, client)
	return profile, err
}

// PreflightWARP tries endpoints through private TUN-free SOCKS listeners and
// returns a profile pinned to the first one that passes the control quorum.
// When plain WireGuard UDP fails across all endpoints, it retries with the
// local pre-handshake UDP noise relay.
func PreflightWARP(ctx context.Context, cfg Config, profile *WARPProfile, scope string) (*WARPProfile, []EndpointTrial, error) {
	if profile == nil {
		return nil, nil, fmt.Errorf("warp profile required")
	}
	if err := normalizeControls(&cfg); err != nil {
		return nil, nil, err
	}
	dataDir, err := resolveDataDir(cfg.DataDir)
	if err != nil {
		return nil, nil, err
	}
	cfg.DataDir = dataDir
	saved := rememberedEndpoint(dataDir, scope)
	candidates := WARPEndpointCandidates(profile, saved.Endpoint)

	var allTrials []EndpointTrial
	if saved.Endpoint != "" && saved.Noise {
		pinned := *profile
		pinned.EndpointIPv4 = saved.Endpoint
		pinned.Noise = true
		ok, trial := warpTrialFunc(ctx, cfg, pinned, warpPreflightPort+warpNoisePortOffset)
		allTrials = append(allTrials, trial)
		if ok {
			rememberEndpoint(dataDir, scope, pinned.EndpointIPv4, true)
			return &pinned, allTrials, nil
		}
	}

	winner, plainTrials := preflightWARPBatch(ctx, cfg, profile, candidates, false, warpPreflightPort, warpPlainPreflightBudget)
	allTrials = append(allTrials, plainTrials...)
	if winner != nil {
		rememberEndpoint(dataDir, scope, winner.EndpointIPv4, false)
		return winner, allTrials, nil
	}

	if ctx.Err() == nil {
		winner, noiseTrials := preflightWARPBatch(ctx, cfg, profile, candidates, true, warpPreflightPort+warpNoisePortOffset, warpNoisePreflightBudget)
		allTrials = append(allTrials, noiseTrials...)
		if winner != nil {
			rememberEndpoint(dataDir, scope, winner.EndpointIPv4, true)
			return winner, allTrials, nil
		}
	}

	return nil, allTrials, fmt.Errorf("no WARP endpoint passed the control quorum")
}

func preflightWARPBatch(ctx context.Context, cfg Config, profile *WARPProfile, candidates []string, noise bool, portBase int, batchBudget time.Duration) (*WARPProfile, []EndpointTrial) {
	budget, cancel := context.WithTimeout(ctx, batchBudget)
	defer cancel()
	type result struct {
		index   int
		trial   EndpointTrial
		profile *WARPProfile
	}
	jobs := make(chan int)
	results := make(chan result, len(candidates))
	var workers sync.WaitGroup
	for w := 0; w < 3; w++ {
		workers.Go(func() {
			for i := range jobs {
				pinned := *profile
				pinned.EndpointIPv4 = candidates[i]
				pinned.Noise = noise
				ok, trial := warpTrialFunc(budget, cfg, pinned, portBase+i)
				if ok {
					results <- result{i, trial, &pinned}
					cancel()
					return
				}
				results <- result{i, trial, nil}
			}
		})
	}
	go func() {
		defer close(jobs)
		for i := range candidates {
			select {
			case <-budget.Done():
				return
			case jobs <- i:
			}
		}
	}()
	go func() { workers.Wait(); close(results) }()
	var trials []EndpointTrial
	var winner *WARPProfile
	for r := range results {
		trials = append(trials, r.trial)
		if r.profile != nil && winner == nil {
			winner = r.profile
		}
	}
	return winner, trials
}

func rememberedEndpoint(dataDir, scope string) savedWARPEndpoint {
	raw, err := os.ReadFile(filepath.Join(dataDir, warpEndpointFile))
	if err != nil {
		return savedWARPEndpoint{}
	}
	var saved map[string]savedWARPEndpoint
	if json.Unmarshal(raw, &saved) != nil {
		return savedWARPEndpoint{}
	}
	return saved[scope]
}

func rememberEndpoint(dataDir, scope, endpoint string, noise bool) {
	path := filepath.Join(dataDir, warpEndpointFile)
	saved := map[string]savedWARPEndpoint{}
	if raw, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(raw, &saved)
	}
	if len(saved) > 32 {
		saved = map[string]savedWARPEndpoint{}
	}
	saved[scope] = savedWARPEndpoint{Endpoint: endpoint, Noise: noise}
	if raw, err := json.Marshal(saved); err == nil {
		_ = appdir.WriteFileAtomic(path, raw, 0o600)
	}
}
