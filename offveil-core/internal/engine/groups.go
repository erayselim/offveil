package engine

import (
	"context"
	"log/slog"
	"math/bits"
	"slices"
	"sync"
	"time"

	"github.com/erayselim/offveil/offveil-core/internal/capture"
	"github.com/erayselim/offveil/offveil-core/internal/diag"
	"github.com/erayselim/offveil/offveil-core/internal/ruleset"
	"github.com/erayselim/offveil/offveil-core/internal/tunnel"
)

const (
	groupFailureThreshold = 2
	groupRetryInterval    = 10 * time.Minute
	crisisEvery           = 5 // monitor rounds between crisis-group checks
	tunnelPrepareBudget   = 60 * time.Second
	rebuildFailCooldown   = 2 * time.Minute
)

type groupState struct {
	ID, Label, Kind string
	Hosts           []string
	TLS12Hosts      []string
	Suffixes        []string
	Path            string
	Class           string
	FailedHost      string
	FailedMode      string
	TLS12Class      string
	HRRClass        string
	Partial         bool // only the service's updater fails
	OK              bool
	Checked         bool
	Failures        int
	RecentFailures  uint8
	RetryAfter      time.Time
	Unreachable     bool
	CheckedAt       string
	LastScan        time.Time
	LastEscalation  time.Time
	FirstLookup     time.Time // first and last DNS lookup of the group by any
	LastLookup      time.Time // program, without a break of groupUseWindow
}

// GroupHealth is the exported group view. IDs and labels come from the
// signed ruleset; no user destination is ever listed. Impact does tell that a
// blocked group is in use.
type GroupHealth struct {
	ID             string `json:"id"`
	Label          string `json:"label,omitempty"`
	Kind           string `json:"kind"`
	Path           string `json:"path"`
	RecentFailures int    `json:"recent_failures,omitempty"`
	Healthy        bool   `json:"healthy"`
	Checked        bool   `json:"checked"`
	Unreachable    bool   `json:"unreachable,omitempty"`
	Impact         string `json:"impact,omitempty"` // ImpactDown | ImpactPartial
	Class          string `json:"class,omitempty"`
	FailedHost     string `json:"failed_host,omitempty"`
	FailedMode     string `json:"failed_mode,omitempty"` // tls13 | tls12 | hrr
	TLS12Class     string `json:"tls12_class,omitempty"`
	HRRClass       string `json:"hrr_class,omitempty"`
	CheckedAt      string `json:"checked_at,omitempty"`
}

type groupProbeTarget struct {
	id         string
	hosts      []string
	tls12Hosts []string
	hrrHosts   []string
}

type groupProbeResult struct {
	Class      tunnel.FailClass
	FailedHost string
	FailedMode string
	TLS12Class tunnel.FailClass
	HRRClass   tunnel.FailClass
	Partial    bool
}

func (e *Engine) initGroupsLocked(doc ruleset.Document) {
	e.groups = nil
	for _, group := range doc.Canaries {
		e.groups = append(e.groups, &groupState{
			ID:         group.ID,
			Label:      group.Label,
			Kind:       group.Kind,
			Hosts:      append([]string(nil), group.ProbeHosts...),
			TLS12Hosts: append([]string(nil), group.TLS12Hosts...),
			Suffixes:   append([]string(nil), group.DomainSuffix...),
			Path:       tunnel.PathDesync,
		})
	}
}

func (e *Engine) groupRoutesLocked() []tunnel.GroupRoute {
	var out []tunnel.GroupRoute
	for _, g := range e.groups {
		out = append(out, tunnel.GroupRoute{ID: g.ID, DomainSuffix: append([]string(nil), g.Suffixes...)})
	}
	return out
}

func (e *Engine) groupPathsLocked() map[string]string {
	out := map[string]string{}
	for _, g := range e.groups {
		out[g.ID] = g.Path
	}
	return out
}

func (e *Engine) groupLocked(id string) *groupState {
	for _, g := range e.groups {
		if g.ID == id {
			return g
		}
	}
	return nil
}

func (e *Engine) canaryGroupsLocked() []ruleset.CanaryGroup {
	var out []ruleset.CanaryGroup
	for _, g := range e.groups {
		out = append(out, ruleset.CanaryGroup{
			ID:           g.ID,
			Kind:         g.Kind,
			ProbeHosts:   append([]string(nil), g.Hosts...),
			TLS12Hosts:   append([]string(nil), g.TLS12Hosts...),
			DomainSuffix: append([]string(nil), g.Suffixes...),
		})
	}
	return out
}

func (e *Engine) groupHealthLocked() []GroupHealth {
	var out []GroupHealth
	now := e.nowLocked()
	for _, g := range e.groups {
		path := g.Path
		if e.layer != layerSelective {
			path = "direct"
		}
		out = append(out, GroupHealth{
			ID:             g.ID,
			Label:          g.Label,
			Kind:           g.Kind,
			Path:           path,
			Healthy:        g.OK,
			RecentFailures: bits.OnesCount8(g.RecentFailures),
			Checked:        g.Checked,
			Unreachable:    g.Unreachable,
			Impact:         g.impact(now),
			Class:          g.Class,
			FailedHost:     g.FailedHost,
			FailedMode:     g.FailedMode,
			TLS12Class:     g.TLS12Class,
			HRRClass:       g.HRRClass,
			CheckedAt:      g.CheckedAt,
		})
	}
	return out
}

func probeTarget(g *groupState) groupProbeTarget {
	var hrr []string
	if g.Kind == ruleset.CanaryPersistent && len(g.Hosts) > 0 {
		hrr = []string{g.Hosts[0]}
	}
	return groupProbeTarget{
		id:         g.ID,
		hosts:      append([]string(nil), g.Hosts...),
		tls12Hosts: append([]string(nil), g.TLS12Hosts...),
		hrrHosts:   hrr,
	}
}

// probeGroup measures all hosts of a group (default TLS, any configured TLS 1.2
// hosts, and TLS 1.3 HRR for persistent groups) with bounded concurrency.
func probeGroup(session tunnel.Session, target groupProbeTarget) groupProbeResult {
	type check struct {
		host  string
		tls12 bool
		hrr   bool
		sig   tunnel.FailSignal
	}
	checks := make([]check, 0, len(target.hosts)+len(target.tls12Hosts)+len(target.hrrHosts))
	for _, host := range target.hosts {
		checks = append(checks, check{host: host})
	}
	for _, host := range target.tls12Hosts {
		checks = append(checks, check{host: host, tls12: true})
	}
	for _, host := range target.hrrHosts {
		checks = append(checks, check{host: host, hrr: true})
	}
	if len(checks) == 0 {
		return groupProbeResult{Class: tunnel.FailOK}
	}
	slots := make(chan struct{}, 4)
	var wg sync.WaitGroup
	for i := range checks {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			switch {
			case checks[i].tls12:
				checks[i].sig = session.ProbeTLS12(checks[i].host)
			case checks[i].hrr:
				checks[i].sig = session.ProbeTLSHRR(checks[i].host)
			default:
				checks[i].sig = session.ProbeTLS(checks[i].host)
			}
		})
	}
	wg.Wait()
	res := groupProbeResult{Class: tunnel.FailOK}
	if len(target.tls12Hosts) > 0 {
		res.TLS12Class = tunnel.FailOK
	}
	if len(target.hrrHosts) > 0 {
		res.HRRClass = tunnel.FailOK
	}
	// See ruleset.CanaryGroup.TLS12Hosts.
	updater := func(host string) bool {
		return len(target.hosts) > 0 && host != target.hosts[0] && slices.Contains(target.tls12Hosts, host)
	}
	serviceOK := true
	for _, c := range checks {
		serviceOK = serviceOK && (c.sig.Class == tunnel.FailOK || updater(c.host))
		if c.tls12 && c.sig.Class != tunnel.FailOK && res.TLS12Class == tunnel.FailOK {
			res.TLS12Class = c.sig.Class
		}
		if c.hrr && c.sig.Class != tunnel.FailOK && res.HRRClass == tunnel.FailOK {
			res.HRRClass = c.sig.Class
		}
		if c.sig.Class != tunnel.FailOK && res.Class == tunnel.FailOK {
			res.Class = c.sig.Class
			res.FailedHost = c.host
			switch {
			case c.tls12:
				res.FailedMode = "tls12"
			case c.hrr:
				res.FailedMode = "hrr"
			default:
				res.FailedMode = "tls13"
			}
		}
	}
	res.Partial = res.Class != tunnel.FailOK && serviceOK
	return res
}

// probeGroups measures each due group's hosts (including TLS 1.2 targets)
// through the live gateway.
func probeGroups(session tunnel.Session, targets []groupProbeTarget) map[string]groupProbeResult {
	out := make(map[string]groupProbeResult, len(targets))
	var mu sync.Mutex
	var wg sync.WaitGroup
	slots := make(chan struct{}, 4)
	for _, target := range targets {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			res := probeGroup(session, target)
			mu.Lock()
			out[target.id] = res
			mu.Unlock()
		})
	}
	wg.Wait()
	return out
}

// escalateGroupSession moves one group to the tunnel. If the gateway has no
// tunnel yet, the tunnel is prepared off the lifecycle lock and the gateway is
// rebuilt once; other traffic keeps working on desync meanwhile.
func (e *Engine) escalateGroupSession(generation uint64, id string) {
	e.mu.Lock()
	e.awaitSwitchLocked()
	g := e.groupLocked(id)
	if !e.currentSessionLocked(generation) || g == nil || e.tun == nil || e.layer != layerSelective {
		e.endGroupWorkLocked(generation)
		e.mu.Unlock()
		return
	}
	g.LastEscalation = time.Now()
	target := probeTarget(g)
	session, ctx := e.tun, e.sessionContextLocked()
	selective, hasTunnel := session.(tunnel.SelectiveSession)
	hasTunnel = hasTunnel && selective.TunnelAvailable()
	var cfg tunnel.Config
	if e.tunnelConfig != nil {
		cfg = *e.tunnelConfig
	}
	scope := e.strategyScopeLocked()
	prepare := e.prepareTunnel
	if prepare == nil {
		prepare = defaultPrepareTunnel
	}
	e.mu.Unlock()

	if !hasTunnel {
		e.mu.Lock()
		inCooldown := !e.lastRebuildFail.IsZero() && time.Since(e.lastRebuildFail) < rebuildFailCooldown
		e.mu.Unlock()
		if inCooldown {
			e.mu.Lock()
			if e.currentSessionLocked(generation) {
				g.Unreachable = true
				e.refreshNetworkStatusLocked()
				e.endGroupWorkLocked(generation)
			}
			e.mu.Unlock()
			return
		}
		pctx, cancel := context.WithTimeout(ctx, tunnelPrepareBudget)
		provider, profile, trials, err := prepare(pctx, cfg, scope)
		cancel()
		e.mu.Lock()
		if !e.ownsGatewayLocked(generation, session) {
			e.endGroupWorkLocked(generation)
			e.mu.Unlock()
			return
		}
		e.tunnelTrials = trials
		if err != nil || provider == "" {
			e.recordFailureLocked(diag.Failure{Component: "tunnel", Event: "tunnel_unavailable", Target: id, Reason: diag.Scrub(errText(err))})
			g.Unreachable = true
			e.refreshNetworkStatusLocked()
			e.endGroupWorkLocked(generation)
			e.mu.Unlock()
			return
		}
		next := cfg
		next.TunnelProvider, next.WARPProfile = provider, profile
		next.GroupPaths = e.groupPathsLocked()
		next.GroupPaths[id] = tunnel.PathTunnel
		if !e.rebuildGatewayLocked(next) {
			g.Unreachable = true
			e.refreshNetworkStatusLocked()
			e.endGroupWorkLocked(generation)
			e.mu.Unlock()
			return
		}
		g.Path = tunnel.PathTunnel
		session = e.tun
		e.mu.Unlock()
	} else if err := selective.SetGroupPath(ctx, id, tunnel.PathTunnel); err != nil {
		e.mu.Lock()
		if !e.ownsGatewayLocked(generation, session) {
			e.endGroupWorkLocked(generation)
			e.mu.Unlock()
			return
		}
		e.recordFailureLocked(diag.Failure{Component: "tunnel", Event: "group_switch_failed", Target: id, Reason: diag.Scrub(err.Error())})
		g.Unreachable = true
		e.refreshNetworkStatusLocked()
		e.endGroupWorkLocked(generation)
		e.mu.Unlock()
		return
	}
	res := probeGroup(session, target)
	// The provider's neutral checks do not guarantee this group works.
	// Restore the previous route and keep probing it during the cooldown.
	path := tunnel.PathTunnel
	if res.Class != tunnel.FailOK {
		if live, ok := session.(tunnel.SelectiveSession); ok && live.SetGroupPath(ctx, id, tunnel.PathDesync) == nil {
			path = tunnel.PathDesync
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	owned := e.ownsGatewayLocked(generation, session)
	e.endGroupWorkLocked(generation)
	if !owned {
		return
	}
	g.measured(res)
	g.Path = path
	g.CheckedAt = time.Now().UTC().Format(time.RFC3339)
	if e.tunnelConfig != nil {
		e.tunnelConfig.GroupPaths = e.groupPathsLocked()
	}
	e.syncDNSQUICDropLocked()
	if res.Class == tunnel.FailOK {
		g.OK, g.Failures, g.Unreachable = true, 0, false
		e.recordFailureLocked(diag.Failure{Component: "tunnel", Event: "group_tunneled", Target: id})
	} else {
		g.OK, g.Unreachable = false, true
		g.RetryAfter = time.Now().Add(layerRetryInterval)
		e.recordFailureLocked(diag.Failure{Component: "tunnel", Event: "group_unreachable", Target: id, Class: string(res.Class)})
	}
	e.refreshNetworkStatusLocked()
	e.publishOperationLocked("")
}

// rebuildGatewayLocked replaces the gateway with next and restores the
// previous configuration if the new one cannot attach. Caller holds mu and
// has made sure that no other switch is running (awaitSwitchLocked).
func (e *Engine) rebuildGatewayLocked(next tunnel.Config) bool {
	previous := e.tunnelConfig
	e.stopSplitTrackerLocked()
	e.strategySwitching = true
	e.publishOperationLocked("transport_recovery")
	defer e.endSwitchLocked()
	if e.tun != nil {
		_ = e.tun.Close()
		e.tun = nil
	}
	start := func(cfg tunnel.Config) bool {
		e.cleanOrphanLocked()
		session, err := e.startTunnel(cfg)
		if err != nil || session == nil || !session.Info().Up {
			if session != nil {
				_ = session.Close()
			}
			e.recordStartupFailuresLocked(err)
			return false
		}
		if err := e.attachLocked(session); err != nil {
			_ = session.Close()
			return false
		}
		e.tun, e.tunnelConfig = session, &cfg
		info := session.Info()
		e.tunnelInfo = &info
		return true
	}
	if start(next) {
		e.lastRebuildFail = time.Time{}
		e.syncSplitTrackerForTunnelLocked(next)
		e.recordFailureLocked(diag.Failure{Component: "tunnel", Event: "gateway_rebuilt", Provider: string(next.TunnelProvider)})
		return true
	}
	e.lastRebuildFail = time.Now()
	if previous != nil {
		for range 2 {
			if start(*previous) {
				e.syncSplitTrackerForTunnelLocked(*previous)
				e.recordFailureLocked(diag.Failure{Component: "tunnel", Event: "gateway_restored"})
				break
			}
		}
	}
	return false
}

func (e *Engine) cleanOrphanLocked() {
	if e.closeOrphan == nil {
		return
	}
	if err := e.closeOrphan(); err != nil {
		slog.Warn("engine: orphan adapter cleanup", "err", err)
	}
}

func (e *Engine) attachLocked(session tunnel.Session) error {
	started := time.Now()
	err := attachCaptureAdapter(e.sessionContextLocked(), e.cap, capture.AdapterName, session)
	e.attachTook = time.Since(started).Round(10 * time.Millisecond).String()
	if err != nil {
		class := "timeout"
		if session != nil && !session.Info().Up {
			class = "gateway_exit"
		}
		reason := ""
		if s, ok := session.(tunnel.SelectiveSession); ok {
			reason = s.StderrClass()
		}
		e.recordFailureLocked(diag.Failure{Component: "engine", Event: "adapter_attach_failed", Stage: "adapter_attach", Class: class, Reason: reason})
		return err
	}
	e.refreshCaptureInfoLocked()
	return nil
}

// refreshCaptureInfoLocked reads the adapter state after an attach. The capture
// session only knows the egress it started with; a rebind may have moved on.
func (e *Engine) refreshCaptureInfoLocked() {
	if e.cap == nil {
		return
	}
	info := e.cap.Info()
	if e.captureInfo != nil && e.captureInfo.Egress != nil {
		info.Egress = e.captureInfo.Egress
	}
	e.captureInfo = &info
}

func defaultPrepareTunnel(ctx context.Context, cfg tunnel.Config, scope string) (tunnel.ProviderID, *tunnel.WARPProfile, []tunnel.EndpointTrial, error) {
	if reality, err := tunnel.LoadRealityCredentials(cfg.Reality, cfg.DataDir); err == nil && reality != nil && cfg.PreferReality {
		return tunnel.ProviderReality, nil, nil, nil
	}
	profile, err := tunnel.PrepareWARP(ctx, cfg)
	if err != nil {
		if reality, rerr := tunnel.LoadRealityCredentials(cfg.Reality, cfg.DataDir); rerr == nil && reality != nil {
			return tunnel.ProviderReality, nil, nil, nil
		}
		return "", nil, nil, err
	}
	pinned, trials, err := tunnel.PreflightWARP(ctx, cfg, profile, scope)
	if err != nil {
		if reality, rerr := tunnel.LoadRealityCredentials(cfg.Reality, cfg.DataDir); rerr == nil && reality != nil {
			return tunnel.ProviderReality, nil, trials, nil
		}
		return "", nil, trials, err
	}
	return tunnel.ProviderWARP, pinned, trials, nil
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
