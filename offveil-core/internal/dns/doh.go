package dns

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	mdns "github.com/miekg/dns"
)

const (
	dohExchangeBudget = 2100 * time.Millisecond
	// Second encrypted try, raced with the plain query. Both budgets together
	// are the longest a lookup waits before it may use a plain answer.
	dohConfirmBudget     = 400 * time.Millisecond
	dohDialTimeout       = 1500 * time.Millisecond
	dohPrimaryHedgeDelay = 150 * time.Millisecond
	dohAltHedgeDelay     = 650 * time.Millisecond
	dohDoTHedgeDelay     = 1200 * time.Millisecond
	dohFailThreshold     = 2                // separate failures, not parallel ones
	dohFailWindow        = 2 * time.Second  // shortest streak that opens the circuit
	dohFailStale         = 30 * time.Second // older failures start a new streak
	dohSkipCooldown      = 5 * time.Second
	dohSkipMaxCooldown   = 5 * time.Minute
	dohSkipMaxShift      = 6
	dohRetryPrimaryAfter = 5 * time.Minute
)

var errCircuitOpen = errors.New("DoH skipped (circuit open)")

// DoHClient resolves via encrypted DNS (tiered DoH + DoT) without using the
// system resolver, falling back to plaintext UDP only as a last resort.
type DoHClient struct {
	endpoints    []string
	altEndpoints []encryptedEndpoint
	dotEndpoints []encryptedEndpoint
	client       *http.Client
	poison       *PoisonSet

	// Test hooks (optional).
	dotExchange func(context.Context, encryptedEndpoint, *mdns.Msg) (*mdns.Msg, error)
	nowFn       func() time.Time
	skipBase    time.Duration
	skipMax     time.Duration

	mu             sync.Mutex
	poisoned       int
	failStreak     int       // failures that did not overlap
	failSince      time.Time // start of the streak's first attempt
	failLast       time.Time // end of its latest failure
	skipBackoff    int
	skipUntil      time.Time
	mode           string // doh | plain_skip | recovering
	transport      string // doh_primary | doh_alt | dot | plain
	lastErrorClass string
	retryPrimary   time.Time
	preferred      string // last successful encrypted endpoint ID
	probing        bool
	probeCancel    context.CancelFunc
	probeGen       uint64
	pinnedClients  map[string]*http.Client

	queriesMu     sync.Mutex
	cache         map[string]dohCacheEntry
	flights       map[string]*dohFlight
	generation    uint64
	plainExchange func(context.Context, *mdns.Msg) (*mdns.Msg, string, error)
}

func newDoHTransport(dialContext func(context.Context, string, string) (net.Conn, error), serverName string) *http.Transport {
	if dialContext == nil {
		dialContext = (&net.Dialer{
			Timeout:   dohDialTimeout,
			KeepAlive: 30 * time.Second,
		}).DialContext
	}
	tr := &http.Transport{
		Proxy:                 nil,
		DialContext:           dialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          8,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   dohDialTimeout,
		ExpectContinueTimeout: 1 * time.Second,
		ResponseHeaderTimeout: dohDialTimeout,
	}
	if serverName != "" {
		tr.MaxIdleConns = 2
		tr.TLSClientConfig = &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: serverName,
		}
	}
	return tr
}

// NewDoHClient builds a bootstrap encrypted DNS client with tiered DoH and DoT
// upstreams.
func NewDoHClient(poison *PoisonSet) *DoHClient {
	if poison == nil {
		poison = DefaultPoisonSet()
	}
	return &DoHClient{
		endpoints:    append([]string(nil), defaultDoHEndpoints...),
		altEndpoints: append([]encryptedEndpoint(nil), defaultAltDoHEndpoints...),
		dotEndpoints: append([]encryptedEndpoint(nil), defaultDoTEndpoints...),
		client: &http.Client{
			Timeout:   dohExchangeBudget,
			Transport: newDoHTransport(nil, ""),
		},
		poison:    poison,
		mode:      "doh",
		transport: TransportDoHPrimary,
		preferred: defaultDoHEndpoints[0],
		skipBase:  dohSkipCooldown,
		skipMax:   dohSkipMaxCooldown,
	}
}

func (c *DoHClient) now() time.Time {
	if c.nowFn != nil {
		return c.nowFn()
	}
	return time.Now()
}

// Poison returns the fingerprint set shared with the stub.
func (c *DoHClient) Poison() *PoisonSet { return c.poison }

// PreferredEndpoint is the upstream tried first on the next query.
func (c *DoHClient) PreferredEndpoint() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.preferred
}

// PoisonHits returns how many answers matched censorship fingerprints.
func (c *DoHClient) PoisonHits() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.poisoned
}

// Mode returns the current encrypted DNS posture for diagnostics and status.
func (c *DoHClient) Mode() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.probing {
		return "recovering"
	}
	if !c.skipUntil.IsZero() && c.now().Before(c.skipUntil) {
		return "plain_skip"
	}
	if c.mode == "" {
		return "doh"
	}
	return c.mode
}

// Transport reports the active encrypted or fallback transport class.
func (c *DoHClient) Transport() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.skipUntil.IsZero() && c.now().Before(c.skipUntil) {
		return TransportPlain
	}
	if c.transport == "" {
		return TransportDoHPrimary
	}
	return c.transport
}

// LastErrorClass returns a safe, PII-free error class for the latest encrypted
// DNS failure, cleared once encrypted resolution succeeds.
func (c *DoHClient) LastErrorClass() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lastErrorClass
}

type dohResult struct {
	resp *mdns.Msg
	ep   encryptedEndpoint
	err  error
}

func (c *DoHClient) noteSuccess(gen uint64, ep encryptedEndpoint) {
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if gen != c.probeGen {
		return
	}
	c.closeCircuitLocked()
	if ep.Transport != "" {
		c.transport = ep.Transport
	} else {
		c.transport = TransportDoHPrimary
	}
	c.lastErrorClass = ""
	if ep.ID != "" {
		c.preferred = ep.ID
		if len(c.endpoints) > 0 && ep.ID == c.endpoints[0] {
			c.retryPrimary = time.Time{}
		} else if c.retryPrimary.IsZero() {
			c.retryPrimary = now.Add(dohRetryPrimaryAfter)
		}
	}
}

func (c *DoHClient) nextSkipDurationLocked() time.Duration {
	base := c.skipBase
	if base <= 0 {
		base = dohSkipCooldown
	}
	maxDur := c.skipMax
	if maxDur <= 0 {
		maxDur = dohSkipMaxCooldown
	}
	d := base << c.skipBackoff
	if d > maxDur || d <= 0 {
		return maxDur
	}
	return d
}

func (c *DoHClient) closeCircuitLocked() {
	c.failStreak, c.failSince, c.failLast = 0, time.Time{}, time.Time{}
	c.skipBackoff, c.skipUntil = 0, time.Time{}
	c.mode = "doh"
}

// noteFailure records an encrypted attempt that began at started. Lookups that
// fail side by side are one event: they all met the same moment of the line.
func (c *DoHClient) noteFailure(gen uint64, started time.Time, err error) {
	now := c.now()
	c.mu.Lock()
	if gen != c.probeGen || c.failStreak > 0 && started.Before(c.failLast) {
		c.mu.Unlock()
		return
	}
	if c.failStreak == 0 || started.Sub(c.failLast) > dohFailStale {
		c.failStreak, c.failSince = 0, started
	}
	c.failStreak++
	c.failLast = now
	c.lastErrorClass = classifyDNSError(err)
	old := c.renewConnectionsLocked()
	c.mu.Unlock()
	for _, cli := range old {
		cli.CloseIdleConnections()
	}
}

// renewConnectionsLocked makes the next attempt dial again. A connection kept
// from before an outage can stay silent although the line works.
func (c *DoHClient) renewConnectionsLocked() (old []*http.Client) {
	renew := func(cli *http.Client) *http.Client {
		tr, ok := cli.Transport.(*http.Transport)
		if !ok {
			return cli
		}
		old = append(old, cli)
		return &http.Client{Timeout: cli.Timeout, Transport: tr.Clone()}
	}
	c.client = renew(c.client)
	for id, cli := range c.pinnedClients {
		c.pinnedClients[id] = renew(cli)
	}
	return old
}

// notePlainWorks runs when the line answered a plain query while encrypted DNS
// kept failing. Only that separates a block from a missing network.
func (c *DoHClient) notePlainWorks(gen uint64) {
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if gen != c.probeGen || !c.skipUntil.IsZero() ||
		c.failStreak < dohFailThreshold || now.Sub(c.failSince) < dohFailWindow {
		return
	}
	cooldown := c.nextSkipDurationLocked()
	c.skipUntil = now.Add(cooldown)
	c.mode = "plain_skip"
	c.transport = TransportPlain
	slog.Warn("dns: encrypted circuit open, plain UDP for cooldown",
		"streak", c.failStreak, "cooldown", cooldown.String(), "class", c.lastErrorClass)
}

type fallbackResult struct {
	resp *mdns.Msg
	ep   string
	err  error
}

// exchangeWithFallback answers from encrypted DNS and uses plain UDP only when
// a second encrypted try, sent together with the plain query, fails as well.
// A line that has just come back answers both, and the encrypted answer wins.
func (c *DoHClient) exchangeWithFallback(ctx context.Context, msg *mdns.Msg) (resp *mdns.Msg, ep string, plain bool, err error) {
	c.mu.Lock()
	gen := c.probeGen
	c.mu.Unlock()
	resp, ep, err = c.Exchange(ctx, msg)
	if err == nil || ctx.Err() != nil {
		return resp, ep, false, err
	}
	if errors.Is(err, errCircuitOpen) {
		resp, ep, err = c.exchangePlain(ctx, msg)
		return resp, ep, true, err
	}

	run := func(ctx context.Context, exchange func(context.Context, *mdns.Msg) (*mdns.Msg, string, error)) <-chan fallbackResult {
		ch := make(chan fallbackResult, 1)
		go func() {
			resp, ep, err := exchange(ctx, msg)
			ch <- fallbackResult{resp, ep, err}
		}()
		return ch
	}
	started := c.now()
	confirmCtx, cancelConfirm := context.WithTimeout(ctx, dohConfirmBudget)
	defer cancelConfirm()
	plainCtx, cancelPlain := context.WithCancel(ctx)
	defer cancelPlain()
	confirmCh, plainCh := run(confirmCtx, c.Exchange), run(plainCtx, c.exchangePlain)

	confirm := <-confirmCh
	if confirm.err == nil {
		return confirm.resp, confirm.ep, false, nil
	}
	if !errors.Is(confirm.err, errCircuitOpen) && ctx.Err() == nil {
		c.noteFailure(gen, started, confirm.err)
	}
	answer := <-plainCh
	if answer.err != nil {
		return nil, "", true, fmt.Errorf("DoH failed (%v); plain DNS: %w", confirm.err, answer.err)
	}
	c.notePlainWorks(gen)
	return answer.resp, answer.ep, true, nil
}

func (c *DoHClient) shouldSkip() bool {
	now := c.now()
	c.mu.Lock()
	if c.skipUntil.IsZero() {
		c.mu.Unlock()
		return false
	}
	if now.Before(c.skipUntil) {
		c.mu.Unlock()
		return true
	}
	// Cooldown elapsed: keep user queries fast while one background probe tests
	// whether encrypted DNS has recovered.
	if c.probing {
		c.mu.Unlock()
		return true
	}
	c.probing = true
	c.mode = "recovering"
	gen := c.probeGen
	ctx, cancel := context.WithTimeout(context.Background(), dohExchangeBudget)
	c.probeCancel = cancel
	c.mu.Unlock()
	go c.runRecoveryProbe(ctx, cancel, gen)
	return true
}

func (c *DoHClient) runRecoveryProbe(ctx context.Context, cancel context.CancelFunc, gen uint64) {
	defer cancel()
	q := new(mdns.Msg)
	q.SetQuestion("example.com.", mdns.TypeA)
	q.RecursionDesired = true
	packed, err := q.Pack()
	if err != nil {
		c.finishRecoveryProbe(gen, encryptedEndpoint{}, err)
		return
	}
	_, ep, err := c.exchangeEncrypted(ctx, packed, true)
	c.finishRecoveryProbe(gen, ep, err)
}

func (c *DoHClient) finishRecoveryProbe(gen uint64, ep encryptedEndpoint, err error) {
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if gen != c.probeGen {
		return
	}
	c.probing = false
	c.probeCancel = nil
	if err == nil {
		c.closeCircuitLocked()
		c.lastErrorClass = ""
		if ep.Transport != "" {
			c.transport = ep.Transport
		} else {
			c.transport = TransportDoHPrimary
		}
		if ep.ID != "" {
			c.preferred = ep.ID
			if len(c.endpoints) > 0 && ep.ID == c.endpoints[0] {
				c.retryPrimary = time.Time{}
			} else {
				c.retryPrimary = now.Add(dohRetryPrimaryAfter)
			}
		}
		slog.Info("dns: encrypted DNS recovered", "transport", c.transport, "provider", ep.Provider)
		return
	}
	c.lastErrorClass = classifyDNSError(err)
	if c.skipBackoff < dohSkipMaxShift {
		c.skipBackoff++
	}
	cooldown := c.nextSkipDurationLocked()
	c.skipUntil = now.Add(cooldown)
	c.mode = "plain_skip"
	c.transport = TransportPlain
	slog.Debug("dns: encrypted recovery probe failed, extending cooldown",
		"cooldown", cooldown.String(), "class", c.lastErrorClass)
}

func (c *DoHClient) allTiers() (primary, alt, dot []encryptedEndpoint) {
	primary = make([]encryptedEndpoint, 0, len(c.endpoints))
	for _, raw := range c.endpoints {
		primary = append(primary, primaryEndpointFromURL(raw))
	}
	if len(c.altEndpoints) > 0 {
		alt = append([]encryptedEndpoint(nil), c.altEndpoints...)
	}
	if len(c.dotEndpoints) > 0 {
		dot = append([]encryptedEndpoint(nil), c.dotEndpoints...)
	}
	return primary, alt, dot
}

// exchange queries the preferred encrypted endpoint first, then hedges through
// primary DoH, alternative DoH, and DoT tiers before returning an error.
func (c *DoHClient) exchange(ctx context.Context, packed []byte) (*mdns.Msg, string, error) {
	if c.shouldSkip() {
		return nil, "", errCircuitOpen
	}
	resp, ep, err := c.exchangeEncrypted(ctx, packed, false)
	if err != nil {
		return nil, "", err
	}
	return resp, ep.ID, nil
}

func (c *DoHClient) exchangeEncrypted(ctx context.Context, packed []byte, probe bool) (*mdns.Msg, encryptedEndpoint, error) {
	primary, alt, dot := c.allTiers()
	total := len(primary) + len(alt) + len(dot)
	if total == 0 {
		return nil, encryptedEndpoint{}, fmt.Errorf("no encrypted DNS endpoints configured")
	}

	ctx, cancel := context.WithTimeout(ctx, dohExchangeBudget)
	defer cancel()

	started := c.now()
	c.mu.Lock()
	gen := c.probeGen
	prevPreferred := ""
	if len(c.endpoints) > 0 && !c.retryPrimary.IsZero() && !c.now().Before(c.retryPrimary) {
		if c.preferred != c.endpoints[0] {
			prevPreferred = c.preferred
		}
		c.preferred = c.endpoints[0]
		c.retryPrimary = time.Time{}
	}
	preferredID := c.preferred
	c.mu.Unlock()

	var preferredEP *encryptedEndpoint
	var tier1, tier2, tier3 []encryptedEndpoint
	var prevWorking *encryptedEndpoint
	assign := func(list []encryptedEndpoint, dst *[]encryptedEndpoint) {
		for _, ep := range list {
			epCopy := ep
			if preferredEP == nil && epCopy.ID == preferredID {
				preferredEP = &epCopy
				continue
			}
			if prevPreferred != "" && prevWorking == nil && epCopy.ID == prevPreferred {
				prevWorking = &epCopy
				continue
			}
			*dst = append(*dst, epCopy)
		}
	}
	assign(primary, &tier1)
	assign(alt, &tier2)
	assign(dot, &tier3)

	// If a previously working secondary/DoT endpoint was displaced only for a
	// periodic primary retry, hedge it alongside Tier 1 so a still-blocked
	// primary adds at most 150 ms.
	if prevWorking != nil {
		tier1 = append([]encryptedEndpoint{*prevWorking}, tier1...)
	}

	// If the preferred endpoint already lives in Tier 2 or Tier 3, promote its
	// siblings ahead of blocked Tier 1 so failover stays fast.
	if preferredEP != nil && preferredEP.Transport == TransportDoHAlt {
		tier1, tier2 = append(tier2, tier1...), nil
	} else if preferredEP != nil && preferredEP.Transport == TransportDoT {
		tier1, tier2, tier3 = tier3, tier1, tier2
	}

	ch := make(chan dohResult, total)
	inFlight := 0
	launch := func(list []encryptedEndpoint) {
		for _, ep := range list {
			inFlight++
			go func(ep encryptedEndpoint) {
				resp, err := c.exchangeOne(ctx, ep, packed)
				ch <- dohResult{resp: resp, ep: ep, err: err}
			}(ep)
		}
	}

	tier1Launched := false
	tier2Launched := false
	tier3Launched := false

	launchTier1 := func() {
		if tier1Launched {
			return
		}
		tier1Launched = true
		launch(tier1)
		tier1 = nil
	}
	launchTier2 := func() {
		if tier2Launched {
			return
		}
		tier2Launched = true
		launch(tier2)
		tier2 = nil
	}
	launchTier3 := func() {
		if tier3Launched {
			return
		}
		tier3Launched = true
		launch(tier3)
		tier3 = nil
	}

	if preferredEP != nil {
		launch([]encryptedEndpoint{*preferredEP})
	} else {
		launchTier1()
		if len(tier1) == 0 && inFlight == 0 {
			launchTier2()
		}
		if inFlight == 0 {
			launchTier3()
		}
	}

	t1 := time.NewTimer(dohPrimaryHedgeDelay)
	defer t1.Stop()
	t2 := time.NewTimer(dohAltHedgeDelay)
	defer t2.Stop()
	t3 := time.NewTimer(dohDoTHedgeDelay)
	defer t3.Stop()

	var lastErr error
	remaining := total
	for remaining > 0 {
		select {
		case <-t1.C:
			launchTier1()
			if inFlight == 0 {
				launchTier2()
			}
			if inFlight == 0 {
				launchTier3()
			}
		case <-t2.C:
			launchTier1()
			launchTier2()
			if inFlight == 0 {
				launchTier3()
			}
		case <-t3.C:
			launchTier1()
			launchTier2()
			launchTier3()
		case <-ctx.Done():
			if lastErr == nil {
				lastErr = ctx.Err()
			}
			if !probe && ctx.Err() != context.Canceled {
				c.noteFailure(gen, started, lastErr)
			}
			return nil, encryptedEndpoint{}, fmt.Errorf("encrypted DNS timeout: %w", lastErr)
		case r := <-ch:
			remaining--
			inFlight--
			if r.err != nil {
				lastErr = r.err
				// Escalate immediately when the current wave has no active attempts left.
				if !tier1Launched {
					launchTier1()
				}
				if inFlight == 0 && !tier2Launched {
					launchTier2()
				}
				if inFlight == 0 && !tier3Launched {
					launchTier3()
				}
				continue
			}
			cancel() // stop siblings
			if !probe {
				c.noteSuccess(gen, r.ep)
			}
			return r.resp, r.ep, nil
		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("all encrypted DNS endpoints failed")
	}
	if !probe && ctx.Err() != context.Canceled {
		c.noteFailure(gen, started, lastErr)
	}
	return nil, encryptedEndpoint{}, lastErr
}

func (c *DoHClient) httpClientFor(ep encryptedEndpoint) *http.Client {
	c.mu.Lock()
	defer c.mu.Unlock()
	if ep.DialIP == "" {
		return c.client
	}
	if c.pinnedClients == nil {
		c.pinnedClients = make(map[string]*http.Client)
	}
	if existing, ok := c.pinnedClients[ep.ID]; ok {
		return existing
	}
	port := ep.Port
	if port == "" {
		port = "443"
	}
	dialTarget := net.JoinHostPort(ep.DialIP, port)
	network := "tcp4"
	if ip := net.ParseIP(ep.DialIP); ip != nil && ip.To4() == nil {
		network = "tcp6"
	}
	dialer := &net.Dialer{
		Timeout:   dohDialTimeout,
		KeepAlive: 30 * time.Second,
	}
	tr := newDoHTransport(func(ctx context.Context, _, _ string) (net.Conn, error) {
		return dialer.DialContext(ctx, network, dialTarget)
	}, ep.ServerName)
	cli := &http.Client{
		Timeout:   dohExchangeBudget,
		Transport: tr,
	}
	c.pinnedClients[ep.ID] = cli
	return cli
}

func (c *DoHClient) exchangeOne(ctx context.Context, ep encryptedEndpoint, packed []byte) (*mdns.Msg, error) {
	if ep.IsDoT {
		return c.exchangeDoT(ctx, ep, packed)
	}
	return c.exchangeDoH(ctx, ep, packed)
}

func (c *DoHClient) exchangeDoH(ctx context.Context, ep encryptedEndpoint, packed []byte) (*mdns.Msg, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ep.URL, bytes.NewReader(packed))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	req.Header.Set("User-Agent", "offveil-core/doh")

	res, err := c.httpClientFor(ep).Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", ep.ID, err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 65536))
	if err != nil {
		return nil, fmt.Errorf("%s read: %w", ep.ID, err)
	}
	if res.StatusCode != http.StatusOK {
		return nil, &dohStatusError{endpoint: ep.ID, code: res.StatusCode}
	}
	out := new(mdns.Msg)
	if err := out.Unpack(body); err != nil {
		return nil, fmt.Errorf("%s unpack: %w", ep.ID, err)
	}
	if age, err := strconv.ParseUint(res.Header.Get("Age"), 10, 32); err == nil {
		ageDNSResponse(out, uint32(age))
	}
	return out, nil
}

func (c *DoHClient) exchangeDoT(ctx context.Context, ep encryptedEndpoint, packed []byte) (*mdns.Msg, error) {
	msg := new(mdns.Msg)
	if err := msg.Unpack(packed); err != nil {
		return nil, fmt.Errorf("%s pack: %w", ep.ID, err)
	}
	if c.dotExchange != nil {
		return c.dotExchange(ctx, ep, msg)
	}
	port := ep.Port
	if port == "" {
		port = "853"
	}
	addr := net.JoinHostPort(ep.DialIP, port)
	client := &mdns.Client{
		Net:     "tcp-tls",
		Timeout: dohExchangeBudget,
		Dialer:  &net.Dialer{Timeout: dohDialTimeout},
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: ep.ServerName,
		},
	}
	resp, _, err := client.ExchangeContext(ctx, msg, addr)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", ep.ID, err)
	}
	if resp == nil {
		return nil, fmt.Errorf("%s: empty DoT response", ep.ID)
	}
	return resp, nil
}

type dohStatusError struct {
	endpoint string
	code     int
}

func (e *dohStatusError) Error() string {
	return fmt.Sprintf("%s: HTTP %d", e.endpoint, e.code)
}

func classifyDNSError(err error) string {
	if err == nil {
		return ""
	}
	var statusErr *dohStatusError
	if errors.As(err, &statusErr) {
		return "http_status"
	}
	var netErr net.Error
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()) {
		return "timeout"
	}
	var certErr x509.UnknownAuthorityError
	var hostErr x509.HostnameError
	var invalidErr x509.CertificateInvalidError
	var recErr tls.RecordHeaderError
	if errors.As(err, &certErr) || errors.As(err, &hostErr) || errors.As(err, &invalidErr) || errors.As(err, &recErr) {
		return "tls"
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return "eof"
	}
	low := strings.ToLower(err.Error())
	switch {
	case strings.Contains(low, "timeout") || strings.Contains(low, "deadline exceeded"):
		return "timeout"
	case strings.Contains(low, "refused"):
		return "refused"
	case strings.Contains(low, "reset") || strings.Contains(low, "forcibly closed"):
		return "reset"
	case strings.Contains(low, "tls") || strings.Contains(low, "x509") || strings.Contains(low, "certificate"):
		return "tls"
	case strings.Contains(low, "unreachable"):
		return "unreachable"
	case strings.Contains(low, "eof"):
		return "eof"
	default:
		return "other"
	}
}

// LookupA resolves A records via encrypted DNS. Poison answers are rejected.
func (c *DoHClient) LookupA(ctx context.Context, host string) ([]netip.Addr, error) {
	resp, ep, err := c.Exchange(ctx, questionA(host))
	if err != nil {
		return nil, err
	}
	addrs, err := c.addressesA(host, "doh:"+ep, resp)
	if err != nil {
		return nil, err
	}
	slog.Debug("doh: lookup ok", "host", host, "via", ep, "addrs", len(addrs))
	return addrs, nil
}

func questionA(host string) *mdns.Msg {
	msg := new(mdns.Msg)
	msg.SetQuestion(mdns.Fqdn(host), mdns.TypeA)
	msg.RecursionDesired = true
	return msg
}

func (c *DoHClient) addressesA(host, via string, resp *mdns.Msg) ([]netip.Addr, error) {
	if resp.Rcode != mdns.RcodeSuccess && resp.Rcode != mdns.RcodeNameError {
		return nil, fmt.Errorf("DNS %s rcode=%d", via, resp.Rcode)
	}
	var addrs []netip.Addr
	for _, rr := range resp.Answer {
		a, ok := rr.(*mdns.A)
		if !ok {
			continue
		}
		ip4 := a.A.To4()
		if ip4 == nil {
			continue
		}
		addr := netip.AddrFrom4([4]byte(ip4))
		if id, hit := c.poison.Match(addr); hit {
			c.mu.Lock()
			c.poisoned++
			c.mu.Unlock()
			return nil, &PoisonError{Host: host, Addr: addr, ID: id, Via: via, Class: "dns_poison"}
		}
		addrs = append(addrs, addr)
	}
	return addrs, nil
}

// LookupAWithFallback tries encrypted DNS first; on failure uses plain UDP to
// public resolvers (not the system resolver - that loops into our stub).
func (c *DoHClient) LookupAWithFallback(ctx context.Context, host string) ([]netip.Addr, error) {
	msg := questionA(host)
	resp, ep, plain, err := c.exchangeWithFallback(ctx, msg)
	if err != nil {
		return nil, err
	}
	if !plain {
		addrs, err := c.addressesA(host, "doh:"+ep, resp)
		var poison *PoisonError
		if err == nil || errors.As(err, &poison) {
			return addrs, err
		}
		// The encrypted resolver answered with an error code of its own.
		if resp, ep, err = c.exchangePlain(ctx, msg); err != nil {
			return nil, err
		}
	}
	addrs, err := c.addressesA(host, "plain:"+ep, resp)
	if err != nil {
		return nil, err
	}
	slog.Info("dns: using plain UDP (encrypted DNS unavailable)", "host", host, "via", ep, "addrs", len(addrs))
	return addrs, nil
}

// SupportsHTTP3 checks whether host advertises HTTP/3 (h3) in its DNS HTTPS
// or SVCB record via encrypted DNS. Errors or missing records return false.
func (c *DoHClient) SupportsHTTP3(ctx context.Context, host string) (bool, error) {
	msg := new(mdns.Msg)
	msg.SetQuestion(mdns.Fqdn(host), mdns.TypeHTTPS)
	msg.RecursionDesired = true

	resp, _, err := c.Exchange(ctx, msg)
	if err != nil {
		return false, err
	}
	if resp == nil || resp.Rcode != mdns.RcodeSuccess {
		return false, nil
	}
	for _, rr := range resp.Answer {
		var values []mdns.SVCBKeyValue
		switch r := rr.(type) {
		case *mdns.HTTPS:
			values = r.Value
		case *mdns.SVCB:
			values = r.Value
		default:
			continue
		}
		for _, kv := range values {
			alpn, ok := kv.(*mdns.SVCBAlpn)
			if !ok {
				continue
			}
			for _, proto := range alpn.Alpn {
				low := strings.ToLower(proto)
				if low == "h3" || strings.HasPrefix(low, "h3-") {
					return true, nil
				}
			}
		}
	}
	return false, nil
}

// PreferredProvider reports a fixed label, never a custom resolver URL.
func (c *DoHClient) PreferredProvider() string {
	return providerForID(c.PreferredEndpoint(), c.altEndpoints, c.dotEndpoints)
}
