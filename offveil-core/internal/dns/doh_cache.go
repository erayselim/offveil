package dns

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"time"

	mdns "github.com/miekg/dns"
)

const (
	dohCacheEntries = 1024
	dohCacheMaxTTL  = 5 * time.Minute
	dohCacheMaxSize = 4096
)

type dohCacheEntry struct {
	response *mdns.Msg
	endpoint string
	stored   time.Time
	expires  time.Time
}

type dohFlight struct {
	done       chan struct{}
	cancel     context.CancelFunc
	waiters    int
	generation uint64
	response   *mdns.Msg
	endpoint   string
	err        error
}

// Exchange coalesces identical questions and briefly caches positive, clean
// answers. Full wire questions (including flags/EDNS) are keyed without the ID.
// Every caller gets a private copy with its own ID and can cancel independently.
func (c *DoHClient) Exchange(ctx context.Context, msg *mdns.Msg) (*mdns.Msg, string, error) {
	return c.exchangeShared(ctx, msg, false)
}

// Only in-flight UDP work is shared. Plain answers remain uncached so they
// cannot delay DoH recovery or persist an upstream censorship response.
func (c *DoHClient) exchangePlain(ctx context.Context, msg *mdns.Msg) (*mdns.Msg, string, error) {
	return c.exchangeShared(ctx, msg, true)
}

func (c *DoHClient) plain(ctx context.Context, msg *mdns.Msg) (*mdns.Msg, string, error) {
	if c.plainExchange != nil {
		return c.plainExchange(ctx, msg)
	}
	return ExchangePlain(ctx, msg, nil)
}

func (c *DoHClient) exchangeShared(ctx context.Context, msg *mdns.Msg, plain bool) (*mdns.Msg, string, error) {
	if err := ctx.Err(); err != nil {
		return nil, "", err
	}
	if msg == nil {
		return nil, "", fmt.Errorf("nil DNS question")
	}
	query := msg.Copy()
	share := query.Opcode == mdns.OpcodeQuery && !query.Response && len(query.Question) == 1 && query.IsTsig() == nil
	if share {
		query.Id = 0
	}
	packed, err := query.Pack()
	if err != nil {
		return nil, "", fmt.Errorf("pack: %w", err)
	}
	if !share {
		if plain {
			return c.plain(ctx, query)
		}
		return c.exchange(ctx, packed)
	}
	key := "doh:" + string(packed)
	budget := dohExchangeBudget
	if plain {
		key = "plain:" + string(packed)
		budget = plainUDPBudget
	}
	now := c.now()
	c.queriesMu.Lock()
	if cached, ok := c.cache[key]; !plain && ok {
		if now.Before(cached.expires) {
			out := cached.response.Copy()
			ageDNSResponse(out, uint32(now.Sub(cached.stored)/time.Second))
			out.Id = msg.Id
			c.queriesMu.Unlock()
			return out, cached.endpoint, nil
		}
		delete(c.cache, key)
	}
	flight := c.flights[key]
	if flight == nil {
		// A short-lived caller must not cancel another caller's DNS resolution.
		work, cancel := context.WithTimeout(context.WithoutCancel(ctx), budget)
		flight = &dohFlight{done: make(chan struct{}), cancel: cancel, generation: c.generation}
		if c.flights == nil {
			c.flights = make(map[string]*dohFlight)
		}
		c.flights[key] = flight
		go c.resolveFlight(work, key, packed, query, flight, plain)
	}
	flight.waiters++
	c.queriesMu.Unlock()
	defer c.releaseFlight(key, flight)

	select {
	case <-ctx.Done():
		return nil, "", ctx.Err()
	case <-flight.done:
		if flight.response == nil {
			return nil, flight.endpoint, flight.err
		}
		out := flight.response.Copy()
		out.Id = msg.Id
		return out, flight.endpoint, flight.err
	}
}

func (c *DoHClient) resolveFlight(ctx context.Context, key string, packed []byte, query *mdns.Msg, f *dohFlight, plain bool) {
	defer f.cancel()
	var response *mdns.Msg
	var endpoint string
	var err error
	if plain {
		response, endpoint, err = c.plain(ctx, query)
	} else {
		response, endpoint, err = c.exchange(ctx, packed)
	}
	c.queriesMu.Lock()
	defer c.queriesMu.Unlock()
	f.response, f.endpoint, f.err = response, endpoint, err
	if c.flights[key] == f {
		delete(c.flights, key)
	}
	if !plain && err == nil && ctx.Err() == nil && f.generation == c.generation {
		if ttl := cacheableTTL(query, response, c.poison); ttl > 0 {
			now := c.now()
			if c.cache == nil {
				c.cache = make(map[string]dohCacheEntry, 64)
			}
			// Only scan for expired/oldest eviction when the cache reaches capacity.
			if len(c.cache) >= dohCacheEntries {
				var oldestKey string
				var oldest time.Time
				for k, entry := range c.cache {
					if !now.Before(entry.expires) {
						delete(c.cache, k)
						continue
					}
					if oldest.IsZero() || entry.expires.Before(oldest) {
						oldestKey, oldest = k, entry.expires
					}
				}
				if len(c.cache) >= dohCacheEntries && oldestKey != "" {
					delete(c.cache, oldestKey)
				}
			}
			c.cache[key] = dohCacheEntry{response.Copy(), endpoint, now, now.Add(ttl)}
		}
	}
	close(f.done)
}

func (c *DoHClient) releaseFlight(key string, f *dohFlight) {
	c.queriesMu.Lock()
	defer c.queriesMu.Unlock()
	f.waiters--
	if f.waiters == 0 {
		if c.flights[key] == f {
			delete(c.flights, key)
		}
		f.cancel()
	}
}

// networkGeneration changes whenever the engine reports a network change.
func (c *DoHClient) networkGeneration() uint64 {
	c.queriesMu.Lock()
	defer c.queriesMu.Unlock()
	return c.generation
}

// ResetCache also detaches old in-flight requests and cancels any background
// recovery probe so old results cannot contaminate the new network's state.
func (c *DoHClient) ResetCache() {
	c.queriesMu.Lock()
	c.generation++
	c.cache = nil
	c.flights = nil
	c.queriesMu.Unlock()
	c.mu.Lock()
	c.probeGen++
	probeCancel := c.probeCancel
	c.probeCancel = nil
	c.probing = false
	c.retryPrimary = time.Time{}
	if len(c.endpoints) > 0 {
		c.preferred = c.endpoints[0]
	}
	c.closeCircuitLocked()
	c.transport = TransportDoHPrimary
	c.lastErrorClass = ""
	c.mu.Unlock()
	if probeCancel != nil {
		probeCancel()
	}
}

// Close releases cached answers, in-flight work and idle HTTPS connections.
func (c *DoHClient) Close() {
	c.queriesMu.Lock()
	for _, flight := range c.flights {
		flight.cancel()
	}
	c.queriesMu.Unlock()
	c.ResetCache()
	c.mu.Lock()
	pinned := make([]*http.Client, 0, len(c.pinnedClients)+1)
	pinned = append(pinned, c.client)
	for _, cli := range c.pinnedClients {
		pinned = append(pinned, cli)
	}
	c.pinnedClients = nil
	c.mu.Unlock()
	for _, cli := range pinned {
		cli.CloseIdleConnections()
	}
}

func cacheableTTL(query, response *mdns.Msg, poison *PoisonSet) time.Duration {
	if response == nil || !response.Response || response.Truncated || response.IsTsig() != nil ||
		response.Opcode != query.Opcode || response.Rcode != mdns.RcodeSuccess ||
		len(response.Question) != 1 || len(response.Answer) == 0 || response.Len() > dohCacheMaxSize {
		return 0
	}
	q, r := query.Question[0], response.Question[0]
	if !strings.EqualFold(q.Name, r.Name) || q.Qtype != r.Qtype || q.Qclass != r.Qclass {
		return 0
	}
	// Never persist censorship fingerprints, SERVFAIL, NXDOMAIN or empty answers.
	for _, rr := range response.Answer {
		if a, ok := rr.(*mdns.A); ok {
			if ip, valid := netip.AddrFromSlice(a.A); valid {
				if _, poisoned := poison.Match(ip.Unmap()); poisoned {
					return 0
				}
			}
		}
	}
	ttl := dohCacheMaxTTL
	for _, section := range [][]mdns.RR{response.Answer, response.Ns, response.Extra} {
		for _, rr := range section {
			if rr.Header().Rrtype == mdns.TypeOPT {
				continue
			}
			if t := time.Duration(rr.Header().Ttl) * time.Second; t < ttl {
				ttl = t
			}
		}
	}
	return ttl
}

func ageDNSResponse(response *mdns.Msg, age uint32) {
	for _, section := range [][]mdns.RR{response.Answer, response.Ns, response.Extra} {
		for _, rr := range section {
			if rr.Header().Rrtype == mdns.TypeOPT {
				continue
			}
			if rr.Header().Ttl > age {
				rr.Header().Ttl -= age
			} else {
				rr.Header().Ttl = 0
			}
		}
	}
}
