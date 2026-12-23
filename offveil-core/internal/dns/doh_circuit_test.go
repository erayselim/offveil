package dns

import (
	"context"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
)

func TestDoHCircuitOpensAfterFailures(t *testing.T) {
	c := NewDoHClient(DefaultPoisonSet())
	t.Cleanup(c.Close)
	c.endpoints = []string{"https://127.0.0.1:1/dns-query"}
	c.altEndpoints = nil
	c.dotEndpoints = nil
	c.preferred = c.endpoints[0]

	msg := new(mdns.Msg)
	msg.SetQuestion("example.com.", mdns.TypeA)

	c.plainExchange = func(_ context.Context, q *mdns.Msg) (*mdns.Msg, string, error) {
		return dnsAnswer(q, "203.0.113.89", 60), "plain-test", nil
	}
	clock := time.Now()
	c.nowFn = func() time.Time { return clock }
	for range dohFailThreshold {
		if _, _, plain, err := c.exchangeWithFallback(context.Background(), msg); err != nil || !plain {
			t.Fatalf("plain=%v err=%v", plain, err)
		}
		clock = clock.Add(dohFailWindow)
	}
	if c.Mode() != "plain_skip" {
		t.Fatalf("mode=%q want plain_skip", c.Mode())
	}

	start := time.Now()
	_, _, err := c.Exchange(context.Background(), msg)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected skip error")
	}
	if elapsed > 200*time.Millisecond {
		t.Fatalf("circuit skip should be instant, took %v", elapsed)
	}
}
