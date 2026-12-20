package dns_test

import (
	"context"
	"os"
	"testing"
	"time"

	offdns "github.com/erayselim/offveil/offveil-core/internal/dns"
)

func TestDoHLookupCloudflare(t *testing.T) {
	if os.Getenv("OFFVEIL_NET_TEST") == "" {
		t.Skip("set OFFVEIL_NET_TEST=1 for live DoH")
	}
	c := offdns.NewDoHClient(offdns.DefaultPoisonSet())
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	firstStart := time.Now()
	addrs, err := c.LookupA(ctx, "cloudflare.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(addrs) == 0 {
		t.Fatal("expected A records")
	}
	t.Logf("cloudflare.com → %v (took=%v mode=%s transport=%s provider=%s)",
		addrs, time.Since(firstStart).Round(time.Millisecond), c.Mode(), c.Transport(), c.PreferredProvider())

	warmStart := time.Now()
	warmAddrs, err := c.LookupA(ctx, "example.com")
	if err != nil {
		t.Fatalf("warm lookup failed: %v", err)
	}
	if len(warmAddrs) == 0 {
		t.Fatal("expected A records for example.com")
	}
	t.Logf("example.com → %v (warm=%v mode=%s transport=%s provider=%s)",
		warmAddrs, time.Since(warmStart).Round(time.Millisecond), c.Mode(), c.Transport(), c.PreferredProvider())
}
