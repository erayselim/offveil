package engine

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/erayselim/offveil/offveil-core/internal/capture"
	"github.com/erayselim/offveil/offveil-core/internal/desync"
	"github.com/erayselim/offveil/offveil-core/internal/netinfo"
	"github.com/erayselim/offveil/offveil-core/internal/tunnel"
)

// blockChatEverywhere makes a line on which neither a strategy nor a tunnel opens
// chat, and counts the attempts.
func blockChatEverywhere(e *Engine, gw *gatewayFixture) (scans, tunnels *atomic.Int32) {
	gw.set("chat.test", tunnel.FailEOF)
	scans, tunnels = new(atomic.Int32), new(atomic.Int32)
	e.scanDesync = func(context.Context, desync.ScanConfig) desync.ScanResult {
		scans.Add(1)
		time.Sleep(fixtureScanTime)
		return desync.ScanResult{Reason: "exhausted"}
	}
	e.prepareTunnel = func(context.Context, tunnel.Config, string) (tunnel.ProviderID, *tunnel.WARPProfile, []tunnel.EndpointTrial, error) {
		tunnels.Add(1)
		time.Sleep(fixturePrepareTime)
		return "", nil, nil, errors.New("no endpoint passed")
	}
	return scans, tunnels
}

func useChat(e *Engine) {
	g, now := e.groupLocked("chat"), time.Now()
	g.FirstLookup, g.LastLookup = now.Add(-groupUseSpan), now
}

func forgetUse(e *Engine) {
	for _, g := range e.groups {
		g.FirstLookup, g.LastLookup = time.Time{}, time.Time{}
	}
}

func impactOf(e *Engine, id string) string {
	e.Status()
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, g := range e.networkCheck.Groups {
		if g.ID == id {
			return g.Impact
		}
	}
	return "missing"
}

func TestBlockedGroupNobodyUsesStaysQuiet(t *testing.T) {
	var scans, tunnels *atomic.Int32
	inBubble(t, func(e *Engine, gw *gatewayFixture) {
		forgetUse(e)
		scans, tunnels = blockChatEverywhere(e, gw)
	}, func(e *Engine, _ *gatewayFixture) {
		for range 50 * 60 {
			time.Sleep(time.Second)
			if st := e.Status(); st.Summary != "Açık" || st.Transition != "" {
				t.Fatalf("an unused service is reported: %s %q", st.Summary, st.Transition)
			}
		}
		if chat := chatGroup(e); !chat.Unreachable || scans.Load() != 1 || tunnels.Load() != 1 {
			t.Fatalf("want one search ahead of use: scans=%d tunnels=%d group=%+v", scans.Load(), tunnels.Load(), chat)
		}

		// A page embeds something from it: many lookups, but all at once.
		for range 20 {
			e.observeDNSQuery("cdn.chat.test")
			time.Sleep(time.Second)
		}
		if st := e.Status(); st.Summary != "Açık" || impactOf(e, "chat") != "" {
			t.Fatalf("a single burst of lookups counts as use: %s", st.Summary)
		}

		// A program keeps asking. The last search is old, so a new one starts.
		time.Sleep(groupUseSpan)
		e.observeDNSQuery("chat.test")
		if st := e.Status(); st.Summary != "Sınırlı koruma" || impactOf(e, "chat") != ImpactDown {
			t.Fatalf("a blocked service in use is not reported: %s", st.Summary)
		}
		time.Sleep(3 * time.Second)
		synctest.Wait()
		if st := e.Status(); scans.Load() != 2 || st.Transition != "path_search" {
			t.Fatalf("use did not start a search: scans=%d transition=%q", scans.Load(), st.Transition)
		}

		// Nobody looks it up any more.
		time.Sleep(groupUseWindow + time.Minute)
		synctest.Wait()
		if st := e.Status(); st.Summary != "Açık" || impactOf(e, "chat") != "" {
			t.Fatalf("still reported after it fell out of use: %s", st.Summary)
		}
	})
}

func TestLookupOfAnotherServiceIsNotUse(t *testing.T) {
	e, _ := networkTestEngine(t)
	forgetUse(e)
	chat, now := e.groupLocked("chat"), time.Now()
	e.nowFn = func() time.Time { return now }
	for _, tc := range []struct {
		host string
		used bool
	}{
		{"notchat.test", false},
		{"chat.test.example.com", false},
		{"news.test", false},
		{"CHAT.test.", true},
	} {
		e.observeDNSQuery(tc.host)
		now = now.Add(groupUseSpan)
		e.observeDNSQuery(tc.host)
		if chat.inUse(now) != tc.used {
			t.Errorf("%s: in use = %v", tc.host, !tc.used)
		}
	}
}

// Two visits hours apart are two single lookups, not use.
func TestSpreadOutLookupsAreNotUse(t *testing.T) {
	e, _ := networkTestEngine(t)
	forgetUse(e)
	now := time.Now()
	e.nowFn = func() time.Time { return now }
	for range 3 {
		e.observeDNSQuery("chat.test")
		if e.groupLocked("chat").inUse(now) {
			t.Fatal("rare lookups count as use")
		}
		now = now.Add(groupUseWindow)
	}
}

// The bounded count of seen hosts must not hide that a group comes into use.
func TestUseIsNoticedAfterManyLookups(t *testing.T) {
	e, _ := networkTestEngine(t)
	forgetUse(e)
	for i := range expandMaxHosts + 1 {
		e.observeDNSQuery(fmt.Sprintf("host-%d.example.com", i))
	}
	e.observeDNSQuery("chat.test")
	if e.groupLocked("chat").LastLookup.IsZero() {
		t.Fatal("use went unnoticed")
	}
}

func TestHealthyGroupNobodyUsesIsProbedRarely(t *testing.T) {
	for _, used := range []bool{true, false} {
		e, _ := networkTestEngine(t)
		if !used {
			forgetUse(e)
		}
		var probes atomic.Int32
		e.tun = tunnel.NewFakeSession(tunnel.Info{Up: true}).WithProbe(func(host, _ string) tunnel.FailClass {
			if host == "chat.test" {
				probes.Add(1)
			}
			return tunnel.FailOK
		})
		rounds, now := 2*crisisEvery, time.Now()
		for i := range rounds {
			round(e, now.Add(time.Duration(i)*networkCheckInterval))
		}
		want := int32(rounds)
		if !used {
			want = 2
		}
		// Each round makes two handshakes: a default one and one with a retry.
		if got := probes.Load() / 2; got != want {
			t.Errorf("used=%v: probed in %d of %d rounds, want %d", used, got, rounds, want)
		}
	}
}

func TestFailingUpdaterDoesNotLimitTheStatus(t *testing.T) {
	const updater = "updates.chat.test"
	for _, tc := range []struct {
		name          string
		failing       []string
		summary, want string
	}{
		{"updater", []string{updater}, "Açık", ImpactPartial},
		{"other host", []string{"gateway.chat.test"}, "Sınırlı koruma", ImpactDown},
		{"updater and other host", []string{updater, "gateway.chat.test"}, "Sınırlı koruma", ImpactDown},
		{"main host", []string{"chat.test"}, "Sınırlı koruma", ImpactDown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inBubble(t, func(e *Engine, gw *gatewayFixture) {
				blockChatEverywhere(e, gw)
				gw.set("chat.test", tunnel.FailOK)
				for _, host := range tc.failing {
					gw.set(host, tunnel.FailEOF)
				}
				g := e.groupLocked("chat")
				g.Hosts, g.TLS12Hosts = []string{"chat.test", updater, "gateway.chat.test"}, []string{updater}
			}, func(e *Engine, _ *gatewayFixture) {
				time.Sleep(2 * time.Minute)
				synctest.Wait()
				if chat := chatGroup(e); !chat.Unreachable {
					t.Fatalf("fixture did not fail: %+v", chat)
				}
				if st := e.Status(); st.Summary != tc.summary || impactOf(e, "chat") != tc.want {
					t.Fatalf("summary=%s impact=%q", st.Summary, impactOf(e, "chat"))
				}
			})
		})
	}
}

// On some systems the fingerprint moves back and forth while the uplink stays the
// same. That must not forget which groups are blocked: the warning would blink and
// every move would start another search.
func TestFlappingFingerprintKeepsWhatIsKnown(t *testing.T) {
	for _, tc := range []struct {
		name     string
		asn      string // provider seen after each move
		sameLine bool
	}{
		{"same line", "64500", true},
		{"provider unknown for a moment", "unknown", true},
		{"another provider behind the same addresses", "64501", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var scans, tunnels *atomic.Int32
			inBubble(t, func(e *Engine, gw *gatewayFixture) {
				scans, tunnels = blockChatEverywhere(e, gw)
				joinNetwork(e, "64500", "fp-a", "192.0.2.10", "192.0.2.1")
				e.takeSnapshot = func() (*capture.Snapshot, error) {
					return &capture.Snapshot{Egress: &capture.EgressInfo{Name: "Wi-Fi", IPv4: "192.0.2.10", Gateway: "192.0.2.1"}}, nil
				}
			}, func(e *Engine, _ *gatewayFixture) {
				time.Sleep(2 * time.Minute)
				synctest.Wait()
				if !chatGroup(e).Unreachable || tunnels.Load() != 1 {
					t.Fatalf("fixture: tunnels=%d group=%+v", tunnels.Load(), chatGroup(e))
				}
				blinks := 0
				for i := range 12 {
					e.mu.Lock()
					e.lookupNet = func(context.Context) netinfo.Info {
						return netinfo.Info{ASN: tc.asn, Fingerprint: []string{"fp-b", "fp-a"}[i%2]}
					}
					e.mu.Unlock()
					e.SelfHeal("network_change")
					if e.Status().Summary != "Sınırlı koruma" {
						blinks++
					}
					time.Sleep(networkCheckInterval)
					synctest.Wait()
				}
				e.mu.Lock()
				heals, fingerprint := e.healCount, e.networkFingerprint
				e.mu.Unlock()
				if fingerprint != "fp-a" {
					t.Fatalf("the engine lost track of the fingerprint: %s", fingerprint)
				}
				if tc.sameLine && (heals != 0 || blinks != 0 || scans.Load() != 1 || tunnels.Load() != 1) {
					t.Fatalf("heals=%d blinks=%d scans=%d tunnels=%d", heals, blinks, scans.Load(), tunnels.Load())
				}
				if !tc.sameLine && heals == 0 {
					t.Fatal("a real network change was ignored")
				}
			})
		})
	}
}
