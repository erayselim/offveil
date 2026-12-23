package dns

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	mdns "github.com/miekg/dns"
)

const lanIP = "192.168.77.5"

// lanDNS is a real resolver on loopback that stands for a network's own one.
type lanDNS struct {
	server  lanServer
	queries atomic.Int32
}

func startLANDNS(t *testing.T, answer func(q *mdns.Msg, tcp bool) *mdns.Msg) *lanDNS {
	t.Helper()
	udp, tcp, err := NewStub(newPlainOnlyTestClient(t, nil), nil).Listen(freeStubAddr(t))
	if err != nil {
		t.Fatal(err)
	}
	l := &lanDNS{server: lanServer{addr: netip.MustParseAddrPort(udp.LocalAddr().String())}}
	handler := func(overTCP bool) mdns.HandlerFunc {
		return func(w mdns.ResponseWriter, r *mdns.Msg) {
			l.queries.Add(1)
			if reply := answer(r, overTCP); reply != nil {
				_ = w.WriteMsg(reply)
			}
		}
	}
	servers := []*mdns.Server{{PacketConn: udp, Handler: handler(false)}, {Listener: tcp, Handler: handler(true)}}
	for _, server := range servers {
		started := make(chan struct{})
		server.NotifyStartedFunc = func() { close(started) }
		go func() { _ = server.ActivateAndServe() }()
		<-started
		t.Cleanup(func() { _ = server.Shutdown() })
	}
	return l
}

func says(ip string) func(*mdns.Msg, bool) *mdns.Msg {
	return func(q *mdns.Msg, _ bool) *mdns.Msg { return dnsAnswer(q, ip, 60) }
}

func missing(authoritative bool) func(*mdns.Msg, bool) *mdns.Msg {
	return func(q *mdns.Msg, _ bool) *mdns.Msg {
		reply := new(mdns.Msg)
		reply.SetRcode(q, mdns.RcodeNameError)
		reply.Authoritative = authoritative
		return reply
	}
}

func silent(*mdns.Msg, bool) *mdns.Msg { return nil }

// attach connects networks to the line and counts what leaves it.
func (l *line) attach(t *testing.T, adapters ...lanAdapter) (public *atomic.Int32) {
	t.Helper()
	l.stub.lan = &localNames{read: func() []lanAdapter { return adapters }, protected: []string{"discord.com"}}
	public = new(atomic.Int32)
	inner := l.client.client.Transport.(dohTransportFunc)
	l.client.client.Transport = dohTransportFunc(func(r *http.Request) (*http.Response, error) {
		public.Add(1)
		return inner(r)
	})
	plain := l.client.plainExchange
	l.client.plainExchange = func(ctx context.Context, q *mdns.Msg) (*mdns.Msg, string, error) {
		public.Add(1)
		return plain(ctx, q)
	}
	return public
}

func network(server *lanDNS, suffixes ...string) lanAdapter {
	return lanAdapter{suffixes: networkSuffixes(suffixes), servers: []lanServer{server.server}}
}

func TestLocalNamesNeverReachPublicDNS(t *testing.T) {
	names := []string{"printer", "nas.local", "router.lan", "box.home.arpa", "db.internal", "NAS.Local", "lan"}
	for _, name := range names {
		t.Run("unknown network/"+name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				l := newLine(t)
				public := l.attach(t)
				if got := l.answer(name); got != "" || public.Load() != 0 {
					t.Errorf("answer=%q, %d queries went out", got, public.Load())
				}
			})
		})
	}
	for label, answer := range map[string]func(*mdns.Msg, bool) *mdns.Msg{lanIP: says(lanIP), "": missing(false)} {
		server := startLANDNS(t, answer)
		l := newLine(t)
		public := l.attach(t, network(server, "corp.example.com"))
		observed := 0
		l.stub.SetQueryObserver(func(string) { observed++ })
		for _, name := range names {
			if got := l.answer(name); got != label {
				t.Errorf("%s=%q want %q", name, got, label)
			}
		}
		if public.Load() != 0 || observed != 0 {
			t.Errorf("%d local lookups went out, %d were observed", public.Load(), observed)
		}
	}
}

func TestLocalNameWithDeadNetworkResolverFailsInsteadOfLeaking(t *testing.T) {
	server := startLANDNS(t, silent)
	l := newLine(t)
	public := l.attach(t, network(server))
	start := time.Now()
	if got := l.answer("nas.local"); got != "" || public.Load() != 0 {
		t.Fatalf("answer=%q, %d queries went out", got, public.Load())
	}
	if took := time.Since(start); took > lanBudget+500*time.Millisecond {
		t.Fatalf("took %v", took)
	}
	if server.queries.Load() != 2 {
		t.Fatalf("tries=%d", server.queries.Load())
	}
}

func TestAdapterSuffixUsesItsOwnResolver(t *testing.T) {
	home, office := startLANDNS(t, missing(true)), startLANDNS(t, says(lanIP))
	l := newLine(t)
	public := l.attach(t, network(home, "home"), network(office, "corp.example.com"))
	if got := l.answer("wiki.corp.example.com"); got != lanIP || home.queries.Load() != 0 {
		t.Fatalf("answer=%q, asked the other network %d times", got, home.queries.Load())
	}
	// Any network may know a bare name, and a hit beats a miss.
	if got := l.answer("wiki"); got != lanIP {
		t.Fatalf("bare name=%q", got)
	}
	if public.Load() != 0 {
		t.Fatalf("%d queries went out", public.Load())
	}
}

func TestPublicNamesNeverReachNetworkResolver(t *testing.T) {
	server := startLANDNS(t, says("198.51.100.1"))
	l := newLine(t)
	// A network may announce anything, including a zone it does not own.
	l.attach(t, network(server, "home", "com", "com.tr", "tr", "co.uk", "github.io", "discord.com", ""))
	for _, name := range []string{"example.com", "blocked.example.com", "site.com.tr", "a.co.uk", "user.github.io",
		"discord.com", "cdn.discord.com", "nothome", "x.nothome", "local.example.org", "lan.example.org", "internal.example.org"} {
		if !strings.Contains(name, ".") {
			continue
		}
		if got := l.answer(name); got != encryptedIP {
			t.Errorf("%s=%q want the encrypted answer", name, got)
		}
	}
	if server.queries.Load() != 0 {
		t.Fatalf("network resolver saw %d public lookups", server.queries.Load())
	}
}

// The suffix of a network can be the parent of a filtered public site.
func TestFilteredAnswerBelowAdapterSuffixIsNotBelieved(t *testing.T) {
	refuse := func(q *mdns.Msg, _ bool) *mdns.Msg {
		reply := new(mdns.Msg)
		return reply.SetRcode(q, mdns.RcodeRefused)
	}
	alias := func(q *mdns.Msg, _ bool) *mdns.Msg {
		reply := new(mdns.Msg)
		reply.SetReply(q)
		rr, _ := mdns.NewRR(q.Question[0].Name + " 60 IN CNAME blocked.example.")
		reply.Answer = []mdns.RR{rr}
		return reply
	}
	for name, answer := range map[string]func(*mdns.Msg, bool) *mdns.Msg{
		"block page":  says("198.51.100.1"),
		"known block": says("195.175.254.2"),
		"loopback":    says("127.0.0.1"),
		"null":        says("0.0.0.0"),
		"missing":     missing(false),
		"refused":     refuse,
		"alias only":  alias,
	} {
		t.Run(name, func(t *testing.T) {
			server := startLANDNS(t, answer)
			l := newLine(t)
			l.attach(t, network(server, "example.net"))
			if got := l.answer("site.example.net"); got != encryptedIP {
				t.Fatalf("answer=%q want the encrypted one", got)
			}
			if server.queries.Load() == 0 {
				t.Fatal("network resolver was not asked")
			}
		})
	}
	t.Run("own zone without the name", func(t *testing.T) {
		server := startLANDNS(t, missing(true))
		l := newLine(t)
		public := l.attach(t, network(server, "example.net"))
		if got := l.answer("typo.example.net"); got != "" || public.Load() != 0 {
			t.Fatalf("answer=%q, %d queries went out", got, public.Load())
		}
	})
}

func TestCompanyHostWithPublicAddressIsKeptWhenPublicDNSLacksIt(t *testing.T) {
	server := startLANDNS(t, says("198.51.100.20"))
	stub := NewStub(testDoHClient(t, func(_ *http.Request, q *mdns.Msg) (*mdns.Msg, error) {
		return missing(true)(q, false), nil
	}), nil)
	l := &line{client: stub.client, stub: stub}
	stub.lan = &localNames{read: func() []lanAdapter { return []lanAdapter{network(server, "example.net")} }}
	if got := l.answer("vpn.example.net"); got != "198.51.100.20" {
		t.Fatalf("answer=%q", got)
	}
}

func TestLocalServiceRecordsComeOverTCPWhenTruncated(t *testing.T) {
	server := startLANDNS(t, func(q *mdns.Msg, tcp bool) *mdns.Msg {
		reply := new(mdns.Msg)
		reply.SetReply(q)
		if !tcp {
			reply.Truncated = true
			return reply
		}
		for i := range 40 {
			rr, _ := mdns.NewRR(fmt.Sprintf("%s 60 IN SRV 0 0 389 dc%d.corp.example.com.", q.Question[0].Name, i))
			reply.Answer = append(reply.Answer, rr)
		}
		return reply
	})
	l := newLine(t)
	public := l.attach(t, network(server, "corp.example.com"))
	req := new(mdns.Msg)
	req.SetQuestion("_ldap._tcp.corp.example.com.", mdns.TypeSRV)
	w := &captureWriter{}
	l.stub.handle(w, req)
	if w.msg == nil || len(w.msg.Answer) != 40 || w.msg.Id != req.Id || public.Load() != 0 {
		t.Fatalf("reply=%v public=%d", w.msg, public.Load())
	}
}

func TestLocalIPv6SurvivesIPv4OnlyMode(t *testing.T) {
	server := startLANDNS(t, func(q *mdns.Msg, _ bool) *mdns.Msg {
		reply := new(mdns.Msg)
		reply.SetReply(q)
		rr, _ := mdns.NewRR(q.Question[0].Name + " 60 IN AAAA fd00::5")
		reply.Answer = []mdns.RR{rr}
		return reply
	})
	l := newLine(t)
	l.attach(t, network(server, "home"))
	l.stub.SetIPv4Only(true)
	for name, want := range map[string]int{"nas.home.": 1, "nas.": 1, "example.com.": 0} {
		req := new(mdns.Msg)
		req.SetQuestion(name, mdns.TypeAAAA)
		w := &captureWriter{}
		l.stub.handle(w, req)
		if w.msg == nil || len(w.msg.Answer) != want {
			t.Errorf("%s reply=%v", name, w.msg)
		}
	}
}

func TestMalformedNetworkReplyDoesNotCrash(t *testing.T) {
	server := startLANDNS(t, func(q *mdns.Msg, _ bool) *mdns.Msg {
		reply := new(mdns.Msg)
		reply.SetReply(q)
		reply.Question = nil
		return reply
	})
	l := newLine(t)
	l.attach(t, network(server, "home"))
	_ = l.answer("nas")
	if got := l.answer("nas.home"); got != encryptedIP {
		t.Fatalf("answer=%q", got)
	}
}

func TestNetworkServersBelongToTheNetwork(t *testing.T) {
	addrs := func(raw ...string) []netip.Addr { return parseAddrs(raw) }
	for name, tc := range map[string]struct{ configured, offered, want []netip.Addr }{
		"router":              {addrs("192.168.1.1"), addrs("192.168.1.1"), addrs("192.168.1.1")},
		"public by hand":      {addrs("8.8.8.8", "1.1.1.1"), addrs("192.168.1.1"), addrs("192.168.1.1")},
		"other public":        {addrs("198.51.100.7"), addrs("192.168.1.1"), addrs("192.168.1.1")},
		"local program":       {addrs("127.0.0.1", "::1"), addrs("10.0.0.1"), addrs("10.0.0.1")},
		"company by hand":     {addrs("10.1.1.1"), addrs("192.168.1.1"), addrs("10.1.1.1", "192.168.1.1")},
		"campus":              {addrs("198.51.100.7"), nil, addrs("198.51.100.7")},
		"nothing of its own":  {addrs("8.8.8.8", "2001:4860:4860::8888"), nil, nil},
		"windows placeholder": {addrs("fec0:0:0:ffff::1%5"), nil, nil},
		"overlay":             {addrs("100.100.100.100"), nil, addrs("100.100.100.100")},
		"link local":          {addrs("fe80::1%12"), nil, addrs("fe80::1%12")},
	} {
		if got := networkServers(tc.configured, tc.offered); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: %v want %v", name, got, tc.want)
		}
	}
}

// The networks change while lookups run, as they do when a VPN connects.
func TestLocalNamesUnderConcurrentNetworkChange(t *testing.T) {
	one, two := startLANDNS(t, says("192.168.77.1")), startLANDNS(t, says("192.168.77.2"))
	l := newLine(t)
	public := l.attach(t)
	var second atomic.Bool
	l.stub.lan.read = func() []lanAdapter {
		if second.Load() {
			return []lanAdapter{network(two)}
		}
		return []lanAdapter{network(one)}
	}
	var wg sync.WaitGroup
	for i := range 60 {
		wg.Go(func() {
			if got := l.answer(fmt.Sprintf("host%d.local", i)); got != "192.168.77.1" && got != "192.168.77.2" {
				t.Errorf("answer=%q", got)
			}
		})
		if i == 30 {
			wg.Go(func() { second.Store(true); l.client.ResetCache() })
		}
	}
	wg.Wait()
	if got := l.answer("after.local"); got != "192.168.77.2" || public.Load() != 0 {
		t.Fatalf("after the change=%q public=%d", got, public.Load())
	}
}

// Reads this machine's setup without printing any of it.
func TestAttachedNetworksExcludeOurselvesAndPublicResolvers(t *testing.T) {
	for _, adapter := range readLANAdapters() {
		for _, server := range adapter.servers {
			addr := server.addr.Addr()
			if addr.IsLoopback() || isBootstrapResolver(addr) || server.addr.Port() != 53 || server.index == 0 {
				t.Error("an attached network lists a resolver that is not its own")
			}
			if _, err := net.InterfaceByIndex(server.index); err != nil {
				t.Error("a resolver is tied to an unknown interface")
			}
		}
	}
}

// Routers can take longer than one try for a name they have never seen.
func TestSlowNetworkResolverIsHeard(t *testing.T) {
	server := startLANDNS(t, func(q *mdns.Msg, _ bool) *mdns.Msg {
		time.Sleep(lanResendAfter + 500*time.Millisecond)
		return dnsAnswer(q, lanIP, 60)
	})
	l := newLine(t)
	l.attach(t, network(server))
	start := time.Now()
	if got := l.answer("nas"); got != lanIP {
		t.Fatalf("answer=%q", got)
	}
	if took := time.Since(start); took > lanResendAfter+900*time.Millisecond {
		t.Fatalf("the first try's reply was lost: %v", took)
	}
}
