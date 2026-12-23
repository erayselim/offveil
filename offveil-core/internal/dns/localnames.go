package dns

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	mdns "github.com/miekg/dns"
	"golang.org/x/net/publicsuffix"

	"github.com/erayselim/offveil/offveil-core/internal/netbind"
)

const (
	lanReadInterval = 30 * time.Second
	lanBudget       = 3 * time.Second
	lanResendAfter  = time.Second // UDP has no retransmission of its own
)

// lanServer is a resolver of one attached network.
type lanServer struct {
	addr netip.AddrPort
	// index keeps the query on its interface. A resolver with a public address
	// would otherwise enter the TUN, whose DNS comes straight back to the stub.
	index int
}

type lanAdapter struct {
	suffixes []string
	servers  []lanServer
}

// localNames answers names that only the attached networks know.
type localNames struct {
	read func() []lanAdapter
	// protected names are never local, whatever suffix a network announces.
	protected []string

	mu         sync.Mutex
	adapters   []lanAdapter
	readAt     time.Time
	generation uint64
}

// localTLDs never exist in the public DNS (RFC 6762, RFC 8375 and ICANN's
// reservation of .internal; .lan is only a convention, but is not delegated).
var localTLDs = []string{"local", "lan", "home.arpa", "internal"}

func (l *localNames) network(generation uint64) []lanAdapter {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.readAt.IsZero() || l.generation != generation || time.Since(l.readAt) >= lanReadInterval {
		l.adapters, l.generation, l.readAt = l.read(), generation, time.Now()
	}
	return l.adapters
}

// route picks the network resolvers for a name. onlyLocal names cannot exist
// elsewhere, so they are never sent out even when no resolver is known.
func (l *localNames) route(qname string, generation uint64) (servers []lanServer, onlyLocal bool) {
	if l == nil {
		return nil, false
	}
	host := strings.Trim(strings.ToLower(qname), ".")
	if host == "" || hostMatchesSuffixes(host, l.protected) {
		return nil, false
	}
	onlyLocal = !strings.Contains(host, ".") || hostMatchesSuffixes(host, localTLDs)
	var all []lanServer
	add := func(list []lanServer, more []lanServer) []lanServer {
		for _, server := range more {
			if !slices.Contains(list, server) {
				list = append(list, server)
			}
		}
		return list
	}
	for _, adapter := range l.network(generation) {
		all = add(all, adapter.servers)
		if hostMatchesSuffixes(host, adapter.suffixes) {
			servers = add(servers, adapter.servers)
		}
	}
	if onlyLocal && len(servers) == 0 {
		servers = all
	}
	return servers, onlyLocal
}

// exchangeLAN asks every server and prefers a name that exists: each network
// knows only its own hosts. It returns nil when none gave a usable reply.
func exchangeLAN(ctx context.Context, msg *mdns.Msg, servers []lanServer) *mdns.Msg {
	ctx, cancel := context.WithTimeout(ctx, lanBudget)
	defer cancel()
	replies := make(chan *mdns.Msg, len(servers))
	for _, server := range servers {
		go func() { replies <- askLAN(ctx, msg, server) }()
	}
	var negative *mdns.Msg
	for range servers {
		reply := <-replies
		if reply == nil {
			continue
		}
		if len(reply.Answer) > 0 {
			return reply
		}
		if negative == nil || reply.Rcode == mdns.RcodeSuccess {
			negative = reply // the name exists, only not with this type
		}
	}
	return negative
}

// askLAN sends the question again when no reply came, and keeps listening for
// the first one: a router can be slow with a name it has never seen.
func askLAN(ctx context.Context, msg *mdns.Msg, server lanServer) *mdns.Msg {
	first, second := make(chan *mdns.Msg, 1), make(chan *mdns.Msg, 1)
	go func() { first <- tryLAN(ctx, msg, server) }()
	resend := time.NewTimer(lanResendAfter)
	defer resend.Stop()
	select {
	case reply := <-first:
		if reply != nil || ctx.Err() != nil {
			return reply
		}
		return tryLAN(ctx, msg, server)
	case <-resend.C:
		go func() { second <- tryLAN(ctx, msg, server) }()
	}
	var reply *mdns.Msg
	for range 2 {
		select {
		case reply = <-first:
		case reply = <-second:
		}
		if reply != nil {
			break
		}
	}
	return reply
}

func tryLAN(ctx context.Context, msg *mdns.Msg, server lanServer) *mdns.Msg {
	ask := func(network string) (*mdns.Msg, error) {
		dialer := &net.Dialer{Timeout: lanBudget}
		if server.index != 0 {
			dialer.Control = func(network, _ string, raw syscall.RawConn) error {
				var bindErr error
				err := raw.Control(func(fd uintptr) { bindErr = netbind.Socket(fd, network, server.index) })
				if err != nil {
					return err
				}
				return bindErr
			}
		}
		client := &mdns.Client{Net: network, Timeout: lanBudget, Dialer: dialer}
		reply, _, err := client.ExchangeContext(ctx, msg.Copy(), server.addr.String())
		return reply, err
	}
	reply, err := ask("udp")
	if err == nil && reply.Truncated {
		reply, err = ask("tcp")
	}
	if err != nil || reply.Rcode != mdns.RcodeSuccess && reply.Rcode != mdns.RcodeNameError {
		return nil
	}
	return reply
}

// trustedForSuffix reports whether the network may have the last word on a
// name below its own suffix. Such a name can also be public, and a filtering
// resolver would lie about it, so only what public DNS cannot know counts:
// private addresses, and a missing name from the zone's own server.
func trustedForSuffix(reply *mdns.Msg, qtype uint16) bool {
	found := false
	for _, rr := range reply.Answer {
		var ip net.IP
		switch record := rr.(type) {
		case *mdns.A:
			ip = record.A
		case *mdns.AAAA:
			ip = record.AAAA
		case *mdns.HTTPS, *mdns.SVCB:
			return false
		default:
			found = found || qtype == rr.Header().Rrtype
			continue
		}
		found = true
		if addr, ok := netip.AddrFromSlice(ip); !ok || !isPrivateNetwork(addr.Unmap()) {
			return false
		}
	}
	return found || reply.Authoritative
}

var sharedNetwork = netip.MustParsePrefix("100.64.0.0/10") // carrier NAT and overlay VPNs

func isPrivateNetwork(addr netip.Addr) bool {
	return addr.IsPrivate() || addr.IsLinkLocalUnicast() || sharedNetwork.Contains(addr)
}

// networkServers keeps the resolvers that belong to the network itself. People
// often replace them with a public resolver to avoid blocks; the ones offered
// by DHCP are then still the only ones that know the local names.
func networkServers(configured, offered []netip.Addr) []netip.Addr {
	var private, other []netip.Addr
	for _, addr := range append(slices.Clone(configured), offered...) {
		addr = addr.Unmap()
		if !addr.IsValid() || addr.IsLoopback() || addr.IsUnspecified() || addr.IsMulticast() ||
			siteLocal.Contains(addr.WithZone("")) || isBootstrapResolver(addr) {
			continue
		}
		list := &other
		if isPrivateNetwork(addr) {
			list = &private
		}
		if !slices.Contains(*list, addr) {
			*list = append(*list, addr)
		}
	}
	if len(private) > 0 {
		return private
	}
	return other
}

// Windows lists fec0:0:0:ffff::1-3 on adapters without any DNS server.
var siteLocal = netip.MustParsePrefix("fec0::/10")

func isBootstrapResolver(addr netip.Addr) bool {
	for _, prefix := range BootstrapPrefixes() {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// networkSuffixes drops suffixes no single network can own, such as "com" or
// "com.tr": they would pull public sites to the network's resolver.
func networkSuffixes(raw []string) []string {
	var out []string
	for _, suffix := range normalizeSuffixes(raw) {
		listed, icann := publicsuffix.PublicSuffix(suffix)
		if listed == suffix && (icann || strings.Contains(suffix, ".")) || slices.Contains(out, suffix) {
			continue
		}
		out = append(out, suffix)
	}
	return out
}

func newLANAdapter(index4, index6 int, suffixes []string, configured, offered []netip.Addr) (lanAdapter, bool) {
	adapter := lanAdapter{suffixes: networkSuffixes(suffixes)}
	for _, addr := range networkServers(configured, offered) {
		index := index4
		if addr.Is6() {
			index = index6
		}
		adapter.servers = append(adapter.servers, lanServer{netip.AddrPortFrom(addr, 53), index})
	}
	return adapter, len(adapter.servers) > 0
}

func parseAddrs(fields []string) []netip.Addr {
	var out []netip.Addr
	for _, field := range fields {
		if addr, err := netip.ParseAddr(strings.TrimSpace(field)); err == nil {
			out = append(out, addr)
		}
	}
	return out
}
