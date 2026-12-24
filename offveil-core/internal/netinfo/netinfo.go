package netinfo

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/miekg/dns"
)

const defaultPlainDNSServer = "1.1.1.1:53"

// DNSExchanger resolves DNS queries (implemented by *dns.DoHClient).
type DNSExchanger interface {
	Exchange(ctx context.Context, msg *dns.Msg) (*dns.Msg, string, error)
}

// Options configures network identity lookups so public IP and ASN queries
// avoid active TUN routes and UDP/53 filtering.
type Options struct {
	DoH         DNSExchanger
	DialContext func(ctx context.Context, network, address string) (net.Conn, error)
	Resolve     func(ctx context.Context, host string) (netip.Addr, error)
}

type ipSource struct {
	url   string
	parse func(body string) string
}

var defaultPublicIPSources = []ipSource{
	{
		url: "https://1.1.1.1/cdn-cgi/trace",
		parse: func(body string) string {
			sc := bufio.NewScanner(strings.NewReader(body))
			for sc.Scan() {
				line := sc.Text()
				if strings.HasPrefix(line, "ip=") {
					return strings.TrimSpace(strings.TrimPrefix(line, "ip="))
				}
			}
			return ""
		},
	},
	{
		url: "https://checkip.amazonaws.com/",
		parse: func(body string) string {
			return strings.TrimSpace(body)
		},
	},
	{
		url: "https://ipv4.icanhazip.com/",
		parse: func(body string) string {
			return strings.TrimSpace(body)
		},
	},
}

// Info is the current egress / ISS snapshot used for policy cache keys.
type Info struct {
	ASN         string // e.g. "9121" or "AS9121" normalized without AS prefix when numeric
	ISPHint     string
	PublicIP    string
	Fingerprint string // local egress fingerprint; changes ⇒ invalidate
}

// Lookup discovers public IP + ASN and a local network fingerprint.
// ASN uses Team Cymru DNS (no API token). Soft-fails to asn=unknown.
func Lookup(ctx context.Context) Info {
	return LookupWithOptions(ctx, Options{})
}

// LookupWithOptions discovers public IP + ASN using the provided physical
// dialer and DoH resolver when available, falling back to plain UDP DNS.
func LookupWithOptions(ctx context.Context, opts Options) Info {
	return lookupWith(ctx, opts, defaultPublicIPSources, defaultPlainDNSServer)
}

func lookupWith(ctx context.Context, opts Options, sources []ipSource, plainServer string) Info {
	info := Info{
		ASN:         "unknown",
		Fingerprint: LocalFingerprint(),
	}

	pub, err := publicIP(ctx, opts, sources)
	if err == nil && pub != "" {
		info.PublicIP = pub
		if asn, org, aerr := cymruASN(ctx, pub, opts, plainServer); aerr == nil {
			info.ASN = asn
			info.ISPHint = org
		}
	}
	return info
}

// LocalFingerprint hashes the machine's default egress local address.
// Wi-Fi ↔ Ethernet / DHCP renew that changes source IP invalidates policy cache.
//
// Protected traffic is IPv4, so the IPv4 address names the network. IPv6 counts
// only without one, and then by its prefix: a router that keeps withdrawing its
// IPv6 route and rotating temporary addresses are not network changes.
func LocalFingerprint() string {
	return fingerprintIP(localIdentity(net.DialTimeout))
}

// clatPrefix is what every IPv6-only network with 464XLAT hands out as IPv4
// (RFC 7335), so it does not tell such networks apart.
var clatPrefix = netip.MustParsePrefix("192.0.0.0/29")

func fingerprintIP(ip net.IP) string {
	if ip == nil {
		return "offline"
	}
	sum := sha256.Sum256([]byte(ip.String()))
	return hex.EncodeToString(sum[:8])
}

// localIdentity returns the address that names the network, nil when offline.
func localIdentity(dial func(string, string, time.Duration) (net.Conn, error)) net.IP {
	// Both targets are excluded from offveil's split-default TUN routes.
	// UDP connect sends no packet. A captured IPv6 target would identify our
	// own synthetic interface, even on a LAN with no physical IPv6 route.
	probes := []string{"1.1.1.1:53", "[2606:4700:4700::1111]:53"}
	var shared net.IP
	for _, addr := range probes {
		c, err := dial("udp", addr, time.Second)
		if err != nil {
			continue
		}
		la, ok := c.LocalAddr().(*net.UDPAddr)
		_ = c.Close()
		if !ok || la.IP == nil || la.IP.IsUnspecified() {
			continue
		}
		ip4 := la.IP.To4()
		if ip4 == nil {
			return la.IP.Mask(net.CIDRMask(64, 128))
		}
		if !clatPrefix.Contains(netip.AddrFrom4([4]byte(ip4))) {
			return ip4
		}
		shared = ip4
	}
	return shared
}

func publicIP(ctx context.Context, opts Options, sources []ipSource) (string, error) {
	dial := opts.DialContext
	if dial == nil {
		dial = (&net.Dialer{Timeout: 2 * time.Second}).DialContext
	}
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			if opts.Resolve != nil {
				if host, port, err := net.SplitHostPort(address); err == nil {
					if _, parseErr := netip.ParseAddr(host); parseErr != nil {
						addr, err := opts.Resolve(ctx, host)
						if err != nil {
							return nil, err
						}
						if addr.IsValid() && !addr.IsUnspecified() {
							address = net.JoinHostPort(addr.String(), port)
						}
					}
				}
			}
			return dial(ctx, network, address)
		},
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   2 * time.Second,
		ResponseHeaderTimeout: 2 * time.Second,
		MaxIdleConns:          2,
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{Timeout: 2 * time.Second, Transport: transport}
	var lastErr error
	for _, s := range sources {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.url, nil)
		if err != nil {
			lastErr = err
			continue
		}
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		raw, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		if err != nil {
			lastErr = err
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			lastErr = fmt.Errorf("%s: HTTP %d", s.url, resp.StatusCode)
			continue
		}
		ip := s.parse(string(raw))
		if net.ParseIP(ip) != nil {
			return ip, nil
		}
		lastErr = fmt.Errorf("%s: no ip in body", s.url)
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no public ip source succeeded")
	}
	return "", lastErr
}

// cymruASN queries DNS: <rev>.origin.asn.cymru.com TXT → "ASN | prefix | CC | registry | date"
func cymruASN(ctx context.Context, ipStr string, opts Options, plainServer string) (asn, org string, err error) {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return "", "", fmt.Errorf("bad ip")
	}
	ip4 := ip.To4()
	if ip4 == nil {
		return "", "", fmt.Errorf("ipv6 asn skip")
	}
	name := fmt.Sprintf("%d.%d.%d.%d.origin.asn.cymru.com.", ip4[3], ip4[2], ip4[1], ip4[0])

	line, err := queryTXT(ctx, name, opts, plainServer)
	if err != nil {
		return "", "", err
	}
	// "15169 | 8.8.8.0/24 | US | arin |"
	fields := strings.Split(line, "|")
	a := strings.TrimSpace(fields[0])
	a = strings.TrimPrefix(strings.ToUpper(a), "AS")
	o := ""
	if len(fields) > 2 {
		o = strings.TrimSpace(fields[2])
	}
	if orgName := lookupASName(ctx, a, opts, plainServer); orgName != "" {
		o = orgName
	}
	return a, o, nil
}

func lookupASName(ctx context.Context, asn string, opts Options, plainServer string) string {
	if asn == "" || asn == "unknown" {
		return ""
	}
	line, err := queryTXT(ctx, fmt.Sprintf("AS%s.asn.cymru.com.", asn), opts, plainServer)
	if err != nil || line == "" {
		return ""
	}
	// "15169 | US | arin | 2000-03-30 | GOOGLE - Google LLC, US"
	parts := strings.Split(line, "|")
	if len(parts) < 5 {
		return strings.TrimSpace(line)
	}
	return strings.TrimSpace(parts[4])
}

func queryTXT(ctx context.Context, name string, opts Options, plainServer string) (string, error) {
	m := new(dns.Msg)
	m.SetQuestion(name, dns.TypeTXT)
	m.RecursionDesired = true

	if opts.DoH != nil {
		resp, _, err := opts.DoH.Exchange(ctx, m)
		if err == nil && resp != nil && resp.Rcode == dns.RcodeSuccess {
			if txt, ok := firstTXT(resp.Answer); ok {
				return txt, nil
			}
		}
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
	}

	if plainServer == "" {
		plainServer = defaultPlainDNSServer
	}
	c := &dns.Client{Timeout: 2 * time.Second}
	in, _, err := c.ExchangeContext(ctx, m, plainServer)
	if err != nil {
		return "", err
	}
	if in == nil || len(in.Answer) == 0 {
		return "", fmt.Errorf("empty cymru answer")
	}
	txt, ok := firstTXT(in.Answer)
	if !ok {
		return "", fmt.Errorf("bad txt")
	}
	return txt, nil
}

func firstTXT(answers []dns.RR) (string, bool) {
	for _, rr := range answers {
		if txt, ok := rr.(*dns.TXT); ok && len(txt.Txt) > 0 {
			return strings.Join(txt.Txt, ""), true
		}
	}
	return "", false
}

// NormalizeASN strips optional "AS" prefix for cache keys.
// Sentinel "unknown" stays lowercase so soft-fail stays distinguishable from a real ASN.
func NormalizeASN(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "unknown"
	}
	upper := strings.ToUpper(s)
	if upper == "UNKNOWN" {
		return "unknown"
	}
	return strings.TrimPrefix(upper, "AS")
}
