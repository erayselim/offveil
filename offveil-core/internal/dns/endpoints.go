package dns

import (
	"net/netip"
	"strings"
)

// Encrypted transport labels reported in diagnostics (never raw URLs or IPs).
const (
	TransportDoHPrimary = "doh_primary"
	TransportDoHAlt     = "doh_alt"
	TransportDoT        = "dot"
	TransportPlain      = "plain"
)

// encryptedEndpoint describes a bootstrap encrypted DNS upstream that dials
// a literal IP directly (no system DNS lookup) and verifies TLS against
// ServerName (or IP SAN when ServerName is empty).
type encryptedEndpoint struct {
	ID         string // stable identifier for preference tracking
	URL        string // RFC 8484 DoH URL (https://host/path) when !IsDoT
	DialIP     string // literal IPv4/IPv6 dialed directly; empty uses URL host
	Port       string // "443" for DoH, "853" for DoT
	ServerName string // TLS SNI + certificate verification hostname
	Provider   string // fixed safe diagnostics label
	Transport  string // doh_primary | doh_alt | dot
	IsDoT      bool
}

// Primary DoH upstreams (bootstrap by IP - no system DNS dependency). Google
// sends EDNS Client Subnet, so CDNs answer with nodes near the user's ISP;
// 1.1.1.1 does not, and on some lines it is reached abroad. The first entry is
// tried alone for 150 ms before the remaining primary endpoints race.
var defaultDoHEndpoints = []string{
	"https://8.8.8.8/dns-query",
	"https://8.8.4.4/dns-query",
	"https://9.9.9.9/dns-query",
	"https://149.112.112.112/dns-query",
	"https://1.1.1.1/dns-query",
	"https://1.0.0.1/dns-query",
}

// Secondary DoH upstreams across independent operators and IP ranges. Used only
// when primary DoH endpoints stall or fail, avoiding extra traffic on healthy
// lines. Every entry dials its pinned IP directly while verifying the TLS
// certificate against its official hostname.
var defaultAltDoHEndpoints = []encryptedEndpoint{
	{
		ID:         "https://freedns.controld.com/p0@76.76.2.0",
		URL:        "https://freedns.controld.com/p0",
		DialIP:     "76.76.2.0",
		Port:       "443",
		ServerName: "freedns.controld.com",
		Provider:   "controld",
		Transport:  TransportDoHAlt,
	},
	{
		ID:         "https://freedns.controld.com/p0@76.76.10.0",
		URL:        "https://freedns.controld.com/p0",
		DialIP:     "76.76.10.0",
		Port:       "443",
		ServerName: "freedns.controld.com",
		Provider:   "controld",
		Transport:  TransportDoHAlt,
	},
	{
		ID:         "https://doh.dns.sb/dns-query@45.11.45.11",
		URL:        "https://doh.dns.sb/dns-query",
		DialIP:     "45.11.45.11",
		Port:       "443",
		ServerName: "doh.dns.sb",
		Provider:   "dnssb",
		Transport:  TransportDoHAlt,
	},
	{
		ID:         "https://doh.dns.sb/dns-query@185.222.222.222",
		URL:        "https://doh.dns.sb/dns-query",
		DialIP:     "185.222.222.222",
		Port:       "443",
		ServerName: "doh.dns.sb",
		Provider:   "dnssb",
		Transport:  TransportDoHAlt,
	},
	{
		ID:         "https://wikimedia-dns.org/dns-query@185.71.138.138",
		URL:        "https://wikimedia-dns.org/dns-query",
		DialIP:     "185.71.138.138",
		Port:       "443",
		ServerName: "wikimedia-dns.org",
		Provider:   "wikimedia",
		Transport:  TransportDoHAlt,
	},
	{
		ID:         "https://unfiltered.adguard-dns.com/dns-query@94.140.14.140",
		URL:        "https://unfiltered.adguard-dns.com/dns-query",
		DialIP:     "94.140.14.140",
		Port:       "443",
		ServerName: "unfiltered.adguard-dns.com",
		Provider:   "adguard",
		Transport:  TransportDoHAlt,
	},
	{
		ID:         "https://unfiltered.adguard-dns.com/dns-query@94.140.14.141",
		URL:        "https://unfiltered.adguard-dns.com/dns-query",
		DialIP:     "94.140.14.141",
		Port:       "443",
		ServerName: "unfiltered.adguard-dns.com",
		Provider:   "adguard",
		Transport:  TransportDoHAlt,
	},
}

// Tertiary DoT (RFC 7858, TCP/853) upstreams. Tried only when both primary and
// alternative DoH tiers fail or stall, before falling back to plaintext UDP.
var defaultDoTEndpoints = []encryptedEndpoint{
	{
		ID:         "tls://8.8.8.8:853",
		DialIP:     "8.8.8.8",
		Port:       "853",
		ServerName: "dns.google",
		Provider:   "google",
		Transport:  TransportDoT,
		IsDoT:      true,
	},
	{
		ID:         "tls://9.9.9.9:853",
		DialIP:     "9.9.9.9",
		Port:       "853",
		ServerName: "dns.quad9.net",
		Provider:   "quad9",
		Transport:  TransportDoT,
		IsDoT:      true,
	},
	{
		ID:         "tls://149.112.112.112:853",
		DialIP:     "149.112.112.112",
		Port:       "853",
		ServerName: "dns.quad9.net",
		Provider:   "quad9",
		Transport:  TransportDoT,
		IsDoT:      true,
	},
	{
		ID:         "tls://1.1.1.1:853",
		DialIP:     "1.1.1.1",
		Port:       "853",
		ServerName: "cloudflare-dns.com",
		Provider:   "cloudflare",
		Transport:  TransportDoT,
		IsDoT:      true,
	},
	{
		ID:         "tls://76.76.2.0:853",
		DialIP:     "76.76.2.0",
		Port:       "853",
		ServerName: "p0.freedns.controld.com",
		Provider:   "controld",
		Transport:  TransportDoT,
		IsDoT:      true,
	},
	{
		ID:         "tls://45.11.45.11:853",
		DialIP:     "45.11.45.11",
		Port:       "853",
		ServerName: "dot.sb",
		Provider:   "dnssb",
		Transport:  TransportDoT,
		IsDoT:      true,
	},
	{
		ID:         "tls://185.71.138.138:853",
		DialIP:     "185.71.138.138",
		Port:       "853",
		ServerName: "wikimedia-dns.org",
		Provider:   "wikimedia",
		Transport:  TransportDoT,
		IsDoT:      true,
	},
	{
		ID:         "tls://94.140.14.140:853",
		DialIP:     "94.140.14.140",
		Port:       "853",
		ServerName: "unfiltered.adguard-dns.com",
		Provider:   "adguard",
		Transport:  TransportDoT,
		IsDoT:      true,
	},
}

// BootstrapPrefixes returns all literal resolver addresses used by the
// encrypted and last-resort DNS tiers (IPv4 and IPv6 equivalents) so TUN route
// exclusions stay synchronized with the resolver pool.
func BootstrapPrefixes() []netip.Prefix {
	return []netip.Prefix{
		// Primary providers: Cloudflare, Google, Quad9
		netip.MustParsePrefix("1.1.1.1/32"),
		netip.MustParsePrefix("1.0.0.1/32"),
		netip.MustParsePrefix("8.8.8.8/32"),
		netip.MustParsePrefix("8.8.4.4/32"),
		netip.MustParsePrefix("9.9.9.9/32"),
		netip.MustParsePrefix("149.112.112.112/32"),
		netip.MustParsePrefix("2606:4700:4700::1111/128"),
		netip.MustParsePrefix("2606:4700:4700::1001/128"),
		netip.MustParsePrefix("2001:4860:4860::8888/128"),
		netip.MustParsePrefix("2001:4860:4860::8844/128"),
		netip.MustParsePrefix("2620:fe::fe/128"),
		netip.MustParsePrefix("2620:fe::9/128"),
		// Secondary providers: Control D (p0), DNS.SB, Wikimedia DNS, AdGuard (unfiltered)
		netip.MustParsePrefix("76.76.2.0/32"),
		netip.MustParsePrefix("76.76.10.0/32"),
		netip.MustParsePrefix("45.11.45.11/32"),
		netip.MustParsePrefix("185.222.222.222/32"),
		netip.MustParsePrefix("185.71.138.138/32"),
		netip.MustParsePrefix("94.140.14.140/32"),
		netip.MustParsePrefix("94.140.14.141/32"),
		netip.MustParsePrefix("2606:1a40::0/128"),
		netip.MustParsePrefix("2606:1a40:1::0/128"),
		netip.MustParsePrefix("2a11::/128"),
		netip.MustParsePrefix("2a09::/128"),
		netip.MustParsePrefix("2001:67c:930::1/128"),
		netip.MustParsePrefix("2a10:50c0::1:ff/128"),
		netip.MustParsePrefix("2a10:50c0::2:ff/128"),
	}
}

func primaryEndpointFromURL(raw string) encryptedEndpoint {
	return encryptedEndpoint{
		ID:        raw,
		URL:       raw,
		Port:      "443",
		Provider:  providerForPrimaryURL(raw),
		Transport: TransportDoHPrimary,
	}
}

func providerForPrimaryURL(raw string) string {
	switch raw {
	case "https://8.8.8.8/dns-query", "https://8.8.4.4/dns-query":
		return "google"
	case "https://9.9.9.9/dns-query", "https://149.112.112.112/dns-query":
		return "quad9"
	case "https://1.1.1.1/dns-query", "https://1.0.0.1/dns-query":
		return "cloudflare"
	default:
		return "other"
	}
}

func providerForID(id string, alt, dot []encryptedEndpoint) string {
	if p := providerForPrimaryURL(id); p != "other" {
		return p
	}
	for _, ep := range alt {
		if ep.ID == id {
			return ep.Provider
		}
	}
	for _, ep := range dot {
		if ep.ID == id {
			return ep.Provider
		}
	}
	// Match well-known URLs even when tests or overrides provide only the URL.
	switch {
	case strings.Contains(id, "controld.com"):
		return "controld"
	case strings.Contains(id, "dns.sb") || strings.Contains(id, "dot.sb"):
		return "dnssb"
	case strings.Contains(id, "wikimedia-dns.org"):
		return "wikimedia"
	case strings.Contains(id, "adguard-dns.com"):
		return "adguard"
	default:
		return "other"
	}
}
