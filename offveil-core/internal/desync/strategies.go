package desync

import (
	"strconv"
	"strings"
)

// DefaultMaxConn bounds concurrent ciadpi sessions above the upstream 512
// default while staying well within raised file descriptor limits.
const DefaultMaxConn = 1024

// DefaultSafeStrategy is the Windows-safe ByeDPI argument set.
//
// Group order:
//   - Primary: TTL-independent TLS record header + SNI record split + HTTP header mix
//   - On torst (timeout/RST): split + disorder + HTTP header mix
//   - On ssl_err: fake + disorder with TTL 4 (fits regional CDN hop distances)
//
// --no-domain: ByeDPI must not use the system resolver (DoH owns DNS).
// Clients CONNECT with IP; TLS SNI carries the name.
//
// Never pass --no-udp / -U. Datagram forwarding uses SOCKS5 UDP
// ASSOCIATE (ciadpi default). Voice RTP must not get --udp-fake injection.
func DefaultSafeStrategy() Strategy {
	return Strategy{
		ID: "byedpi:windows-safe",
		Args: []string{
			"--no-domain",
			"--timeout", "3",
			// Primary: TTL-independent TLS record split + HTTP header mix.
			"--split", "2",
			"--tlsrec", "1+s",
			"--mod-http", "h,d",
			// On timeout / RST → split + disorder + HTTP header mix.
			"--auto", "torst",
			"--split", "1",
			"--disorder", "3+s",
			"--mod-http", "h,d",
			// On ssl_err → fake + disorder with short TTL.
			"--auto", "ssl_err",
			"--disorder", "1",
			"--fake", "-1",
			"--ttl", "4",
		},
		Note: "TLS record split primary, split+disorder on torst, fake TTL 4 on ssl_err; UDP ASSOCIATE on",
	}
}

// SafeStrategySet documents the named groups embedded in DefaultSafeStrategy.
// Prefer ScanCandidates() for auto-strategy.
func SafeStrategySet() []Strategy {
	return []Strategy{
		{
			ID:   "byedpi:split2-tlsrec",
			Args: []string{"--split", "2", "--tlsrec", "1+s", "--mod-http", "h,d"},
			Note: "Primary TTL-independent TLS record split",
		},
		{
			ID:   "byedpi:split-disorder",
			Args: []string{"--auto", "torst", "--split", "1", "--disorder", "3+s", "--mod-http", "h,d"},
			Note: "Fallback on timeout/RST after ClientHello or ServerHello",
		},
		{
			ID:   "byedpi:fake-on-ssl-err",
			Args: []string{"--auto", "ssl_err", "--disorder", "1", "--fake", "-1", "--ttl", "4"},
			Note: "Fallback when ServerHello missing / bad session_id",
		},
	}
}

// BuildArgs returns full ciadpi argv (without binary): listen + strategy.
// Strips any accidental --no-udp / -U so UDP ASSOCIATE stays available.
func BuildArgs(listenIP string, listenPort int, s Strategy) []string {
	return BuildArgsBind(listenIP, listenPort, s, "")
}

// BuildArgsBind is BuildArgs plus optional --conn-ip (egress bind).
func BuildArgsBind(listenIP string, listenPort int, s Strategy, connIP string) []string {
	args := []string{
		"--ip", listenIP,
		"--port", strconv.Itoa(listenPort),
	}
	if !hasMaxConnArg(s.Args) {
		args = append(args, "--max-conn", strconv.Itoa(DefaultMaxConn))
	}
	if connIP != "" {
		args = append(args, "--conn-ip", connIP)
	}
	for _, a := range s.Args {
		if a == "--no-udp" || a == "-U" {
			continue
		}
		args = append(args, a)
	}
	return args
}

func hasMaxConnArg(args []string) bool {
	for _, a := range args {
		if a == "--max-conn" || a == "-c" || strings.HasPrefix(a, "--max-conn=") {
			return true
		}
	}
	return false
}

// UDPEnabled reports whether argv keeps SOCKS5 UDP ASSOCIATE.
func UDPEnabled(args []string) bool {
	for _, a := range args {
		if a == "--no-udp" || a == "-U" {
			return false
		}
	}
	return true
}
