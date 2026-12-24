package netinfo

import (
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/erayselim/offveil/offveil-core/internal/capture"
)

type sourceConn struct {
	net.Conn
	ip net.IP
}

func (c sourceConn) LocalAddr() net.Addr { return &net.UDPAddr{IP: c.ip} }
func (c sourceConn) Close() error        { return nil }

// fingerprintOf is the fingerprint of a system that would send from the given
// addresses. An empty one means there is no route.
func fingerprintOf(ip4, ip6 string) string {
	return fingerprintIP(localIdentity(func(_, address string, _ time.Duration) (net.Conn, error) {
		ip := ip4
		if netip.MustParseAddrPort(address).Addr().Is6() {
			ip = ip6
		}
		if ip == "" {
			return nil, errors.New("no route")
		}
		return sourceConn{ip: net.ParseIP(ip)}, nil
	}))
}

func TestIPv6ComingAndGoingIsNotANetworkChange(t *testing.T) {
	home := fingerprintOf("192.168.1.10", "")
	for _, ip6 := range []string{"2001:db8:1::a", "2001:db8:1::b", "2001:db8:2::a"} {
		if fingerprintOf("192.168.1.10", ip6) != home {
			t.Errorf("%s changed the identity of an IPv4 network", ip6)
		}
	}
	if fingerprintOf("192.168.1.11", "") == home {
		t.Error("a new IPv4 address went unnoticed")
	}
}

func TestIPv6OnlyNetworksAreToldApartByPrefix(t *testing.T) {
	for _, ip4 := range []string{"", "192.0.0.2"} { // without and with 464XLAT
		first := fingerprintOf(ip4, "2001:db8:1::a")
		if fingerprintOf(ip4, "2001:db8:1::b") != first {
			t.Errorf("ip4=%q: a rotated temporary address changed the network", ip4)
		}
		if fingerprintOf(ip4, "2001:db8:2::a") == first {
			t.Errorf("ip4=%q: another network went unnoticed", ip4)
		}
	}
	if fingerprintOf("192.0.0.2", "") == "offline" {
		t.Error("a translated IPv4 address alone reads as offline")
	}
	if fingerprintOf("", "") != "offline" {
		t.Error("no address at all must read as offline")
	}
}

func TestLocalFingerprintIgnoresOwnedTUNRoutes(t *testing.T) {
	for _, dualStack := range []bool{false, true} {
		physical4 := "192.168.1.10"
		fingerprint := func(tun bool) string {
			return fingerprintIP(localIdentity(func(network, address string, _ time.Duration) (net.Conn, error) {
				if network != "udp" {
					t.Fatalf("fingerprinting sends traffic: %s", network)
				}
				peer := netip.MustParseAddrPort(address).Addr()
				// Emulate split-default capture on an IPv4-only or dual-stack LAN.
				if tun && !capture.IsExcluded(peer, capture.DefaultExcludePrefixes()) {
					return sourceConn{ip: net.ParseIP(netip.MustParsePrefix(capture.TunIPv6).Addr().String())}, nil
				}
				if peer.Is4() {
					return sourceConn{ip: net.ParseIP(physical4)}, nil
				}
				if dualStack {
					return sourceConn{ip: net.ParseIP("2001:db8:1234::2")}, nil
				}
				return nil, errors.New("no physical IPv6 route")
			}))
		}
		before := fingerprint(false)
		if after := fingerprint(true); before != after {
			t.Errorf("dual_stack=%t: own TUN changed physical identity: %s -> %s", dualStack, before, after)
		}
		physical4 = "192.168.2.10"
		if fingerprint(true) == before {
			t.Error("physical DHCP/network change was hidden")
		}
	}
}
