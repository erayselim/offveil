//go:build darwin

package netbind

import "golang.org/x/sys/unix"

// Socket keeps fd on one interface, whatever the routing table says.
func Socket(fd uintptr, network string, index int) error {
	if network == "tcp6" || network == "udp6" {
		return unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF, index)
	}
	return unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF, index)
}
