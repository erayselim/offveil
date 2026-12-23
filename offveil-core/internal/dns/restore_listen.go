//go:build windows || darwin

package dns

import (
	"net"
	"time"
)

func resolverListening(ip string) bool {
	c, err := net.DialTimeout("tcp", net.JoinHostPort(ip, "53"), 200*time.Millisecond)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}
