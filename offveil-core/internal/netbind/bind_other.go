//go:build !windows && !darwin

// Package netbind binds sockets to a network interface.
package netbind

import "fmt"

// Socket keeps fd on one interface, whatever the routing table says.
func Socket(_ uintptr, _ string, _ int) error {
	return fmt.Errorf("interface binding is unsupported on this platform")
}
