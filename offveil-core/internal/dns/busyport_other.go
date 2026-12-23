//go:build !windows

package dns

// Other systems only configure 127.0.0.1 on the loopback interface.
var loopbackAlternatives []string

func portOwner(_, _ string) string { return "" }
