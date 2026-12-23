//go:build !windows && !darwin

package capture

// FullTunnelVPN is not implemented here.
func FullTunnelVPN() (bool, error) { return false, nil }
