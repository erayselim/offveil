//go:build !windows && !darwin

package dns

func readLANAdapters() []lanAdapter { return nil }
