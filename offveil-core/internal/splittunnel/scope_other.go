//go:build !windows && !darwin

package splittunnel

const hostPlatform = platformOther

func matchesHostTempDir(string) bool {
	return false
}
