//go:build !darwin

package splittunnel

func readBinaryPlistBundleID(string) string {
	return ""
}
