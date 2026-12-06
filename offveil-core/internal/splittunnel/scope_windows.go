package splittunnel

import (
	"os"
	"strings"
)

const hostPlatform = platformWindows

func matchesHostTempDir(fullDir string) bool {
	lowerDir := strings.ToLower(fullDir)
	for _, envName := range []string{"TEMP", "TMP"} {
		raw := os.Getenv(envName)
		if raw == "" {
			continue
		}
		cleaned, err := cleanWindowsPath(raw)
		if err != nil {
			continue
		}
		lowerTemp := strings.ToLower(cleaned)
		if lowerDir == lowerTemp || strings.HasPrefix(lowerDir, lowerTemp+`\`) {
			return true
		}
	}
	return false
}
