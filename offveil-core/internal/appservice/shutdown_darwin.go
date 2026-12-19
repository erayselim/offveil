//go:build darwin

package appservice

import (
	"os"
	"syscall"

	"github.com/kardianos/service"
)

// stopServiceManager terminates the LaunchDaemon cleanly via SIGTERM rather
// than legacy `launchctl unload`. Because KeepAlive=false, launchd does not
// respawn it and kardianos Run() invokes Program.Stop() before exiting 0.
func stopServiceManager(_ service.Service) error {
	return syscall.Kill(os.Getpid(), syscall.SIGTERM)
}
