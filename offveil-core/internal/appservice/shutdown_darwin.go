//go:build darwin

package appservice

import (
	"fmt"
	"os"
	"syscall"

	"github.com/kardianos/service"
)

// stopServiceManager terminates the LaunchDaemon cleanly via SIGTERM rather
// than legacy `launchctl unload`. Because KeepAlive=false, launchd does not
// respawn it and kardianos Run() invokes Program.Stop() before exiting 0.
func stopServiceManager(s service.Service) error {
	if s == nil {
		return fmt.Errorf("no service manager handle")
	}
	return syscall.Kill(os.Getpid(), syscall.SIGTERM)
}
