//go:build !darwin

package appservice

import (
	"fmt"

	"github.com/kardianos/service"
)

func stopServiceManager(s service.Service) error {
	if s == nil {
		return fmt.Errorf("no service manager handle")
	}
	return s.Stop()
}
