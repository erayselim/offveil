//go:build !windows

package tunnel

import (
	"context"
	"time"

	"github.com/erayselim/offveil/offveil-core/internal/proc"
)

func ensureWintunBeside(string) error { return nil }
func closeOrphanTUN()                 {}
func waitTUNAdapterContext(context.Context, string, time.Duration, *proc.Child) error {
	return nil
}
