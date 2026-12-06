//go:build !windows && !darwin

package splittunnel

import "context"

func newPlatformScanner() ProcessScanner {
	return func(ctx context.Context) ([]ProcessInfo, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return nil, nil
	}
}
