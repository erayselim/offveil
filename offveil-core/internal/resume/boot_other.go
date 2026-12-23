//go:build !windows && !darwin

package resume

import "errors"

func bootID() (string, error) { return "", errors.New("not supported on this platform") }
