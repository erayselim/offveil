//go:build !windows

package neterr

import (
	"errors"
	"syscall"
)

func isResetErrno(err error) bool {
	return errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.ECONNABORTED) ||
		errors.Is(err, syscall.EPIPE)
}

func isRefusedErrno(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED)
}

func isTimeoutErrno(err error) bool {
	return errors.Is(err, syscall.ETIMEDOUT)
}

func isUnreachableErrno(err error) bool {
	return errors.Is(err, syscall.EHOSTUNREACH) ||
		errors.Is(err, syscall.ENETUNREACH)
}
