package neterr

import (
	"context"
	"errors"
)

// IsTimeout reports whether err represents a deadline or socket timeout,
// independent of OS error message localization.
func IsTimeout(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var te interface{ Timeout() bool }
	if errors.As(err, &te) && te.Timeout() {
		return true
	}
	return isTimeoutErrno(err)
}

// IsReset reports whether err represents a TCP reset, abort, or broken pipe,
// independent of OS error message localization.
func IsReset(err error) bool {
	if err == nil {
		return false
	}
	return isResetErrno(err)
}

// IsRefused reports whether err represents a refused connection,
// independent of OS error message localization.
func IsRefused(err error) bool {
	if err == nil {
		return false
	}
	return isRefusedErrno(err)
}

// IsUnreachable reports whether err represents an unreachable host or network,
// independent of OS error message localization.
func IsUnreachable(err error) bool {
	if err == nil {
		return false
	}
	return isUnreachableErrno(err)
}
