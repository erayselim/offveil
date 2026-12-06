package neterr

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"
	"testing"
)

type timeoutStub struct{}

func (timeoutStub) Error() string   { return "zaman asimi" }
func (timeoutStub) Timeout() bool   { return true }
func (timeoutStub) Temporary() bool { return true }

func TestCommonErrors(t *testing.T) {
	if IsTimeout(nil) || IsReset(nil) || IsRefused(nil) || IsUnreachable(nil) {
		t.Fatal("nil error must not match any class")
	}

	if !IsTimeout(context.DeadlineExceeded) {
		t.Fatal("expected context.DeadlineExceeded to be timeout")
	}
	if !IsTimeout(&net.OpError{Op: "read", Err: timeoutStub{}}) {
		t.Fatal("expected net.OpError timeout to be timeout")
	}
	if !IsTimeout(&net.OpError{Op: "dial", Err: os.NewSyscallError("connect", syscall.ETIMEDOUT)}) {
		t.Fatal("expected ETIMEDOUT to be timeout")
	}

	for _, err := range []error{
		syscall.ECONNRESET,
		syscall.ECONNABORTED,
		syscall.EPIPE,
		&net.OpError{Op: "read", Err: os.NewSyscallError("recv", syscall.ECONNRESET)},
		fmt.Errorf("baglanti zorla kapatildi: %w", syscall.ECONNRESET),
	} {
		if !IsReset(err) {
			t.Fatalf("expected reset for %v", err)
		}
	}

	if !IsRefused(&net.OpError{Op: "dial", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}) {
		t.Fatal("expected ECONNREFUSED to be refused")
	}

	for _, err := range []error{
		syscall.EHOSTUNREACH,
		syscall.ENETUNREACH,
		&net.OpError{Op: "dial", Err: os.NewSyscallError("connect", syscall.EHOSTUNREACH)},
	} {
		if !IsUnreachable(err) {
			t.Fatalf("expected unreachable for %v", err)
		}
	}

	other := errors.New("unrelated error")
	if IsTimeout(other) || IsReset(other) || IsRefused(other) || IsUnreachable(other) {
		t.Fatal("unrelated error matched a network class")
	}
}
