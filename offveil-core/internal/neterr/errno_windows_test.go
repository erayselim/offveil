//go:build windows

package neterr

import (
	"fmt"
	"net"
	"os"
	"syscall"
	"testing"

	"golang.org/x/sys/windows"
)

type localizedSyscallErr struct {
	msg string
	err error
}

func (e localizedSyscallErr) Error() string { return e.msg }
func (e localizedSyscallErr) Unwrap() error { return e.err }

func TestWindowsWinsockErrnoIndependentOfLocale(t *testing.T) {
	resetCases := []error{
		windows.WSAECONNRESET,
		windows.WSAECONNABORTED,
		syscall.Errno(10054),
		syscall.Errno(10053),
		&net.OpError{
			Op:  "read",
			Net: "tcp",
			Err: &os.SyscallError{Syscall: "wsarecv", Err: windows.WSAECONNRESET},
		},
		&net.OpError{
			Op:  "read",
			Net: "tcp",
			Err: localizedSyscallErr{
				msg: "wsarecv: Varolan bir baglanti uzaktaki bir ana bilgisayar tarafindan zorla kapatildi.",
				err: windows.WSAECONNRESET,
			},
		},
		fmt.Errorf("yazilim baglantiyi durdurdu: %w", windows.WSAECONNABORTED),
	}
	for _, err := range resetCases {
		if !IsReset(err) {
			t.Fatalf("expected IsReset for %v", err)
		}
		if IsTimeout(err) || IsRefused(err) || IsUnreachable(err) {
			t.Fatalf("reset error matched wrong class: %v", err)
		}
	}

	refusedCases := []error{
		windows.WSAECONNREFUSED,
		syscall.Errno(10061),
		&net.OpError{
			Op:  "dial",
			Net: "tcp",
			Err: localizedSyscallErr{
				msg: "connectex: Hedef makine etkin olarak reddettiginden baglanti kurulamadi.",
				err: windows.WSAECONNREFUSED,
			},
		},
	}
	for _, err := range refusedCases {
		if !IsRefused(err) {
			t.Fatalf("expected IsRefused for %v", err)
		}
	}

	timeoutCases := []error{
		windows.WSAETIMEDOUT,
		syscall.Errno(10060),
		&net.OpError{
			Op:  "dial",
			Net: "tcp",
			Err: localizedSyscallErr{
				msg: "connectex: Baglanti girisimi basarisiz oldu cunku bagli taraf belirli bir sure sonra duzgun yanit vermedi.",
				err: windows.WSAETIMEDOUT,
			},
		},
	}
	for _, err := range timeoutCases {
		if !IsTimeout(err) {
			t.Fatalf("expected IsTimeout for %v", err)
		}
	}

	unreachableCases := []error{
		windows.WSAEHOSTUNREACH,
		windows.WSAENETUNREACH,
		syscall.Errno(10065),
		syscall.Errno(10051),
		&net.OpError{
			Op:  "dial",
			Net: "tcp",
			Err: localizedSyscallErr{
				msg: "connectex: Ulasilamayan bir ana bilgisayara soket islemi denendi.",
				err: windows.WSAEHOSTUNREACH,
			},
		},
	}
	for _, err := range unreachableCases {
		if !IsUnreachable(err) {
			t.Fatalf("expected IsUnreachable for %v", err)
		}
	}
}
