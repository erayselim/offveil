//go:build windows

package support

import (
	"fmt"
	"net"
	"os"
	"testing"

	"golang.org/x/sys/windows"
)

func TestNetworkErrorClassWinsockLocalized(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want string
	}{
		{
			name: "wsaeconnreset-turkish",
			err: &net.OpError{
				Op:  "read",
				Net: "tcp",
				Err: fmt.Errorf("wsarecv: Varolan bir baglanti zorla kapatildi: %w", windows.WSAECONNRESET),
			},
			want: "reset",
		},
		{
			name: "wsaeconnaborted",
			err: &net.OpError{
				Op:  "read",
				Net: "tcp",
				Err: &os.SyscallError{Syscall: "wsarecv", Err: windows.WSAECONNABORTED},
			},
			want: "reset",
		},
		{
			name: "wsaeconnrefused-turkish",
			err: &net.OpError{
				Op:  "dial",
				Net: "tcp",
				Err: fmt.Errorf("connectex: Hedef makine reddetti: %w", windows.WSAECONNREFUSED),
			},
			want: "refused",
		},
		{
			name: "wsaetimedout-turkish",
			err: &net.OpError{
				Op:  "dial",
				Net: "tcp",
				Err: fmt.Errorf("connectex: Zaman asimi: %w", windows.WSAETIMEDOUT),
			},
			want: "timeout",
		},
		{
			name: "wsaehostunreach",
			err: &net.OpError{
				Op:  "dial",
				Net: "tcp",
				Err: &os.SyscallError{Syscall: "connectex", Err: windows.WSAEHOSTUNREACH},
			},
			want: "unreachable",
		},
		{
			name: "wsaenetunreach",
			err: &net.OpError{
				Op:  "dial",
				Net: "tcp",
				Err: &os.SyscallError{Syscall: "connectex", Err: windows.WSAENETUNREACH},
			},
			want: "unreachable",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := networkErrorClass(tc.err); got != tc.want {
				t.Fatalf("networkErrorClass(%v) = %q, want %q", tc.err, got, tc.want)
			}
		})
	}
}
