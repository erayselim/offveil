//go:build windows

package tunnel

import (
	"fmt"
	"net"
	"os"
	"testing"

	"golang.org/x/sys/windows"
)

func TestClassifyDialErrWinsockLocalized(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want FailClass
	}{
		{
			name: "wsaeconnreset-turkish",
			err: &net.OpError{
				Op:  "read",
				Net: "tcp",
				Err: fmt.Errorf("wsarecv: Varolan bir baglanti uzaktaki bir ana bilgisayar tarafindan zorla kapatildi: %w", windows.WSAECONNRESET),
			},
			want: FailReset,
		},
		{
			name: "wsaeconnaborted-syscall",
			err: &net.OpError{
				Op:  "read",
				Net: "tcp",
				Err: &os.SyscallError{Syscall: "wsarecv", Err: windows.WSAECONNABORTED},
			},
			want: FailReset,
		},
		{
			name: "wsaeconnrefused-turkish",
			err: &net.OpError{
				Op:  "dial",
				Net: "tcp",
				Err: fmt.Errorf("connectex: Hedef makine etkin olarak reddetti: %w", windows.WSAECONNREFUSED),
			},
			want: FailRefused,
		},
		{
			name: "wsaetimedout-turkish",
			err: &net.OpError{
				Op:  "dial",
				Net: "tcp",
				Err: fmt.Errorf("connectex: Baglanti zaman asimina ugradi: %w", windows.WSAETIMEDOUT),
			},
			want: FailTimeout,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := classifyDialErr(tc.err); got != tc.want {
				t.Fatalf("classifyDialErr(%v) = %s, want %s", tc.err, got, tc.want)
			}
		})
	}
}
