//go:build windows

package probe_test

import (
	"context"
	"fmt"
	"net"
	"os"
	"testing"

	"github.com/erayselim/offveil/offveil-core/internal/probe"
	"golang.org/x/sys/windows"
)

func TestTargetWinsockLocalizedClassification(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want probe.Class
	}{
		{
			name: "post-clienthello-wsaeconnreset-turkish",
			err: &net.OpError{
				Op:  "read",
				Net: "tcp",
				Err: fmt.Errorf("wsarecv: Varolan bir baglanti uzaktaki bir ana bilgisayar tarafindan zorla kapatildi: %w", windows.WSAECONNRESET),
			},
			want: probe.ClassDPIReset,
		},
		{
			name: "post-clienthello-wsaeconnaborted",
			err: &net.OpError{
				Op:  "read",
				Net: "tcp",
				Err: &os.SyscallError{Syscall: "wsarecv", Err: windows.WSAECONNABORTED},
			},
			want: probe.ClassDPIReset,
		},
		{
			name: "dial-wsaeconnrefused-turkish",
			err: &net.OpError{
				Op:  "dial",
				Net: "tcp",
				Err: fmt.Errorf("connectex: Hedef makine etkin olarak reddetti: %w", windows.WSAECONNREFUSED),
			},
			want: probe.ClassIPDrop,
		},
		{
			name: "dial-wsaehostunreach-turkish",
			err: &net.OpError{
				Op:  "dial",
				Net: "tcp",
				Err: fmt.Errorf("connectex: Ulasilamayan ana bilgisayar: %w", windows.WSAEHOSTUNREACH),
			},
			want: probe.ClassIPDrop,
		},
		{
			name: "dial-wsaenetunreach-turkish",
			err: &net.OpError{
				Op:  "dial",
				Net: "tcp",
				Err: fmt.Errorf("connectex: Ag ulasilamiyor: %w", windows.WSAENETUNREACH),
			},
			want: probe.ClassIPDrop,
		},
		{
			name: "dial-wsaetimedout-turkish",
			err: &net.OpError{
				Op:  "dial",
				Net: "tcp",
				Err: fmt.Errorf("connectex: Baglanti zaman asimina ugradi: %w", windows.WSAETIMEDOUT),
			},
			want: probe.ClassIPDrop,
		},
		{
			name: "read-wsaetimedout-turkish",
			err: &net.OpError{
				Op:  "read",
				Net: "tcp",
				Err: fmt.Errorf("wsarecv: Baglanti zaman asimina ugradi: %w", windows.WSAETIMEDOUT),
			},
			want: probe.ClassTimeout,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := probe.Target(context.Background(), "requested.example.test", probe.Options{
				Resolve:      fixedResolve,
				LookupSystem: noSystemPoison,
				DialTLS:      func(context.Context, string, string) error { return tc.err },
			})
			if res.Class != tc.want {
				t.Fatalf("Target class = %s, want %s (detail=%q)", res.Class, tc.want, res.Detail)
			}
		})
	}
}
