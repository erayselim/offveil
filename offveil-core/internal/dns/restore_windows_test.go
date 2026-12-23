//go:build windows

package dns

import "testing"

// Another resolver on 127.0.0.1 is why offveil may listen elsewhere. Cleaning
// up after a crash must not take the user's adapters away from it.
func TestCleanupKeepsAdaptersOfRunningLocalResolver(t *testing.T) {
	running := func(up ...string) func(string) bool {
		return func(ip string) bool {
			for _, candidate := range up {
				if ip == candidate {
					return true
				}
			}
			return false
		}
	}
	for name, tc := range map[string]struct {
		servers   []string
		listening func(string) bool
		dead      bool
	}{
		"user's resolver":   {[]string{"127.0.0.1"}, running("127.0.0.1"), false},
		"left behind":       {[]string{"127.0.0.1"}, running(), true},
		"other left behind": {[]string{"127.0.0.2"}, running("127.0.0.1"), true},
		"router":            {[]string{"192.168.1.1"}, running(), false},
		"mixed":             {[]string{"127.0.0.1", "192.168.1.1"}, running(), false},
	} {
		if got := deadLoopbackDNS(parseIPv4(tc.servers), tc.listening); got != tc.dead {
			t.Errorf("%s: dead=%v", name, got)
		}
	}
}
