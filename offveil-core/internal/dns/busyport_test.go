package dns

import (
	"context"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
)

// occupy holds a port the way another local resolver would.
func occupy(t *testing.T, network, addr string) {
	t.Helper()
	var err error
	if network == "udp" {
		var conn net.PacketConn
		if conn, err = net.ListenPacket("udp4", addr); err == nil {
			t.Cleanup(func() { _ = conn.Close() })
		}
	} else {
		var listener net.Listener
		if listener, err = net.Listen("tcp4", addr); err == nil {
			t.Cleanup(func() { _ = listener.Close() })
		}
	}
	if err != nil {
		t.Fatal(err)
	}
}

func TestBusyPortMovesEveryDNSPartToAnotherLoopbackAddress(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("only Windows answers on all of 127.0.0.0/8")
	}
	for name, networks := range map[string][]string{"both": {"udp", "tcp"}, "udp only": {"udp"}, "tcp only": {"tcp"}} {
		t.Run(name, func(t *testing.T) {
			wanted := freeStubAddr(t)
			for _, network := range networks {
				occupy(t, network, wanted)
			}
			steered := make(chan string, 1)
			removed := 0
			rule := ""
			system := systemSteering{
				apply: func(addr string, _ []string) (*nrptGuard, error) {
					rule = addr
					steered <- addr
					return &nrptGuard{applied: true}, nil
				},
				policyPresent: func() bool { return false },
				present:       func() bool { return rule != "" },
				remove:        func() error { removed++; rule = ""; return nil },
				// The OS asks whatever address the rule names.
				lookup: func(ctx context.Context, name string) {
					addr := <-steered
					q := new(mdns.Msg)
					q.SetQuestion(name, mdns.TypeA)
					_, _, _ = (&mdns.Client{}).ExchangeContext(ctx, q, addr)
				},
			}
			sess, err := Start(Config{ListenAddr: wanted, Client: newPlainOnlyTestClient(t, nil), NRPTSuffixes: []string{NRPTCatchAll}, system: &system,
				lan: func() []lanAdapter { return nil }})
			if err != nil {
				t.Fatalf("start with a busy port: %v", err)
			}
			info := sess.Info()
			host, port, _ := net.SplitHostPort(info.ListenAddr)
			_, wantPort, _ := net.SplitHostPort(wanted)
			if info.ListenAddr == wanted || !net.ParseIP(host).IsLoopback() || port != wantPort || rule != info.ListenAddr {
				t.Fatalf("listen=%q rule=%q", info.ListenAddr, rule)
			}
			deadline := time.Now().Add(5 * time.Second)
			for sess.Info().Steering != SteeringOK && time.Now().Before(deadline) {
				time.Sleep(10 * time.Millisecond)
			}
			if got := sess.Info().Steering; got != SteeringOK {
				t.Fatalf("steering=%q", got)
			}
			tcp := &mdns.Client{Net: "tcp"}
			q := new(mdns.Msg)
			q.SetQuestion("nas.local.", mdns.TypeAAAA)
			if _, _, err := tcp.Exchange(q, info.ListenAddr); err != nil {
				t.Fatalf("gateway transport: %v", err)
			}
			sess.(*session).nrpt.applied = false // never touch the real rule
			if err := sess.Close(); err != nil {
				t.Fatal(err)
			}
			occupy(t, "udp", info.ListenAddr) // released
			occupy(t, "tcp", info.ListenAddr)
		})
	}
}

func TestFreePortKeepsUsualAddress(t *testing.T) {
	wanted := freeStubAddr(t)
	sess, err := Start(Config{ListenAddr: wanted, Client: newPlainOnlyTestClient(t, nil)})
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	if got := sess.Info().ListenAddr; got != wanted {
		t.Fatalf("listen=%q want %q", got, wanted)
	}
}

func TestNoFreeLoopbackAddressNamesTheProgram(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows only")
	}
	wanted := freeStubAddr(t)
	_, port, _ := net.SplitHostPort(wanted)
	for _, host := range append([]string{"127.0.0.1"}, loopbackAlternatives...) {
		occupy(t, "tcp", net.JoinHostPort(host, port))
	}
	_, err := Start(Config{ListenAddr: wanted, Client: newPlainOnlyTestClient(t, nil)})
	if err == nil {
		t.Fatal("started without a free address")
	}
	if !strings.Contains(err.Error(), "in use by dns") || !strings.HasSuffix(strings.TrimSpace(err.Error()), ".exe") {
		t.Fatalf("error does not name this test program: %v", err)
	}
}

// TestHoldPortForAnotherTest is the other program of the next test.
func TestHoldPortForAnotherTest(t *testing.T) {
	addr := os.Getenv("OFFVEIL_TEST_HOLD_PORT")
	if addr == "" {
		t.Skip("helper process only")
	}
	occupy(t, "udp", addr)
	_, _ = os.Stdout.WriteString("held\n")
	_, _ = io.Copy(io.Discard, os.Stdin) // until the test closes it
}

// Internet Connection Sharing, which WSL and Hyper-V use, listens on all
// addresses. That does not keep the stub out, so it must not be named.
func TestProgramOnAllAddressesIsNotBlamed(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows only")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	bystander := filepath.Join(t.TempDir(), "bystander.exe")
	if err := os.WriteFile(bystander, raw, 0o755); err != nil {
		t.Fatal(err)
	}
	wanted := freeStubAddr(t)
	_, port, _ := net.SplitHostPort(wanted)
	cmd := exec.Command(bystander, "-test.run=^TestHoldPortForAnotherTest$")
	cmd.Env = append(os.Environ(), "OFFVEIL_TEST_HOLD_PORT=0.0.0.0:"+port)
	stdin, _ := cmd.StdinPipe()
	stdout, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = stdin.Close()
		_ = cmd.Wait()
	})
	held := make([]byte, 4)
	if _, err := io.ReadFull(stdout, held); err != nil || string(held) != "held" {
		t.Fatalf("helper: %q %v", held, err)
	}
	if got := portOwner("127.0.0.1", port); got != "bystander.exe" {
		t.Fatalf("only holder is %q", got) // it can still be the reason when it asked for exclusive use
	}
	for _, host := range append([]string{"127.0.0.1"}, loopbackAlternatives...) {
		occupy(t, "tcp", net.JoinHostPort(host, port))
	}
	_, err = Start(Config{ListenAddr: wanted, Client: newPlainOnlyTestClient(t, nil)})
	if err == nil || strings.Contains(err.Error(), "bystander") || !strings.Contains(err.Error(), "in use by") {
		t.Fatalf("wrong program named: %v", err)
	}
}

// A program on all addresses leaves the specific ones free, and Windows hands
// queries to the most specific listener.
func TestProgramOnAllAddressesDoesNotReceiveOurQueries(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows only")
	}
	wanted := freeStubAddr(t)
	_, port, _ := net.SplitHostPort(wanted)
	occupy(t, "udp", "0.0.0.0:"+port)
	occupy(t, "tcp", "0.0.0.0:"+port)
	sess, err := Start(Config{ListenAddr: wanted, Client: newPlainOnlyTestClient(t, nil), lan: func() []lanAdapter { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	for _, network := range []string{"udp", "tcp"} {
		q := new(mdns.Msg)
		q.SetQuestion("nas.local.", mdns.TypeA)
		if _, _, err := (&mdns.Client{Net: network}).Exchange(q, sess.Info().ListenAddr); err != nil {
			t.Errorf("%s: %v", network, err)
		}
	}
}
