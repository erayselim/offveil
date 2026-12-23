package tunnel

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/erayselim/offveil/offveil-core/internal/netbind"
)

const (
	wgHandshakeInitiationLen = 148
	defaultWARPNoiseCount    = 4
	defaultWARPNoiseMinLen   = 40
	defaultWARPNoiseMaxLen   = 120
	defaultWARPNoiseSpacing  = 4 * time.Millisecond
	defaultWARPNoiseCooldown = 1500 * time.Millisecond
)

type warpNoiseOptions struct {
	Count    int
	MinLen   int
	MaxLen   int
	Spacing  time.Duration
	Cooldown time.Duration
}

// warpNoiseRelay sits on loopback between sing-box's WireGuard endpoint and the
// physical WARP UDP ingress. Before forwarding a WireGuard Handshake Initiation
// packet (148 bytes, type 1), it emits random non-WireGuard UDP datagrams on
// the same 5-tuple so signature-based UDP DPI does not classify the flow.
type warpNoiseRelay struct {
	local      *net.UDPConn
	remote     *net.UDPConn
	remoteAddr *net.UDPAddr
	localPeer  atomic.Pointer[net.UDPAddr]

	count     int
	minLen    int
	maxLen    int
	spacing   time.Duration
	cooldown  time.Duration
	lastNoise time.Time

	done      chan struct{}
	closeOnce sync.Once
	wg        sync.WaitGroup
}

func startWARPNoiseRelay(remoteEndpoint, egress string, opts warpNoiseOptions) (*warpNoiseRelay, error) {
	host, port := splitHostPort(remoteEndpoint, 2408)
	addr, err := netip.ParseAddr(host)
	if err != nil || !addr.Is4() || port < 1 || port > 65535 {
		return nil, fmt.Errorf("warp noise relay requires an IPv4 endpoint, got %q", remoteEndpoint)
	}
	remoteAddr := &net.UDPAddr{IP: addr.AsSlice(), Port: port}

	localConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		return nil, fmt.Errorf("warp noise local listen: %w", err)
	}

	lc := net.ListenConfig{}
	if egress != "" {
		lc.Control = physicalSocketControl(egress)
	}
	pktConn, err := lc.ListenPacket(context.Background(), "udp4", "0.0.0.0:0")
	if err != nil {
		_ = localConn.Close()
		return nil, fmt.Errorf("warp noise physical listen: %w", err)
	}
	remoteConn, ok := pktConn.(*net.UDPConn)
	if !ok {
		_ = pktConn.Close()
		_ = localConn.Close()
		return nil, fmt.Errorf("warp noise physical socket is not UDP")
	}

	count := opts.Count
	if count <= 0 {
		count = defaultWARPNoiseCount
	}
	minLen := opts.MinLen
	if minLen <= 0 {
		minLen = defaultWARPNoiseMinLen
	}
	maxLen := opts.MaxLen
	if maxLen < minLen {
		maxLen = max(minLen, defaultWARPNoiseMaxLen)
	}
	spacing := opts.Spacing
	if spacing <= 0 {
		spacing = defaultWARPNoiseSpacing
	}
	cooldown := opts.Cooldown
	if cooldown <= 0 {
		cooldown = defaultWARPNoiseCooldown
	}

	r := &warpNoiseRelay{
		local:      localConn,
		remote:     remoteConn,
		remoteAddr: remoteAddr,
		count:      count,
		minLen:     minLen,
		maxLen:     maxLen,
		spacing:    spacing,
		cooldown:   cooldown,
		done:       make(chan struct{}),
	}
	r.wg.Add(2)
	go r.localToRemote()
	go r.remoteToLocal()
	return r, nil
}

func physicalSocketControl(egress string) func(network, address string, raw syscall.RawConn) error {
	return func(network, _ string, raw syscall.RawConn) error {
		iface, err := net.InterfaceByName(egress)
		if err != nil {
			return fmt.Errorf("bootstrap interface: %w", err)
		}
		var bindErr error
		if err := raw.Control(func(fd uintptr) {
			bindErr = netbind.Socket(fd, network, iface.Index)
		}); err != nil {
			return err
		}
		return bindErr
	}
}

func (r *warpNoiseRelay) Addr() string {
	if r == nil || r.local == nil {
		return ""
	}
	return r.local.LocalAddr().String()
}

func (r *warpNoiseRelay) Close() error {
	if r == nil {
		return nil
	}
	r.closeOnce.Do(func() {
		close(r.done)
		if r.local != nil {
			_ = r.local.Close()
		}
		if r.remote != nil {
			_ = r.remote.Close()
		}
	})
	r.wg.Wait()
	return nil
}

func (r *warpNoiseRelay) localToRemote() {
	defer r.wg.Done()
	buf := make([]byte, 65535)
	for {
		n, from, err := r.local.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-r.done:
				return
			default:
				continue
			}
		}
		if from == nil || !from.IP.IsLoopback() || n == 0 {
			continue
		}
		peer := *from
		r.localPeer.Store(&peer)
		pkt := buf[:n]
		if isWGHandshakeInitiation(pkt) && (r.lastNoise.IsZero() || time.Since(r.lastNoise) >= r.cooldown) {
			r.sendNoiseBurst()
			r.lastNoise = time.Now()
		}
		_, _ = r.remote.WriteToUDP(pkt, r.remoteAddr)
	}
}

func (r *warpNoiseRelay) remoteToLocal() {
	defer r.wg.Done()
	buf := make([]byte, 65535)
	for {
		n, from, err := r.remote.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-r.done:
				return
			default:
				continue
			}
		}
		if from == nil || n == 0 || !from.IP.Equal(r.remoteAddr.IP) || from.Port != r.remoteAddr.Port {
			continue
		}
		if peer := r.localPeer.Load(); peer != nil {
			_, _ = r.local.WriteToUDP(buf[:n], peer)
		}
	}
}

func (r *warpNoiseRelay) sendNoiseBurst() {
	for i := 0; i < r.count; i++ {
		pkt, err := buildWARPNoisePacket(r.minLen, r.maxLen)
		if err != nil {
			return
		}
		_, _ = r.remote.WriteToUDP(pkt, r.remoteAddr)
		if i == r.count-1 {
			break
		}
		timer := time.NewTimer(r.spacing)
		select {
		case <-r.done:
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func isWGHandshakeInitiation(pkt []byte) bool {
	return len(pkt) == wgHandshakeInitiationLen && pkt[0] == 1
}

// buildWARPNoisePacket produces a random UDP payload whose first byte is never
// a WireGuard message type (1..4) and whose length stays in [minLen, maxLen].
func buildWARPNoisePacket(minLen, maxLen int) ([]byte, error) {
	length := minLen
	if span := maxLen - minLen + 1; span > 1 {
		var rnd [2]byte
		if _, err := rand.Read(rnd[:]); err != nil {
			return nil, err
		}
		length += int(binary.LittleEndian.Uint16(rnd[:])) % span
	}
	pkt := make([]byte, length)
	if _, err := rand.Read(pkt); err != nil {
		return nil, err
	}
	if pkt[0] <= 4 {
		pkt[0] = 0x80 | (pkt[0] ^ 0x55)
	}
	return pkt, nil
}
