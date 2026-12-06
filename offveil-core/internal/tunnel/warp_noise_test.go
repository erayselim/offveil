package tunnel

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"sync"
	"testing"
	"time"
)

func TestWARPNoiseRelayInjectsNoiseBeforeInitiationAndForwardsReplies(t *testing.T) {
	fakeWARP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer fakeWARP.Close()

	relay, err := startWARPNoiseRelay(fakeWARP.LocalAddr().String(), "", warpNoiseOptions{
		Count:    3,
		MinLen:   40,
		MaxLen:   100,
		Spacing:  2 * time.Millisecond,
		Cooldown: 200 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()

	relayAddr, err := net.ResolveUDPAddr("udp4", relay.Addr())
	if err != nil {
		t.Fatal(err)
	}
	client, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	// Send a 148-byte WireGuard Handshake Initiation packet (type 1).
	initPkt := make([]byte, wgHandshakeInitiationLen)
	initPkt[0] = 1
	copy(initPkt[1:4], []byte{0xaa, 0xbb, 0xcc})
	initPkt[wgHandshakeInitiationLen-1] = 0x42
	if _, err := client.WriteToUDP(initPkt, relayAddr); err != nil {
		t.Fatal(err)
	}

	_ = fakeWARP.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 2048)
	var relaySourcePort int
	for i := range 3 {
		n, from, err := fakeWARP.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("noise packet %d: %v", i, err)
		}
		if n < 40 || n > 100 {
			t.Fatalf("noise packet %d length=%d outside [40,100]", i, n)
		}
		if buf[0] <= 4 {
			t.Fatalf("noise packet %d used WireGuard message type %d", i, buf[0])
		}
		if relaySourcePort == 0 {
			relaySourcePort = from.Port
		} else if from.Port != relaySourcePort {
			t.Fatalf("noise packet %d port=%d want %d", i, from.Port, relaySourcePort)
		}
	}

	n, from, err := fakeWARP.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("handshake initiation read: %v", err)
	}
	if from.Port != relaySourcePort {
		t.Fatalf("initiation port=%d want same 5-tuple port %d", from.Port, relaySourcePort)
	}
	if !bytes.Equal(buf[:n], initPkt) {
		t.Fatalf("initiation payload modified: got %d bytes", n)
	}

	// Transport data packets (type 4) must be forwarded directly without noise.
	dataPkt := make([]byte, 64)
	dataPkt[0] = 4
	dataPkt[63] = 0x99
	if _, err := client.WriteToUDP(dataPkt, relayAddr); err != nil {
		t.Fatal(err)
	}
	n, _, err = fakeWARP.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("transport data read: %v", err)
	}
	if !bytes.Equal(buf[:n], dataPkt) {
		t.Fatalf("expected direct transport data without extra noise, got %d bytes", n)
	}

	// Spoofed packet from another remote port must be dropped.
	stranger, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer stranger.Close()
	if _, err := stranger.WriteToUDP([]byte("spoofed"), from); err != nil {
		t.Fatal(err)
	}

	// Real reply from the WARP endpoint must reach the local WireGuard client.
	reply := []byte{2, 0, 0, 0, 0x11, 0x22, 0x33}
	if _, err := fakeWARP.WriteToUDP(reply, from); err != nil {
		t.Fatal(err)
	}
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err = client.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("reply read: %v", err)
	}
	if !bytes.Equal(buf[:n], reply) {
		t.Fatalf("reply mismatch: got %x want %x", buf[:n], reply)
	}
}

func TestWARPNoiseConfigUsesLoopbackPeerAndKeepsRealExclusion(t *testing.T) {
	warp := selectiveTestWARP(t)
	warp.Noise = true
	p := selectiveParams(warp)
	p.WARPPeerOverride = "127.0.0.1:19542"
	build, err := BuildSingBox(p)
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(build.JSON, &cfg); err != nil {
		t.Fatal(err)
	}
	ep := cfg["endpoints"].([]any)[0].(map[string]any)
	if _, pinned := ep["bind_interface"]; pinned {
		t.Fatalf("loopback noise relay peer must not set bind_interface: %+v", ep)
	}
	peer := ep["peers"].([]any)[0].(map[string]any)
	if peer["address"] != "127.0.0.1" || int(peer["port"].(float64)) != 19542 {
		t.Fatalf("peer override lost: %+v", peer)
	}
	var tun map[string]any
	for _, in := range cfg["inbounds"].([]any) {
		if m := in.(map[string]any); m["type"] == "tun" {
			tun = m
		}
	}
	foundRealIP := false
	for _, raw := range tun["route_exclude_address"].([]any) {
		if raw.(string) == "162.159.192.1/32" {
			foundRealIP = true
		}
	}
	if !foundRealIP {
		t.Fatalf("real WARP endpoint IP missing from TUN route exclusions: %+v", tun["route_exclude_address"])
	}
}

func TestPreflightWARPFallsBackToNoiseAndRemembersIt(t *testing.T) {
	origRunner := warpTrialFunc
	t.Cleanup(func() { warpTrialFunc = origRunner })

	var mu sync.Mutex
	var recorded []EndpointTrial
	warpTrialFunc = func(_ context.Context, _ Config, pinned WARPProfile, _ int) (bool, EndpointTrial) {
		trial := EndpointTrial{Endpoint: pinned.EndpointIPv4, Noise: pinned.Noise, Class: FailTimeout}
		if pinned.Noise && pinned.EndpointIPv4 == "162.159.192.1:500" {
			trial.Class = FailOK
		}
		mu.Lock()
		recorded = append(recorded, trial)
		mu.Unlock()
		return trial.Class == FailOK, trial
	}

	dir := t.TempDir()
	profile := &WARPProfile{EndpointIPv4: "162.159.192.1:2408"}
	cfg := Config{DataDir: dir, ControlHosts: []string{"a.test", "b.test"}}

	winner, trials, err := PreflightWARP(context.Background(), cfg, profile, "scope-a")
	if err != nil {
		t.Fatalf("expected noise fallback to succeed: %v", err)
	}
	if !winner.Noise || winner.EndpointIPv4 != "162.159.192.1:500" {
		t.Fatalf("unexpected winner: %+v", winner)
	}
	var sawPlain, sawNoise bool
	for _, tr := range trials {
		if tr.Noise {
			sawNoise = true
		} else {
			sawPlain = true
		}
	}
	if !sawPlain || !sawNoise {
		t.Fatalf("expected both plain and noise trials, got %+v", trials)
	}
	saved := rememberedEndpoint(dir, "scope-a")
	if saved.Endpoint != "162.159.192.1:500" || !saved.Noise {
		t.Fatalf("remembered endpoint not persisted with noise: %+v", saved)
	}

	// Second call on the same network scope must hit the remembered noise
	// endpoint on the very first attempt without retrying plain UDP first.
	mu.Lock()
	recorded = nil
	mu.Unlock()
	winner2, trials2, err := PreflightWARP(context.Background(), cfg, profile, "scope-a")
	if err != nil || !winner2.Noise || winner2.EndpointIPv4 != "162.159.192.1:500" {
		t.Fatalf("remembered noise fast-path failed: %+v %v", winner2, err)
	}
	if len(trials2) != 1 || !trials2[0].Noise || trials2[0].Endpoint != "162.159.192.1:500" {
		t.Fatalf("expected single fast-path noise trial, got %+v", trials2)
	}
}
