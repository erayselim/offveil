package tunnel

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// RFC 9001 Appendix A.2 Client Initial test vector.
func TestQUICInitialProtectionMatchesRFC9001AppendixA2(t *testing.T) {
	dcid, err := hex.DecodeString("8394c8f03e515708")
	if err != nil {
		t.Fatal(err)
	}
	cryptoPayload, err := hex.DecodeString(
		"060040f1010000ed0303ebf8fa56f12939b9584a3896472ec40bb863cfd3e868" +
			"04fe3a47f06a2b69484c00000413011302010000c000000010000e00000b6578" +
			"616d706c652e636f6dff01000100000a00080006001d00170018001000070005" +
			"04616c706e000500050100000000003300260024001d00209370b2c9caa47fba" +
			"baf4559fedba753de171fa71f50f1ce15d43e994ec74d748002b000302030400" +
			"0d0010000e0403050306030203080408050806002d00020101001c0002400100" +
			"3900320408ffffffffffffffff05048000ffff07048000ffff08011001048000" +
			"75300901100f088394c8f03e51570806048000ffff",
	)
	if err != nil {
		t.Fatal(err)
	}
	// RFC 9001 Appendix A.2 pads plaintext to 1162 bytes so the UDP datagram is 1200 bytes.
	payload := make([]byte, 1162)
	copy(payload, cryptoPayload)

	got, err := protectQUICInitialPacket(dcid, nil, nil, payload, 2, 4)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1200 {
		t.Fatalf("packet len=%d want 1200", len(got))
	}
	wantPrefix, err := hex.DecodeString(
		"c000000001088394c8f03e5157080000449e7b9aec34d1b1c98dd7689fb8ec11" +
			"d242b123dc9bd8bab936b47d92ec356c0bab7df5976d27cd449f63300099f399",
	)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got[:len(wantPrefix)], wantPrefix) {
		t.Fatalf("RFC 9001 A.2 prefix mismatch:\ngot:  %x\nwant: %x", got[:len(wantPrefix)], wantPrefix)
	}
}

func makeQUICServerReply(clientInitial []byte) []byte {
	// Client Initial layout: byte 0 (flags), 1..4 (version), 5 (dcidLen), 6..6+dcidLen (dcid),
	// 6+dcidLen (scidLen), 7+dcidLen.. (scid).
	dcidLen := int(clientInitial[5])
	scidLen := int(clientInitial[6+dcidLen])
	clientSCID := clientInitial[7+dcidLen : 7+dcidLen+scidLen]

	reply := make([]byte, 0, 32)
	reply = append(reply, 0xC0) // Long Header, Initial
	reply = binary.BigEndian.AppendUint32(reply, quicV1Version)
	reply = append(reply, byte(len(clientSCID)))
	reply = append(reply, clientSCID...)
	reply = append(reply, 4, 1, 2, 3, 4) // server SCID
	reply = append(reply, 0, 0, 0)       // token len + padding
	return reply
}

func TestProbeDirectQUICValidRetryInvalidAndTimeout(t *testing.T) {
	t.Run("valid-reply", func(t *testing.T) {
		pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer pc.Close()
		go func() {
			buf := make([]byte, 2048)
			n, addr, rerr := pc.ReadFrom(buf)
			if rerr != nil || n < quicMinInitialSize {
				return
			}
			_, _ = pc.WriteTo(makeQUICServerReply(buf[:n]), addr)
		}()
		sig := probeDirectQUICAddr(context.Background(), &net.Dialer{Timeout: time.Second}, pc.LocalAddr().String(), "example.test")
		if sig.Class != FailOK {
			t.Fatalf("got %+v want FailOK", sig)
		}
	})

	t.Run("retry-after-first-drop", func(t *testing.T) {
		pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer pc.Close()
		var seen atomic.Int32
		go func() {
			buf := make([]byte, 2048)
			for {
				n, addr, rerr := pc.ReadFrom(buf)
				if rerr != nil {
					return
				}
				if seen.Add(1) == 2 && n >= quicMinInitialSize {
					_, _ = pc.WriteTo(makeQUICServerReply(buf[:n]), addr)
					return
				}
			}
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		sig := probeDirectQUICAddr(ctx, &net.Dialer{Timeout: time.Second}, pc.LocalAddr().String(), "example.test")
		if sig.Class != FailOK || seen.Load() != 2 {
			t.Fatalf("retry failed: sig=%+v packets=%d", sig, seen.Load())
		}
	})

	t.Run("mismatched-scid-rejected", func(t *testing.T) {
		pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer pc.Close()
		go func() {
			buf := make([]byte, 2048)
			_, addr, rerr := pc.ReadFrom(buf)
			if rerr != nil {
				return
			}
			bad := []byte{0xC0, 0x00, 0x00, 0x00, 0x01, 0x04, 0xde, 0xad, 0xbe, 0xef, 0x00}
			_, _ = pc.WriteTo(bad, addr)
		}()
		sig := probeDirectQUICAddr(context.Background(), &net.Dialer{Timeout: time.Second}, pc.LocalAddr().String(), "example.test")
		if sig.Class != FailProbe {
			t.Fatalf("got %+v want FailProbe", sig)
		}
	})

	t.Run("silent-drop-timeout", func(t *testing.T) {
		pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer pc.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
		defer cancel()
		sig := probeDirectQUICAddr(ctx, &net.Dialer{Timeout: time.Second}, pc.LocalAddr().String(), "example.test")
		if sig.Class != FailTimeout {
			t.Fatalf("got %+v want FailTimeout", sig)
		}
	})
}
