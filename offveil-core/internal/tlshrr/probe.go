package tlshrr

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"time"
)

const (
	recordChangeCipherSpec = 0x14
	recordAlert            = 0x15
	recordHandshake        = 0x16

	handshakeClientHello = 0x01
	handshakeServerHello = 0x02

	extServerName            = 0x0000
	extSupportedGroups       = 0x000a
	extSignatureAlgorithms   = 0x000d
	extCookie                = 0x002c
	extSupportedVersions     = 0x002b
	extPSKKeyExchangeModes   = 0x002d
	extKeyShare              = 0x0033
	tlsVersion12             = 0x0303
	tlsVersion13             = 0x0304
	maxTLSRecordPayloadBytes = 16384 + 256

	groupX25519               = 0x001d
	groupSecp256r1            = 0x0017
	groupSecp384r1            = 0x0018
	groupX25519MLKEM768       = 0x11ec
	cipherAES128GCMSHA256     = 0x1301
	cipherAES256GCMSHA384     = 0x1302
	cipherChaCha20Poly1305    = 0x1303
	cipherECDHEECDSAAES128GCM = 0xc02b
	cipherECDHERSAAES128GCM   = 0xc02f
)

// RFC 8446 Section 4.1.3 HelloRetryRequest sentinel random value.
var hrrMagicRandom = []byte{
	0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11,
	0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
	0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e,
	0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
}

var changeCipherSpecRecord = []byte{recordChangeCipherSpec, 0x03, 0x03, 0x00, 0x01, 0x01}

// Probe performs a TLS 1.3 ClientHello that advertises X25519MLKEM768 while
// sending only an X25519 key share in the first flight, matching clients that
// trigger a HelloRetryRequest (HRR) against post-quantum-enabled servers.
//
// If the server replies with an HRR, Probe sends a middlebox-compatibility
// ChangeCipherSpec plus the retry ClientHello in a single write and verifies
// that a real TLS 1.3 ServerHello comes back. It reports whether HRR occurred.
func Probe(ctx context.Context, raw net.Conn, serverName string) (bool, error) {
	if serverName == "" {
		return false, fmt.Errorf("tls: empty server name")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if deadline, ok := ctx.Deadline(); ok {
		if err := raw.SetDeadline(deadline); err != nil {
			return false, err
		}
	}
	stopCancel := context.AfterFunc(ctx, func() {
		_ = raw.SetDeadline(time.Now())
	})
	defer stopCancel()

	randomBytes := make([]byte, 32)
	sessionID := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, randomBytes); err != nil {
		return false, err
	}
	if _, err := io.ReadFull(rand.Reader, sessionID); err != nil {
		return false, err
	}
	x25519Key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return false, err
	}

	ch1 := buildClientHelloRecord(0x01, serverName, randomBytes, sessionID, groupX25519, x25519Key.PublicKey().Bytes(), nil)
	if err := writeAll(raw, ch1); err != nil {
		return false, err
	}

	sh1, err := readServerHello(raw)
	if err != nil {
		return false, err
	}
	if sh1.version == tlsVersion12 {
		// Server only supports TLS 1.2; HRR does not apply and CH1 succeeded.
		return false, nil
	}
	if sh1.version != tlsVersion13 {
		return false, fmt.Errorf("tls: server negotiated unsupported version 0x%04x", sh1.version)
	}
	if !bytes.Equal(sh1.sessionID, sessionID) {
		return false, fmt.Errorf("tls: server hello session id mismatch")
	}
	if !bytes.Equal(sh1.random, hrrMagicRandom) {
		// Server accepted the initial X25519 key share without HRR.
		return false, nil
	}

	if len(sh1.keyShare) != 2 {
		return true, fmt.Errorf("tls: malformed HRR key_share length %d", len(sh1.keyShare))
	}
	selectedGroup := binary.BigEndian.Uint16(sh1.keyShare)
	retryShare, err := generateKeyShare(selectedGroup)
	if err != nil {
		return true, err
	}

	// RFC 8446 Section 5.1: records after the initial ClientHello use legacy_record_version 0x0303.
	ch2 := buildClientHelloRecord(0x03, serverName, randomBytes, sessionID, selectedGroup, retryShare, sh1.cookie)
	// Match TLS 1.3 middlebox-compatibility clients that write ChangeCipherSpec
	// and the retry ClientHello together in one TCP/SOCKS write.
	flight2 := make([]byte, 0, len(changeCipherSpecRecord)+len(ch2))
	flight2 = append(flight2, changeCipherSpecRecord...)
	flight2 = append(flight2, ch2...)
	if err := writeAll(raw, flight2); err != nil {
		return true, err
	}

	sh2, err := readServerHello(raw)
	if err != nil {
		return true, err
	}
	if bytes.Equal(sh2.random, hrrMagicRandom) {
		return true, fmt.Errorf("tls: unexpected second HelloRetryRequest")
	}
	if !bytes.Equal(sh2.sessionID, sessionID) {
		return true, fmt.Errorf("tls: retry server hello session id mismatch")
	}
	if sh2.version != tlsVersion13 {
		return true, fmt.Errorf("tls: retry server did not negotiate TLS 1.3")
	}
	if len(sh2.keyShare) < 4 || binary.BigEndian.Uint16(sh2.keyShare[:2]) != selectedGroup {
		return true, fmt.Errorf("tls: retry server hello key_share mismatch")
	}
	return true, nil
}

func generateKeyShare(group uint16) ([]byte, error) {
	switch group {
	case groupX25519MLKEM768:
		dk, err := mlkem.GenerateKey768()
		if err != nil {
			return nil, err
		}
		xk, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		ek := dk.EncapsulationKey().Bytes()
		xpub := xk.PublicKey().Bytes()
		share := make([]byte, 0, len(ek)+len(xpub))
		share = append(share, ek...)
		share = append(share, xpub...)
		return share, nil
	case groupX25519:
		k, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		return k.PublicKey().Bytes(), nil
	case groupSecp256r1:
		k, err := ecdh.P256().GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		return k.PublicKey().Bytes(), nil
	case groupSecp384r1:
		k, err := ecdh.P384().GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		return k.PublicKey().Bytes(), nil
	default:
		return nil, fmt.Errorf("tls: unsupported HRR key_share group 0x%04x", group)
	}
}

func buildClientHelloRecord(recordMinor byte, serverName string, randomBytes, sessionID []byte, keyShareGroup uint16, keyShareBytes, cookie []byte) []byte {
	var exts bytes.Buffer

	// server_name (0x0000)
	sniPayload := make([]byte, 5+len(serverName))
	binary.BigEndian.PutUint16(sniPayload[0:2], uint16(3+len(serverName)))
	sniPayload[2] = 0x00 // host_name
	binary.BigEndian.PutUint16(sniPayload[3:5], uint16(len(serverName)))
	copy(sniPayload[5:], serverName)
	writeExtension(&exts, extServerName, sniPayload)

	// supported_versions (0x002b): TLS 1.3 preferred, TLS 1.2 allowed so
	// TLS 1.2-only servers reply cleanly instead of sending protocol_version.
	writeExtension(&exts, extSupportedVersions, []byte{0x04, 0x03, 0x04, 0x03, 0x03})

	// supported_groups (0x000a): X25519MLKEM768 preferred before classical groups
	groups := []uint16{groupX25519MLKEM768, groupX25519, groupSecp256r1, groupSecp384r1}
	groupsBuf := make([]byte, 2+2*len(groups))
	binary.BigEndian.PutUint16(groupsBuf[0:2], uint16(2*len(groups)))
	for i, g := range groups {
		binary.BigEndian.PutUint16(groupsBuf[2+2*i:4+2*i], g)
	}
	writeExtension(&exts, extSupportedGroups, groupsBuf)

	// signature_algorithms (0x000d)
	sigAlgs := []uint16{0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0807}
	sigBuf := make([]byte, 2+2*len(sigAlgs))
	binary.BigEndian.PutUint16(sigBuf[0:2], uint16(2*len(sigAlgs)))
	for i, a := range sigAlgs {
		binary.BigEndian.PutUint16(sigBuf[2+2*i:4+2*i], a)
	}
	writeExtension(&exts, extSignatureAlgorithms, sigBuf)

	// psk_key_exchange_modes (0x002d): psk_dhe_ke
	writeExtension(&exts, extPSKKeyExchangeModes, []byte{0x01, 0x01})

	// cookie (0x002c), echoed verbatim when present in HRR
	if len(cookie) > 0 {
		writeExtension(&exts, extCookie, cookie)
	}

	// key_share (0x0033)
	ksEntryLen := 4 + len(keyShareBytes)
	ksBuf := make([]byte, 2+ksEntryLen)
	binary.BigEndian.PutUint16(ksBuf[0:2], uint16(ksEntryLen))
	binary.BigEndian.PutUint16(ksBuf[2:4], keyShareGroup)
	binary.BigEndian.PutUint16(ksBuf[4:6], uint16(len(keyShareBytes)))
	copy(ksBuf[6:], keyShareBytes)
	writeExtension(&exts, extKeyShare, ksBuf)

	var body bytes.Buffer
	body.Write([]byte{0x03, 0x03}) // legacy_version = TLS 1.2
	body.Write(randomBytes)
	body.WriteByte(byte(len(sessionID)))
	body.Write(sessionID)
	ciphers := []uint16{
		cipherAES128GCMSHA256,
		cipherAES256GCMSHA384,
		cipherChaCha20Poly1305,
		cipherECDHEECDSAAES128GCM,
		cipherECDHERSAAES128GCM,
	}
	var len2 [2]byte
	binary.BigEndian.PutUint16(len2[:], uint16(2*len(ciphers)))
	body.Write(len2[:])
	for _, cs := range ciphers {
		binary.BigEndian.PutUint16(len2[:], cs)
		body.Write(len2[:])
	}
	body.Write([]byte{0x01, 0x00}) // legacy_compression_methods = [null]
	binary.BigEndian.PutUint16(len2[:], uint16(exts.Len()))
	body.Write(len2[:])
	body.Write(exts.Bytes())

	hsLen := body.Len()
	recLen := 4 + hsLen
	rec := make([]byte, 5+recLen)
	rec[0] = recordHandshake
	rec[1] = 0x03
	rec[2] = recordMinor
	binary.BigEndian.PutUint16(rec[3:5], uint16(recLen))
	rec[5] = handshakeClientHello
	rec[6] = byte(hsLen >> 16)
	rec[7] = byte(hsLen >> 8)
	rec[8] = byte(hsLen)
	copy(rec[9:], body.Bytes())
	return rec
}

func writeExtension(dst *bytes.Buffer, extType uint16, payload []byte) {
	var hdr [4]byte
	binary.BigEndian.PutUint16(hdr[0:2], extType)
	binary.BigEndian.PutUint16(hdr[2:4], uint16(len(payload)))
	dst.Write(hdr[:])
	dst.Write(payload)
}

type parsedServerHello struct {
	random    []byte
	sessionID []byte
	version   uint16
	keyShare  []byte
	cookie    []byte
}

func readServerHello(r io.Reader) (*parsedServerHello, error) {
	var hsBuf []byte
	ccsSkipped := 0
	for {
		var hdr [5]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return nil, err
		}
		recType := hdr[0]
		recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
		if recLen > maxTLSRecordPayloadBytes {
			return nil, fmt.Errorf("tls: record length %d exceeds limit", recLen)
		}
		payload := make([]byte, recLen)
		if _, err := io.ReadFull(r, payload); err != nil {
			return nil, err
		}
		switch recType {
		case recordChangeCipherSpec:
			ccsSkipped++
			if ccsSkipped > 2 {
				return nil, fmt.Errorf("tls: excessive ChangeCipherSpec records")
			}
			continue
		case recordAlert:
			if len(payload) >= 2 {
				return nil, fmt.Errorf("tls: server alert level=%d desc=%d", payload[0], payload[1])
			}
			return nil, fmt.Errorf("tls: server alert")
		case recordHandshake:
			hsBuf = append(hsBuf, payload...)
			if len(hsBuf) < 4 {
				continue
			}
			if hsBuf[0] != handshakeServerHello {
				return nil, fmt.Errorf("tls: expected ServerHello, got handshake type %d", hsBuf[0])
			}
			msgLen := int(hsBuf[1])<<16 | int(hsBuf[2])<<8 | int(hsBuf[3])
			if msgLen > maxTLSRecordPayloadBytes {
				return nil, fmt.Errorf("tls: ServerHello length %d exceeds limit", msgLen)
			}
			if len(hsBuf) < 4+msgLen {
				continue
			}
			return parseServerHelloBody(hsBuf[4 : 4+msgLen])
		default:
			return nil, fmt.Errorf("tls: unexpected record type 0x%02x", recType)
		}
	}
}

func parseServerHelloBody(body []byte) (*parsedServerHello, error) {
	// legacy_version (2) + random (32) + session_id_len (1)
	if len(body) < 35 {
		return nil, fmt.Errorf("tls: truncated ServerHello")
	}
	out := &parsedServerHello{
		version: binary.BigEndian.Uint16(body[0:2]),
		random:  append([]byte(nil), body[2:34]...),
	}
	sidLen := int(body[34])
	pos := 35
	if len(body) < pos+sidLen+3 {
		return nil, fmt.Errorf("tls: truncated ServerHello session id")
	}
	out.sessionID = append([]byte(nil), body[pos:pos+sidLen]...)
	pos += sidLen + 3 // skip cipher_suite (2) + compression_method (1)
	if len(body) == pos {
		return out, nil
	}
	if len(body) < pos+2 {
		return nil, fmt.Errorf("tls: truncated ServerHello extensions length")
	}
	extLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	if len(body) < pos+extLen {
		return nil, fmt.Errorf("tls: truncated ServerHello extensions")
	}
	exts := body[pos : pos+extLen]
	for len(exts) > 0 {
		if len(exts) < 4 {
			return nil, fmt.Errorf("tls: truncated ServerHello extension header")
		}
		extType := binary.BigEndian.Uint16(exts[0:2])
		l := int(binary.BigEndian.Uint16(exts[2:4]))
		if len(exts) < 4+l {
			return nil, fmt.Errorf("tls: truncated ServerHello extension payload")
		}
		val := exts[4 : 4+l]
		switch extType {
		case extSupportedVersions:
			if len(val) == 2 {
				out.version = binary.BigEndian.Uint16(val)
			}
		case extKeyShare:
			out.keyShare = append([]byte(nil), val...)
		case extCookie:
			out.cookie = append([]byte(nil), val...)
		}
		exts = exts[4+l:]
	}
	return out, nil
}

func writeAll(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		b = b[n:]
	}
	return nil
}
