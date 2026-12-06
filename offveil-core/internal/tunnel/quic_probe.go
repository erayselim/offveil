package tunnel

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/erayselim/offveil/offveil-core/internal/neterr"
)

const (
	quicV1Version      uint32 = 0x00000001
	quicMinInitialSize        = 1200
	quicProbeBudget           = 2500 * time.Millisecond
	quicRetryInterval         = 900 * time.Millisecond
)

// RFC 9001 §5.2 QUIC v1 initial salt.
var quicV1InitialSalt = []byte{
	0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
	0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
}

// ProbeDirectQUIC sends a QUIC v1 Initial packet with SNI=host on the physical
// egress interface and checks for a QUIC server response (Initial, Retry, or
// Version Negotiation echoing our SCID). It measures QUIC Initial filtering
// independently of TCP.
func ProbeDirectQUIC(ctx context.Context, egress string, resolve func(context.Context, string) (netip.Addr, error), host string) FailSignal {
	sig := FailSignal{Target: host, ProviderID: "direct_quic", At: time.Now().UTC()}
	if resolve == nil || host == "" {
		sig.Class, sig.Detail = FailConfig, "resolver or host unavailable"
		return sig
	}
	pctx, cancel := context.WithTimeout(ctx, quicProbeBudget)
	defer cancel()

	addr, err := resolve(pctx, host)
	if err != nil {
		sig.Class, sig.Detail = classifyDialErr(err), "resolve"
		return sig
	}
	return probeDirectQUICAddr(pctx, bootstrapDialer(egress, 2*time.Second), net.JoinHostPort(addr.String(), "443"), host)
}

func probeDirectQUICAddr(ctx context.Context, dialer *net.Dialer, addr, host string) FailSignal {
	sig := FailSignal{Target: host, ProviderID: "direct_quic", At: time.Now().UTC()}
	pkt, scid, err := buildQUICInitial(host)
	if err != nil {
		sig.Class, sig.Detail = FailConfig, err.Error()
		return sig
	}
	conn, err := dialer.DialContext(ctx, "udp4", addr)
	if err != nil {
		sig.Class, sig.Detail = classifyDialErr(err), "dial"
		return sig
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()

	buf := make([]byte, 2048)
	deadline, hasDeadline := ctx.Deadline()
	for attempt := range 2 {
		if _, err := conn.Write(pkt); err != nil {
			sig.Class, sig.Detail = classifyDialErr(err), "write"
			return sig
		}
		readDeadline := time.Now().Add(quicRetryInterval)
		if attempt == 1 || (hasDeadline && deadline.Before(readDeadline)) {
			if hasDeadline {
				readDeadline = deadline
			} else {
				readDeadline = time.Now().Add(quicProbeBudget)
			}
		}
		if err := conn.SetReadDeadline(readDeadline); err != nil {
			sig.Class, sig.Detail = classifyDialErr(err), "deadline"
			return sig
		}
		n, err := conn.Read(buf)
		if err == nil {
			if isValidQUICResponse(buf[:n], scid) {
				sig.Class = FailOK
				return sig
			}
			sig.Class, sig.Detail = FailProbe, "invalid quic response"
			return sig
		}
		if attempt == 0 && neterr.IsTimeout(err) && ctx.Err() == nil {
			continue
		}
		sig.Class, sig.Detail = classifyDialErr(err), "quic"
		return sig
	}
	sig.Class, sig.Detail = FailTimeout, "quic"
	return sig
}

func isValidQUICResponse(pkt, clientSCID []byte) bool {
	if len(pkt) < 7 {
		return false
	}
	if pkt[0]&0x80 == 0 {
		return false
	}
	ver := binary.BigEndian.Uint32(pkt[1:5])
	if ver != quicV1Version && ver != 0 {
		return false
	}
	dcidLen := int(pkt[5])
	if len(pkt) < 7+dcidLen {
		return false
	}
	return len(clientSCID) == 0 || bytes.Equal(pkt[6:6+dcidLen], clientSCID)
}

func buildQUICInitial(serverName string) (pkt []byte, scid []byte, err error) {
	dcid := make([]byte, 8)
	scid = make([]byte, 8)
	if _, err := rand.Read(dcid); err != nil {
		return nil, nil, err
	}
	if _, err := rand.Read(scid); err != nil {
		return nil, nil, err
	}
	ch, err := buildQUICClientHello(serverName, scid)
	if err != nil {
		return nil, nil, err
	}
	cryptoFrame := make([]byte, 0, len(ch)+8)
	cryptoFrame = append(cryptoFrame, 0x06, 0x00) // CRYPTO frame, offset 0
	cryptoFrame = appendQUICVarint(cryptoFrame, uint64(len(ch)))
	cryptoFrame = append(cryptoFrame, ch...)

	// Header with 8-byte DCID, 8-byte SCID, empty token, 2-byte Length, 1-byte PN = 27 bytes.
	const headerSize = 27
	const tagSize = 16
	payloadLen := quicMinInitialSize - headerSize - tagSize
	if len(cryptoFrame) > payloadLen {
		payloadLen = len(cryptoFrame)
	}
	payload := make([]byte, payloadLen)
	copy(payload, cryptoFrame)

	pkt, err = protectQUICInitialPacket(dcid, scid, nil, payload, 0, 1)
	if err != nil {
		return nil, nil, err
	}
	return pkt, scid, nil
}

func protectQUICInitialPacket(dcid, scid, token, payload []byte, pn uint32, pnLen int) ([]byte, error) {
	if pnLen < 1 || pnLen > 4 {
		return nil, fmt.Errorf("invalid packet number length %d", pnLen)
	}
	header := make([]byte, 0, 32+len(dcid)+len(scid)+len(token))
	header = append(header, byte(0xC0|(pnLen-1)))
	header = binary.BigEndian.AppendUint32(header, quicV1Version)
	header = append(header, byte(len(dcid)))
	header = append(header, dcid...)
	header = append(header, byte(len(scid)))
	header = append(header, scid...)
	header = appendQUICVarint(header, uint64(len(token)))
	header = append(header, token...)
	header = appendQUICVarint(header, uint64(pnLen+len(payload)+16))
	pnOffset := len(header)
	var pnBytes [4]byte
	binary.BigEndian.PutUint32(pnBytes[:], pn)
	header = append(header, pnBytes[4-pnLen:]...)

	initialSecret, err := hkdf.Extract(sha256.New, dcid, quicV1InitialSalt)
	if err != nil {
		return nil, err
	}
	clientSecret, err := hkdfExpandLabel(initialSecret, "client in", 32)
	if err != nil {
		return nil, err
	}
	key, err := hkdfExpandLabel(clientSecret, "quic key", 16)
	if err != nil {
		return nil, err
	}
	iv, err := hkdfExpandLabel(clientSecret, "quic iv", 12)
	if err != nil {
		return nil, err
	}
	hpKey, err := hkdfExpandLabel(clientSecret, "quic hp", 16)
	if err != nil {
		return nil, err
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, 12)
	copy(nonce, iv)
	for i := range 4 {
		nonce[8+i] ^= pnBytes[i]
	}
	ciphertext := aead.Seal(nil, nonce, payload, header)

	pkt := make([]byte, 0, len(header)+len(ciphertext))
	pkt = append(pkt, header...)
	pkt = append(pkt, ciphertext...)

	sampleOffset := pnOffset + 4
	if sampleOffset+16 > len(pkt) {
		return nil, fmt.Errorf("packet too short for header protection sample")
	}
	hpBlock, err := aes.NewCipher(hpKey)
	if err != nil {
		return nil, err
	}
	var mask [16]byte
	hpBlock.Encrypt(mask[:], pkt[sampleOffset:sampleOffset+16])
	pkt[0] ^= mask[0] & 0x0f
	for i := range pnLen {
		pkt[pnOffset+i] ^= mask[1+i]
	}
	return pkt, nil
}

func hkdfExpandLabel(secret []byte, label string, length int) ([]byte, error) {
	fullLabel := "tls13 " + label
	info := make([]byte, 0, 4+len(fullLabel))
	info = binary.BigEndian.AppendUint16(info, uint16(length))
	info = append(info, byte(len(fullLabel)))
	info = append(info, fullLabel...)
	info = append(info, 0) // empty context
	return hkdf.Expand(sha256.New, secret, string(info), length)
}

func buildQUICClientHello(serverName string, scid []byte) ([]byte, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	pub := priv.PublicKey().Bytes()

	var random [32]byte
	if _, err := rand.Read(random[:]); err != nil {
		return nil, err
	}

	var exts []byte
	// server_name (0x0000)
	if serverName != "" {
		sni := make([]byte, 0, 5+len(serverName))
		sni = binary.BigEndian.AppendUint16(sni, uint16(3+len(serverName)))
		sni = append(sni, 0x00)
		sni = binary.BigEndian.AppendUint16(sni, uint16(len(serverName)))
		sni = append(sni, serverName...)
		exts = appendTLSExt(exts, 0x0000, sni)
	}
	// supported_versions (0x002b): TLS 1.3
	exts = appendTLSExt(exts, 0x002b, []byte{0x02, 0x03, 0x04})
	// supported_groups (0x000a): x25519
	exts = appendTLSExt(exts, 0x000a, []byte{0x00, 0x02, 0x00, 0x1d})
	// signature_algorithms (0x000d)
	exts = appendTLSExt(exts, 0x000d, []byte{0x00, 0x06, 0x04, 0x03, 0x08, 0x04, 0x08, 0x07})
	// key_share (0x0033): x25519
	ks := make([]byte, 0, 6+len(pub))
	ks = binary.BigEndian.AppendUint16(ks, uint16(4+len(pub)))
	ks = binary.BigEndian.AppendUint16(ks, 0x001d)
	ks = binary.BigEndian.AppendUint16(ks, uint16(len(pub)))
	ks = append(ks, pub...)
	exts = appendTLSExt(exts, 0x0033, ks)
	// application_layer_protocol_negotiation (0x0010): h3
	exts = appendTLSExt(exts, 0x0010, []byte{0x00, 0x03, 0x02, 'h', '3'})
	// quic_transport_parameters (0x0039)
	var tp []byte
	tp = appendQUICParamVarint(tp, 0x01, 5000)  // max_idle_timeout
	tp = appendQUICParamVarint(tp, 0x04, 65536) // initial_max_data
	tp = appendQUICParamVarint(tp, 0x05, 16384) // initial_max_stream_data_bidi_local
	tp = appendQUICParamVarint(tp, 0x06, 16384) // initial_max_stream_data_bidi_remote
	tp = appendQUICParamVarint(tp, 0x08, 4)     // initial_max_streams_bidi
	tp = appendQUICParamBytes(tp, 0x0f, scid)   // initial_source_connection_id
	exts = appendTLSExt(exts, 0x0039, tp)

	body := make([]byte, 0, 64+len(exts))
	body = append(body, 0x03, 0x03) // legacy_version
	body = append(body, random[:]...)
	body = append(body, 0x00)                               // empty legacy_session_id
	body = append(body, 0x00, 0x04, 0x13, 0x01, 0x13, 0x02) // TLS 1.3 cipher suites
	body = append(body, 0x01, 0x00)                         // legacy_compression_methods
	body = binary.BigEndian.AppendUint16(body, uint16(len(exts)))
	body = append(body, exts...)

	msg := make([]byte, 0, 4+len(body))
	msg = append(msg, 0x01) // ClientHello
	msg = append(msg, byte(len(body)>>16), byte(len(body)>>8), byte(len(body)))
	msg = append(msg, body...)
	return msg, nil
}

func appendTLSExt(dst []byte, extType uint16, data []byte) []byte {
	dst = binary.BigEndian.AppendUint16(dst, extType)
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(data)))
	return append(dst, data...)
}

func appendQUICParamVarint(dst []byte, id, val uint64) []byte {
	encoded := appendQUICVarint(nil, val)
	return appendQUICParamBytes(dst, id, encoded)
}

func appendQUICParamBytes(dst []byte, id uint64, data []byte) []byte {
	dst = appendQUICVarint(dst, id)
	dst = appendQUICVarint(dst, uint64(len(data)))
	return append(dst, data...)
}

func appendQUICVarint(dst []byte, v uint64) []byte {
	switch {
	case v < 1<<6:
		return append(dst, byte(v))
	case v < 1<<14:
		return binary.BigEndian.AppendUint16(dst, uint16(v)|0x4000)
	case v < 1<<30:
		return binary.BigEndian.AppendUint32(dst, uint32(v)|0x80000000)
	default:
		return binary.BigEndian.AppendUint64(dst, v|0xc000000000000000)
	}
}
