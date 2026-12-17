package sni

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"net"
	"testing"
	"time"
)

func buildHandshakeClientHello(host string, pqPadLen int, withECH bool) []byte {
	var ext []byte
	// SNI extension (0x0000)
	if host != "" {
		sniEntry := []byte{0x00} // host_name
		sniEntry = binary.BigEndian.AppendUint16(sniEntry, uint16(len(host)))
		sniEntry = append(sniEntry, []byte(host)...)
		sniList := binary.BigEndian.AppendUint16(nil, uint16(len(sniEntry)))
		sniList = append(sniList, sniEntry...)

		ext = binary.BigEndian.AppendUint16(ext, extServerName)
		ext = binary.BigEndian.AppendUint16(ext, uint16(len(sniList)))
		ext = append(ext, sniList...)
	}
	// Simulated PQ X25519MLKEM768 key_share (0x0033)
	if pqPadLen > 0 {
		ext = binary.BigEndian.AppendUint16(ext, 0x0033)
		ext = binary.BigEndian.AppendUint16(ext, uint16(pqPadLen))
		ext = append(ext, bytes.Repeat([]byte{0x42}, pqPadLen)...)
	}
	if withECH {
		ext = binary.BigEndian.AppendUint16(ext, extECH)
		ext = binary.BigEndian.AppendUint16(ext, 4)
		ext = append(ext, 0x00, 0x01, 0x02, 0x03)
	}

	var body []byte
	body = append(body, 0x03, 0x03)               // legacy_version
	body = append(body, make([]byte, 32)...)      // random
	body = append(body, 0x00)                     // session_id len
	body = binary.BigEndian.AppendUint16(body, 2) // cipher_suites len
	body = append(body, 0x13, 0x01)               // TLS_AES_128_GCM_SHA256
	body = append(body, 0x01, 0x00)               // compression_methods
	body = binary.BigEndian.AppendUint16(body, uint16(len(ext)))
	body = append(body, ext...)

	hs := make([]byte, 4+len(body))
	hs[0] = tlsHandshakeClientHlo
	hs[1] = byte(len(body) >> 16)
	hs[2] = byte(len(body) >> 8)
	hs[3] = byte(len(body))
	copy(hs[4:], body)
	return hs
}

func wrapTLSRecord(payload []byte) []byte {
	rec := make([]byte, 5+len(payload))
	rec[0] = tlsRecordHandshake
	rec[1] = 0x03
	rec[2] = 0x01
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(payload)))
	copy(rec[5:], payload)
	return rec
}

func TestPeekFragmentedPQTLSClientHello(t *testing.T) {
	hs := buildHandshakeClientHello("shaparak.ir", 2400, false) // > 2.4 KB PQ ClientHello
	// Split handshake across two TLS records AND trickle over net.Pipe
	mid := len(hs) / 2
	stream := append(wrapTLSRecord(hs[:mid]), wrapTLSRecord(hs[mid:])...)

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	go func() {
		// Write in 3 chunks with tiny gaps
		chunk := len(stream) / 3
		_, _ = c1.Write(stream[:chunk])
		time.Sleep(15 * time.Millisecond)
		_, _ = c1.Write(stream[chunk : 2*chunk])
		time.Sleep(15 * time.Millisecond)
		_, _ = c1.Write(stream[2*chunk:])
	}()

	info, peeked, err := PeekTLSClientHello(c2)
	if err != nil {
		t.Fatalf("PeekTLSClientHello: %v", err)
	}
	if info.SNI != "shaparak.ir" || info.HasECH {
		t.Fatalf("unexpected HelloInfo: %+v", info)
	}
	if !bytes.Equal(peeked, stream) {
		t.Fatalf("peeked bytes mismatch: got %d want %d", len(peeked), len(stream))
	}
}

func TestPeekTLSECHDetection(t *testing.T) {
	hs := buildHandshakeClientHello("cloudflare-ech.com", 1200, true)
	rec := wrapTLSRecord(hs)

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	go func() { _, _ = c1.Write(rec) }()

	info, _, err := PeekTLSClientHello(c2)
	if err != nil {
		t.Fatalf("PeekTLSClientHello: %v", err)
	}
	if !info.HasECH || info.SNI != "cloudflare-ech.com" {
		t.Fatalf("expected HasECH=true, got %+v", info)
	}
}

func buildEncryptedQUICInitial(t *testing.T, ver uint32, dcid []byte, pn uint32, cryptoOffset uint64, cryptoData []byte) []byte {
	t.Helper()
	// Build CRYPTO frame + PADDING so sample is always valid (>= 20 bytes plaintext+tag)
	var frames []byte
	frames = append(frames, 0x06)
	frames = appendQUICVarint(frames, cryptoOffset)
	frames = appendQUICVarint(frames, uint64(len(cryptoData)))
	frames = append(frames, cryptoData...)
	for len(frames) < 32 {
		frames = append(frames, 0x00) // PADDING
	}

	key, iv, hp := deriveQUICInitialKeys(dcid, ver, "client in")
	pnLen := 2
	var pktType byte = 0x00
	if ver == quicVersion2 {
		pktType = 0x01
	}
	unprotFirst := byte(0xc0) | (pktType << 4) | byte(pnLen-1)

	var hdr []byte
	hdr = append(hdr, unprotFirst)
	hdr = binary.BigEndian.AppendUint32(hdr, ver)
	hdr = append(hdr, byte(len(dcid)))
	hdr = append(hdr, dcid...)
	hdr = append(hdr, 0x00) // scid len 0
	hdr = append(hdr, 0x00) // token len 0
	payloadLen := uint64(pnLen + len(frames) + 16)
	hdr = appendQUICVarint(hdr, payloadLen)
	pnOffset := len(hdr)
	hdr = binary.BigEndian.AppendUint16(hdr, uint16(pn))

	var nonce [12]byte
	copy(nonce[:], iv)
	var pn8 [8]byte
	binary.BigEndian.PutUint64(pn8[:], uint64(pn))
	for i := 0; i < 8; i++ {
		nonce[4+i] ^= pn8[i]
	}

	gcmBlk, _ := aes.NewCipher(key)
	aead, _ := cipher.NewGCM(gcmBlk)
	ct := aead.Seal(nil, nonce[:], frames, hdr)

	pkt := append(hdr, ct...)
	sample := pkt[pnOffset+4 : pnOffset+4+16]
	hpBlk, _ := aes.NewCipher(hp)
	var mask [16]byte
	hpBlk.Encrypt(mask[:], sample)

	pkt[0] ^= mask[0] & 0x0f
	for i := 0; i < pnLen; i++ {
		pkt[pnOffset+i] ^= mask[1+i]
	}
	return pkt
}

func appendQUICVarint(b []byte, v uint64) []byte {
	if v < 64 {
		return append(b, byte(v))
	}
	if v < 16384 {
		return append(b, byte(0x40|(v>>8)), byte(v))
	}
	return binary.BigEndian.AppendUint32(b, 0x80000000|uint32(v))
}

func TestQUICInitialV1AndV2Reassembly(t *testing.T) {
	for _, tc := range []struct {
		name string
		ver  uint32
		host string
	}{
		{"QUICv1", quicVersion1, "bankmellat.ir"},
		{"QUICv2", quicVersion2, "api.shaparak.ir"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hs := buildHandshakeClientHello(tc.host, 2000, false)
			mid := len(hs) / 2
			dcid := []byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}

			d1 := buildEncryptedQUICInitial(t, tc.ver, dcid, 0, 0, hs[:mid])
			d2 := buildEncryptedQUICInitial(t, tc.ver, dcid, 1, uint64(mid), hs[mid:])

			acc := NewQUICInitialAccumulator()
			// Feed out of order (d2 first, then d1) to verify CRYPTO reassembly
			if _, complete, err := acc.Feed(d2); err != nil || complete {
				t.Fatalf("after d2 expected incomplete no-err, got complete=%v err=%v", complete, err)
			}
			info, complete, err := acc.Feed(d1)
			if err != nil || !complete {
				t.Fatalf("after d1 expected complete, got complete=%v err=%v", complete, err)
			}
			if info.SNI != tc.host || info.HasECH {
				t.Fatalf("unexpected QUIC HelloInfo: %+v", info)
			}
		})
	}
}
