package sni

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	MaxQUICInitialDatagrams = 4

	quicVersion1 uint32 = 0x00000001
	quicVersion2 uint32 = 0x6b3343cf
)

var (
	quicV1InitialSalt = []byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a}
	quicV2InitialSalt = []byte{0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9}
)

type cryptoFragment struct {
	offset uint64
	data   []byte
}

// QUICInitialAccumulator decrypts QUIC v1/v2 Initial packets across up to 4 UDP
// datagrams and reassembles fragmented CRYPTO frames (e.g. PQ ClientHello).
type QUICInitialAccumulator struct {
	datagrams int
	frags     []cryptoFragment
	buf       []byte
	done      bool
	info      HelloInfo
}

func NewQUICInitialAccumulator() *QUICInitialAccumulator {
	return &QUICInitialAccumulator{}
}

// Feed processes one UDP datagram. Returns (info, complete, err).
// Once complete is true (or MaxQUICInitialDatagrams reached), callers can decide routing.
func (q *QUICInitialAccumulator) Feed(pkt []byte) (HelloInfo, bool, error) {
	if q.done {
		return q.info, true, nil
	}
	if q.datagrams >= MaxQUICInitialDatagrams {
		return q.info, false, errors.New("max QUIC initial datagrams reached")
	}
	q.datagrams++

	// A single UDP datagram may carry coalesced QUIC packets; scan Initial packets inside.
	off := 0
	for off < len(pkt) {
		if len(pkt[off:]) < 7 {
			break
		}
		first := pkt[off]
		if first&0x80 == 0 {
			// Short header, not Initial
			break
		}
		ver := binary.BigEndian.Uint32(pkt[off+1 : off+5])
		if ver == 0 {
			// Version negotiation
			break
		}
		if ver != quicVersion1 && ver != quicVersion2 {
			break
		}

		frames, consumed, isInitial, err := decryptQUICInitialPacket(pkt[off:], ver)
		if err != nil {
			if off == 0 {
				return q.info, false, err
			}
			break
		}
		if isInitial {
			for _, f := range frames {
				q.insertCrypto(f.offset, f.data)
			}
			if info, ok := q.tryParseClientHello(); ok {
				q.info = info
				q.done = true
				return info, true, nil
			}
		}
		if consumed <= 0 {
			break
		}
		off += consumed
	}

	return q.info, false, nil
}

func (q *QUICInitialAccumulator) insertCrypto(offset uint64, data []byte) {
	if len(data) == 0 || offset > 32768 || offset+uint64(len(data)) > 32768 {
		return
	}
	q.frags = append(q.frags, cryptoFragment{offset: offset, data: append([]byte(nil), data...)})
	// Rebuild contiguous slice starting at offset 0
	maxEnd := 0
	for _, f := range q.frags {
		end := int(f.offset) + len(f.data)
		if end > maxEnd {
			maxEnd = end
		}
	}
	if maxEnd > cap(q.buf) {
		q.buf = make([]byte, maxEnd)
	} else {
		q.buf = q.buf[:maxEnd]
	}
	have := make([]bool, maxEnd)
	for _, f := range q.frags {
		copy(q.buf[int(f.offset):], f.data)
		for i := 0; i < len(f.data); i++ {
			have[int(f.offset)+i] = true
		}
	}
	contig := 0
	for contig < maxEnd && have[contig] {
		contig++
	}
	q.buf = q.buf[:contig]
}

func (q *QUICInitialAccumulator) tryParseClientHello() (HelloInfo, bool) {
	if len(q.buf) < 4 {
		return HelloInfo{}, false
	}
	info, err := ParseTLSHandshakeClientHello(q.buf)
	if err == nil {
		return info, true
	}
	return HelloInfo{}, false
}

func decryptQUICInitialPacket(pkt []byte, ver uint32) (frames []cryptoFragment, consumed int, isInitial bool, err error) {
	if len(pkt) < 24 {
		return nil, 0, false, errors.New("packet too short")
	}
	first := pkt[0]
	pktType := (first & 0x30) >> 4
	wantType := byte(0)
	if ver == quicVersion2 {
		wantType = 1
	}

	pos := 5
	dcidLen := int(pkt[pos])
	pos++
	if dcidLen > 20 || pos+dcidLen+1 > len(pkt) {
		return nil, 0, false, errors.New("invalid dcid length")
	}
	dcid := pkt[pos : pos+dcidLen]
	pos += dcidLen

	scidLen := int(pkt[pos])
	pos++
	if scidLen > 20 || pos+scidLen > len(pkt) {
		return nil, 0, false, errors.New("invalid scid length")
	}
	pos += scidLen

	if pktType != wantType {
		// Non-initial long header (e.g. 0-RTT or Handshake): skip if length readable
		if pktType == 0x03 {
			// Retry packet has no Length field
			return nil, len(pkt), false, nil
		}
		plen, n, ok := readVarint(pkt[pos:])
		if !ok {
			return nil, 0, false, errors.New("bad packet length")
		}
		pos += n
		if pos+int(plen) > len(pkt) {
			return nil, 0, false, errors.New("truncated packet")
		}
		return nil, pos + int(plen), false, nil
	}

	// Token
	tokLen, n, ok := readVarint(pkt[pos:])
	if !ok {
		return nil, 0, true, errors.New("bad token length")
	}
	pos += n
	if pos+int(tokLen) > len(pkt) {
		return nil, 0, true, errors.New("truncated token")
	}
	pos += int(tokLen)

	// Payload length (includes PN + ciphertext + 16B tag)
	payloadLen, n, ok := readVarint(pkt[pos:])
	if !ok {
		return nil, 0, true, errors.New("bad payload length")
	}
	pos += n
	pnOffset := pos
	if pnOffset+int(payloadLen) > len(pkt) || payloadLen < 20 {
		return nil, 0, true, errors.New("truncated initial payload")
	}
	totalLen := pnOffset + int(payloadLen)

	sampleOffset := pnOffset + 4
	if sampleOffset+16 > totalLen {
		return nil, 0, true, errors.New("packet too short for header protection sample")
	}
	sample := pkt[sampleOffset : sampleOffset+16]

	key, iv, hp := deriveQUICInitialKeys(dcid, ver, "client in")
	hpBlock, err := aes.NewCipher(hp)
	if err != nil {
		return nil, 0, true, err
	}
	var mask [16]byte
	hpBlock.Encrypt(mask[:], sample)

	unprotFirst := first ^ (mask[0] & 0x0f)
	pnLen := int(unprotFirst&0x03) + 1
	if pnOffset+pnLen > totalLen {
		return nil, 0, true, errors.New("invalid pnLen")
	}

	aad := make([]byte, pnOffset+pnLen)
	copy(aad, pkt[:pnOffset+pnLen])
	aad[0] = unprotFirst
	var pn uint64
	for i := 0; i < pnLen; i++ {
		aad[pnOffset+i] ^= mask[1+i]
		pn = (pn << 8) | uint64(aad[pnOffset+i])
	}

	var nonce [12]byte
	copy(nonce[:], iv)
	var pnBytes [8]byte
	binary.BigEndian.PutUint64(pnBytes[:], pn)
	for i := 0; i < 8; i++ {
		nonce[4+i] ^= pnBytes[i]
	}

	gcmBlock, err := aes.NewCipher(key)
	if err != nil {
		return nil, 0, true, err
	}
	aead, err := cipher.NewGCM(gcmBlock)
	if err != nil {
		return nil, 0, true, err
	}

	ciphertext := pkt[pnOffset+pnLen : totalLen]
	plaintext, err := aead.Open(nil, nonce[:], ciphertext, aad)
	if err != nil {
		return nil, 0, true, fmt.Errorf("quic initial decrypt: %w", err)
	}

	parsedFrames, err := parseQUICFrames(plaintext)
	if err != nil {
		return nil, 0, true, err
	}
	return parsedFrames, totalLen, true, nil
}

func parseQUICFrames(b []byte) ([]cryptoFragment, error) {
	var out []cryptoFragment
	pos := 0
	for pos < len(b) {
		ftype := b[pos]
		switch ftype {
		case 0x00, 0x01: // PADDING, PING
			pos++
		case 0x06: // CRYPTO
			pos++
			off, n1, ok1 := readVarint(b[pos:])
			if !ok1 {
				return out, errors.New("bad crypto offset")
			}
			pos += n1
			flen, n2, ok2 := readVarint(b[pos:])
			if !ok2 || pos+n2+int(flen) > len(b) {
				return out, errors.New("bad crypto length")
			}
			pos += n2
			out = append(out, cryptoFragment{
				offset: off,
				data:   b[pos : pos+int(flen)],
			})
			pos += int(flen)
		default:
			// Stop cleanly on unknown/non-Initial frames (e.g. ACK) without failing already parsed CRYPTO
			return out, nil
		}
	}
	return out, nil
}

func readVarint(b []byte) (uint64, int, bool) {
	if len(b) < 1 {
		return 0, 0, false
	}
	prefix := b[0] >> 6
	n := 1 << prefix
	if len(b) < n {
		return 0, 0, false
	}
	v := uint64(b[0] & 0x3f)
	for i := 1; i < n; i++ {
		v = (v << 8) | uint64(b[i])
	}
	return v, n, true
}

func deriveQUICInitialKeys(dcid []byte, ver uint32, label string) (key, iv, hp []byte) {
	salt := quicV1InitialSalt
	keyLabel := "quic key"
	ivLabel := "quic iv"
	hpLabel := "quic hp"
	if ver == quicVersion2 {
		salt = quicV2InitialSalt
		keyLabel = "quicv2 key"
		ivLabel = "quicv2 iv"
		hpLabel = "quicv2 hp"
	}
	initialSecret := hkdfExtract(salt, dcid)
	clientSecret := hkdfExpandLabel(initialSecret, label, nil, 32)
	key = hkdfExpandLabel(clientSecret, keyLabel, nil, 16)
	iv = hkdfExpandLabel(clientSecret, ivLabel, nil, 12)
	hp = hkdfExpandLabel(clientSecret, hpLabel, nil, 16)
	return key, iv, hp
}

func hkdfExtract(salt, ikm []byte) []byte {
	mac := hmac.New(sha256.New, salt)
	mac.Write(ikm)
	return mac.Sum(nil)
}

func hkdfExpandLabel(secret []byte, label string, context []byte, length int) []byte {
	fullLabel := "tls13 " + label
	info := make([]byte, 0, 2+1+len(fullLabel)+1+len(context))
	info = binary.BigEndian.AppendUint16(info, uint16(length))
	info = append(info, byte(len(fullLabel)))
	info = append(info, fullLabel...)
	info = append(info, byte(len(context)))
	info = append(info, context...)

	var out []byte
	var prev []byte
	counter := byte(1)
	for len(out) < length {
		mac := hmac.New(sha256.New, secret)
		mac.Write(prev)
		mac.Write(info)
		mac.Write([]byte{counter})
		prev = mac.Sum(nil)
		out = append(out, prev...)
		counter++
	}
	return out[:length]
}
