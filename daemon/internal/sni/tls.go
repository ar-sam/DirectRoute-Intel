package sni

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"time"
)

const (
	MaxTLSPeekBytes    = 8192
	DefaultPeekTimeout = 150 * time.Millisecond

	tlsRecordHandshake    = 0x16
	tlsHandshakeClientHlo = 0x01
	extServerName         = 0x0000
	extECH                = 0xfe0d
)

type HelloInfo struct {
	SNI    string
	HasECH bool
}

var errNeedMoreData = errors.New("need more tls data")

// PeekTLSClientHello reads up to 8 KB within a 150ms deadline from conn to extract
// the TLS SNI (including multi-record / multi-segment post-quantum ClientHellos)
// and detects ECH extension (0xfe0d). All read bytes are returned in peeked so
// the caller can replay them verbatim upstream.
func PeekTLSClientHello(conn net.Conn) (HelloInfo, []byte, error) {
	_ = conn.SetReadDeadline(time.Now().Add(DefaultPeekTimeout))
	defer func() { _ = conn.SetReadDeadline(time.Time{}) }()

	peeked := make([]byte, 0, 2048)
	tmp := make([]byte, 2048)

	for len(peeked) < MaxTLSPeekBytes {
		rem := MaxTLSPeekBytes - len(peeked)
		if rem > len(tmp) {
			rem = len(tmp)
		}
		n, err := conn.Read(tmp[:rem])
		if n > 0 {
			peeked = append(peeked, tmp[:n]...)
			info, complete, nonTLS := parseTLSRecords(peeked)
			if nonTLS {
				return HelloInfo{}, peeked, nil
			}
			if complete {
				return info, peeked, nil
			}
		}
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				// Timed out waiting for more bytes; parse whatever prefix we already have
				info, _, _ := parseTLSRecords(peeked)
				return info, peeked, nil
			}
			if errors.Is(err, io.EOF) {
				info, _, _ := parseTLSRecords(peeked)
				return info, peeked, nil
			}
			return HelloInfo{}, peeked, err
		}
	}

	info, _, _ := parseTLSRecords(peeked)
	return info, peeked, nil
}

func parseTLSRecords(data []byte) (info HelloInfo, complete bool, nonTLS bool) {
	if len(data) < 5 {
		return HelloInfo{}, false, false
	}
	if data[0] != tlsRecordHandshake || data[1] != 0x03 || data[2] > 0x04 {
		return HelloInfo{}, false, true
	}

	var hsBuf []byte
	pos := 0
	for pos+5 <= len(data) {
		if data[pos] != tlsRecordHandshake || data[pos+1] != 0x03 || data[pos+2] > 0x04 {
			break
		}
		recLen := int(binary.BigEndian.Uint16(data[pos+3 : pos+5]))
		if recLen == 0 || recLen > 16384+256 {
			return HelloInfo{}, false, true
		}
		if pos+5+recLen > len(data) {
			// Append partial record so far for prefix parsing if possible
			hsBuf = append(hsBuf, data[pos+5:]...)
			break
		}
		hsBuf = append(hsBuf, data[pos+5:pos+5+recLen]...)
		pos += 5 + recLen
		if len(hsBuf) >= 4 {
			hsLen := int(hsBuf[1])<<16 | int(hsBuf[2])<<8 | int(hsBuf[3])
			if len(hsBuf) >= 4+hsLen {
				break
			}
		}
	}

	parsed, err := ParseTLSHandshakeClientHello(hsBuf)
	if err == nil {
		return parsed, true, false
	}
	if errors.Is(err, errNeedMoreData) {
		return parsed, false, false
	}
	return HelloInfo{}, false, true
}

// ParseTLSHandshakeClientHello parses a raw TLS Handshake message (starting with 0x01 ClientHello,
// 3-byte length, body) as used in both TLS records and QUIC CRYPTO frames.
func ParseTLSHandshakeClientHello(hs []byte) (HelloInfo, error) {
	var info HelloInfo
	if len(hs) < 4 {
		return info, errNeedMoreData
	}
	if hs[0] != tlsHandshakeClientHlo {
		return info, errors.New("not a ClientHello")
	}
	hsLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	if hsLen < 38 || hsLen > 65535 {
		return info, errors.New("invalid ClientHello length")
	}
	if len(hs) < 4+hsLen {
		// Even before full handshake arrives, try parsing extensions if we got far enough
		if len(hs) < 4+38 {
			return info, errNeedMoreData
		}
	}

	body := hs[4:]
	if len(body) < 34 {
		return info, errNeedMoreData
	}
	pos := 34 // legacy_version (2) + random (32)

	// legacy_session_id
	if pos >= len(body) {
		return info, errNeedMoreData
	}
	sessLen := int(body[pos])
	pos += 1 + sessLen
	if pos+2 > len(body) {
		return info, errNeedMoreData
	}

	// cipher_suites
	csLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2 + csLen
	if pos >= len(body) {
		return info, errNeedMoreData
	}

	// compression_methods
	compLen := int(body[pos])
	pos += 1 + compLen
	if pos+2 > len(body) {
		return info, errNeedMoreData
	}

	// extensions
	extTotalLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	extEnd := pos + extTotalLen
	needFull := len(hs) < 4+hsLen
	if extEnd > len(body) {
		extEnd = len(body)
		needFull = true
	}

	for pos+4 <= extEnd {
		extType := binary.BigEndian.Uint16(body[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(body[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > extEnd {
			return info, errNeedMoreData
		}
		extData := body[pos : pos+extLen]
		pos += extLen

		switch extType {
		case extECH:
			info.HasECH = true
		case extServerName:
			if sni := parseSNIExtension(extData); sni != "" {
				info.SNI = sni
			}
		}
	}

	if needFull {
		return info, errNeedMoreData
	}
	return info, nil
}

func parseSNIExtension(data []byte) string {
	if len(data) < 5 {
		return ""
	}
	listLen := int(binary.BigEndian.Uint16(data[0:2]))
	pos := 2
	end := 2 + listLen
	if end > len(data) {
		end = len(data)
	}
	for pos+3 <= end {
		nameType := data[pos]
		nameLen := int(binary.BigEndian.Uint16(data[pos+1 : pos+3]))
		pos += 3
		if pos+nameLen > end {
			return ""
		}
		if nameType == 0 && nameLen > 0 {
			return strings.TrimSuffix(strings.ToLower(string(data[pos:pos+nameLen])), ".")
		}
		pos += nameLen
	}
	return ""
}
