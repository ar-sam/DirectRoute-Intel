package router

import (
	"encoding/binary"
	"net/netip"
	"sync/atomic"
)

var ipv4FragID atomic.Uint32

func nextIPv4FragID() uint16 {
	for {
		id := uint16(ipv4FragID.Add(1))
		if id != 0 {
			return id
		}
	}
}

// BuildICMPv4PortUnreachable constructs an IPv4 + ICMP Type 3 Code 3 (Port Unreachable)
// packet in response to a captured IPv4 UDP packet (RFC 792).
func BuildICMPv4PortUnreachable(origIP []byte) []byte {
	if len(origIP) < 28 || (origIP[0]>>4) != 4 {
		return nil
	}
	ihl := int(origIP[0]&0x0f) * 4
	if ihl < 20 || len(origIP) < ihl+8 {
		return nil
	}
	quotedLen := ihl + 8
	if quotedLen > len(origIP) {
		quotedLen = len(origIP)
	}

	totalLen := 20 + 8 + quotedLen
	pkt := make([]byte, totalLen)

	// IPv4 header (swap src/dst)
	pkt[0] = 0x45
	pkt[1] = 0xc0
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	binary.BigEndian.PutUint16(pkt[4:6], 0)
	binary.BigEndian.PutUint16(pkt[6:8], 0)
	pkt[8] = 64 // TTL
	pkt[9] = 1  // ICMP
	copy(pkt[12:16], origIP[16:20])
	copy(pkt[16:20], origIP[12:16])
	ipSum := internetChecksum(pkt[:20])
	binary.BigEndian.PutUint16(pkt[10:12], ipSum)

	// ICMP Type 3 (Destination Unreachable), Code 3 (Port Unreachable)
	pkt[20] = 3
	pkt[21] = 3
	copy(pkt[28:], origIP[:quotedLen])
	icmpSum := internetChecksum(pkt[20:])
	binary.BigEndian.PutUint16(pkt[22:24], icmpSum)
	return pkt
}

// BuildICMPv6Unreachable constructs an IPv6 + ICMPv6 Type 1 Code 1 (Administratively Prohibited)
// packet in response to a captured IPv6 packet when IPv6 must fail closed.
func BuildICMPv6Unreachable(origIP6 []byte) []byte {
	if len(origIP6) < 40 || (origIP6[0]>>4) != 6 {
		return nil
	}
	quotedLen := len(origIP6)
	if quotedLen > 512 {
		quotedLen = 512
	}
	icmpLen := 8 + quotedLen
	totalLen := 40 + icmpLen
	pkt := make([]byte, totalLen)

	// IPv6 header (swap src/dst)
	pkt[0] = 0x60
	binary.BigEndian.PutUint16(pkt[4:6], uint16(icmpLen))
	pkt[6] = 58 // ICMPv6
	pkt[7] = 64 // Hop Limit
	copy(pkt[8:24], origIP6[24:40])
	copy(pkt[24:40], origIP6[8:24])

	// ICMPv6 Type 1 Code 1
	pkt[40] = 1
	pkt[41] = 1
	copy(pkt[48:], origIP6[:quotedLen])

	sum := icmpv6Checksum(pkt[8:24], pkt[24:40], pkt[40:])
	binary.BigEndian.PutUint16(pkt[42:44], sum)
	return pkt
}

// BuildIPv4UDPReply constructs an IPv4 + UDP datagram for injecting NAT replies into utun_dr.
func BuildIPv4UDPReply(src, dst netip.AddrPort, payload []byte) []byte {
	if !src.Addr().Is4() || !dst.Addr().Is4() {
		return nil
	}
	udpLen := 8 + len(payload)
	totalLen := 20 + udpLen
	pkt := make([]byte, totalLen)

	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	pkt[8] = 64
	pkt[9] = 17 // UDP
	s4 := src.Addr().As4()
	d4 := dst.Addr().As4()
	copy(pkt[12:16], s4[:])
	copy(pkt[16:20], d4[:])
	binary.BigEndian.PutUint16(pkt[10:12], internetChecksum(pkt[:20]))

	binary.BigEndian.PutUint16(pkt[20:22], src.Port())
	binary.BigEndian.PutUint16(pkt[22:24], dst.Port())
	binary.BigEndian.PutUint16(pkt[24:26], uint16(udpLen))
	copy(pkt[28:], payload)
	binary.BigEndian.PutUint16(pkt[26:28], udpv4Checksum(s4[:], d4[:], pkt[20:]))
	return pkt
}

// BuildIPv4UDPReplyFragments constructs one or more RFC 791 IPv4 packets
// carrying a UDP reply datagram that fits within mtu. When the full IPv4+UDP
// datagram fits in mtu, it returns the single unfragmented packet produced by
// BuildIPv4UDPReply. When fragmentation is required, all fragments share a
// non-zero 16-bit IPv4 identification, carry an 8-byte-aligned payload offset,
// and preserve the full UDP checksum computed once over the unfragmented
// UDP header and payload.
func BuildIPv4UDPReplyFragments(src, dst netip.AddrPort, payload []byte, mtu int) [][]byte {
	if !src.Addr().Is4() || !dst.Addr().Is4() {
		return nil
	}
	if mtu < 576 {
		mtu = 1280
	}

	udpLen := 8 + len(payload)
	totalLen := 20 + udpLen
	if totalLen > 65535 {
		return nil
	}

	if totalLen <= mtu {
		return [][]byte{BuildIPv4UDPReply(src, dst, payload)}
	}

	maxFragPayload := ((mtu - 20) / 8) * 8
	id := nextIPv4FragID()
	s4 := src.Addr().As4()
	d4 := dst.Addr().As4()

	virtualPayload := make([]byte, udpLen)
	binary.BigEndian.PutUint16(virtualPayload[0:2], src.Port())
	binary.BigEndian.PutUint16(virtualPayload[2:4], dst.Port())
	binary.BigEndian.PutUint16(virtualPayload[4:6], uint16(udpLen))
	copy(virtualPayload[8:], payload)
	binary.BigEndian.PutUint16(virtualPayload[6:8], udpv4Checksum(s4[:], d4[:], virtualPayload))

	numFrags := (len(virtualPayload) + maxFragPayload - 1) / maxFragPayload
	frags := make([][]byte, 0, numFrags)
	for off := 0; off < len(virtualPayload); off += maxFragPayload {
		end := off + maxFragPayload
		var flagsFrag uint16 = uint16(off / 8)
		if end < len(virtualPayload) {
			flagsFrag |= 0x2000 // MF (More Fragments)
		} else {
			end = len(virtualPayload)
		}

		chunk := virtualPayload[off:end]
		fragTotalLen := 20 + len(chunk)
		pkt := make([]byte, fragTotalLen)
		pkt[0] = 0x45
		binary.BigEndian.PutUint16(pkt[2:4], uint16(fragTotalLen))
		binary.BigEndian.PutUint16(pkt[4:6], id)
		binary.BigEndian.PutUint16(pkt[6:8], flagsFrag)
		pkt[8] = 64
		pkt[9] = 17 // UDP
		copy(pkt[12:16], s4[:])
		copy(pkt[16:20], d4[:])
		binary.BigEndian.PutUint16(pkt[10:12], internetChecksum(pkt[:20]))
		copy(pkt[20:], chunk)
		frags = append(frags, pkt)
	}
	return frags
}

// BuildIPv4ICMPEchoReply constructs an IPv4 + ICMP Echo Reply packet.
func BuildIPv4ICMPEchoReply(srcIP, dstIP netip.Addr, id, seq uint16, payload []byte) []byte {
	if !srcIP.Is4() || !dstIP.Is4() {
		return nil
	}
	icmpLen := 8 + len(payload)
	totalLen := 20 + icmpLen
	pkt := make([]byte, totalLen)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	pkt[8] = 64
	pkt[9] = 1
	s4 := srcIP.As4()
	d4 := dstIP.As4()
	copy(pkt[12:16], s4[:])
	copy(pkt[16:20], d4[:])
	binary.BigEndian.PutUint16(pkt[10:12], internetChecksum(pkt[:20]))

	pkt[20] = 0 // Echo Reply
	pkt[21] = 0
	binary.BigEndian.PutUint16(pkt[24:26], id)
	binary.BigEndian.PutUint16(pkt[26:28], seq)
	copy(pkt[28:], payload)
	binary.BigEndian.PutUint16(pkt[22:24], internetChecksum(pkt[20:]))
	return pkt
}

// BuildIPv4TCPRST constructs an IPv4 + TCP RST (or RST|ACK if ACK was unset in origIP)
// packet with swapped source/destination IP & ports and valid IPv4 + TCP checksums.
func BuildIPv4TCPRST(origIP []byte) []byte {
	if len(origIP) < 40 || (origIP[0]>>4) != 4 || origIP[9] != 6 {
		return nil
	}
	ihl := int(origIP[0]&0x0f) * 4
	if ihl < 20 || len(origIP) < ihl+20 {
		return nil
	}
	ipTotalLen := int(binary.BigEndian.Uint16(origIP[2:4]))
	if ipTotalLen == 0 || ipTotalLen > len(origIP) {
		ipTotalLen = len(origIP)
	}
	if ipTotalLen < ihl+20 {
		return nil
	}
	tcpOff := int(origIP[ihl+12]>>4) * 4
	if tcpOff < 20 {
		tcpOff = 20
	}
	if ihl+tcpOff > ipTotalLen {
		return nil
	}
	payloadLen := uint32(ipTotalLen - ihl - tcpOff)
	origSeq := binary.BigEndian.Uint32(origIP[ihl+4 : ihl+8])
	origAck := binary.BigEndian.Uint32(origIP[ihl+8 : ihl+12])
	origFlags := origIP[ihl+13]

	var rstFlags byte
	var seq, ack uint32
	if (origFlags & 0x10) != 0 {
		rstFlags = 0x04 // RST
		seq = origAck
		ack = 0
	} else {
		rstFlags = 0x14 // RST|ACK
		seq = 0
		segLen := payloadLen
		if (origFlags & 0x02) != 0 {
			segLen++
		}
		ack = origSeq + segLen
	}

	pkt := make([]byte, 40)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], 40)
	pkt[6] = 0x40
	pkt[8] = 64
	pkt[9] = 6 // TCP
	copy(pkt[12:16], origIP[16:20])
	copy(pkt[16:20], origIP[12:16])
	binary.BigEndian.PutUint16(pkt[10:12], internetChecksum(pkt[:20]))

	copy(pkt[20:22], origIP[ihl+2:ihl+4])
	copy(pkt[22:24], origIP[ihl:ihl+2])
	binary.BigEndian.PutUint32(pkt[24:28], seq)
	binary.BigEndian.PutUint32(pkt[28:32], ack)
	pkt[32] = 0x50
	pkt[33] = rstFlags
	binary.BigEndian.PutUint16(pkt[36:38], tcpv4Checksum(pkt[12:16], pkt[16:20], pkt[20:40]))
	return pkt
}

func tcpv4Checksum(src4, dst4, tcpSeg []byte) uint16 {
	var sum uint32
	sum += uint32(binary.BigEndian.Uint16(src4[0:2]))
	sum += uint32(binary.BigEndian.Uint16(src4[2:4]))
	sum += uint32(binary.BigEndian.Uint16(dst4[0:2]))
	sum += uint32(binary.BigEndian.Uint16(dst4[2:4]))
	sum += 6
	sum += uint32(len(tcpSeg))
	for i := 0; i+1 < len(tcpSeg); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(tcpSeg[i : i+2]))
	}
	if len(tcpSeg)%2 == 1 {
		sum += uint32(tcpSeg[len(tcpSeg)-1]) << 8
	}
	for (sum >> 16) != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func internetChecksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for (sum >> 16) != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func udpv4Checksum(src4, dst4, udpSeg []byte) uint16 {
	var sum uint32
	sum += uint32(binary.BigEndian.Uint16(src4[0:2]))
	sum += uint32(binary.BigEndian.Uint16(src4[2:4]))
	sum += uint32(binary.BigEndian.Uint16(dst4[0:2]))
	sum += uint32(binary.BigEndian.Uint16(dst4[2:4]))
	sum += 17
	sum += uint32(len(udpSeg))
	for i := 0; i+1 < len(udpSeg); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(udpSeg[i : i+2]))
	}
	if len(udpSeg)%2 == 1 {
		sum += uint32(udpSeg[len(udpSeg)-1]) << 8
	}
	for (sum >> 16) != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	res := ^uint16(sum)
	if res == 0 {
		return 0xffff
	}
	return res
}

func icmpv6Checksum(src16, dst16, icmp6 []byte) uint16 {
	var sum uint32
	for i := 0; i < 16; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(src16[i : i+2]))
		sum += uint32(binary.BigEndian.Uint16(dst16[i : i+2]))
	}
	sum += uint32(len(icmp6))
	sum += 58
	for i := 0; i+1 < len(icmp6); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(icmp6[i : i+2]))
	}
	if len(icmp6)%2 == 1 {
		sum += uint32(icmp6[len(icmp6)-1]) << 8
	}
	for (sum >> 16) != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}
