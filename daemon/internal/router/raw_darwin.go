package router

import (
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"syscall"
)

// PrepareDarwinRawIPv4Packet returns a copy of an IPv4 packet formatted for Darwin
// PF_INET/SOCK_RAW/IPPROTO_RAW with IP_HDRINCL=1.
// Per Darwin's `man 4 ip`, ip_len (bytes 2..3) and ip_off (bytes 6..7) MUST be
// converted from network byte order to host byte order before sendto().
// The caller's pkt slice is never mutated.
func PrepareDarwinRawIPv4Packet(pkt []byte) ([]byte, [4]byte, error) {
	return PrepareDarwinRawIPv4PacketInto(nil, pkt)
}

// PrepareDarwinRawIPv4PacketInto formats pkt into caller-owned scratch buffer dst
// (allocating only if cap(dst) < len(pkt)) without mutating pkt.
func PrepareDarwinRawIPv4PacketInto(dst, pkt []byte) ([]byte, [4]byte, error) {
	var dst4 [4]byte
	if len(pkt) < 20 || (pkt[0]>>4) != 4 {
		return nil, dst4, errors.New("invalid ipv4 packet")
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || ihl > len(pkt) {
		return nil, dst4, errors.New("invalid ipv4 header length")
	}

	var out []byte
	if cap(dst) >= len(pkt) {
		out = dst[:len(pkt)]
	} else {
		out = make([]byte, len(pkt))
	}
	copy(out, pkt)

	ipLen := binary.BigEndian.Uint16(out[2:4])
	if ipLen == 0 || int(ipLen) > len(out) {
		ipLen = uint16(len(out))
	}
	ipOff := binary.BigEndian.Uint16(out[6:8])

	binary.NativeEndian.PutUint16(out[2:4], ipLen)
	binary.NativeEndian.PutUint16(out[6:8], ipOff)

	copy(dst4[:], out[16:20])
	return out, dst4, nil
}

type rawSender struct {
	mu      sync.Mutex
	closed  bool
	fds     map[uint32]int
	pktPool sync.Pool
}

func newRawSender() *rawSender {
	return &rawSender{
		fds: make(map[uint32]int),
		pktPool: sync.Pool{
			New: func() any {
				b := make([]byte, maxPacketBuf)
				return &b
			},
		},
	}
}

func (s *rawSender) getOrOpenFD(ifIdx uint32) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return -1, errors.New("raw sender closed")
	}
	if fd, ok := s.fds[ifIdx]; ok && fd >= 0 {
		return fd, nil
	}
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_RAW)
	if err != nil {
		return -1, fmt.Errorf("socket SOCK_RAW: %w", err)
	}
	if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_HDRINCL, 1); err != nil {
		_ = syscall.Close(fd)
		return -1, fmt.Errorf("setsockopt IP_HDRINCL: %w", err)
	}
	if ifIdx > 0 {
		if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_BOUND_IF, int(ifIdx)); err != nil {
			_ = syscall.Close(fd)
			return -1, fmt.Errorf("setsockopt IP_BOUND_IF(%d): %w", ifIdx, err)
		}
	}
	s.fds[ifIdx] = fd
	return fd, nil
}

func (s *rawSender) invalidateFD(ifIdx uint32, fd int) {
	s.mu.Lock()
	if cur, ok := s.fds[ifIdx]; ok && cur == fd {
		delete(s.fds, ifIdx)
		_ = syscall.Close(fd)
	}
	s.mu.Unlock()
}

// shouldInvalidateRawFD reports whether sendto error indicates a dead/stale raw socket FD.
// ENOBUFS is intentionally NOT invalidated (transient buffer pressure / backpressure only).
func shouldInvalidateRawFD(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, syscall.EBADF) ||
		errors.Is(err, syscall.ENETDOWN) ||
		errors.Is(err, syscall.EHOSTUNREACH) ||
		errors.Is(err, syscall.ENXIO) ||
		errors.Is(err, syscall.EADDRNOTAVAIL)
}

func (s *rawSender) SendBoundIF(ifIdx uint32, pkt []byte) error {
	var bufPtr *[]byte
	var scratch []byte
	if len(pkt) <= maxPacketBuf {
		bufPtr = s.pktPool.Get().(*[]byte)
		scratch = *bufPtr
		defer s.pktPool.Put(bufPtr)
	}
	rawPkt, dst4, err := PrepareDarwinRawIPv4PacketInto(scratch, pkt)
	if err != nil {
		return err
	}
	fd, err := s.getOrOpenFD(ifIdx)
	if err != nil {
		return err
	}
	sa := &syscall.SockaddrInet4{Addr: dst4}
	if err := syscall.Sendto(fd, rawPkt, 0, sa); err != nil {
		if shouldInvalidateRawFD(err) {
			s.invalidateFD(ifIdx, fd)
		}
		return err
	}
	return nil
}

func (s *rawSender) Close() {
	s.mu.Lock()
	s.closed = true
	for k, fd := range s.fds {
		if fd >= 0 {
			_ = syscall.Close(fd)
		}
		delete(s.fds, k)
	}
	s.mu.Unlock()
}

// rawSendBoundIF sends a raw IPv4 packet unmodified (with Darwin host-byte-order ip_len/ip_off)
// bound explicitly to ifIdx via IP_BOUND_IF.
func rawSendBoundIF(ifIdx uint32, pkt []byte) error {
	rawPkt, dst4, err := PrepareDarwinRawIPv4Packet(pkt)
	if err != nil {
		return err
	}
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_RAW)
	if err != nil {
		return fmt.Errorf("socket SOCK_RAW: %w", err)
	}
	defer syscall.Close(fd)
	if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_HDRINCL, 1); err != nil {
		return fmt.Errorf("setsockopt IP_HDRINCL: %w", err)
	}
	if ifIdx > 0 {
		if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_BOUND_IF, int(ifIdx)); err != nil {
			return fmt.Errorf("setsockopt IP_BOUND_IF(%d): %w", ifIdx, err)
		}
	}
	return syscall.Sendto(fd, rawPkt, 0, &syscall.SockaddrInet4{Addr: dst4})
}
