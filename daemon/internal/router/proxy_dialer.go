package router

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"time"
)

var ErrUDPAssociateUnsupported = errors.New("proxy does not support SOCKS5 UDP ASSOCIATE")

// DialProxyTCP connects to host/ip:port through a local Proxy-Mode VPN listening on proxyPort.
// Tries SOCKS5 (ATYP=0x03 when host is non-empty, else ATYP=0x01/0x04) first, falling back to HTTP CONNECT.
func DialProxyTCP(ctx context.Context, proxyPort int, host string, dst netip.AddrPort, timeout time.Duration) (net.Conn, error) {
	if proxyPort <= 0 {
		return nil, errors.New("invalid proxy port")
	}
	proxyAddr := fmt.Sprintf("127.0.0.1:%d", proxyPort)
	conn, err := dialSOCKS5TCP(ctx, proxyAddr, host, dst, timeout)
	if err == nil {
		return conn, nil
	}
	return dialHTTPConnect(ctx, proxyAddr, host, dst, timeout)
}

func dialSOCKS5TCP(ctx context.Context, proxyAddr, host string, dst netip.AddrPort, timeout time.Duration) (net.Conn, error) {
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp4", proxyAddr)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	defer func() { _ = conn.SetDeadline(time.Time{}) }()

	// Greeting: VER=5, NMETHODS=1, NOAUTH=0
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		_ = conn.Close()
		return nil, err
	}
	var greet [2]byte
	if _, err := io.ReadFull(conn, greet[:]); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if greet[0] != 0x05 || greet[1] != 0x00 {
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 auth rejected: %x %x", greet[0], greet[1])
	}

	req := buildSOCKS5AddrFrame(0x01, host, dst)
	if _, err := conn.Write(req); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if err := readSOCKS5Reply(conn); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

func dialHTTPConnect(ctx context.Context, proxyAddr, host string, dst netip.AddrPort, timeout time.Duration) (net.Conn, error) {
	targetHost := host
	if targetHost == "" {
		targetHost = dst.Addr().Unmap().String()
	}
	authority := net.JoinHostPort(targetHost, fmt.Sprintf("%d", dst.Port()))

	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp4", proxyAddr)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	defer func() { _ = conn.SetDeadline(time.Time{}) }()

	reqStr := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Connection: Keep-Alive\r\n\r\n", authority, authority)
	if _, err := io.WriteString(conn, reqStr); err != nil {
		_ = conn.Close()
		return nil, err
	}
	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('\n')
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if !strings.Contains(statusLine, " 200 ") {
		_ = conn.Close()
		return nil, fmt.Errorf("http connect rejected: %s", strings.TrimSpace(statusLine))
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		if line == "\r\n" || line == "\n" {
			break
		}
	}
	if br.Buffered() > 0 {
		// Wrap buffered bytes if proxy sent extra payload
		buf := make([]byte, br.Buffered())
		_, _ = io.ReadFull(br, buf)
		return &prefixedConn{Conn: conn, prefix: buf}, nil
	}
	return conn, nil
}

type prefixedConn struct {
	net.Conn
	prefix []byte
}

func (c *prefixedConn) Read(p []byte) (int, error) {
	if len(c.prefix) > 0 {
		n := copy(p, c.prefix)
		c.prefix = c.prefix[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}

func buildSOCKS5AddrFrame(cmd byte, host string, dst netip.AddrPort) []byte {
	req := make([]byte, 0, 32)
	req = append(req, 0x05, cmd, 0x00)
	if host != "" && len(host) <= 255 {
		req = append(req, 0x03, byte(len(host)))
		req = append(req, host...)
	} else {
		ip := dst.Addr().Unmap()
		if ip.Is4() {
			a4 := ip.As4()
			req = append(req, 0x01)
			req = append(req, a4[:]...)
		} else {
			a16 := ip.As16()
			req = append(req, 0x04)
			req = append(req, a16[:]...)
		}
	}
	req = binary.BigEndian.AppendUint16(req, dst.Port())
	return req
}

func readSOCKS5Reply(r io.Reader) error {
	_, err := readSOCKS5ReplyAddr(r)
	return err
}

func readSOCKS5ReplyAddr(r io.Reader) (netip.AddrPort, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return netip.AddrPort{}, err
	}
	if hdr[0] != 0x05 || hdr[1] != 0x00 {
		return netip.AddrPort{}, fmt.Errorf("socks5 error code=%d", hdr[1])
	}
	var ip netip.Addr
	switch hdr[3] {
	case 0x01:
		var b [4]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return netip.AddrPort{}, err
		}
		ip = netip.AddrFrom4(b)
	case 0x04:
		var b [16]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return netip.AddrPort{}, err
		}
		ip = netip.AddrFrom16(b)
	case 0x03:
		var ln [1]byte
		if _, err := io.ReadFull(r, ln[:]); err != nil {
			return netip.AddrPort{}, err
		}
		dom := make([]byte, ln[0])
		if _, err := io.ReadFull(r, dom); err != nil {
			return netip.AddrPort{}, err
		}
		ip = netip.MustParseAddr("127.0.0.1")
	default:
		return netip.AddrPort{}, fmt.Errorf("socks5 unsupported atyp=%d", hdr[3])
	}
	var pb [2]byte
	if _, err := io.ReadFull(r, pb[:]); err != nil {
		return netip.AddrPort{}, err
	}
	port := binary.BigEndian.Uint16(pb[:])
	if !ip.IsValid() || ip.IsUnspecified() {
		ip = netip.MustParseAddr("127.0.0.1")
	}
	return netip.AddrPortFrom(ip, port), nil
}

// SOCKS5UDPConn wraps a SOCKS5 UDP ASSOCIATE session.
type SOCKS5UDPConn struct {
	ctrl  net.Conn
	udp   *net.UDPConn
	relay *net.UDPAddr
}

func DialSOCKS5UDPAssociate(ctx context.Context, proxyPort int, timeout time.Duration) (*SOCKS5UDPConn, error) {
	proxyAddr := fmt.Sprintf("127.0.0.1:%d", proxyPort)
	d := net.Dialer{Timeout: timeout}
	ctrl, err := d.DialContext(ctx, "tcp4", proxyAddr)
	if err != nil {
		return nil, ErrUDPAssociateUnsupported
	}
	_ = ctrl.SetDeadline(time.Now().Add(timeout))
	if _, err := ctrl.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		_ = ctrl.Close()
		return nil, ErrUDPAssociateUnsupported
	}
	var greet [2]byte
	if _, err := io.ReadFull(ctrl, greet[:]); err != nil || greet[0] != 0x05 || greet[1] != 0x00 {
		_ = ctrl.Close()
		return nil, ErrUDPAssociateUnsupported
	}
	req := []byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0}
	if _, err := ctrl.Write(req); err != nil {
		_ = ctrl.Close()
		return nil, ErrUDPAssociateUnsupported
	}
	relayAP, err := readSOCKS5ReplyAddr(ctrl)
	if err != nil || relayAP.Port() == 0 {
		_ = ctrl.Close()
		return nil, ErrUDPAssociateUnsupported
	}
	_ = ctrl.SetDeadline(time.Time{})

	raddr := net.UDPAddrFromAddrPort(relayAP)
	udpConn, err := net.DialUDP("udp4", nil, raddr)
	if err != nil {
		_ = ctrl.Close()
		return nil, err
	}
	return &SOCKS5UDPConn{ctrl: ctrl, udp: udpConn, relay: raddr}, nil
}

func (s *SOCKS5UDPConn) SendTo(payload []byte, host string, dst netip.AddrPort) error {
	hdr := buildSOCKS5AddrFrame(0x00, host, dst)
	// Replace VER(5), CMD(0), RSV(0) -> RSV(0), RSV(0), FRAG(0)
	hdr[0] = 0x00
	hdr[1] = 0x00
	hdr[2] = 0x00
	pkt := make([]byte, len(hdr)+len(payload))
	copy(pkt, hdr)
	copy(pkt[len(hdr):], payload)
	_, err := s.udp.Write(pkt)
	return err
}

func (s *SOCKS5UDPConn) ReadFrom(buf []byte) ([]byte, netip.AddrPort, error) {
	n, err := s.udp.Read(buf)
	if err != nil {
		return nil, netip.AddrPort{}, err
	}
	if n < 10 || buf[2] != 0x00 {
		return nil, netip.AddrPort{}, errors.New("invalid socks5 udp packet")
	}
	pos := 3
	atyp := buf[pos]
	pos++
	var ip netip.Addr
	switch atyp {
	case 0x01:
		if pos+6 > n {
			return nil, netip.AddrPort{}, errors.New("truncated ipv4")
		}
		var b [4]byte
		copy(b[:], buf[pos:pos+4])
		ip = netip.AddrFrom4(b)
		pos += 4
	case 0x04:
		if pos+18 > n {
			return nil, netip.AddrPort{}, errors.New("truncated ipv6")
		}
		var b [16]byte
		copy(b[:], buf[pos:pos+16])
		ip = netip.AddrFrom16(b)
		pos += 16
	case 0x03:
		if pos+1 > n {
			return nil, netip.AddrPort{}, errors.New("truncated domain")
		}
		dl := int(buf[pos])
		pos++
		if pos+dl+2 > n {
			return nil, netip.AddrPort{}, errors.New("truncated domain body")
		}
		pos += dl
	default:
		return nil, netip.AddrPort{}, errors.New("unknown atyp")
	}
	port := binary.BigEndian.Uint16(buf[pos : pos+2])
	pos += 2
	return buf[pos:n], netip.AddrPortFrom(ip, port), nil
}

func (s *SOCKS5UDPConn) Close() error {
	_ = s.udp.Close()
	return s.ctrl.Close()
}
