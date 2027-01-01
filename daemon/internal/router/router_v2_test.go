package router

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"co.directroute/daemon/internal/darwin"
	"co.directroute/daemon/internal/dns"
	"co.directroute/daemon/internal/logbuf"
	"co.directroute/daemon/internal/policy"
	"golang.org/x/net/dns/dnsmessage"
)

func TestVPNOwnedRawDeferredHandshakeSYNRSTAndLoggedError(t *testing.T) {
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	defer pr.Close()

	eng, _ := policy.NewEngine(nil, false)
	pool, _ := dns.NewFakeIPPool(netip.MustParsePrefix("198.19.0.0/16"), 100)
	logs := logbuf.New(50)
	dnsSrv := dns.NewServer(eng, pool, nil, logs)

	r, err := NewRouter(pw, eng, pool, dnsSrv, nil, nil, logs)
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}
	defer r.Close()
	r.wg.Add(1)
	go r.gvisorWriteLoop()

	var dialCalled atomic.Int32
	r.dialDirectFn = func(_ context.Context, phyIfIdx uint32, dst netip.AddrPort, _ time.Duration) (net.Conn, error) {
		dialCalled.Add(1)
		return nil, errors.New("simulated EPERM connect failure")
	}
	r.scanSocketsFn = func() ([]darwin.SocketEndpoint, error) {
		return []darwin.SocketEndpoint{
			{
				PID:        900,
				Proto:      syscall.IPPROTO_TCP,
				LocalPort:  55123,
				RemoteAddr: netip.MustParseAddr("198.51.100.10"),
				RemotePort: 443,
				ProcName:   "ovpnagent",
			},
		}, nil
	}
	r.UpdateTarget(RouteTarget{
		PhyIFName:  "en0",
		PhyIfIndex: 5,
		PhyIP:      netip.MustParseAddr("192.168.1.10"),
		VPNPIDs:    []int{900},
		FakeDNSIP:  netip.MustParseAddr("198.19.0.1"),
	})

	// Send raw TCP SYN to port 443 owned by VPN daemon PID 900.
	syn := makeRawIPv4TCP([4]byte{192, 168, 1, 10}, [4]byte{198, 51, 100, 10}, 55123, 443, 1000, 0, 0x02, nil)
	r.ingestUTUNPacket(syscall.AF_INET, syn)

	_ = pr.SetReadDeadline(time.Now().Add(2 * time.Second))
	frame := make([]byte, 128)
	n, err := pr.Read(frame)
	if err != nil || n < 44 {
		t.Fatalf("expected SYN-RST reply from utun, got n=%d err=%v", n, err)
	}
	ipReply := frame[4:n]
	flags := ipReply[33]
	if (flags & 0x04) == 0 || (flags & 0x02) != 0 {
		t.Fatalf("expected clean TCP RST (0x04) without SYN-ACK on vpnOwnedRaw dial failure, got flags=0x%02x", flags)
	}
	if dialCalled.Load() != 1 {
		t.Fatalf("expected dialDirectFn called once before handshake completion, got %d", dialCalled.Load())
	}

	// Verify structured error log contains dst, phyIF, phyIfIdx, elapsed_ms, err.
	entries := logs.Tail(20)
	found := false
	for _, e := range entries {
		m := e.Message
		if strings.Contains(m, "dst=198.51.100.10:443") &&
			strings.Contains(m, "phyIF=en0") &&
			strings.Contains(m, "phyIfIdx=5") &&
			strings.Contains(m, "elapsed_ms=") &&
			strings.Contains(m, "simulated EPERM connect failure") {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected structured vpnOwnedRaw dial error log, got entries=%+v", entries)
	}
}

func TestVPNOwnedRawDeferredHandshakeAcceptsOnSuccess(t *testing.T) {
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	defer pr.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		time.Sleep(100 * time.Millisecond)
	}()

	eng, _ := policy.NewEngine(nil, false)
	pool, _ := dns.NewFakeIPPool(netip.MustParsePrefix("198.19.0.0/16"), 100)
	dnsSrv := dns.NewServer(eng, pool, nil, nil)
	r, err := NewRouter(pw, eng, pool, dnsSrv, nil, nil, nil)
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}
	defer r.Close()
	r.wg.Add(1)
	go r.gvisorWriteLoop()

	r.dialDirectFn = func(_ context.Context, _ uint32, _ netip.AddrPort, timeout time.Duration) (net.Conn, error) {
		return net.DialTimeout("tcp", ln.Addr().String(), timeout)
	}
	r.scanSocketsFn = func() ([]darwin.SocketEndpoint, error) {
		return []darwin.SocketEndpoint{
			{
				PID:        901,
				Proto:      syscall.IPPROTO_TCP,
				LocalPort:  55124,
				RemoteAddr: netip.MustParseAddr("198.51.100.11"),
				RemotePort: 443,
				ProcName:   "ovpnagent",
			},
		}, nil
	}
	r.UpdateTarget(RouteTarget{
		PhyIFName:  "en0",
		PhyIfIndex: 5,
		PhyIP:      netip.MustParseAddr("192.168.1.10"),
		VPNPIDs:    []int{901},
		FakeDNSIP:  netip.MustParseAddr("198.19.0.1"),
	})

	syn := makeRawIPv4TCP([4]byte{192, 168, 1, 10}, [4]byte{198, 51, 100, 11}, 55124, 443, 2000, 0, 0x02, nil)
	r.ingestUTUNPacket(syscall.AF_INET, syn)

	_ = pr.SetReadDeadline(time.Now().Add(2 * time.Second))
	frame := make([]byte, 128)
	n, err := pr.Read(frame)
	if err != nil || n < 44 {
		t.Fatalf("expected SYN-ACK reply from utun, got n=%d err=%v", n, err)
	}
	flags := frame[4+33]
	if (flags & 0x12) != 0x12 {
		t.Fatalf("expected SYN|ACK (0x12) on successful vpnOwnedRaw dial, got flags=0x%02x", flags)
	}
}

func TestFailClosedDropNonDNSOnUTUN(t *testing.T) {
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	defer pr.Close()

	eng, _ := policy.NewEngine(nil, false)
	pool, _ := dns.NewFakeIPPool(netip.MustParsePrefix("198.19.0.0/16"), 100)
	dnsSrv := dns.NewServer(eng, pool, nil, nil)
	dnsSrv.SetGatekeeperMode(dns.GatekeeperModeFailClosed)

	r, err := NewRouter(pw, eng, pool, dnsSrv, nil, nil, nil)
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}
	defer r.Close()
	r.wg.Add(1)
	go r.gvisorWriteLoop()

	r.UpdateTarget(RouteTarget{
		PhyIFName:            "en0",
		PhyIfIndex:           5,
		VPNTransitioning:     true,
		FailClosedDropNonDNS: true,
		FakeDNSIP:            netip.MustParseAddr("198.19.0.1"),
	})

	// 1. IPv4 TCP/443 non-DNS -> immediate TCP RST.
	tcp443 := makeRawIPv4TCP([4]byte{198, 19, 0, 2}, [4]byte{198, 19, 0, 50}, 40001, 443, 100, 200, 0x02, nil)
	r.ingestUTUNPacket(syscall.AF_INET, tcp443)
	_ = pr.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 256)
	n, err := pr.Read(buf)
	if err != nil || n < 44 || buf[4+9] != 6 || (buf[4+33]&0x04) == 0 {
		t.Fatalf("expected IPv4 TCP RST in fail-closed, got n=%d err=%v", n, err)
	}

	// 2. IPv4 UDP/443 non-DNS -> ICMPv4 Port Unreachable.
	udp443 := makeRawIPv4UDP([4]byte{198, 19, 0, 2}, [4]byte{198, 19, 0, 50}, 40002, 443, []byte{0xc0, 0, 0, 1})
	r.ingestUTUNPacket(syscall.AF_INET, udp443)
	n, err = pr.Read(buf)
	if err != nil || n < 32 || buf[4+9] != 1 || buf[4+20] != 3 || buf[4+21] != 3 {
		t.Fatalf("expected ICMPv4 Port Unreachable for UDP/443 in fail-closed, got n=%d err=%v", n, err)
	}

	// 3. IPv4 UDP/1234 -> silently dropped, 0 NAT entries.
	udp1234 := makeRawIPv4UDP([4]byte{198, 19, 0, 2}, [4]byte{1, 2, 3, 4}, 40003, 1234, []byte("hello"))
	r.ingestUTUNPacket(syscall.AF_INET, udp1234)
	if r.nat.Len() != 0 {
		t.Fatalf("expected 0 NAT entries for dropped UDP/1234, got %d", r.nat.Len())
	}

	// 4. IPv6 TCP/443 -> ICMPv6 Destination Unreachable.
	v6 := make([]byte, 60)
	v6[0] = 0x60
	binary.BigEndian.PutUint16(v6[4:6], 20)
	v6[6] = syscall.IPPROTO_TCP
	v6[7] = 64
	v6[23] = 1
	v6[39] = 2
	binary.BigEndian.PutUint16(v6[40:42], 40004)
	binary.BigEndian.PutUint16(v6[42:44], 443)
	r.ingestUTUNPacket(syscall.AF_INET6, v6)
	n, err = pr.Read(buf)
	if err != nil || n < 50 || binary.BigEndian.Uint32(buf[:4]) != syscall.AF_INET6 || buf[4+6] != 58 {
		t.Fatalf("expected ICMPv6 Unreachable for IPv6 TCP/443 in fail-closed, got n=%d err=%v", n, err)
	}

	// 5. IPv4 UDP/53 -> still allowed through to DNS Gatekeeper (returns REFUSED in FailClosed).
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 0x3344, RecursionDesired: true})
	_ = b.StartQuestions()
	_ = b.Question(dnsmessage.Question{
		Name:  dnsmessage.MustNewName("blocked.example.com."),
		Type:  dnsmessage.TypeA,
		Class: dnsmessage.ClassINET,
	})
	qWire, _ := b.Finish()
	dnsUDP := makeRawIPv4UDP([4]byte{198, 19, 0, 2}, [4]byte{198, 19, 0, 1}, 50053, 53, qWire)
	r.ingestUTUNPacket(syscall.AF_INET, dnsUDP)

	_ = pr.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err = pr.Read(buf)
	if err != nil || n < 44 {
		t.Fatalf("expected DNS reply through fail-closed gatekeeper, got n=%d err=%v", n, err)
	}
	rcode := dnsmessage.RCode(buf[4+28+3] & 0x0f)
	if rcode != dnsmessage.RCodeRefused {
		t.Fatalf("expected RCodeRefused from fail-closed DNS gatekeeper, got %v", rcode)
	}
}

func TestFailClosedDropsNonFakeDNSAndNonInitialFragments(t *testing.T) {
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	defer pr.Close()

	eng, _ := policy.NewEngine(nil, false)
	pool, _ := dns.NewFakeIPPool(netip.MustParsePrefix("198.19.0.0/16"), 100)
	dnsSrv := dns.NewServer(eng, pool, nil, nil)
	dnsSrv.SetGatekeeperMode(dns.GatekeeperModeFailClosed)

	r, err := NewRouter(pw, eng, pool, dnsSrv, nil, nil, nil)
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}
	defer r.Close()
	r.wg.Add(1)
	go r.gvisorWriteLoop()

	r.UpdateTarget(RouteTarget{
		PhyIFName:            "en0",
		PhyIfIndex:           5,
		VPNTransitioning:     true,
		FailClosedDropNonDNS: true,
		FakeDNSIP:            netip.MustParseAddr("198.19.0.1"),
	})

	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 0x5566, RecursionDesired: true})
	_ = b.StartQuestions()
	_ = b.Question(dnsmessage.Question{
		Name:  dnsmessage.MustNewName("leak.example.com."),
		Type:  dnsmessage.TypeA,
		Class: dnsmessage.ClassINET,
	})
	qWire, _ := b.Finish()

	// 1. Fake-IP UDP/53 packet with dstIP != FakeDNSIP MUST be dropped (no reply).
	otherFakeDNS := makeRawIPv4UDP([4]byte{198, 19, 0, 2}, [4]byte{198, 19, 0, 50}, 50054, 53, qWire)
	r.ingestUTUNPacket(syscall.AF_INET, otherFakeDNS)

	// 2. Non-initial IPv4 fragment (offset=1) even targeting FakeDNSIP:53 MUST be dropped.
	fragDNS := makeRawIPv4UDP([4]byte{198, 19, 0, 2}, [4]byte{198, 19, 0, 1}, 50055, 53, qWire)
	binary.BigEndian.PutUint16(fragDNS[6:8], 0x0001) // non-zero fragment offset
	r.ingestUTUNPacket(syscall.AF_INET, fragDNS)

	// 3. Fake-IP TCP/53 packet with dstIP != FakeDNSIP MUST get immediate TCP RST.
	otherFakeTCP53 := makeRawIPv4TCP([4]byte{198, 19, 0, 2}, [4]byte{198, 19, 0, 50}, 50056, 53, 10, 20, 0x02, nil)
	r.ingestUTUNPacket(syscall.AF_INET, otherFakeTCP53)

	_ = pr.SetReadDeadline(time.Now().Add(1 * time.Second))
	buf := make([]byte, 256)
	n, err := pr.Read(buf)
	if err != nil || n < 44 || buf[4+9] != 6 || (buf[4+33]&0x04) == 0 {
		t.Fatalf("expected TCP RST for non-FakeDNSIP TCP/53 (proving prior UDP packets were dropped), got n=%d proto=%d err=%v", n, buf[4+9], err)
	}

	// 4. IPv6 UDP/53 packet during Fail-Closed MUST be dropped with ICMPv6 Destination Unreachable.
	v6DNS := make([]byte, 48)
	v6DNS[0] = 0x60
	binary.BigEndian.PutUint16(v6DNS[4:6], 8)
	v6DNS[6] = syscall.IPPROTO_UDP
	v6DNS[7] = 64
	v6DNS[23] = 1
	v6DNS[39] = 2
	binary.BigEndian.PutUint16(v6DNS[40:42], 50057)
	binary.BigEndian.PutUint16(v6DNS[42:44], 53)
	r.ingestUTUNPacket(syscall.AF_INET6, v6DNS)
	n, err = pr.Read(buf)
	if err != nil || n < 50 || binary.BigEndian.Uint32(buf[:4]) != syscall.AF_INET6 || buf[4+6] != 58 {
		t.Fatalf("expected ICMPv6 Unreachable for IPv6 UDP/53 in fail-closed, got n=%d err=%v", n, err)
	}
}
