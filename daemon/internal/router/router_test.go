package router

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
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

func TestNATTableCapAndIdleEviction(t *testing.T) {
	var released []netip.Addr
	tbl := NewNATTable(2, func(ip netip.Addr) {
		released = append(released, ip)
	})

	fakeTime := time.Unix(1000, 0)
	tbl.nowFn = func() time.Time { return fakeTime }

	k1 := NATKey{Src: netip.MustParseAddrPort("198.19.0.1:1001"), Initial: netip.MustParseAddrPort("1.1.1.1:5353")}
	k2 := NATKey{Src: netip.MustParseAddrPort("198.19.0.1:1002"), Initial: netip.MustParseAddrPort("8.8.8.8:443")}
	k3 := NATKey{Src: netip.MustParseAddrPort("198.19.0.1:1003"), Initial: netip.MustParseAddrPort("9.9.9.9:80")}

	fip1 := netip.MustParseAddr("198.19.0.10")
	tbl.Insert(&NATEntry{Key: k1, FakeIP: fip1, IsQUIC: false})
	fakeTime = fakeTime.Add(10 * time.Second)
	tbl.Insert(&NATEntry{Key: k2, IsQUIC: true})

	// At t+35s (35s since k1, 25s since k2): k1 (30s UDP TTL) should expire while k2 (120s QUIC TTL) survives!
	fakeTime = fakeTime.Add(25 * time.Second)
	ev := tbl.EvictExpired()
	if ev != 1 {
		t.Fatalf("expected 1 expired UDP entry, got %d", ev)
	}
	if len(released) != 1 || released[0] != fip1 {
		t.Fatalf("expected FakeIP %v released on eviction, got %v", fip1, released)
	}
	if _, ok := tbl.Get(k2); !ok {
		t.Fatal("QUIC flow k2 should survive 120s TTL")
	}

	// Re-insert k1 and then insert k3 to hit cap=2 -> should evict oldest entry
	tbl.Insert(&NATEntry{Key: k1, IsQUIC: false})
	tbl.Insert(&NATEntry{Key: k3, IsQUIC: false})
	if tbl.Len() != 2 {
		t.Fatalf("expected NAT table capped at 2, got %d", tbl.Len())
	}
}

func TestBuildICMPv4PortUnreachableAndIPv6Unreachable(t *testing.T) {
	// Minimal IPv4 UDP packet to 1.2.3.4:443
	orig4 := make([]byte, 28)
	orig4[0] = 0x45
	binary.BigEndian.PutUint16(orig4[2:4], 28)
	orig4[8] = 64
	orig4[9] = 17
	copy(orig4[12:16], []byte{198, 19, 0, 1})
	copy(orig4[16:20], []byte{1, 2, 3, 4})
	binary.BigEndian.PutUint16(orig4[20:22], 54321)
	binary.BigEndian.PutUint16(orig4[22:24], 443)

	unreach4 := BuildICMPv4PortUnreachable(orig4)
	if len(unreach4) != 56 || unreach4[9] != 1 || unreach4[20] != 3 || unreach4[21] != 3 {
		t.Fatalf("invalid ICMPv4 Port Unreachable packet: len=%d", len(unreach4))
	}

	// Minimal IPv6 packet
	orig6 := make([]byte, 48)
	orig6[0] = 0x60
	binary.BigEndian.PutUint16(orig6[4:6], 8)
	orig6[6] = 17
	orig6[7] = 64
	orig6[23] = 1
	orig6[39] = 2

	unreach6 := BuildICMPv6Unreachable(orig6)
	if len(unreach6) != 96 || unreach6[6] != 58 || unreach6[40] != 1 || unreach6[41] != 1 {
		t.Fatalf("invalid ICMPv6 Unreachable packet: len=%d", len(unreach6))
	}
}

func TestProxyDialerSOCKS5AndHTTPFallback(t *testing.T) {
	// 1. Mock SOCKS5 server checking ATYP=0x03 domain forwarding
	lnS5, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen s5: %v", err)
	}
	defer lnS5.Close()
	s5Port := lnS5.Addr().(*net.TCPAddr).Port

	gotDomain := make(chan string, 1)
	go func() {
		c, err := lnS5.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		var greet [3]byte
		_, _ = io.ReadFull(c, greet[:])
		_, _ = c.Write([]byte{0x05, 0x00})
		var hdr [5]byte
		_, _ = io.ReadFull(c, hdr[:]) // VER CMD RSV ATYP(0x03) LEN
		dom := make([]byte, hdr[4])
		_, _ = io.ReadFull(c, dom)
		var pb [2]byte
		_, _ = io.ReadFull(c, pb[:])
		gotDomain <- string(dom)
		_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		_, _ = io.Copy(c, c)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := DialProxyTCP(ctx, s5Port, "example.org", netip.MustParseAddrPort("198.19.0.10:443"), 2*time.Second)
	if err != nil {
		t.Fatalf("DialProxyTCP SOCKS5: %v", err)
	}
	if d := <-gotDomain; d != "example.org" {
		t.Fatalf("expected SOCKS5 ATYP=0x03 domain example.org, got %q", d)
	}
	_ = conn.Close()

	// 2. Mock HTTP CONNECT-only proxy (rejects SOCKS5, accepts CONNECT)
	lnHTTP, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen http: %v", err)
	}
	defer lnHTTP.Close()
	httpPort := lnHTTP.Addr().(*net.TCPAddr).Port

	go func() {
		for {
			c, err := lnHTTP.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				line, err := br.ReadString('\n')
				if err != nil || !strings.HasPrefix(line, "CONNECT ") {
					return
				}
				for {
					l, err := br.ReadString('\n')
					if err != nil || l == "\r\n" || l == "\n" {
						break
					}
				}
				_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	conn2, err := DialProxyTCP(ctx, httpPort, "fallback.org", netip.MustParseAddrPort("198.19.0.11:443"), 2*time.Second)
	if err != nil {
		t.Fatalf("DialProxyTCP HTTP CONNECT fallback: %v", err)
	}
	_, _ = conn2.Write([]byte("ping"))
	var reply [4]byte
	if _, err := io.ReadFull(conn2, reply[:]); err != nil || string(reply[:]) != "ping" {
		t.Fatalf("HTTP CONNECT relay failed: %q err=%v", reply, err)
	}
	_ = conn2.Close()
}

func makeRawIPv4TCP(srcIP, dstIP [4]byte, srcPort, dstPort uint16, seq, ack uint32, flags byte, payload []byte) []byte {
	totalLen := 40 + len(payload)
	pkt := make([]byte, totalLen)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	pkt[8] = 64
	pkt[9] = 6
	copy(pkt[12:16], srcIP[:])
	copy(pkt[16:20], dstIP[:])
	binary.BigEndian.PutUint16(pkt[10:12], internetChecksum(pkt[:20]))
	binary.BigEndian.PutUint16(pkt[20:22], srcPort)
	binary.BigEndian.PutUint16(pkt[22:24], dstPort)
	binary.BigEndian.PutUint32(pkt[24:28], seq)
	binary.BigEndian.PutUint32(pkt[28:32], ack)
	pkt[32] = 0x50
	pkt[33] = flags
	copy(pkt[40:], payload)
	binary.BigEndian.PutUint16(pkt[36:38], tcpv4Checksum(pkt[12:16], pkt[16:20], pkt[20:]))
	return pkt
}

func makeRawIPv4UDP(srcIP, dstIP [4]byte, srcPort, dstPort uint16, payload []byte) []byte {
	udpLen := 8 + len(payload)
	totalLen := 20 + udpLen
	pkt := make([]byte, totalLen)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	pkt[8] = 64
	pkt[9] = 17
	copy(pkt[12:16], srcIP[:])
	copy(pkt[16:20], dstIP[:])
	binary.BigEndian.PutUint16(pkt[10:12], internetChecksum(pkt[:20]))
	binary.BigEndian.PutUint16(pkt[20:22], srcPort)
	binary.BigEndian.PutUint16(pkt[22:24], dstPort)
	binary.BigEndian.PutUint16(pkt[24:26], uint16(udpLen))
	copy(pkt[28:], payload)
	binary.BigEndian.PutUint16(pkt[26:28], udpv4Checksum(pkt[12:16], pkt[16:20], pkt[20:]))
	return pkt
}

func TestBuildIPv4TCPRST(t *testing.T) {
	// 1. ACK=1 (PSH|ACK) -> RST with seq = orig.ack, ack = 0
	origAckSet := makeRawIPv4TCP([4]byte{198, 19, 0, 1}, [4]byte{142, 250, 185, 78}, 54321, 443, 1000, 2000, 0x18, []byte("hello-world!"))
	rst1 := BuildIPv4TCPRST(origAckSet)
	if len(rst1) != 40 {
		t.Fatalf("expected 40-byte RST packet, got %d", len(rst1))
	}
	if rst1[9] != 6 || rst1[33] != 0x04 {
		t.Fatalf("expected proto=6 flags=0x04, got proto=%d flags=0x%02x", rst1[9], rst1[33])
	}
	if gotSrc := netip.AddrFrom4([4]byte(rst1[12:16])); gotSrc != netip.MustParseAddr("142.250.185.78") {
		t.Fatalf("unexpected RST src IP: %v", gotSrc)
	}
	if gotDst := netip.AddrFrom4([4]byte(rst1[16:20])); gotDst != netip.MustParseAddr("198.19.0.1") {
		t.Fatalf("unexpected RST dst IP: %v", gotDst)
	}
	if sp := binary.BigEndian.Uint16(rst1[20:22]); sp != 443 {
		t.Fatalf("unexpected RST src port: %d", sp)
	}
	if dp := binary.BigEndian.Uint16(rst1[22:24]); dp != 54321 {
		t.Fatalf("unexpected RST dst port: %d", dp)
	}
	if seq := binary.BigEndian.Uint32(rst1[24:28]); seq != 2000 {
		t.Fatalf("expected seq=2000, got %d", seq)
	}
	if ack := binary.BigEndian.Uint32(rst1[28:32]); ack != 0 {
		t.Fatalf("expected ack=0, got %d", ack)
	}
	if internetChecksum(rst1[:20]) != 0 {
		t.Fatal("invalid IPv4 checksum in RST packet")
	}
	if tcpv4Checksum(rst1[12:16], rst1[16:20], rst1[20:40]) != 0 {
		t.Fatal("invalid TCP checksum in RST packet")
	}

	// 2. ACK=0 -> RST|ACK with seq = 0, ack = orig.seq + payloadLen
	origNoAck := makeRawIPv4TCP([4]byte{198, 19, 0, 1}, [4]byte{1, 2, 3, 4}, 40000, 80, 500, 0, 0x00, []byte("0123456789"))
	rst2 := BuildIPv4TCPRST(origNoAck)
	if len(rst2) != 40 || rst2[33] != 0x14 {
		t.Fatalf("expected 40-byte RST|ACK (0x14), got len=%d flags=0x%02x", len(rst2), rst2[33])
	}
	if seq := binary.BigEndian.Uint32(rst2[24:28]); seq != 0 {
		t.Fatalf("expected seq=0, got %d", seq)
	}
	if ack := binary.BigEndian.Uint32(rst2[28:32]); ack != 510 {
		t.Fatalf("expected ack=510, got %d", ack)
	}
	if tcpv4Checksum(rst2[12:16], rst2[16:20], rst2[20:40]) != 0 {
		t.Fatal("invalid TCP checksum in RST|ACK packet")
	}
}

func TestIngestUTUNMidStreamTCPRSTQUICDropAndPort53(t *testing.T) {
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	defer pr.Close()

	eng, _ := policy.NewEngine([]policy.Rule{
		{ID: "1", Target: "shaparak.ir", Action: policy.ActionDirect, Kind: policy.KindExact, Enabled: true},
	}, false)
	pool, _ := dns.NewFakeIPPool(netip.MustParsePrefix("198.19.0.0/16"), 100)
	dnsSrv := dns.NewServer(eng, pool, nil, nil)

	r, err := NewRouter(pw, eng, pool, dnsSrv, nil, nil, nil)
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}
	defer r.Close()
	r.scanSocketsFn = func() ([]darwin.SocketEndpoint, error) {
		return []darwin.SocketEndpoint{
			{PID: 500, Proto: syscall.IPPROTO_TCP, LocalPort: 51111, RemotePort: 443, RemoteAddr: netip.MustParseAddr("142.250.185.78"), ProcName: "Google Chrome Helper"},
		}, nil
	}
	r.addResetTargetIP(netip.MustParseAddr("142.250.185.78"), 15*time.Second)
	r.UpdateTarget(RouteTarget{FakeDNSIP: netip.MustParseAddr("198.19.0.1")})

	// 1. Mid-stream non-SYN/non-RST TCP packet for browser socket in ResetTargetIPs -> surgical TCP RST injected into utun
	midPkt := makeRawIPv4TCP([4]byte{198, 19, 0, 1}, [4]byte{142, 250, 185, 78}, 51111, 443, 111, 222, 0x18, []byte("GET /"))
	r.ingestUTUNPacket(syscall.AF_INET, midPkt)

	frame := make([]byte, 128)
	n, err := pr.Read(frame)
	if err != nil || n != 44 {
		t.Fatalf("expected 44-byte utun frame for TCP RST, got n=%d err=%v", n, err)
	}
	if fam := binary.BigEndian.Uint32(frame[:4]); fam != syscall.AF_INET {
		t.Fatalf("expected AF_INET family, got %d", fam)
	}
	if frame[4+9] != 6 || frame[4+33] != 0x04 {
		t.Fatalf("expected TCP RST injected into utun, got proto=%d flags=0x%02x", frame[4+9], frame[4+33])
	}

	// 2. Unknown QUIC UDP/443 short-header packet (bit 7 == 0) -> dropped without NAT entry
	shortQUIC := makeRawIPv4UDP([4]byte{198, 19, 0, 1}, [4]byte{142, 250, 185, 78}, 52222, 443, []byte{0x40, 1, 2, 3, 4, 5})
	r.ingestUTUNPacket(syscall.AF_INET, shortQUIC)
	if r.nat.Len() != 0 {
		t.Fatalf("expected QUIC short-header probe dropped with 0 NAT entries, got %d", r.nat.Len())
	}

	// 3. Transparent UDP/53 to external resolver 1.1.1.1:53 -> intercepted & replied preserving 1.1.1.1:53 source
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 0x7788, RecursionDesired: true})
	_ = b.StartQuestions()
	_ = b.Question(dnsmessage.Question{
		Name:  dnsmessage.MustNewName("shaparak.ir."),
		Type:  dnsmessage.TypeA,
		Class: dnsmessage.ClassINET,
	})
	qWire, _ := b.Finish()
	dnsUDP := makeRawIPv4UDP([4]byte{198, 19, 0, 1}, [4]byte{1, 1, 1, 1}, 53333, 53, qWire)
	r.ingestUTUNPacket(syscall.AF_INET, dnsUDP)

	_ = pr.SetReadDeadline(time.Now().Add(2 * time.Second))
	dnsFrame := make([]byte, 512)
	dn, err := pr.Read(dnsFrame)
	if err != nil || dn < 28 {
		t.Fatalf("expected transparent UDP/53 reply from utun, got dn=%d err=%v", dn, err)
	}
	ipReply := dnsFrame[4:dn]
	if gotSrc := netip.AddrFrom4([4]byte(ipReply[12:16])); gotSrc != netip.MustParseAddr("1.1.1.1") {
		t.Fatalf("expected preserved source IP 1.1.1.1 on DNS reply, got %v", gotSrc)
	}
	if sp := binary.BigEndian.Uint16(ipReply[20:22]); sp != 53 {
		t.Fatalf("expected source port 53, got %d", sp)
	}
	var dp dnsmessage.Parser
	if _, err := dp.Start(ipReply[28:]); err != nil {
		t.Fatalf("invalid DNS reply payload: %v", err)
	}
	_, _ = dp.AllQuestions()
	ans, err := dp.AllAnswers()
	if err != nil || len(ans) != 1 {
		t.Fatalf("expected 1 Fake-IP answer on transparent port-53 reply, got %v err=%v", ans, err)
	}
	ar := ans[0].Body.(*dnsmessage.AResource)
	if !pool.Contains(netip.AddrFrom4(ar.A)) {
		t.Fatalf("expected Fake-IP answer for shaparak.ir, got %v", ar.A)
	}
}

type mockDNSUpstream struct {
	fn func(context.Context, []byte) ([]byte, error)
}

func (m *mockDNSUpstream) ResolveDirect(ctx context.Context, q []byte) ([]byte, error) {
	return m.fn(ctx, q)
}

func buildTestTLSClientHelloWithECH(sniHost string) []byte {
	// Build minimal TLS 1.3 ClientHello carrying SNI + ECH (0xfe0d)
	var sniExt []byte
	sniExt = binary.BigEndian.AppendUint16(sniExt, uint16(3+len(sniHost)))
	sniExt = append(sniExt, 0) // host_name
	sniExt = binary.BigEndian.AppendUint16(sniExt, uint16(len(sniHost)))
	sniExt = append(sniExt, sniHost...)

	var exts []byte
	exts = binary.BigEndian.AppendUint16(exts, 0x0000)
	exts = binary.BigEndian.AppendUint16(exts, uint16(len(sniExt)))
	exts = append(exts, sniExt...)
	exts = binary.BigEndian.AppendUint16(exts, 0xfe0d) // ECH
	exts = binary.BigEndian.AppendUint16(exts, 4)
	exts = append(exts, 1, 2, 3, 4)

	var body []byte
	body = append(body, 0x03, 0x03)           // legacy_version
	body = append(body, make([]byte, 32)...)  // random
	body = append(body, 0)                    // session id len
	body = append(body, 0, 2, 0x13, 0x01)     // cipher suites
	body = append(body, 1, 0)                 // compression
	body = binary.BigEndian.AppendUint16(body, uint16(len(exts)))
	body = append(body, exts...)

	var hs []byte
	hs = append(hs, 0x01, byte(len(body)>>16), byte(len(body)>>8), byte(len(body)))
	hs = append(hs, body...)

	var rec []byte
	rec = append(rec, 0x16, 0x03, 0x01)
	rec = binary.BigEndian.AppendUint16(rec, uint16(len(hs)))
	rec = append(rec, hs...)
	return rec
}

func TestActionDirectECHImmunityAndSinkholeFailClosed(t *testing.T) {
	// Mock VPN proxy listener that MUST NEVER be dialed for ActionDirect Fake-IP flows
	vpnLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer vpnLn.Close()
	vpnPort := vpnLn.Addr().(*net.TCPAddr).Port
	var vpnDialed atomic.Bool
	go func() {
		for {
			c, err := vpnLn.Accept()
			if err != nil {
				return
			}
			vpnDialed.Store(true)
			_ = c.Close()
		}
	}()

	eng, _ := policy.NewEngine([]policy.Rule{
		{ID: "1", Target: "shaparak.ir", Action: policy.ActionDirect, Kind: policy.KindExact, Enabled: true},
	}, false)
	pool, _ := dns.NewFakeIPPool(netip.MustParsePrefix("198.19.0.0/16"), 100)
	fip, err := pool.Allocate("shaparak.ir")
	if err != nil {
		t.Fatalf("Allocate: %v", err)
	}

	logs := logbuf.New(100)
	up := &mockDNSUpstream{
		fn: func(_ context.Context, _ []byte) ([]byte, error) {
			return nil, dns.ErrDNSSinkholed
		},
	}
	dnsSrv := dns.NewServer(eng, pool, up, logs)
	r, err := NewRouter(nil, eng, pool, dnsSrv, nil, nil, logs)
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}
	defer r.Close()
	r.UpdateTarget(RouteTarget{
		PhyIfIndex: 1,
		ProxyPort:  vpnPort,
	})

	// Send TLS ClientHello with outer SNI="cloudflare-ech.com" and ECH extension on Fake-IP for shaparak.ir
	c1, c2 := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.relayTCP(c1, fip, 443, 54321)
		_ = c1.Close()
	}()
	_, _ = c2.Write(buildTestTLSClientHelloWithECH("cloudflare-ech.com"))
	//relayTCP should fail closed due to ErrDNSSinkholed and close c1 without dialing VPN
	buf := make([]byte, 64)
	_ = c2.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, _ = c2.Read(buf)
	_ = c2.Close()
	<-done

	if vpnDialed.Load() {
		t.Fatal("ActionDirect Fake-IP with ECH or ErrDNSSinkholed must NEVER fall back to VPN")
	}

	foundWarn := false
	for _, e := range logs.Tail(20) {
		if strings.Contains(e.Message, "poisoned/blocked by ISP DNS") && strings.Contains(e.Message, "shaparak.ir") {
			foundWarn = true
			break
		}
	}
	if !foundWarn {
		t.Fatalf("expected ISP DNS sinkhole warning in logs, got %+v", logs.Tail(20))
	}
}

func TestDynamicVPNDNSServersInResolveVPNA(t *testing.T) {
	loIf, err := net.InterfaceByName("lo0")
	if err != nil {
		t.Skip("lo0 unavailable")
	}
	pc, err := net.ListenPacket("udp4", "127.0.0.1:53")
	if err != nil {
		// Unprivileged tests cannot bind port 53; verify candidate selection fallback logic safely returns error on unused IP
		r, rerr := NewRouter(nil, nil, nil, nil, nil, nil, nil)
		if rerr != nil {
			t.Fatalf("NewRouter: %v", rerr)
		}
		defer r.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
		defer cancel()
		_, err := r.resolveVPNA(ctx, "example.com", uint32(loIf.Index), []netip.Addr{netip.MustParseAddr("127.0.0.2")})
		if err == nil {
			t.Fatal("expected error when custom VPN DNS server is unreachable")
		}
		return
	}
	defer pc.Close()

	go func() {
		buf := make([]byte, 2048)
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		var p dnsmessage.Parser
		hdr, _ := p.Start(buf[:n])
		qs, _ := p.AllQuestions()
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: hdr.ID, Response: true})
		_ = b.StartQuestions()
		_ = b.Question(qs[0])
		_ = b.StartAnswers()
		_ = b.AResource(dnsmessage.ResourceHeader{
			Name: qs[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 1,
		}, dnsmessage.AResource{A: [4]byte{198, 18, 1, 42}})
		resp, _ := b.Finish()
		_, _ = pc.WriteTo(resp, addr)
	}()

	r, err := NewRouter(nil, nil, nil, nil, nil, nil, nil)
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}
	defer r.Close()
	ip, err := r.resolveVPNA(context.Background(), "example.com", uint32(loIf.Index), []netip.Addr{netip.MustParseAddr("127.0.0.1")})
	if err != nil || ip != netip.MustParseAddr("198.18.1.42") {
		t.Fatalf("expected 198.18.1.42 from dynamic VPNDNS, got %v err=%v", ip, err)
	}
}

func TestPrepareDarwinRawIPv4PacketHostByteOrder(t *testing.T) {
	orig := makeRawIPv4TCP([4]byte{192, 168, 1, 5}, [4]byte{188, 136, 159, 10}, 55000, 8880, 10, 20, 0x18, []byte("hello"))
	// Set DF flag + fragment offset in network byte order (0x4000)
	binary.BigEndian.PutUint16(orig[6:8], 0x4000)
	origSnapshot := append([]byte(nil), orig...)

	raw, dst4, err := PrepareDarwinRawIPv4Packet(orig)
	if err != nil {
		t.Fatalf("PrepareDarwinRawIPv4Packet: %v", err)
	}
	if string(orig) != string(origSnapshot) {
		t.Fatal("PrepareDarwinRawIPv4Packet must not mutate input slice")
	}
	if dst4 != [4]byte{188, 136, 159, 10} {
		t.Fatalf("unexpected dst4: %v", dst4)
	}
	if gotLen := binary.NativeEndian.Uint16(raw[2:4]); gotLen != uint16(len(orig)) {
		t.Fatalf("expected host-byte-order ip_len=%d, got %d", len(orig), gotLen)
	}
	if gotOff := binary.NativeEndian.Uint16(raw[6:8]); gotOff != 0x4000 {
		t.Fatalf("expected host-byte-order ip_off=0x4000, got 0x%x", gotOff)
	}
}

func TestSurgicalBrowserResetVsZeroCollateralPassthrough(t *testing.T) {
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	defer pr.Close()

	eng, _ := policy.NewEngine([]policy.Rule{
		{ID: "1", Target: "5.6.7.0/24", Action: policy.ActionDirect, Kind: policy.KindCIDR, Enabled: true},
	}, false)

	r, err := NewRouter(pw, eng, nil, nil, nil, nil, nil)
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}
	defer r.Close()

	fakeNow := time.Unix(1000, 0)
	r.resetNowFn = func() time.Time { return fakeNow }
	r.addResetTargetIP(netip.MustParseAddr("142.250.185.78"), 15*time.Second)

	type sentRaw struct {
		ifIdx uint32
		pkt   []byte
	}
	var rawMu sync.Mutex
	var rawSent []sentRaw
	r.rawSendFn = func(ifIdx uint32, pkt []byte) error {
		rawMu.Lock()
		rawSent = append(rawSent, sentRaw{ifIdx: ifIdx, pkt: append([]byte(nil), pkt...)})
		rawMu.Unlock()
		return nil
	}

	r.scanSocketsFn = func() ([]darwin.SocketEndpoint, error) {
		return []darwin.SocketEndpoint{
			{PID: 101, Proto: syscall.IPPROTO_TCP, LocalPort: 41001, RemotePort: 443, RemoteAddr: netip.MustParseAddr("142.250.185.78"), ProcName: "Google Chrome Helper"},
			{PID: 102, Proto: syscall.IPPROTO_TCP, LocalPort: 41002, RemotePort: 443, RemoteAddr: netip.MustParseAddr("5.6.7.8"), ProcName: "com.apple.WebKit.Networking"},
			{PID: 103, Proto: syscall.IPPROTO_TCP, LocalPort: 41003, RemotePort: 443, RemoteAddr: netip.MustParseAddr("142.250.185.78"), ProcName: "language_server"},
			{PID: 104, Proto: syscall.IPPROTO_TCP, LocalPort: 41004, RemotePort: 8880, RemoteAddr: netip.MustParseAddr("188.136.159.10"), ProcName: "Tunnel"},
			{PID: 104, Proto: syscall.IPPROTO_TCP, LocalPort: 41005, RemotePort: 443, RemoteAddr: netip.MustParseAddr("142.250.185.78"), ProcName: "Tunnel"},
			{PID: 105, Proto: syscall.IPPROTO_TCP, LocalPort: 41006, RemotePort: 22, RemoteAddr: netip.MustParseAddr("142.250.185.78"), ProcName: "ssh"},
		}, nil
	}

	phyIP := [4]byte{192, 168, 1, 5}
	vpnIP := [4]byte{198, 18, 0, 1}
	r.UpdateTarget(RouteTarget{
		PhyIfIndex: 5,
		PhyIP:      netip.AddrFrom4(phyIP),
		VPNIfIndex: 12,
		VPNIP:      netip.AddrFrom4(vpnIP),
		VPNPIDs:    []int{104},
	})

	// 1. AntiGravity (language_server) on 198.18.0.1 -> 142.250.185.78:443 MUST NOT get RST; passthrough out VPNIfIndex=12
	agPkt := makeRawIPv4TCP(vpnIP, [4]byte{142, 250, 185, 78}, 41003, 443, 1, 2, 0x18, []byte("ag"))
	r.ingestUTUNPacket(syscall.AF_INET, agPkt)

	// 2. Happ (Tunnel) on 192.168.1.5 -> 188.136.159.10:8880 MUST NOT get RST; passthrough out PhyIfIndex=5
	happPkt := makeRawIPv4TCP(phyIP, [4]byte{188, 136, 159, 10}, 41004, 8880, 1, 2, 0x18, []byte("happ"))
	r.ingestUTUNPacket(syscall.AF_INET, happPkt)

	// 3. Happ (Tunnel, VPNPID=104) even on port 443 to ResetTargetIP -> MUST NOT get RST; passthrough out PhyIfIndex=5
	happ443 := makeRawIPv4TCP(phyIP, [4]byte{142, 250, 185, 78}, 41005, 443, 1, 2, 0x18, []byte("tun443"))
	r.ingestUTUNPacket(syscall.AF_INET, happ443)

	// 4. SSH on port 22 -> MUST NOT get RST; passthrough out PhyIfIndex=5
	sshPkt := makeRawIPv4TCP(phyIP, [4]byte{142, 250, 185, 78}, 41006, 22, 1, 2, 0x18, []byte("ssh"))
	r.ingestUTUNPacket(syscall.AF_INET, sshPkt)

	// 5. Non-Initial QUIC UDP/443 from VPNIP -> passthrough out VPNIfIndex=12
	agQUIC := makeRawIPv4UDP(vpnIP, [4]byte{142, 250, 185, 78}, 55100, 443, []byte{0x40, 1, 2, 3})
	r.ingestUTUNPacket(syscall.AF_INET, agQUIC)

	rawMu.Lock()
	if len(rawSent) != 5 {
		t.Fatalf("expected 5 raw passthrough packets, got %d", len(rawSent))
	}
	if rawSent[0].ifIdx != 12 || rawSent[1].ifIdx != 5 || rawSent[2].ifIdx != 5 || rawSent[3].ifIdx != 5 || rawSent[4].ifIdx != 12 {
		t.Fatalf("unexpected passthrough ifIndices: %+v", []uint32{rawSent[0].ifIdx, rawSent[1].ifIdx, rawSent[2].ifIdx, rawSent[3].ifIdx, rawSent[4].ifIdx})
	}
	rawMu.Unlock()

	// Verify ZERO RST packets were written to utun for those 5 flows!
	_ = pr.SetReadDeadline(time.Now().Add(40 * time.Millisecond))
	buf := make([]byte, 128)
	if n, rerr := pr.Read(buf); rerr == nil && n > 0 {
		t.Fatalf("expected ZERO RST packets for AntiGravity/Happ/SSH, got %d bytes", n)
	}

	// 6. Browser (Chrome) to ResetTargetIP -> MUST get surgical TCP RST
	chromePkt := makeRawIPv4TCP(vpnIP, [4]byte{142, 250, 185, 78}, 41001, 443, 10, 20, 0x18, []byte("GET"))
	r.ingestUTUNPacket(syscall.AF_INET, chromePkt)
	_ = pr.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	n, err := pr.Read(buf)
	if err != nil || n != 44 || buf[4+33] != 0x04 {
		t.Fatalf("expected surgical TCP RST for Chrome ResetTargetIP, got n=%d err=%v", n, err)
	}

	// 7. Browser (WebKit) to explicit Direct CIDR 5.6.7.8:443 -> MUST get surgical TCP RST
	wkPkt := makeRawIPv4TCP(vpnIP, [4]byte{5, 6, 7, 8}, 41002, 443, 10, 20, 0x18, []byte("GET"))
	r.ingestUTUNPacket(syscall.AF_INET, wkPkt)
	n2, err2 := pr.Read(buf)
	if err2 != nil || n2 != 44 || buf[4+33] != 0x04 {
		t.Fatalf("expected surgical TCP RST for WebKit Direct CIDR, got n=%d err=%v", n2, err2)
	}

	// 8. Browser (Chrome) UDP/443 short-header QUIC on VPNIP -> MUST get ICMPv4 Port Unreachable
	chromeQUIC := makeRawIPv4UDP(vpnIP, [4]byte{142, 250, 185, 78}, 41001, 443, []byte{0x40, 1, 2, 3})
	r.scanSocketsFn = func() ([]darwin.SocketEndpoint, error) {
		return []darwin.SocketEndpoint{
			{PID: 101, Proto: syscall.IPPROTO_TCP, LocalPort: 41001, RemotePort: 443, RemoteAddr: netip.MustParseAddr("142.250.185.78"), ProcName: "Google Chrome Helper"},
			{PID: 101, Proto: syscall.IPPROTO_UDP, LocalPort: 41001, RemotePort: 443, RemoteAddr: netip.MustParseAddr("142.250.185.78"), ProcName: "Google Chrome Helper"},
			{PID: 102, Proto: syscall.IPPROTO_TCP, LocalPort: 41002, RemotePort: 443, RemoteAddr: netip.MustParseAddr("5.6.7.8"), ProcName: "com.apple.WebKi"},
		}, nil
	}
	r.ingestUTUNPacket(syscall.AF_INET, chromeQUIC)
	n3, err3 := pr.Read(buf)
	if err3 != nil || n3 < 56 || buf[4+9] != 1 || buf[4+20] != 3 || buf[4+21] != 3 {
		t.Fatalf("expected ICMPv4 Port Unreachable for pre-existing Chrome QUIC on VPNIP, got n=%d err=%v", n3, err3)
	}

	// 9. After 15s TTL expires: non-VPNIP (phyIP) Chrome packet to non-Direct IP passes through,
	// while pre-existing VPNIP browser packet STILL resets so tabs switch off VPN cleanly.
	fakeNow = fakeNow.Add(16 * time.Second)
	chromePhyPkt := makeRawIPv4TCP(phyIP, [4]byte{142, 250, 185, 78}, 41001, 443, 10, 20, 0x18, []byte("GET"))
	r.ingestUTUNPacket(syscall.AF_INET, chromePhyPkt)
	rawMu.Lock()
	if len(rawSent) != 6 || rawSent[5].ifIdx != 5 {
		t.Fatalf("expected expired ResetTargetIP on phyIP to passthrough, got rawSent=%+v", rawSent)
	}
	rawMu.Unlock()

	r.ingestUTUNPacket(syscall.AF_INET, chromePkt)
	n4, err4 := pr.Read(buf)
	if err4 != nil || n4 != 44 || buf[4+33] != 0x04 {
		t.Fatalf("expected pre-existing Chrome TCP on VPNIP to still reset after TTL, got n=%d err=%v", n4, err4)
	}
}

func TestEvictChangedFlowsTCPAndQUIC(t *testing.T) {
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	defer pr.Close()

	eng, _ := policy.NewEngine(nil, false) // defaults to ActionVPN
	r, err := NewRouter(pw, eng, nil, nil, nil, nil, nil)
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}
	defer r.Close()

	// 1. Adopted TCP flow for shaparak.ir (initially ActionVPN) + VPNOwned TCP flow
	cClient, cPeer := net.Pipe()
	defer cPeer.Close()
	cUp, cUpPeer := net.Pipe()
	defer cUpPeer.Close()

	kBrowser := tcpFlowKey{
		SrcIP: netip.MustParseAddr("198.19.0.1"), SrcPort: 50001,
		DstIP: netip.MustParseAddr("198.19.0.10"), DstPort: 443,
	}
	r.markTCPFlowAdopted(kBrowser, nil, cClient)
	r.setTCPFlowDecision(kBrowser, "shaparak.ir", netip.Addr{}, policy.ActionVPN, false)
	r.setTCPFlowUpConn(kBrowser, cUp)

	kVPN := tcpFlowKey{
		SrcIP: netip.MustParseAddr("198.19.0.1"), SrcPort: 50002,
		DstIP: netip.MustParseAddr("1.2.3.4"), DstPort: 443,
	}
	vClient, vPeer := net.Pipe()
	defer vClient.Close()
	defer vPeer.Close()
	r.markTCPFlowAdopted(kVPN, nil, vClient)
	r.setTCPFlowDecision(kVPN, "", netip.MustParseAddr("1.2.3.4"), policy.ActionDirect, true)

	// 2. QUIC UDP/443 NATEntry for shaparak.ir (initially ActionVPN)
	origQUIC := makeRawIPv4UDP([4]byte{198, 19, 0, 1}, [4]byte{198, 19, 0, 10}, 50003, 443, []byte{0xc0, 1, 2, 3})
	qKey := NATKey{
		Src:     netip.MustParseAddrPort("198.19.0.1:50003"),
		Initial: netip.MustParseAddrPort("198.19.0.10:443"),
	}
	r.nat.Insert(&NATEntry{
		Key:        qKey,
		Action:     policy.ActionVPN,
		TargetHost: "shaparak.ir",
		FakeIP:     netip.MustParseAddr("198.19.0.10"),
		IsQUIC:     true,
		Decided:    true,
		LastOrigIP: origQUIC[:28],
	})

	// Flip shaparak.ir from VPN -> Direct
	_ = eng.Update([]policy.Rule{
		{ID: "1", Target: "shaparak.ir", Action: policy.ActionDirect, Kind: policy.KindDomain, Enabled: true},
	}, false)

	evicted := r.EvictChangedFlows(eng)
	if evicted != 2 {
		t.Fatalf("expected 2 evicted flows (1 TCP + 1 QUIC), got %d", evicted)
	}
	if r.hasTCPFlow(kBrowser) {
		t.Fatal("expected flipped TCP flow to be removed")
	}
	if !r.hasTCPFlow(kVPN) {
		t.Fatal("expected VPNOwned TCP flow NOT to be evicted")
	}
	if _, ok := r.nat.Get(qKey); ok {
		t.Fatal("expected flipped QUIC NAT entry to be evicted")
	}

	// Verify cClient and cUp are closed
	_ = cPeer.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	var b [4]byte
	if _, rerr := cPeer.Read(b[:]); rerr == nil {
		t.Fatal("expected clientConn to be closed on eviction")
	}
	_ = cUpPeer.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if _, rerr := cUpPeer.Read(b[:]); rerr == nil {
		t.Fatal("expected upConn to be closed on eviction")
	}

	// Verify ICMP Port Unreachable written to utun for evicted QUIC flow
	_ = pr.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	frame := make([]byte, 128)
	n, err := pr.Read(frame)
	if err != nil || n < 60 || frame[4+9] != 1 || frame[4+20] != 3 || frame[4+21] != 3 {
		t.Fatalf("expected ICMPv4 Port Unreachable for evicted QUIC flow, got n=%d err=%v", n, err)
	}
}

func TestExtractValidARecordsMultiAndHappFakeIP(t *testing.T) {
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 1, Response: true})
	_ = b.StartQuestions()
	q := dnsmessage.Question{Name: dnsmessage.MustNewName("example.com."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
	_ = b.Question(q)
	_ = b.StartAnswers()
	_ = b.AResource(dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 1}, dnsmessage.AResource{A: [4]byte{198, 18, 1, 10}})
	_ = b.AResource(dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 1}, dnsmessage.AResource{A: [4]byte{198, 18, 1, 11}})
	_ = b.AResource(dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 1}, dnsmessage.AResource{A: [4]byte{142, 250, 185, 78}})
	raw, _ := b.Finish()

	ips, err := extractValidARecords(raw)
	if err != nil || len(ips) != 3 {
		t.Fatalf("expected 3 IPs (including 198.18.0.0/15 Happ Fake-IPs), got %v err=%v", ips, err)
	}
	if ips[0] != netip.MustParseAddr("198.18.1.10") || ips[2] != netip.MustParseAddr("142.250.185.78") {
		t.Fatalf("unexpected IPs order: %v", ips)
	}

	// Test dialTCPVPNCandidates falls back to 2nd IP when 1st fails
	loIf, err := net.InterfaceByName("lo0")
	if err != nil {
		t.Skip("lo0 unavailable")
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	port := uint16(ln.Addr().(*net.TCPAddr).Port)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			_ = c.Close()
		}
	}()

	// Closed port on 127.0.0.1 first
	lnClosed, _ := net.Listen("tcp4", "127.0.0.1:0")
	closedPort := lnClosed.Addr().(*net.TCPAddr).Port
	_ = lnClosed.Close()
	_ = closedPort

	// Use 127.0.0.254 (unlikely to listen on port) or closed port -> actually dialTCPVPNCandidates uses a single dstPort,
	// so put unreachable test IP 192.0.2.1 (TEST-NET-1, or lo0 non-listening 127.0.0.2) first and 127.0.0.1 second!
	r, _ := NewRouter(nil, nil, nil, nil, nil, nil, logbuf.New(10))
	defer r.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	conn, err := r.dialTCPVPNCandidates(ctx, uint32(loIf.Index), []netip.Addr{
		netip.MustParseAddr("127.0.0.2"),
		netip.MustParseAddr("127.0.0.1"),
	}, port)
	if err != nil {
		t.Fatalf("expected dialTCPVPNCandidates to succeed on 2nd candidate, got err=%v", err)
	}
	_ = conn.Close()
}

func TestDoHHostnameBlockingAndVPNPIDExemption(t *testing.T) {
	eng, _ := policy.NewEngine(nil, false)
	pool, _ := dns.NewFakeIPPool(netip.MustParsePrefix("198.19.0.0/16"), 100)
	fip, _ := pool.Allocate("dns.google")

	r, err := NewRouter(nil, eng, pool, nil, nil, nil, nil)
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}
	defer r.Close()

	// Proxy listener that MUST NOT be dialed when BlockDoH=true for dns.google
	vpnLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer vpnLn.Close()
	vpnPort := vpnLn.Addr().(*net.TCPAddr).Port
	var dialed atomic.Bool
	go func() {
		for {
			c, err := vpnLn.Accept()
			if err != nil {
				return
			}
			dialed.Store(true)
			_ = c.Close()
		}
	}()

	r.UpdateTarget(RouteTarget{
		ProxyPort: vpnPort,
		BlockDoH:  true,
	})

	c1, c2 := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.relayTCP(c1, fip, 443, 55001)
		_ = c1.Close()
	}()
	_ = c2.Close()
	<-done

	if dialed.Load() {
		t.Fatal("expected dns.google:443 to be blocked when BlockDoH=true")
	}

	// Verify VPNPID UDP/53 bypasses transparent DNS interception in TUN mode (VPNIfIndex > 0)
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	defer pr.Close()
	dnsSrv := dns.NewServer(eng, pool, nil, nil)
	r2, _ := NewRouter(pw, eng, pool, dnsSrv, nil, nil, nil)
	defer r2.Close()
	var directBindIfIdx atomic.Uint32
	r2.bindDirectUDP = func(_ context.Context, ifIdx uint32) (net.PacketConn, error) {
		directBindIfIdx.Store(ifIdx)
		return net.ListenPacket("udp4", "127.0.0.1:0")
	}
	r2.scanSocketsFn = func() ([]darwin.SocketEndpoint, error) {
		return []darwin.SocketEndpoint{
			{PID: 777, Proto: syscall.IPPROTO_UDP, LocalPort: 54000, RemotePort: 53, RemoteAddr: netip.MustParseAddr("8.8.8.8"), ProcName: "Tunnel"},
		}, nil
	}
	r2.UpdateTarget(RouteTarget{
		PhyIfIndex: 5,
		VPNIfIndex: 12, // TUN mode!
		VPNPIDs:    []int{777},
		FakeDNSIP:  netip.MustParseAddr("198.19.0.1"),
	})

	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 0x1122, RecursionDesired: true})
	_ = b.StartQuestions()
	_ = b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName("example.com."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
	qWire, _ := b.Finish()
	vpnDNS := makeRawIPv4UDP([4]byte{198, 19, 0, 1}, [4]byte{8, 8, 8, 8}, 54000, 53, qWire)
	r2.ingestUTUNPacket(syscall.AF_INET, vpnDNS)

	// Must NOT receive a Fake-IP DNS reply on utun (it bypassed transparent DNS interception!)
	_ = pr.SetReadDeadline(time.Now().Add(80 * time.Millisecond))
	outBuf := make([]byte, 256)
	if n, rerr := pr.Read(outBuf); rerr == nil && n > 0 {
		t.Fatalf("expected VPNPID UDP/53 in TUN mode to bypass transparent DNS interception, got %d bytes", n)
	}
	if directBindIfIdx.Load() != 5 {
		t.Fatalf("expected VPNPID UDP/53 to bind direct PhyIfIndex=5, got %d", directBindIfIdx.Load())
	}
	// Verify NAT entry was created with ActionDirect & VPNOwned=true
	ent, ok := r2.nat.Get(NATKey{
		Src:     netip.MustParseAddrPort("198.19.0.1:54000"),
		Initial: netip.MustParseAddrPort("8.8.8.8:53"),
	})
	if !ok || !ent.VPNOwned || ent.Action != policy.ActionDirect {
		t.Fatalf("expected VPNOwned ActionDirect NAT entry for VPNPID UDP/53, got ok=%v ent=%+v", ok, ent)
	}
}
