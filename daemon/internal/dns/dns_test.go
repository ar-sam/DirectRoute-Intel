package dns

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"co.directroute/daemon/internal/logbuf"
	"co.directroute/daemon/internal/policy"
	"golang.org/x/net/dns/dnsmessage"
)

func TestFakeIPPoolStickyRefcountedLRU(t *testing.T) {
	pool, err := NewFakeIPPool(netip.MustParsePrefix("198.19.0.0/16"), 3)
	if err != nil {
		t.Fatalf("NewFakeIPPool: %v", err)
	}

	ip1, err := pool.Allocate("a.com")
	if err != nil {
		t.Fatalf("Allocate a.com: %v", err)
	}
	ip1Again, err := pool.Allocate("A.COM.")
	if err != nil || ip1Again != ip1 {
		t.Fatalf("expected sticky allocation %v, got %v err=%v", ip1, ip1Again, err)
	}
	ip2, _ := pool.Allocate("b.com")
	ip3, _ := pool.Allocate("c.com")

	// Pin ip1 and ip3; ip2 has refcount 0 and is LRU compared to ip1/ip3
	if dom, ok := pool.Acquire(ip1); !ok || dom != "a.com" {
		t.Fatalf("Acquire ip1: %q %v", dom, ok)
	}
	if _, ok := pool.Acquire(ip3); !ok {
		t.Fatal("Acquire ip3 failed")
	}

	// Allocating d.com should evict ip2 (refcount=0), NOT ip1 or ip3
	ip4, err := pool.Allocate("d.com")
	if err != nil {
		t.Fatalf("Allocate d.com: %v", err)
	}
	if ip4 != ip2 {
		t.Fatalf("expected reuse of evicted ip2 %v, got %v", ip2, ip4)
	}
	if _, ok := pool.Lookup(ip1); !ok {
		t.Fatal("ip1 should not be evicted while refcounted")
	}
	if dom, ok := pool.Lookup(ip4); !ok || dom != "d.com" {
		t.Fatalf("expected d.com at %v, got %q %v", ip4, dom, ok)
	}

	// Now pin ip4 too; all 3 slots pinned -> ErrPoolExhausted
	pool.Acquire(ip4)
	if _, err := pool.Allocate("e.com"); err != ErrPoolExhausted {
		t.Fatalf("expected ErrPoolExhausted, got %v", err)
	}

	// Release ip1 -> e.com should succeed by evicting ip1
	pool.Release(ip1)
	if _, err := pool.Allocate("e.com"); err != nil {
		t.Fatalf("Allocate after Release failed: %v", err)
	}
}

func TestStripECHFromHTTPSRecord(t *testing.T) {
	// Build SVCB/HTTPS RDATA: priority=1, target=".", params: alpn(1)="h2", ech(5)="secret", ipv4hint(4)=1.2.3.4
	var rdata []byte
	rdata = append(rdata, 0, 1) // priority 1
	rdata = append(rdata, 0)    // root "."
	// alpn (key 1)
	rdata = binary.BigEndian.AppendUint16(rdata, 1)
	rdata = binary.BigEndian.AppendUint16(rdata, 3)
	rdata = append(rdata, 2, 'h', '2')
	// ech (key 5)
	rdata = binary.BigEndian.AppendUint16(rdata, 5)
	rdata = binary.BigEndian.AppendUint16(rdata, 6)
	rdata = append(rdata, []byte("secret")...)
	// ipv4hint (key 4)
	rdata = binary.BigEndian.AppendUint16(rdata, 4)
	rdata = binary.BigEndian.AppendUint16(rdata, 4)
	rdata = append(rdata, 1, 2, 3, 4)

	cleaned, stripped := StripECHFromHTTPSData(rdata)
	if !stripped {
		t.Fatal("expected ECH param to be stripped")
	}
	if _, stillHas := StripECHFromHTTPSData(cleaned); stillHas {
		t.Fatal("cleaned record still had ECH param")
	}
	// Verify alpn and ipv4hint survived
	if len(cleaned) != len(rdata)-10 {
		t.Fatalf("unexpected cleaned length: got %d want %d", len(cleaned), len(rdata)-10)
	}
}

type mockUpstream struct {
	respFn func([]byte) []byte
}

func (m *mockUpstream) ResolveDirect(_ context.Context, q []byte) ([]byte, error) {
	return m.respFn(q), nil
}

func makeQuery(t *testing.T, name string, qtype dnsmessage.Type) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 0x1234, RecursionDesired: true})
	_ = b.StartQuestions()
	_ = b.Question(dnsmessage.Question{
		Name:  dnsmessage.MustNewName(name + "."),
		Type:  qtype,
		Class: dnsmessage.ClassINET,
	})
	raw, err := b.Finish()
	if err != nil {
		t.Fatalf("Finish: %v", err)
	}
	return raw
}

func TestDNSHandlerPolicyFakeIPAndECHStrip(t *testing.T) {
	eng, err := policy.NewEngine([]policy.Rule{
		{ID: "1", Target: "shaparak.ir", Action: policy.ActionDirect, Kind: policy.KindExact, Enabled: true},
		{ID: "2", Target: "ads.ir", Action: policy.ActionBlock, Kind: policy.KindExact, Enabled: true},
	}, false)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	pool, err := NewFakeIPPool(netip.MustParsePrefix("198.19.0.0/16"), 100)
	if err != nil {
		t.Fatalf("pool: %v", err)
	}

	up := &mockUpstream{
		respFn: func(q []byte) []byte {
			var p dnsmessage.Parser
			hdr, _ := p.Start(q)
			qs, _ := p.AllQuestions()
			var rdata []byte
			rdata = append(rdata, 0, 1, 0)
			rdata = binary.BigEndian.AppendUint16(rdata, 5) // ech
			rdata = binary.BigEndian.AppendUint16(rdata, 4)
			rdata = append(rdata, 1, 2, 3, 4)
			rdata = binary.BigEndian.AppendUint16(rdata, 1) // alpn
			rdata = binary.BigEndian.AppendUint16(rdata, 3)
			rdata = append(rdata, 2, 'h', '2')

			b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: hdr.ID, Response: true})
			_ = b.StartQuestions()
			_ = b.Question(qs[0])
			_ = b.StartAnswers()
			_ = b.UnknownResource(dnsmessage.ResourceHeader{
				Name: qs[0].Name, Type: TypeHTTPS, Class: dnsmessage.ClassINET, TTL: 60,
			}, dnsmessage.UnknownResource{Type: TypeHTTPS, Data: rdata})
			out, _ := b.Finish()
			return out
		},
	}

	srv := NewServer(eng, pool, up, nil)

	// 1. Blocked domain -> NXDOMAIN
	rBlock, err := srv.HandleQuery(context.Background(), makeQuery(t, "ads.ir", dnsmessage.TypeA))
	if err != nil {
		t.Fatalf("HandleQuery block: %v", err)
	}
	var p dnsmessage.Parser
	hdr, _ := p.Start(rBlock)
	if hdr.RCode != dnsmessage.RCodeNameError {
		t.Fatalf("expected NXDOMAIN for blocked domain, got %v", hdr.RCode)
	}

	// 2. VPN domain -> Fake-IP A with TTL=5, and NODATA for AAAA & HTTPS
	rVPN, err := srv.HandleQuery(context.Background(), makeQuery(t, "google.com", dnsmessage.TypeA))
	if err != nil {
		t.Fatalf("HandleQuery vpn A: %v", err)
	}
	_, _ = p.Start(rVPN)
	_, _ = p.AllQuestions()
	ans, _ := p.AllAnswers()
	if len(ans) != 1 || ans[0].Header.TTL != 5 {
		t.Fatalf("expected 1 Fake-IP answer with TTL=5, got %+v", ans)
	}
	aRes := ans[0].Body.(*dnsmessage.AResource)
	if !pool.Contains(netip.AddrFrom4(aRes.A)) {
		t.Fatalf("returned IP %v not in Fake-IP pool", aRes.A)
	}

	// 3. Direct domain A -> Fake-IP A with TTL=5 (unified Fake-IP pool)
	rDirA, err := srv.HandleQuery(context.Background(), makeQuery(t, "shaparak.ir", dnsmessage.TypeA))
	if err != nil {
		t.Fatalf("HandleQuery direct A: %v", err)
	}
	_, _ = p.Start(rDirA)
	_, _ = p.AllQuestions()
	ansDirA, _ := p.AllAnswers()
	if len(ansDirA) != 1 || ansDirA[0].Header.TTL != 5 {
		t.Fatalf("expected 1 Fake-IP answer with TTL=5 for direct domain, got %+v", ansDirA)
	}
	dirARes := ansDirA[0].Body.(*dnsmessage.AResource)
	if !pool.Contains(netip.AddrFrom4(dirARes.A)) {
		t.Fatalf("returned direct IP %v not in Fake-IP pool", dirARes.A)
	}

	// 4. Direct domain AAAA (even with physical IPv6) & TypeHTTPS -> NODATA (no ECH or AAAA leak)
	srv.SetHasPhysicalIPv6(true)
	rAAAA, err := srv.HandleQuery(context.Background(), makeQuery(t, "shaparak.ir", dnsmessage.TypeAAAA))
	if err != nil {
		t.Fatalf("HandleQuery AAAA: %v", err)
	}
	_, _ = p.Start(rAAAA)
	_, _ = p.AllQuestions()
	ansAAAA, _ := p.AllAnswers()
	if len(ansAAAA) != 0 {
		t.Fatalf("expected NODATA for direct AAAA, got %d answers", len(ansAAAA))
	}

	rHTTPS, err := srv.HandleQuery(context.Background(), makeQuery(t, "shaparak.ir", TypeHTTPS))
	if err != nil {
		t.Fatalf("HandleQuery HTTPS: %v", err)
	}
	_, _ = p.Start(rHTTPS)
	_, _ = p.AllQuestions()
	ansH, _ := p.AllAnswers()
	if len(ansH) != 0 {
		t.Fatalf("expected NODATA for direct TypeHTTPS (disable ECH), got %d answers", len(ansH))
	}

	// 5. StripECHFromWireResponse helper still strips ECH cleanly
	wireHTTPS := up.respFn(makeQuery(t, "shaparak.ir", TypeHTTPS))
	strippedWire, err := StripECHFromWireResponse(wireHTTPS)
	if err != nil {
		t.Fatalf("StripECHFromWireResponse: %v", err)
	}
	_, _ = p.Start(strippedWire)
	_, _ = p.AllQuestions()
	ansS, _ := p.AllAnswers()
	if len(ansS) != 1 {
		t.Fatalf("expected 1 stripped HTTPS answer, got %d", len(ansS))
	}
	unk := ansS[0].Body.(*dnsmessage.UnknownResource)
	if _, stillHas := StripECHFromHTTPSData(unk.Data); stillHas {
		t.Fatal("ECH was not stripped from TypeHTTPS wire response")
	}
}

func makeAResp(t *testing.T, rawQ []byte, ip netip.Addr, ttl uint32) []byte {
	t.Helper()
	var p dnsmessage.Parser
	hdr, err := p.Start(rawQ)
	if err != nil {
		t.Fatalf("Parser.Start: %v", err)
	}
	qs, err := p.AllQuestions()
	if err != nil || len(qs) == 0 {
		t.Fatalf("AllQuestions: %v", err)
	}
	out, err := buildAResponse(hdr, qs[0], ip, ttl)
	if err != nil {
		t.Fatalf("buildAResponse: %v", err)
	}
	return out
}

func TestSinkholeAndBogonDetection(t *testing.T) {
	sinkholed := []string{
		"10.10.34.35",
		"10.10.34.34",
		"10.10.34.36",
		"127.0.0.1",
		"0.0.0.1",
		"169.254.1.1",
		"172.16.0.1",
		"192.168.1.1",
		"100.64.0.1",
		"198.18.0.10",
		"198.19.0.10",
	}
	for _, s := range sinkholed {
		ip := netip.MustParseAddr(s)
		if !IsSinkholedOrBogonIP(ip) {
			t.Fatalf("expected IsSinkholedOrBogonIP(%s) == true", s)
		}
	}
	public := []string{"1.1.1.1", "93.184.216.34", "172.15.255.1", "198.20.0.1"}
	for _, s := range public {
		ip := netip.MustParseAddr(s)
		if IsSinkholedOrBogonIP(ip) {
			t.Fatalf("expected IsSinkholedOrBogonIP(%s) == false", s)
		}
	}

	eng, _ := policy.NewEngine(nil, false)
	pool, _ := NewFakeIPPool(netip.MustParsePrefix("198.19.0.0/16"), 100)
	up := &mockUpstream{
		respFn: func(q []byte) []byte {
			return makeAResp(t, q, netip.MustParseAddr("10.10.34.35"), 60)
		},
	}
	srv := NewServer(eng, pool, up, nil)
	_, err := srv.ResolveDirectA(context.Background(), "youtube.com")
	if !errors.Is(err, ErrDNSSinkholed) {
		t.Fatalf("expected ErrDNSSinkholed for 10.10.34.35, got %v", err)
	}
}

type mockDialer struct {
	tcpCalls atomic.Int32
	udpCalls atomic.Int32
	tcpErr   error
	udpIP    atomic.Value // netip.Addr
}

func (m *mockDialer) DialTCPDirect(_ context.Context, _ netip.AddrPort, _ time.Duration) (net.Conn, error) {
	m.tcpCalls.Add(1)
	if m.tcpErr != nil {
		return nil, m.tcpErr
	}
	return nil, errors.New("tcp blocked")
}

type udpPipeConn struct {
	net.Conn
	remote *net.UDPAddr
}

func (c *udpPipeConn) RemoteAddr() net.Addr {
	return c.remote
}

func newUDPPipe(dst netip.AddrPort) (net.Conn, net.Conn) {
	c1, c2 := net.Pipe()
	ua := &net.UDPAddr{IP: dst.Addr().AsSlice(), Port: int(dst.Port())}
	return &udpPipeConn{Conn: c1, remote: ua}, c2
}

func (m *mockDialer) DialUDPDirect(_ context.Context, dst netip.AddrPort) (net.Conn, error) {
	m.udpCalls.Add(1)
	c1, c2 := newUDPPipe(dst)
	ip, _ := m.udpIP.Load().(netip.Addr)
	if !ip.IsValid() {
		ip = netip.MustParseAddr("93.184.216.34")
	}
	go func() {
		defer c2.Close()
		buf := make([]byte, 2048)
		n, err := c2.Read(buf)
		if err != nil {
			return
		}
		var p dnsmessage.Parser
		hdr, err := p.Start(buf[:n])
		if err != nil {
			return
		}
		qs, err := p.AllQuestions()
		if err != nil || len(qs) == 0 {
			return
		}
		resp, err := buildAResponse(hdr, qs[0], ip, 60)
		if err == nil {
			_, _ = c2.Write(resp)
		}
	}()
	return c1, nil
}

func TestPhysicalDoHResolverCircuitBreakerCacheAndSinkhole(t *testing.T) {
	dialer := &mockDialer{tcpErr: errors.New("connection refused")}
	dialer.udpIP.Store(netip.MustParseAddr("93.184.216.34"))

	res := NewPhysicalDoHResolver(dialer, []netip.Addr{netip.MustParseAddr("192.168.1.1")})
	now := time.Unix(1000, 0)
	res.nowFn = func() time.Time { return now }

	// 1. Domestic domain (.ir) goes directly via physical en0 DHCP UDP/53 (0 TCP calls)
	q1 := makeQuery(t, "shaparak.ir", dnsmessage.TypeA)
	resp1, err := res.ResolveDirect(context.Background(), q1)
	if err != nil {
		t.Fatalf("ResolveDirect domestic #1 failed: %v", err)
	}
	ips1, _, err := ExtractValidDomesticARecords(resp1, "shaparak.ir")
	if err != nil || len(ips1) != 1 || ips1[0] != netip.MustParseAddr("93.184.216.34") {
		t.Fatalf("unexpected ips1=%v err=%v", ips1, err)
	}
	if dialer.tcpCalls.Load() != 0 {
		t.Fatalf("expected 0 TCP DoH/DoT calls for domestic .ir domain, got %d", dialer.tcpCalls.Load())
	}

	// 2. Cache hit for shaparak.ir -> zero new TCP or UDP dials
	udpBefore := dialer.udpCalls.Load()
	respCached, err := res.ResolveDirect(context.Background(), q1)
	if err != nil || len(respCached) == 0 {
		t.Fatalf("ResolveDirect cached failed: %v", err)
	}
	if dialer.udpCalls.Load() != udpBefore {
		t.Fatal("expected cached lookup to make zero network dials")
	}

	// 3. Domestic .com service (digikala.com) resolves via en0 DHCP UDP/53
	q2 := makeQuery(t, "digikala.com", dnsmessage.TypeA)
	resp2, err := res.ResolveDirect(context.Background(), q2)
	if err != nil || len(resp2) == 0 {
		t.Fatalf("ResolveDirect digikala.com failed: %v", err)
	}
	if dialer.tcpCalls.Load() != 0 {
		t.Fatalf("expected 0 TCP calls for domestic digikala.com, got %d", dialer.tcpCalls.Load())
	}

	// 4. Sinkholed domestic answer (10.10.34.34) is rejected with ErrDNSSinkholed and NOT cached
	dialer.udpIP.Store(netip.MustParseAddr("10.10.34.34"))
	qBad := makeQuery(t, "aparat.com", dnsmessage.TypeA)
	_, err = res.ResolveDirect(context.Background(), qBad)
	if !errors.Is(err, ErrDNSSinkholed) {
		t.Fatalf("expected ErrDNSSinkholed for 10.10.34.34, got %v", err)
	}
	// Legitimate RFC1918 LAN IP (192.168.1.1) IS allowed for domestic/localDHCP!
	dialer.udpIP.Store(netip.MustParseAddr("192.168.1.1"))
	respLAN, err := res.ResolveDirect(context.Background(), qBad)
	if err != nil {
		t.Fatalf("expected legitimate RFC1918 192.168.1.1 allowed for domestic query, got err=%v", err)
	}
	ipsLAN, _, err := ExtractValidDomesticARecords(respLAN, "aparat.com")
	if err != nil || len(ipsLAN) != 1 || ipsLAN[0] != netip.MustParseAddr("192.168.1.1") {
		t.Fatalf("expected 192.168.1.1, got %v err=%v", ipsLAN, err)
	}

	// 5. Foreign domain with explicit encrypted mode MUST strictly use encrypted DoH/DoT ONLY (NO UDP/53 fallback!)
	udpBefore = dialer.udpCalls.Load()
	tcpBefore := dialer.tcpCalls.Load()
	qForeign := makeQuery(t, "example.com", dnsmessage.TypeA)
	if _, err := res.ResolveDirectWithMode(context.Background(), qForeign, policy.DNSModeEncrypted); err == nil {
		t.Fatal("expected foreign domain (encrypted mode) to fail when DoH/DoT unreachable")
	}
	if dialer.tcpCalls.Load() <= tcpBefore {
		t.Fatal("expected foreign domain to attempt encrypted DoH/DoT")
	}
	if dialer.udpCalls.Load() != udpBefore {
		t.Fatalf("expected ZERO plaintext UDP/53 fallback for encrypted-mode domain, got +%d", dialer.udpCalls.Load()-udpBefore)
	}

	// 6. Adaptive circuit breaker trips after 4 consecutive failures with escalating cooldown 10->20->45->60s
	for i := 0; i < breakerFailThreshold-1; i++ {
		_, _ = res.ResolveDirectWithMode(context.Background(), qForeign, policy.DNSModeEncrypted)
	}
	if !res.IsEncryptedDegraded() {
		t.Fatal("expected IsEncryptedDegraded() == true after 4 consecutive failures")
	}

	// While open (within 10s), zero new TCP calls
	tcpBefore = dialer.tcpCalls.Load()
	if _, err := res.ResolveDirectWithMode(context.Background(), qForeign, policy.DNSModeEncrypted); !errors.Is(err, ErrEncryptedDNSUnavailable) {
		t.Fatalf("expected ErrEncryptedDNSUnavailable while breaker open, got %v", err)
	}
	if dialer.tcpCalls.Load() != tcpBefore {
		t.Fatalf("expected 0 TCP dials while breaker open, got +%d", dialer.tcpCalls.Load()-tcpBefore)
	}

	// Half-open probe after 10s -> fails -> escalates cooldown to 20s
	now = now.Add(11 * time.Second)
	tcpBefore = dialer.tcpCalls.Load()
	_, _ = res.ResolveDirectWithMode(context.Background(), qForeign, policy.DNSModeEncrypted)
	if dialer.tcpCalls.Load() <= tcpBefore {
		t.Fatal("expected half-open probe after 10s cooldown")
	}
	if !res.IsEncryptedDegraded() {
		t.Fatal("expected breaker to re-open on failed half-open probe")
	}
	// Still open at +15s (escalated 20s cooldown)
	now = now.Add(15 * time.Second)
	tcpBefore = dialer.tcpCalls.Load()
	if _, err := res.ResolveDirectWithMode(context.Background(), qForeign, policy.DNSModeEncrypted); !errors.Is(err, ErrEncryptedDNSUnavailable) {
		t.Fatalf("expected breaker still open at +15s of 20s escalated cooldown, got %v", err)
	}
	if dialer.tcpCalls.Load() != tcpBefore {
		t.Fatal("expected 0 TCP dials during escalated 20s cooldown")
	}

	res.ResetBreakers()
	res.ClearCache()
	if res.IsEncryptedDegraded() {
		t.Fatal("expected IsEncryptedDegraded() == false after ResetBreakers")
	}
	dialer.udpIP.Store(netip.MustParseAddr("93.184.216.34"))
	udpBefore = dialer.udpCalls.Load()
	_, err = res.ResolveDirect(context.Background(), q1)
	if err != nil {
		t.Fatalf("ResolveDirect after ResetBreakers+ClearCache failed: %v", err)
	}
	if dialer.udpCalls.Load() <= udpBefore {
		t.Fatal("expected ClearCache to force fresh resolution")
	}
}

func TestSplitDirectDNSDNSModeAndDomesticSinkhole(t *testing.T) {
	if !IsDomesticSinkholedIP(netip.MustParseAddr("10.10.34.34"), "digikala.com") {
		t.Fatal("expected 10.10.34.34 to be sinkholed")
	}
	if !IsDomesticSinkholedIP(netip.MustParseAddr("0.0.0.0"), "digikala.com") {
		t.Fatal("expected 0.0.0.0 to be sinkholed")
	}
	if !IsDomesticSinkholedIP(netip.MustParseAddr("::"), "digikala.com") {
		t.Fatal("expected :: to be sinkholed")
	}
	if !IsDomesticSinkholedIP(netip.MustParseAddr("127.0.0.1"), "digikala.com") {
		t.Fatal("expected 127.0.0.1 to be sinkholed for non-localhost")
	}
	if IsDomesticSinkholedIP(netip.MustParseAddr("127.0.0.1"), "localhost") {
		t.Fatal("expected 127.0.0.1 allowed for localhost")
	}
	if IsDomesticSinkholedIP(netip.MustParseAddr("192.168.1.1"), "router.local") {
		t.Fatal("expected 192.168.1.1 allowed")
	}
	if IsDomesticSinkholedIP(netip.MustParseAddr("192.168.1.1"), "varzesh3.com") {
		t.Fatal("expected legitimate RFC1918 192.168.1.1 allowed in domestic filter")
	}

	eng, err := policy.NewEngine([]policy.Rule{
		{ID: "1", Target: "custom-local.com", Action: policy.ActionDirect, Kind: policy.KindDomain, Enabled: true, DNSMode: policy.DNSModeLocalDHCP},
		{ID: "2", Target: "varzesh3.com", Action: policy.ActionDirect, Kind: policy.KindDomain, Enabled: true, DNSMode: policy.DNSModeEncrypted},
	}, false)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	dialer := &mockDialer{tcpErr: errors.New("tcp down")}
	dialer.udpIP.Store(netip.MustParseAddr("192.168.1.50"))
	res := NewPhysicalDoHResolver(dialer, []netip.Addr{netip.MustParseAddr("192.168.1.1")})
	res.SetPolicy(eng)

	// custom-local.com forced to localDHCP -> uses UDP, allows 192.168.1.50
	if _, err := res.ResolveDirect(context.Background(), makeQuery(t, "custom-local.com", dnsmessage.TypeA)); err != nil {
		t.Fatalf("expected DNSModeLocalDHCP domain to resolve via UDP, got %v", err)
	}
	if dialer.tcpCalls.Load() != 0 {
		t.Fatal("expected 0 TCP calls for DNSModeLocalDHCP domain")
	}

	// varzesh3.com (normally domestic) forced to encrypted -> NO UDP fallback!
	udpBefore := dialer.udpCalls.Load()
	if _, err := res.ResolveDirect(context.Background(), makeQuery(t, "varzesh3.com", dnsmessage.TypeA)); err == nil {
		t.Fatal("expected DNSModeEncrypted domain to fail when DoH/DoT down")
	}
	if dialer.udpCalls.Load() != udpBefore {
		t.Fatal("expected 0 UDP calls when rule DNSMode==encrypted")
	}
}

type slowDialer struct {
	udpCalls atomic.Int32
	udpIP    atomic.Value
	fail     atomic.Bool
	delay    time.Duration
}

func (s *slowDialer) DialTCPDirect(_ context.Context, _ netip.AddrPort, _ time.Duration) (net.Conn, error) {
	return nil, errors.New("no tcp")
}

func (s *slowDialer) DialUDPDirect(_ context.Context, dst netip.AddrPort) (net.Conn, error) {
	s.udpCalls.Add(1)
	if s.delay > 0 {
		time.Sleep(s.delay)
	}
	if s.fail.Load() {
		return nil, errors.New("transient udp failure")
	}
	c1, c2 := newUDPPipe(dst)
	ip, _ := s.udpIP.Load().(netip.Addr)
	go func() {
		defer c2.Close()
		buf := make([]byte, 2048)
		n, err := c2.Read(buf)
		if err != nil {
			return
		}
		var p dnsmessage.Parser
		hdr, _ := p.Start(buf[:n])
		qs, _ := p.AllQuestions()
		resp, err := buildAResponse(hdr, qs[0], ip, 30)
		if err == nil {
			_, _ = c2.Write(resp)
		}
	}()
	return c1, nil
}

func TestSingleflightAndStaleIfError(t *testing.T) {
	d := &slowDialer{delay: 40 * time.Millisecond}
	d.udpIP.Store(netip.MustParseAddr("5.202.100.100"))
	res := NewPhysicalDoHResolver(d, []netip.Addr{netip.MustParseAddr("192.168.1.1")})
	now := time.Unix(2000, 0)
	res.nowFn = func() time.Time { return now }

	q := makeQuery(t, "digikala.com", dnsmessage.TypeA)

	// 1. Singleflight: 5 concurrent queries trigger only 1 upstream UDP dial
	errCh := make(chan error, 5)
	for i := 0; i < 5; i++ {
		go func() {
			_, err := res.ResolveDirect(context.Background(), q)
			errCh <- err
		}()
	}
	for i := 0; i < 5; i++ {
		if err := <-errCh; err != nil {
			t.Fatalf("concurrent ResolveDirect failed: %v", err)
		}
	}
	if got := d.udpCalls.Load(); got != 1 {
		t.Fatalf("expected singleflight to coalesce 5 calls into 1, got %d", got)
	}

	// 2. Stale-if-error: expire cache (past 30s), stay within 15m stale window, fail upstream
	d.delay = 0
	d.fail.Store(true)
	now = now.Add(60 * time.Second)
	staleResp, err := res.ResolveDirect(context.Background(), q)
	if err != nil {
		t.Fatalf("expected RFC 8767 stale-if-error response, got err=%v", err)
	}
	ips, minTTL, err := ExtractValidDomesticARecords(staleResp, "digikala.com")
	if err != nil || len(ips) != 1 || ips[0] != netip.MustParseAddr("5.202.100.100") || minTTL != 5 {
		t.Fatalf("expected stale IP 5.202.100.100 with TTL=5, got ips=%v ttl=%d err=%v", ips, minTTL, err)
	}

	// 3. Past 15m stale window -> error returned
	now = now.Add(16 * time.Minute)
	if _, err := res.ResolveDirect(context.Background(), q); err == nil {
		t.Fatal("expected error after 15m stale-if-error window expired")
	}
}

func TestForwardNonARecordsAndCustomUpstreamsValidation(t *testing.T) {
	eng, _ := policy.NewEngine([]policy.Rule{
		{ID: "1", Target: "example.com", Action: policy.ActionDirect, Kind: policy.KindDomain, Enabled: true},
	}, false)
	pool, _ := NewFakeIPPool(netip.MustParsePrefix("100.126.0.0/16"), 100)
	srv := NewServer(eng, pool, nil, nil)

	var gotAction policy.Action
	var gotName string
	srv.SetForwardFunc(func(_ context.Context, act policy.Action, qname string, q []byte) ([]byte, error) {
		gotAction = act
		gotName = qname
		var p dnsmessage.Parser
		hdr, _ := p.Start(q)
		qs, _ := p.AllQuestions()
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: hdr.ID, Response: true})
		_ = b.StartQuestions()
		_ = b.Question(qs[0])
		_ = b.StartAnswers()
		_ = b.TXTResource(dnsmessage.ResourceHeader{Name: qs[0].Name, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.TXTResource{TXT: []string{"v=spf1 -all"}})
		return b.Finish()
	})

	resp, err := srv.HandleQuery(context.Background(), makeQuery(t, "example.com", dnsmessage.TypeTXT))
	if err != nil {
		t.Fatalf("HandleQuery TXT: %v", err)
	}
	if gotAction != policy.ActionDirect || gotName != "example.com" {
		t.Fatalf("unexpected forward call: action=%s name=%s", gotAction, gotName)
	}
	var p dnsmessage.Parser
	_, _ = p.Start(resp)
	_, _ = p.AllQuestions()
	ans, _ := p.AllAnswers()
	if len(ans) != 1 {
		t.Fatalf("expected 1 TXT answer forwarded, got %d", len(ans))
	}

	// Custom encrypted upstream validation
	res := NewPhysicalDoHResolver(&mockDialer{}, nil)
	if err := res.SetCustomEncryptedUpstreams("http://dns.example.com/dns-query", "", "1.1.1.1"); err == nil {
		t.Fatal("expected http:// custom DoH URL to be rejected")
	}
	if err := res.SetCustomEncryptedUpstreams("https://dns.example.com/dns-query", "", ""); err == nil {
		t.Fatal("expected hostname custom DoH URL without bootstrapIP to be rejected")
	}
	if err := res.SetCustomEncryptedUpstreams("https://dns.example.com/dns-query", "dot.example.com", "1.1.1.1"); err != nil {
		t.Fatalf("expected valid custom encrypted upstreams with IP bootstrap, got %v", err)
	}
}

func TestSelectNonCollidingSubnetAvoidsHapp19818(t *testing.T) {
	cfg := SelectNonCollidingSubnet([]netip.Prefix{netip.MustParsePrefix("198.18.0.0/15")})
	if netip.MustParsePrefix("198.18.0.0/15").Overlaps(cfg.Prefix) {
		t.Fatalf("chosen Fake-IP prefix %v overlaps Happ 198.18.0.0/15", cfg.Prefix)
	}
	if !netip.MustParsePrefix("100.64.0.0/10").Overlaps(cfg.Prefix) {
		t.Fatalf("expected CGNAT candidate prefix when 198.18/15 busy, got %v", cfg.Prefix)
	}
	// If cfg.Prefix is marked busy, the next selection must pick a different /16.
	cfg2 := SelectNonCollidingSubnet([]netip.Prefix{cfg.Prefix})
	if cfg2.Prefix == cfg.Prefix || cfg2.Prefix.Overlaps(cfg.Prefix) {
		t.Fatalf("expected step-down away from busy %v, got %v", cfg.Prefix, cfg2.Prefix)
	}
	// If full Tailscale/CGNAT 100.64.0.0/10 is active, fall back outside 100.64.0.0/10 (198.19.0.0/16 or 198.18.0.0/16).
	cfg3 := SelectNonCollidingSubnet([]netip.Prefix{netip.MustParsePrefix("100.64.0.0/10")})
	if netip.MustParsePrefix("100.64.0.0/10").Overlaps(cfg3.Prefix) {
		t.Fatalf("expected fallback outside 100.64.0.0/10 when CGNAT busy, got %v", cfg3.Prefix)
	}
	if cfg3.Prefix != netip.MustParsePrefix("198.19.0.0/16") && cfg3.Prefix != netip.MustParsePrefix("198.18.0.0/16") {
		t.Fatalf("expected fallback to 198.19.0.0/16 or 198.18.0.0/16 when 100.64.0.0/10 busy, got %v", cfg3.Prefix)
	}
	if !IsCandidateFakeIP(netip.MustParseAddr("198.19.0.17")) || !IsCandidateFakeIP(netip.MustParseAddr("100.65.0.17")) {
		t.Fatal("expected IsCandidateFakeIP to match both 198.19.0.17 and 100.65.0.17")
	}
	if IsCandidateFakeIP(netip.MustParseAddr("8.8.8.8")) {
		t.Fatal("expected IsCandidateFakeIP(8.8.8.8) == false")
	}
	if !IsLegacyOrCandidateFakePrefix(netip.MustParsePrefix("100.126.0.0/16")) ||
		!IsLegacyOrCandidateFakePrefix(netip.MustParsePrefix("100.65.0.0/16")) ||
		!IsLegacyOrCandidateFakePrefix(netip.MustParsePrefix("198.19.0.0/16")) ||
		!IsLegacyOrCandidateFakePrefix(netip.MustParsePrefix("198.18.0.0/16")) {
		t.Fatal("expected IsLegacyOrCandidateFakePrefix to match candidate/legacy /16 ranges")
	}
	if IsLegacyOrCandidateFakePrefix(netip.MustParsePrefix("10.0.0.0/16")) ||
		IsLegacyOrCandidateFakePrefix(netip.MustParsePrefix("100.64.0.0/10")) {
		t.Fatal("expected IsLegacyOrCandidateFakePrefix to reject non-candidate / broader prefixes")
	}
}

func TestIsKnownDoHHostname(t *testing.T) {
	shouldBlock := []string{
		"dns.google",
		"DNS.GOOGLE.",
		"dns.quad9.net",
		"cloudflare-dns.com",
		"chrome.cloudflare-dns.com",
		"mozilla.cloudflare-dns.com",
		"security.cloudflare-dns.com",
		"doh.opendns.com",
		"dns.adguard-dns.com",
	}
	for _, h := range shouldBlock {
		if !IsKnownDoHHostname(h) {
			t.Fatalf("expected IsKnownDoHHostname(%q) == true", h)
		}
	}
	shouldAllow := []string{
		"",
		"example.com",
		"google.com",
		"notdns.google",
		"opendns.com",
		"adguard-dns.com",
	}
	for _, h := range shouldAllow {
		if IsKnownDoHHostname(h) {
			t.Fatalf("expected IsKnownDoHHostname(%q) == false", h)
		}
	}
}

func TestHandleQueryWithModeExcludedAppPrecedence(t *testing.T) {
	eng, err := policy.NewEngine([]policy.Rule{
		{ID: "b1", Target: "blocked.example", Action: policy.ActionBlock, Kind: policy.KindDomain, Enabled: true},
		{ID: "v1", Target: "forced-vpn.example", Action: policy.ActionVPN, Kind: policy.KindDomain, Enabled: true},
		{ID: "d1", Target: "direct.example", Action: policy.ActionDirect, Kind: policy.KindDomain, Enabled: true},
	}, true) // strictUnlisted=true verifies EvaluateExplicit ignores default fallback
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	pool, err := NewFakeIPPool(netip.MustParsePrefix("100.126.0.0/16"), 64)
	if err != nil {
		t.Fatalf("NewFakeIPPool: %v", err)
	}
	realIP := netip.MustParseAddr("93.184.216.34")
	var upstreamCalls atomic.Int32
	up := &mockUpstream{
		respFn: func(q []byte) []byte {
			upstreamCalls.Add(1)
			return makeAResp(t, q, realIP, 60)
		},
	}
	srv := NewServer(eng, pool, up, nil)
	srv.SetHasPhysicalIPv6(true)

	var fwdCalls atomic.Int32
	var fwdAction policy.Action
	srv.SetForwardFunc(func(_ context.Context, act policy.Action, _ string, q []byte) ([]byte, error) {
		fwdCalls.Add(1)
		fwdAction = act
		var p dnsmessage.Parser
		hdr, _ := p.Start(q)
		qs, _ := p.AllQuestions()
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: hdr.ID, Response: true})
		_ = b.StartQuestions()
		_ = b.Question(qs[0])
		_ = b.StartAnswers()
		_ = b.TXTResource(
			dnsmessage.ResourceHeader{Name: qs[0].Name, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET, TTL: 60},
			dnsmessage.TXTResource{TXT: []string{"vpn-fwd"}},
		)
		return b.Finish()
	})

	// 1. Explicit ActionBlock -> NXDOMAIN immediately (never calls direct upstream)
	rBlock, err := srv.HandleQueryWithMode(context.Background(), makeQuery(t, "blocked.example", dnsmessage.TypeA), true, "localDHCP")
	if err != nil {
		t.Fatalf("HandleQueryWithMode blocked.example: %v", err)
	}
	var p dnsmessage.Parser
	hdr, _ := p.Start(rBlock)
	if hdr.RCode != dnsmessage.RCodeNameError {
		t.Fatalf("expected NXDOMAIN for blocked.example, got %v", hdr.RCode)
	}
	if upstreamCalls.Load() != 0 {
		t.Fatalf("expected 0 upstream calls for blocked.example, got %d", upstreamCalls.Load())
	}

	// 2. Explicit ActionVPN -> Fake-IP for A, NODATA for AAAA/HTTPS, forward via VPN for TXT
	rVPNA, err := srv.HandleQueryWithMode(context.Background(), makeQuery(t, "forced-vpn.example", dnsmessage.TypeA), true, "localDHCP")
	if err != nil {
		t.Fatalf("HandleQueryWithMode forced-vpn.example A: %v", err)
	}
	_, _ = p.Start(rVPNA)
	_, _ = p.AllQuestions()
	ansVPNA, _ := p.AllAnswers()
	if len(ansVPNA) != 1 || ansVPNA[0].Header.TTL != 5 {
		t.Fatalf("expected 1 Fake-IP answer TTL=5 for forced-vpn.example, got %+v", ansVPNA)
	}
	vpnIP := netip.AddrFrom4(ansVPNA[0].Body.(*dnsmessage.AResource).A)
	if !pool.Contains(vpnIP) {
		t.Fatalf("expected Fake-IP from pool for forced-vpn.example, got %v", vpnIP)
	}
	if upstreamCalls.Load() != 0 {
		t.Fatalf("expected 0 direct upstream calls for forced-vpn.example A, got %d", upstreamCalls.Load())
	}

	for _, qtype := range []dnsmessage.Type{dnsmessage.TypeAAAA, TypeHTTPS} {
		rNoData, err := srv.HandleQueryWithMode(context.Background(), makeQuery(t, "forced-vpn.example", qtype), true, "localDHCP")
		if err != nil {
			t.Fatalf("HandleQueryWithMode forced-vpn.example type %d: %v", qtype, err)
		}
		hdrN, _ := p.Start(rNoData)
		_, _ = p.AllQuestions()
		ansN, _ := p.AllAnswers()
		if hdrN.RCode != dnsmessage.RCodeSuccess || len(ansN) != 0 {
			t.Fatalf("expected NODATA for forced-vpn.example type %d, got rcode=%v ans=%d", qtype, hdrN.RCode, len(ansN))
		}
	}

	rTXT, err := srv.HandleQueryWithMode(context.Background(), makeQuery(t, "forced-vpn.example", dnsmessage.TypeTXT), true, "localDHCP")
	if err != nil {
		t.Fatalf("HandleQueryWithMode forced-vpn.example TXT: %v", err)
	}
	_, _ = p.Start(rTXT)
	_, _ = p.AllQuestions()
	ansTXT, _ := p.AllAnswers()
	if len(ansTXT) != 1 || fwdCalls.Load() != 1 || fwdAction != policy.ActionVPN {
		t.Fatalf("expected TXT forwarded via ActionVPN, got ans=%d calls=%d action=%s", len(ansTXT), fwdCalls.Load(), fwdAction)
	}

	// 3. Unlisted domain (even with strictUnlisted=true) -> real IP via direct upstream
	rUnlisted, err := srv.HandleQueryWithMode(context.Background(), makeQuery(t, "unlisted.example", dnsmessage.TypeA), true, "localDHCP")
	if err != nil {
		t.Fatalf("HandleQueryWithMode unlisted.example: %v", err)
	}
	_, _ = p.Start(rUnlisted)
	_, _ = p.AllQuestions()
	ansU, _ := p.AllAnswers()
	if len(ansU) != 1 || netip.AddrFrom4(ansU[0].Body.(*dnsmessage.AResource).A) != realIP {
		t.Fatalf("expected real IP %v for unlisted.example, got %+v", realIP, ansU)
	}

	// 4. Explicit ActionDirect -> real IP via direct upstream
	rDirect, err := srv.HandleQueryWithMode(context.Background(), makeQuery(t, "direct.example", dnsmessage.TypeA), true, "encrypted")
	if err != nil {
		t.Fatalf("HandleQueryWithMode direct.example: %v", err)
	}
	_, _ = p.Start(rDirect)
	_, _ = p.AllQuestions()
	ansD, _ := p.AllAnswers()
	if len(ansD) != 1 || netip.AddrFrom4(ansD[0].Body.(*dnsmessage.AResource).A) != realIP {
		t.Fatalf("expected real IP %v for direct.example, got %+v", realIP, ansD)
	}

	// 5. Protected localhost stays safe (127.0.0.1, never hits direct upstream)
	upBefore := upstreamCalls.Load()
	rLocal, err := srv.HandleQueryWithMode(context.Background(), makeQuery(t, "localhost", dnsmessage.TypeA), true, "localDHCP")
	if err != nil {
		t.Fatalf("HandleQueryWithMode localhost: %v", err)
	}
	_, _ = p.Start(rLocal)
	_, _ = p.AllQuestions()
	ansL, _ := p.AllAnswers()
	if len(ansL) != 1 || netip.AddrFrom4(ansL[0].Body.(*dnsmessage.AResource).A) != netip.MustParseAddr("127.0.0.1") {
		t.Fatalf("expected 127.0.0.1 for localhost, got %+v", ansL)
	}
	if upstreamCalls.Load() != upBefore {
		t.Fatalf("expected localhost not to call direct upstream")
	}

	// 6. Nil policy does not panic under directRealIP=true
	srvNil := NewServer(nil, pool, up, nil)
	rNil, err := srvNil.HandleQueryWithMode(context.Background(), makeQuery(t, "unlisted.example", dnsmessage.TypeA), true, "auto")
	if err != nil {
		t.Fatalf("HandleQueryWithMode nil policy: %v", err)
	}
	_, _ = p.Start(rNil)
	_, _ = p.AllQuestions()
	ansNil, _ := p.AllAnswers()
	if len(ansNil) != 1 || netip.AddrFrom4(ansNil[0].Body.(*dnsmessage.AResource).A) != realIP {
		t.Fatalf("expected real IP %v with nil policy, got %+v", realIP, ansNil)
	}
}

func buildTestHTTPSRData(alpnH3H2 bool, withIPv4Hint, withECH, withIPv6Hint bool) []byte {
	var rdata []byte
	rdata = append(rdata, 0, 1) // priority 1
	rdata = append(rdata, 0)    // target "."
	if alpnH3H2 {
		// alpn (key 1): [2,'h','3', 2,'h','2']
		val := []byte{2, 'h', '3', 2, 'h', '2'}
		rdata = binary.BigEndian.AppendUint16(rdata, 1)
		rdata = binary.BigEndian.AppendUint16(rdata, uint16(len(val)))
		rdata = append(rdata, val...)
	}
	if withIPv4Hint {
		rdata = binary.BigEndian.AppendUint16(rdata, ipv4HintSvcParamKey)
		rdata = binary.BigEndian.AppendUint16(rdata, 4)
		rdata = append(rdata, 142, 250, 185, 78)
	}
	if withECH {
		echVal := []byte("secret-ech")
		rdata = binary.BigEndian.AppendUint16(rdata, echSvcParamKey)
		rdata = binary.BigEndian.AppendUint16(rdata, uint16(len(echVal)))
		rdata = append(rdata, echVal...)
	}
	if withIPv6Hint {
		ip6 := netip.MustParseAddr("2607:f8b0:4005:805::200e").As16()
		rdata = binary.BigEndian.AppendUint16(rdata, ipv6HintSvcParamKey)
		rdata = binary.BigEndian.AppendUint16(rdata, 16)
		rdata = append(rdata, ip6[:]...)
	}
	return rdata
}

func parseSvcParamKeys(t *testing.T, rdata []byte) map[uint16][]byte {
	t.Helper()
	pos := 2 // skip priority
	for pos < len(rdata) {
		l := int(rdata[pos])
		pos++
		if l == 0 {
			break
		}
		pos += l
	}
	keys := make(map[uint16][]byte)
	for pos+4 <= len(rdata) {
		k := binary.BigEndian.Uint16(rdata[pos : pos+2])
		vlen := int(binary.BigEndian.Uint16(rdata[pos+2 : pos+4]))
		pos += 4
		if pos+vlen > len(rdata) {
			t.Fatalf("malformed SvcParam in test helper: key=%d vlen=%d", k, vlen)
		}
		keys[k] = append([]byte(nil), rdata[pos:pos+vlen]...)
		pos += vlen
	}
	return keys
}

func TestStripHTTPSSvcParamsAndWireResponse(t *testing.T) {
	rdata := buildTestHTTPSRData(true, true, true, true)

	// Strip all three (ipv4hint, ipv6hint, ech) while keeping alpn="h3,h2"
	cleaned, changed := StripHTTPSSvcParams(rdata, true, true, true)
	if !changed {
		t.Fatal("expected StripHTTPSSvcParams to report changed=true")
	}
	keys := parseSvcParamKeys(t, cleaned)
	if _, ok := keys[ipv4HintSvcParamKey]; ok {
		t.Fatal("expected ipv4hint (4) to be stripped")
	}
	if _, ok := keys[echSvcParamKey]; ok {
		t.Fatal("expected ech (5) to be stripped")
	}
	if _, ok := keys[ipv6HintSvcParamKey]; ok {
		t.Fatal("expected ipv6hint (6) to be stripped")
	}
	alpn, ok := keys[1]
	if !ok || string(alpn) != "\x02h3\x02h2" {
		t.Fatalf("expected alpn h3,h2 preserved, got ok=%v val=%q", ok, alpn)
	}

	// Preserve ipv6hint when stripIPv6Hint=false
	cleanedKeepV6, changed := StripHTTPSSvcParams(rdata, true, false, true)
	if !changed {
		t.Fatal("expected changed=true when stripping ipv4hint+ech")
	}
	keysKeepV6 := parseSvcParamKeys(t, cleanedKeepV6)
	if _, ok := keysKeepV6[ipv4HintSvcParamKey]; ok {
		t.Fatal("expected ipv4hint (4) stripped")
	}
	if _, ok := keysKeepV6[echSvcParamKey]; ok {
		t.Fatal("expected ech (5) stripped")
	}
	if _, ok := keysKeepV6[ipv6HintSvcParamKey]; !ok {
		t.Fatal("expected ipv6hint (6) preserved when stripIPv6Hint=false")
	}

	// Wire response sanitization
	q := makeQuery(t, "example.com", TypeHTTPS)
	var qp dnsmessage.Parser
	qhdr, _ := qp.Start(q)
	qs, _ := qp.AllQuestions()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: qhdr.ID, Response: true})
	_ = b.StartQuestions()
	_ = b.Question(qs[0])
	_ = b.StartAnswers()
	_ = b.UnknownResource(dnsmessage.ResourceHeader{
		Name: qs[0].Name, Type: TypeHTTPS, Class: dnsmessage.ClassINET, TTL: 60,
	}, dnsmessage.UnknownResource{Type: TypeHTTPS, Data: rdata})
	wire, err := b.Finish()
	if err != nil {
		t.Fatalf("b.Finish: %v", err)
	}

	strippedWire, err := StripHTTPSSvcParamsFromWireResponse(wire, true, true, true)
	if err != nil {
		t.Fatalf("StripHTTPSSvcParamsFromWireResponse: %v", err)
	}
	var rp dnsmessage.Parser
	_, _ = rp.Start(strippedWire)
	_, _ = rp.AllQuestions()
	ans, _ := rp.AllAnswers()
	if len(ans) != 1 {
		t.Fatalf("expected 1 HTTPS answer, got %d", len(ans))
	}
	unk := ans[0].Body.(*dnsmessage.UnknownResource)
	wkeys := parseSvcParamKeys(t, unk.Data)
	if _, ok := wkeys[ipv4HintSvcParamKey]; ok {
		t.Fatal("wire: ipv4hint (4) not stripped")
	}
	if _, ok := wkeys[echSvcParamKey]; ok {
		t.Fatal("wire: ech (5) not stripped")
	}
	if _, ok := wkeys[ipv6HintSvcParamKey]; ok {
		t.Fatal("wire: ipv6hint (6) not stripped")
	}
	if string(wkeys[1]) != "\x02h3\x02h2" {
		t.Fatalf("wire: expected alpn h3,h2 preserved, got %q", wkeys[1])
	}
}

func TestActionVPNRealIPMode(t *testing.T) {
	eng, err := policy.NewEngine([]policy.Rule{
		{ID: "1", Target: "direct.ir", Action: policy.ActionDirect, Kind: policy.KindExact, Enabled: true},
		{ID: "2", Target: "blocked.example", Action: policy.ActionBlock, Kind: policy.KindExact, Enabled: true},
		{ID: "3", Target: "vpn.example", Action: policy.ActionVPN, Kind: policy.KindExact, Enabled: true},
		{ID: "4", Target: "happ.example", Action: policy.ActionVPN, Kind: policy.KindExact, Enabled: true},
		{ID: "5", Target: "fail.example", Action: policy.ActionVPN, Kind: policy.KindExact, Enabled: true},
		{ID: "6", Target: "empty.example", Action: policy.ActionVPN, Kind: policy.KindExact, Enabled: true},
		{ID: "7", Target: "fallback.example", Action: policy.ActionVPN, Kind: policy.KindExact, Enabled: true},
	}, false)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	pool, err := NewFakeIPPool(netip.MustParsePrefix("198.19.0.0/16"), 100)
	if err != nil {
		t.Fatalf("NewFakeIPPool: %v", err)
	}

	srv := NewServer(eng, pool, nil, nil)
	if srv.VPNDNSMode() != VPNDNSModeFakeIP {
		t.Fatalf("expected default VPNDNSMode=%q, got %q", VPNDNSModeFakeIP, srv.VPNDNSMode())
	}
	srv.SetVPNDNSMode("unknown-mode")
	if srv.VPNDNSMode() != VPNDNSModeFakeIP {
		t.Fatalf("expected unknown mode to normalize to %q, got %q", VPNDNSModeFakeIP, srv.VPNDNSMode())
	}
	srv.SetVPNDNSMode(VPNDNSModeRealIP)
	if srv.VPNDNSMode() != VPNDNSModeRealIP {
		t.Fatalf("expected VPNDNSMode=%q, got %q", VPNDNSModeRealIP, srv.VPNDNSMode())
	}

	var realIPCalls atomic.Int32
	var fwdCalls atomic.Int32

	realA := netip.MustParseAddr("142.250.185.78")
	realB := netip.MustParseAddr("142.250.185.79")
	happIP := netip.MustParseAddr("198.18.0.42")

	srv.SetVPNRealIPFunc(func(_ context.Context, qname string, _ []byte) ([]netip.Addr, uint32, error) {
		realIPCalls.Add(1)
		switch qname {
		case "vpn.example":
			return []netip.Addr{realA, realB}, 300, nil
		case "happ.example":
			return []netip.Addr{happIP}, 60, nil
		case "fail.example":
			return nil, 0, errors.New("upstream timeout")
		case "empty.example":
			return nil, 30, nil
		case "fallback.example":
			return nil, 0, ErrUseFakeIPFallback
		default:
			return nil, 0, errors.New("unexpected qname: " + qname)
		}
	})

	httpsRData := buildTestHTTPSRData(true, true, true, true)
	srv.SetForwardFunc(func(_ context.Context, _ policy.Action, qname string, rawQuery []byte) ([]byte, error) {
		fwdCalls.Add(1)
		if qname == "fail.example" {
			return nil, errors.New("forward failed")
		}
		var qp dnsmessage.Parser
		qhdr, _ := qp.Start(rawQuery)
		qs, _ := qp.AllQuestions()
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: qhdr.ID, Response: true})
		_ = b.StartQuestions()
		_ = b.Question(qs[0])
		_ = b.StartAnswers()
		_ = b.UnknownResource(dnsmessage.ResourceHeader{
			Name: qs[0].Name, Type: TypeHTTPS, Class: dnsmessage.ClassINET, TTL: 60,
		}, dnsmessage.UnknownResource{Type: TypeHTTPS, Data: httpsRData})
		return b.Finish()
	})

	var p dnsmessage.Parser

	// 1. ActionBlock -> NXDOMAIN, zero calls to vpnRealIPFn or forwardFn
	rBlock, err := srv.HandleQuery(context.Background(), makeQuery(t, "blocked.example", dnsmessage.TypeA))
	if err != nil {
		t.Fatalf("blocked A: %v", err)
	}
	hdr, _ := p.Start(rBlock)
	if hdr.RCode != dnsmessage.RCodeNameError {
		t.Fatalf("expected NXDOMAIN for blocked.example, got %v", hdr.RCode)
	}
	if realIPCalls.Load() != 0 || fwdCalls.Load() != 0 {
		t.Fatalf("blocked domain must not invoke callbacks: realIP=%d fwd=%d", realIPCalls.Load(), fwdCalls.Load())
	}

	// 2. ActionVPN TypeA -> real IPs with TTL clamped to 30s
	rVPN, err := srv.HandleQuery(context.Background(), makeQuery(t, "vpn.example", dnsmessage.TypeA))
	if err != nil {
		t.Fatalf("vpn.example A: %v", err)
	}
	_, _ = p.Start(rVPN)
	_, _ = p.AllQuestions()
	ansVPN, _ := p.AllAnswers()
	if len(ansVPN) != 2 {
		t.Fatalf("expected 2 real IP answers, got %d", len(ansVPN))
	}
	if ansVPN[0].Header.TTL != VPNRealIPClientMaxTTLSec || ansVPN[1].Header.TTL != VPNRealIPClientMaxTTLSec {
		t.Fatalf("expected TTL clamped to %d, got %d/%d", VPNRealIPClientMaxTTLSec, ansVPN[0].Header.TTL, ansVPN[1].Header.TTL)
	}
	if got := netip.AddrFrom4(ansVPN[0].Body.(*dnsmessage.AResource).A); got != realA {
		t.Fatalf("expected first IP %v, got %v", realA, got)
	}

	// 3. ActionVPN TypeA with 198.18.x.y -> TTL clamped to 15s
	rHapp, err := srv.HandleQuery(context.Background(), makeQuery(t, "happ.example", dnsmessage.TypeA))
	if err != nil {
		t.Fatalf("happ.example A: %v", err)
	}
	_, _ = p.Start(rHapp)
	_, _ = p.AllQuestions()
	ansHapp, _ := p.AllAnswers()
	if len(ansHapp) != 1 || ansHapp[0].Header.TTL != VPNRealIPHappMaxTTLSec {
		t.Fatalf("expected 1 answer with TTL=%d for 198.18.x.y, got %+v", VPNRealIPHappMaxTTLSec, ansHapp)
	}

	// 4. ActionVPN TypeA upstream error -> SERVFAIL (never Fake-IP)
	rFail, err := srv.HandleQuery(context.Background(), makeQuery(t, "fail.example", dnsmessage.TypeA))
	if err != nil {
		t.Fatalf("fail.example A: %v", err)
	}
	hdrFail, _ := p.Start(rFail)
	if hdrFail.RCode != dnsmessage.RCodeServerFailure {
		t.Fatalf("expected SERVFAIL on upstream error, got %v", hdrFail.RCode)
	}

	// 5. ActionVPN TypeA empty result -> SERVFAIL
	rEmpty, err := srv.HandleQuery(context.Background(), makeQuery(t, "empty.example", dnsmessage.TypeA))
	if err != nil {
		t.Fatalf("empty.example A: %v", err)
	}
	hdrEmpty, _ := p.Start(rEmpty)
	if hdrEmpty.RCode != dnsmessage.RCodeServerFailure {
		t.Fatalf("expected SERVFAIL on empty result, got %v", hdrEmpty.RCode)
	}

	// 6. ActionVPN TypeA ErrUseFakeIPFallback -> cleanly falls back to Fake-IP pool
	rFallback, err := srv.HandleQuery(context.Background(), makeQuery(t, "fallback.example", dnsmessage.TypeA))
	if err != nil {
		t.Fatalf("fallback.example A: %v", err)
	}
	_, _ = p.Start(rFallback)
	_, _ = p.AllQuestions()
	ansFB, _ := p.AllAnswers()
	if len(ansFB) != 1 {
		t.Fatalf("expected 1 Fake-IP answer on ErrUseFakeIPFallback, got %d", len(ansFB))
	}
	fbIP := netip.AddrFrom4(ansFB[0].Body.(*dnsmessage.AResource).A)
	if !pool.Contains(fbIP) {
		t.Fatalf("expected Fake-IP in pool on ErrUseFakeIPFallback, got %v", fbIP)
	}

	// 7. ActionVPN TypeHTTPS in realIP mode (!hasVPNIPv6) -> strips ech, ipv4hint, ipv6hint; keeps alpn
	srv.SetHasVPNIPv6(false)
	rHTTPS, err := srv.HandleQuery(context.Background(), makeQuery(t, "vpn.example", TypeHTTPS))
	if err != nil {
		t.Fatalf("vpn.example HTTPS: %v", err)
	}
	_, _ = p.Start(rHTTPS)
	_, _ = p.AllQuestions()
	ansH, _ := p.AllAnswers()
	if len(ansH) != 1 {
		t.Fatalf("expected 1 sanitized HTTPS answer, got %d", len(ansH))
	}
	hKeys := parseSvcParamKeys(t, ansH[0].Body.(*dnsmessage.UnknownResource).Data)
	if _, ok := hKeys[ipv4HintSvcParamKey]; ok {
		t.Fatal("HTTPS: ipv4hint should be stripped")
	}
	if _, ok := hKeys[echSvcParamKey]; ok {
		t.Fatal("HTTPS: ech should be stripped")
	}
	if _, ok := hKeys[ipv6HintSvcParamKey]; ok {
		t.Fatal("HTTPS: ipv6hint should be stripped when !hasVPNIPv6")
	}
	if string(hKeys[1]) != "\x02h3\x02h2" {
		t.Fatalf("HTTPS: expected alpn h3,h2 preserved, got %q", hKeys[1])
	}

	// 8. ActionVPN TypeHTTPS with hasVPNIPv6=true -> keeps ipv6hint and alpn, strips ech and ipv4hint
	srv.SetHasVPNIPv6(true)
	rHTTPSv6, err := srv.HandleQuery(context.Background(), makeQuery(t, "vpn.example", TypeHTTPS))
	if err != nil {
		t.Fatalf("vpn.example HTTPS v6: %v", err)
	}
	_, _ = p.Start(rHTTPSv6)
	_, _ = p.AllQuestions()
	ansHv6, _ := p.AllAnswers()
	if len(ansHv6) != 1 {
		t.Fatalf("expected 1 sanitized HTTPS answer (v6), got %d", len(ansHv6))
	}
	hv6Keys := parseSvcParamKeys(t, ansHv6[0].Body.(*dnsmessage.UnknownResource).Data)
	if _, ok := hv6Keys[ipv6HintSvcParamKey]; !ok {
		t.Fatal("HTTPS v6: ipv6hint should be preserved when hasVPNIPv6=true")
	}
	if _, ok := hv6Keys[ipv4HintSvcParamKey]; ok {
		t.Fatal("HTTPS v6: ipv4hint should be stripped")
	}
	if _, ok := hv6Keys[echSvcParamKey]; ok {
		t.Fatal("HTTPS v6: ech should be stripped")
	}

	// 9. ActionVPN TypeHTTPS forward failure -> NODATA
	rHTTPSFail, err := srv.HandleQuery(context.Background(), makeQuery(t, "fail.example", TypeHTTPS))
	if err != nil {
		t.Fatalf("fail.example HTTPS: %v", err)
	}
	hdrHF, _ := p.Start(rHTTPSFail)
	_, _ = p.AllQuestions()
	ansHF, _ := p.AllAnswers()
	if hdrHF.RCode != dnsmessage.RCodeSuccess || len(ansHF) != 0 {
		t.Fatalf("expected NODATA on HTTPS forward failure, got rcode=%v ans=%d", hdrHF.RCode, len(ansHF))
	}

	// 10. ActionDirect stays Fake-IP for A and NODATA for HTTPS even in realIP mode
	realBefore := realIPCalls.Load()
	fwdBefore := fwdCalls.Load()
	rDirA, err := srv.HandleQuery(context.Background(), makeQuery(t, "direct.ir", dnsmessage.TypeA))
	if err != nil {
		t.Fatalf("direct.ir A: %v", err)
	}
	_, _ = p.Start(rDirA)
	_, _ = p.AllQuestions()
	ansDirA, _ := p.AllAnswers()
	if len(ansDirA) != 1 || !pool.Contains(netip.AddrFrom4(ansDirA[0].Body.(*dnsmessage.AResource).A)) {
		t.Fatalf("expected direct.ir A to remain Fake-IP in realIP mode, got %+v", ansDirA)
	}
	rDirH, err := srv.HandleQuery(context.Background(), makeQuery(t, "direct.ir", TypeHTTPS))
	if err != nil {
		t.Fatalf("direct.ir HTTPS: %v", err)
	}
	hdrDH, _ := p.Start(rDirH)
	_, _ = p.AllQuestions()
	ansDH, _ := p.AllAnswers()
	if hdrDH.RCode != dnsmessage.RCodeSuccess || len(ansDH) != 0 {
		t.Fatalf("expected direct.ir HTTPS to remain NODATA in realIP mode, got rcode=%v ans=%d", hdrDH.RCode, len(ansDH))
	}
	if realIPCalls.Load() != realBefore || fwdCalls.Load() != fwdBefore {
		t.Fatalf("direct.ir must not invoke vpnRealIPFn or forwardFn for A/HTTPS")
	}
}

type callbackDialer struct {
	udpFn func(ctx context.Context, dst netip.AddrPort) (net.Conn, error)
}

func (d *callbackDialer) DialTCPDirect(_ context.Context, _ netip.AddrPort, _ time.Duration) (net.Conn, error) {
	return nil, errors.New("tcp unused")
}

func (d *callbackDialer) DialUDPDirect(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
	return d.udpFn(ctx, dst)
}

func TestSingleflightLeaderCancelDoesNotAbortFollower(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	realIP := netip.MustParseAddr("185.143.234.120")

	dialer := &callbackDialer{
		udpFn: func(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
			c, s := newUDPPipe(dst)
			go func() {
				defer s.Close()
				buf := make([]byte, 512)
				n, err := s.Read(buf)
				if err != nil {
					return
				}
				select {
				case <-started:
				default:
					close(started)
				}
				<-release
				_, _ = s.Write(makeAResp(t, buf[:n], realIP, 60))
			}()
			return c, nil
		},
	}
	res := NewPhysicalDoHResolver(dialer, []netip.Addr{netip.MustParseAddr("192.0.2.53")})
	res.totalBudget = 2 * time.Second

	q := makeQuery(t, "leader-cancel.ir", dnsmessage.TypeA)
	ctx1, cancel1 := context.WithCancel(context.Background())
	errCh1 := make(chan error, 1)
	go func() {
		_, err := res.ResolveDirectWithMode(ctx1, q, policy.DNSModeLocalDHCP)
		errCh1 <- err
	}()

	<-started
	q2 := makeQuery(t, "leader-cancel.ir", dnsmessage.TypeA)
	q2[0] ^= 0xff // distinct TXID for follower
	resCh2 := make(chan []byte, 1)
	errCh2 := make(chan error, 1)
	go func() {
		r, err := res.ResolveDirectWithMode(context.Background(), q2, policy.DNSModeLocalDHCP)
		if err != nil {
			errCh2 <- err
			return
		}
		resCh2 <- r
	}()

	// Wait briefly for follower to attach to inflight call, then cancel leader.
	time.Sleep(30 * time.Millisecond)
	cancel1()
	if err := <-errCh1; !errors.Is(err, context.Canceled) {
		t.Fatalf("expected leader context.Canceled, got %v", err)
	}

	close(release)
	select {
	case resp := <-resCh2:
		ips, _, err := ExtractValidDomesticARecords(resp, "leader-cancel.ir")
		if err != nil || len(ips) != 1 || ips[0] != realIP {
			t.Fatalf("unexpected follower answer: ips=%v err=%v", ips, err)
		}
	case err := <-errCh2:
		t.Fatalf("follower must NOT fail when leader cancels, got %v", err)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for follower response")
	}
}

func TestACacheBoundedAt2048AndActionBlockWarn(t *testing.T) {
	res := NewPhysicalDoHResolver(nil, nil)
	base := time.Unix(1_700_000_000, 0)
	cur := base
	res.nowFn = func() time.Time { return cur }

	ip := []netip.Addr{netip.MustParseAddr("1.2.3.4")}
	for i := 0; i < maxACacheEntries+50; i++ {
		res.cacheRealA(fmt.Sprintf("h%d.example.com", i), ip, 60, false)
		cur = cur.Add(time.Millisecond)
	}
	res.mu.RLock()
	n := len(res.aCache)
	res.mu.RUnlock()
	if n != maxACacheEntries {
		t.Fatalf("expected aCache capped at %d, got %d", maxACacheEntries, n)
	}

	// Verify TypeSVCB (64) stripping in StripHTTPSSvcParamsFromWireResponse and HandleQuery.
	svcbRdata := buildTestHTTPSRData(true, true, true, true)
	eng, err := policy.NewEngine([]policy.Rule{
		{ID: "v1", Target: "svc.example", Action: policy.ActionVPN, Kind: policy.KindDomain, Enabled: true},
	}, true)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	logs := logbuf.New(50)
	srv := NewServer(eng, nil, nil, logs)
	srv.SetVPNDNSMode(VPNDNSModeRealIP)
	srv.SetForwardFunc(func(_ context.Context, _ policy.Action, _ string, q []byte) ([]byte, error) {
		var p dnsmessage.Parser
		hdr, _ := p.Start(q)
		qs, _ := p.AllQuestions()
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: hdr.ID, Response: true})
		_ = b.StartQuestions()
		_ = b.Question(qs[0])
		_ = b.StartAnswers()
		_ = b.UnknownResource(
			dnsmessage.ResourceHeader{Name: qs[0].Name, Type: TypeSVCB, Class: dnsmessage.ClassINET, TTL: 60},
			dnsmessage.UnknownResource{Type: TypeSVCB, Data: svcbRdata},
		)
		return b.Finish()
	})

	respSVCB, err := srv.HandleQuery(context.Background(), makeQuery(t, "svc.example", TypeSVCB))
	if err != nil {
		t.Fatalf("HandleQuery SVCB: %v", err)
	}
	var p dnsmessage.Parser
	_, _ = p.Start(respSVCB)
	_, _ = p.AllQuestions()
	ans, _ := p.AllAnswers()
	if len(ans) != 1 || ans[0].Header.Type != TypeSVCB {
		t.Fatalf("expected 1 sanitized SVCB answer, got %+v", ans)
	}
	raw := ans[0].Body.(*dnsmessage.UnknownResource).Data
	if _, stillHas := StripHTTPSSvcParams(raw, true, true, true); stillHas {
		t.Fatal("expected ipv4hint/ipv6hint/ech stripped from SVCB answer")
	}

	// Verify rate-limited [WARN] log on ActionBlock drops (strictUnlisted=true).
	for i := 0; i < 5; i++ {
		_, _ = srv.HandleQuery(context.Background(), makeQuery(t, fmt.Sprintf("unlisted-%d.example", i), dnsmessage.TypeA))
	}
	entries := logs.Tail(10)
	if len(entries) != 1 || entries[0].Level != "WARN" || !strings.Contains(entries[0].Message, "blocked DNS query") {
		t.Fatalf("expected exactly 1 rate-limited WARN log for 5 blocked queries, got %+v", entries)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func injectDoHRoundTripper(res *PhysicalDoHResolver, rt http.RoundTripper) {
	res.mu.Lock()
	defer res.mu.Unlock()
	if res.dohClients == nil {
		res.dohClients = make(map[dohEndpoint]*dohPooledClient)
	}
	for _, ep := range res.dohEndpoints {
		res.dohClients[ep] = &dohPooledClient{
			transport: &http.Transport{},
			client:    &http.Client{Transport: rt, Timeout: 2 * time.Second},
		}
	}
}

func makeMultiAResp(t *testing.T, rawQ []byte, ips []netip.Addr, ttl uint32) []byte {
	t.Helper()
	var p dnsmessage.Parser
	hdr, err := p.Start(rawQ)
	if err != nil {
		t.Fatalf("Parser.Start: %v", err)
	}
	qs, err := p.AllQuestions()
	if err != nil || len(qs) == 0 {
		t.Fatalf("AllQuestions: %v", err)
	}
	out, err := buildAResponseMulti(hdr, qs[0], ips, ttl)
	if err != nil {
		t.Fatalf("buildAResponseMulti: %v", err)
	}
	return out
}

func TestDirectEncryptedModeNeverFallsBackToUDP(t *testing.T) {
	eng, err := policy.NewEngine([]policy.Rule{
		{ID: "e1", Target: "foreign.example", Action: policy.ActionDirect, Kind: policy.KindDomain, Enabled: true, DNSMode: policy.DNSModeEncrypted},
		{ID: "e2", Target: "secure.ir", Action: policy.ActionDirect, Kind: policy.KindDomain, Enabled: true, DNSMode: policy.DNSModeEncrypted},
		{ID: "e3", Target: "varzesh3.com", Action: policy.ActionDirect, Kind: policy.KindDomain, Enabled: true, DNSMode: policy.DNSModeEncrypted},
		{ID: "v1", Target: "vpn-only.example", Action: policy.ActionVPN, Kind: policy.KindDomain, Enabled: true},
		{ID: "b1", Target: "blocked.example", Action: policy.ActionBlock, Kind: policy.KindDomain, Enabled: true},
	}, false)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	dialer := &mockDialer{tcpErr: errors.New("iran outage tcp blackhole")}
	dialer.udpIP.Store(netip.MustParseAddr("185.10.10.10"))

	res := NewPhysicalDoHResolver(dialer, []netip.Addr{netip.MustParseAddr("192.168.1.1")})
	res.SetPolicy(eng)
	now := time.Unix(5000, 0)
	res.nowFn = func() time.Time { return now }

	cases := []struct {
		host string
		mode string
	}{
		{"foreign.example", policy.DNSModeEncrypted},
		{"foreign.example", policy.DNSModeAuto},
		{"foreign.example", ""},
		{"secure.ir", policy.DNSModeEncrypted},
		{"secure.ir", policy.DNSModeAuto},
		{"secure.ir", ""},
		{"varzesh3.com", policy.DNSModeEncrypted},
		{"varzesh3.com", policy.DNSModeAuto},
		{"varzesh3.com", ""},
		{"vpn-only.example", policy.DNSModeAuto},
		{"blocked.example", policy.DNSModeAuto},
	}

	for _, tc := range cases {
		udpBefore := dialer.udpCalls.Load()
		q := makeQuery(t, tc.host, dnsmessage.TypeA)
		if _, err := res.ResolveDirectWithMode(context.Background(), q, tc.mode); err == nil {
			t.Fatalf("expected error for %s (mode=%q) during DoH/DoT outage", tc.host, tc.mode)
		}
		if got := dialer.udpCalls.Load() - udpBefore; got != 0 {
			t.Fatalf("expected 0 UDP fallback calls for %s (mode=%q), got %d", tc.host, tc.mode, got)
		}
	}

	if !res.IsEncryptedDegraded() {
		t.Fatal("expected breakers open after consecutive encrypted failures")
	}
	// While breakers are open, encrypted mode must return ErrEncryptedDNSUnavailable with 0 UDP calls.
	for _, host := range []string{"foreign.example", "secure.ir", "varzesh3.com"} {
		udpBefore := dialer.udpCalls.Load()
		_, err := res.ResolveDirectWithMode(context.Background(), makeQuery(t, host, dnsmessage.TypeA), policy.DNSModeEncrypted)
		if !errors.Is(err, ErrEncryptedDNSUnavailable) {
			t.Fatalf("expected ErrEncryptedDNSUnavailable for %s, got %v", host, err)
		}
		if dialer.udpCalls.Load() != udpBefore {
			t.Fatalf("expected 0 UDP fallback calls for %s while breakers open", host)
		}
	}
}

func TestDirectAutoModeFallsBackToPhysicalDHCPOnOutage(t *testing.T) {
	// 1. Direct IsSinkholedOrBogonIP matrix (including v4-mapped IPv6, TEST-NET, multicast, reserved).
	mustReject := []string{
		"10.10.34.35",
		"::ffff:10.10.34.35",
		"::ffff:127.0.0.1",
		"0.0.0.0",
		"::",
		"::1",
		"127.0.0.1",
		"198.18.0.5",
		"198.19.0.19",
		"100.64.0.1",
		"192.0.0.1",
		"192.0.2.1",
		"198.51.100.1",
		"203.0.113.1",
		"224.0.0.1",
		"240.0.0.1",
		"100::1",
		"2001:db8::1",
		"fe80::1",
		"fc00::1",
		"ff02::1",
	}
	for _, s := range mustReject {
		if !IsSinkholedOrBogonIP(netip.MustParseAddr(s)) {
			t.Fatalf("expected IsSinkholedOrBogonIP(%s) == true", s)
		}
	}

	rules := []policy.Rule{
		{ID: "d1", Target: "github.com", Action: policy.ActionDirect, Kind: policy.KindDomain, Enabled: true, DNSMode: policy.DNSModeAuto},
		{ID: "d2", Target: "vohuman.co", Action: policy.ActionDirect, Kind: policy.KindDomain, Enabled: true, DNSMode: policy.DNSModeAuto},
		{ID: "d3", Target: "enc.example", Action: policy.ActionDirect, Kind: policy.KindDomain, Enabled: true, DNSMode: policy.DNSModeAuto},
	}
	poisonCases := []struct {
		name  string
		qtype dnsmessage.Type
		fn    func([]byte) []byte
	}{
		{"10.10.34.35", dnsmessage.TypeA, func(q []byte) []byte { return makeAResp(t, q, netip.MustParseAddr("10.10.34.35"), 60) }},
		{"::ffff:10.10.34.35", dnsmessage.TypeAAAA, func(q []byte) []byte { return makeAAAAResp(t, q, netip.MustParseAddr("::ffff:10.10.34.35"), 60) }},
		{"0.0.0.0", dnsmessage.TypeA, func(q []byte) []byte { return makeAResp(t, q, netip.MustParseAddr("0.0.0.0"), 60) }},
		{"::", dnsmessage.TypeAAAA, func(q []byte) []byte { return makeAAAAResp(t, q, netip.MustParseAddr("::"), 60) }},
		{"127.0.0.1", dnsmessage.TypeA, func(q []byte) []byte { return makeAResp(t, q, netip.MustParseAddr("127.0.0.1"), 60) }},
		{"198.18.0.5", dnsmessage.TypeA, func(q []byte) []byte { return makeAResp(t, q, netip.MustParseAddr("198.18.0.5"), 60) }},
		{"198.19.0.19", dnsmessage.TypeA, func(q []byte) []byte { return makeAResp(t, q, netip.MustParseAddr("198.19.0.19"), 60) }},
		{"100.64.0.1", dnsmessage.TypeA, func(q []byte) []byte { return makeAResp(t, q, netip.MustParseAddr("100.64.0.1"), 60) }},
		{"mixed", dnsmessage.TypeA, func(q []byte) []byte {
			return makeMultiAResp(t, q, []netip.Addr{
				netip.MustParseAddr("10.10.34.35"),
				netip.MustParseAddr("185.10.10.10"),
			}, 60)
		}},
	}
	for i := range poisonCases {
		rules = append(rules, policy.Rule{
			ID:      fmt.Sprintf("p%d", i),
			Target:  fmt.Sprintf("poison-%d.example", i),
			Action:  policy.ActionDirect,
			Kind:    policy.KindDomain,
			Enabled: true,
			DNSMode: policy.DNSModeAuto,
		})
	}
	eng, err := policy.NewEngine(rules, false)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	logs := logbuf.New(50)
	var udpRespFn atomic.Value
	udpDialer := &callbackDialer{
		udpFn: func(_ context.Context, dst netip.AddrPort) (net.Conn, error) {
			c1, c2 := newUDPPipe(dst)
			fn, _ := udpRespFn.Load().(func([]byte) []byte)
			go func() {
				defer c2.Close()
				buf := make([]byte, 2048)
				n, err := c2.Read(buf)
				if err != nil {
					return
				}
				if fn != nil {
					if out := fn(buf[:n]); len(out) > 0 {
						_, _ = c2.Write(out)
					}
				}
			}()
			return c1, nil
		},
	}

	res := NewPhysicalDoHResolver(udpDialer, []netip.Addr{netip.MustParseAddr("192.168.1.1")})
	res.SetPolicy(eng)
	res.SetLogger(logs)
	now := time.Unix(10_000, 0)
	res.nowFn = func() time.Time { return now }

	// Trip breakers into OPEN state (DoH/DoT blackhole).
	res.mu.Lock()
	for i := 0; i < breakerFailThreshold; i++ {
		res.dohBreaker.recordFailure(now, res.getCooldownSteps())
		res.dotBreaker.recordFailure(now, res.getCooldownSteps())
	}
	res.mu.Unlock()
	if !res.IsEncryptedDegraded() {
		t.Fatal("expected IsEncryptedDegraded() == true")
	}

	// 2. Fallback succeeds with valid public IP and clamps TTL (300s -> 60s).
	goodIP := netip.MustParseAddr("140.82.121.4")
	udpRespFn.Store(func(q []byte) []byte {
		return makeAResp(t, q, goodIP, 300)
	})
	resp, err := res.ResolveDirectWithMode(context.Background(), makeQuery(t, "github.com", dnsmessage.TypeA), policy.DNSModeAuto)
	if err != nil {
		t.Fatalf("expected auto-mode fallback success for github.com, got %v", err)
	}
	ips, ttl, err := ExtractValidARecords(resp, "github.com")
	if err != nil || len(ips) != 1 || ips[0] != goodIP || ttl != 60 {
		t.Fatalf("expected [%v] with TTL clamped to 60s, got ips=%v ttl=%d err=%v", goodIP, ips, ttl, err)
	}
	res.mu.RLock()
	ent, ok := res.aCache["github.com"]
	res.mu.RUnlock()
	if !ok || !ent.fallback || ent.expiresAt.Sub(now) > maxFallbackACacheTTL || ent.expiresAt.Sub(now) < minFallbackACacheTTL {
		t.Fatalf("unexpected fallback cache entry: ok=%v ent=%+v", ok, ent)
	}

	// Trigger a second fallback to verify WARN log is rate-limited to once per 60s
	// and does not contain a duplicate "[WARN] " prefix.
	_, _ = res.ResolveDirectWithMode(context.Background(), makeQuery(t, "vohuman.co", dnsmessage.TypeA), "")
	warns := logs.Tail(10)
	if len(warns) != 1 || warns[0].Level != "WARN" {
		t.Fatalf("expected exactly 1 rate-limited WARN log, got %+v", warns)
	}
	if strings.HasPrefix(warns[0].Message, "[WARN] ") {
		t.Fatalf("unexpected duplicate [WARN] prefix in log message: %q", warns[0].Message)
	}

	// 3. Reject every poisoned/bogon A/AAAA answer including v4-mapped IPv6 and mixed answer tainting.
	for i, pc := range poisonCases {
		udpRespFn.Store(pc.fn)
		dom := fmt.Sprintf("poison-%d.example", i)
		_, err := res.ResolveDirectWithMode(context.Background(), makeQuery(t, dom, pc.qtype), policy.DNSModeAuto)
		if !errors.Is(err, ErrDNSSinkholed) {
			t.Fatalf("poison case %s: expected ErrDNSSinkholed, got %v", pc.name, err)
		}
	}

	// 4. TXID mismatch on UDP reply is rejected.
	udpRespFn.Store(func(q []byte) []byte {
		r := makeAResp(t, q, goodIP, 60)
		r[0] ^= 0x55
		return r
	})
	if _, err := res.queryUDP(context.Background(), netip.MustParseAddrPort("192.168.1.1:53"), makeQuery(t, "txid.example", dnsmessage.TypeA)); err == nil {
		t.Fatal("expected queryUDP to reject TXID mismatch")
	}

	// 5. Fallback must NOT overwrite an unexpired encrypted cache entry.
	encIP := netip.MustParseAddr("93.184.216.34")
	res.cacheRealAWithProvenance("enc.example", []netip.Addr{encIP}, 120, false, false)
	res.cacheRealAWithProvenance("enc.example", []netip.Addr{netip.MustParseAddr("185.10.10.10")}, 30, false, true)
	res.mu.RLock()
	encEnt := res.aCache["enc.example"]
	res.mu.RUnlock()
	if encEnt.fallback || len(encEnt.ips) != 1 || encEnt.ips[0] != encIP {
		t.Fatalf("fallback entry overwrote unexpired encrypted cache entry: %+v", encEnt)
	}

	// 6. Breaker recovery immediately flushes all fallback == true cache entries while keeping encrypted ones.
	recoveredIP := netip.MustParseAddr("1.2.3.4")
	injectDoHRoundTripper(res, roundTripFunc(func(req *http.Request) (*http.Response, error) {
		body, _ := io.ReadAll(req.Body)
		out := makeAResp(t, body, recoveredIP, 120)
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(bytes.NewReader(out)),
		}, nil
	}))
	// Advance past cooldown so half-open encrypted probe succeeds.
	now = now.Add(61 * time.Second)
	if _, err := res.ResolveDirectWithMode(context.Background(), makeQuery(t, "recover.example", dnsmessage.TypeA), policy.DNSModeAuto); err != nil {
		t.Fatalf("expected half-open DoH recovery to succeed, got %v", err)
	}
	res.mu.RLock()
	_, githubStillCached := res.aCache["github.com"]
	_, vohumanStillCached := res.aCache["vohuman.co"]
	_, encStillCached := res.aCache["enc.example"]
	res.mu.RUnlock()
	if githubStillCached || vohumanStillCached {
		t.Fatalf("expected fallback cache entries flushed on recovery: github=%v vohuman=%v", githubStillCached, vohumanStillCached)
	}
	if !encStillCached {
		t.Fatal("expected unexpired encrypted cache entry preserved on recovery")
	}
}

func TestDirectAutoModeAuthenticNXDOMAINNoFallback(t *testing.T) {
	dialer := &mockDialer{tcpErr: errors.New("unused because injected DoH client")}
	dialer.udpIP.Store(netip.MustParseAddr("140.82.121.4"))

	res := NewPhysicalDoHResolver(dialer, []netip.Addr{netip.MustParseAddr("192.168.1.1")})
	injectDoHRoundTripper(res, roundTripFunc(func(req *http.Request) (*http.Response, error) {
		body, _ := io.ReadAll(req.Body)
		var p dnsmessage.Parser
		hdr, _ := p.Start(body)
		qs, _ := p.AllQuestions()
		rcode := dnsmessage.RCodeNameError
		if strings.Contains(qs[0].Name.String(), "nodata") {
			rcode = dnsmessage.RCodeSuccess
		}
		out, _ := buildEmptyResponse(hdr, qs[0], rcode)
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(bytes.NewReader(out)),
		}, nil
	}))

	respNX, err := res.ResolveDirectWithMode(context.Background(), makeQuery(t, "nonexistent.example", dnsmessage.TypeA), policy.DNSModeAuto)
	if err != nil {
		t.Fatalf("expected authentic NXDOMAIN to succeed with err=nil, got %v", err)
	}
	var p dnsmessage.Parser
	hdr, err := p.Start(respNX)
	if err != nil || hdr.RCode != dnsmessage.RCodeNameError {
		t.Fatalf("expected NXDOMAIN rcode, got %v err=%v", hdr.RCode, err)
	}
	if dialer.udpCalls.Load() != 0 {
		t.Fatalf("expected 0 UDP fallback calls for authentic NXDOMAIN, got %d", dialer.udpCalls.Load())
	}

	respND, err := res.ResolveDirectWithMode(context.Background(), makeQuery(t, "nodata.example", dnsmessage.TypeA), policy.DNSModeAuto)
	if err != nil {
		t.Fatalf("expected authentic NOERROR/NODATA to succeed with err=nil, got %v", err)
	}
	hdrND, err := p.Start(respND)
	if err != nil || hdrND.RCode != dnsmessage.RCodeSuccess {
		t.Fatalf("expected NOERROR rcode, got %v err=%v", hdrND.RCode, err)
	}
	if dialer.udpCalls.Load() != 0 {
		t.Fatalf("expected 0 UDP fallback calls for authentic NOERROR/NODATA, got %d", dialer.udpCalls.Load())
	}
}

func TestReconnectPausePassThroughNeverLeaksUnlistedToUDP(t *testing.T) {
	eng, err := policy.NewEngine([]policy.Rule{
		{ID: "d1", Target: "vohuman.co", Action: policy.ActionDirect, Kind: policy.KindDomain, Enabled: true, DNSMode: policy.DNSModeAuto},
	}, false)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	pool, err := NewFakeIPPool(netip.MustParsePrefix("198.19.0.0/16"), 32)
	if err != nil {
		t.Fatalf("NewFakeIPPool: %v", err)
	}

	dialer := &mockDialer{tcpErr: errors.New("doh/dot blackhole")}
	goodIP := netip.MustParseAddr("185.10.10.10")
	dialer.udpIP.Store(goodIP)

	res := NewPhysicalDoHResolver(dialer, []netip.Addr{netip.MustParseAddr("192.168.1.1")})
	res.SetPolicy(eng)
	now := time.Unix(20_000, 0)
	res.nowFn = func() time.Time { return now }

	// Trip breakers into OPEN state so encrypted DoH/DoT is unavailable.
	res.mu.Lock()
	for i := 0; i < breakerFailThreshold; i++ {
		res.dohBreaker.recordFailure(now, res.getCooldownSteps())
		res.dotBreaker.recordFailure(now, res.getCooldownSteps())
	}
	res.mu.Unlock()

	srv := NewServer(eng, pool, res, nil)
	srv.SetGatekeeperMode(GatekeeperModeReconnectPause)

	// Unlisted domain during ReconnectPause must fail closed with SERVFAIL and 0 UDP calls.
	udpBefore := dialer.udpCalls.Load()
	respUnlisted, err := srv.HandleQuery(context.Background(), makeQuery(t, "chatgpt.com", dnsmessage.TypeA))
	if err != nil {
		t.Fatalf("HandleQuery unlisted: %v", err)
	}
	if rc := responseRCode(respUnlisted); rc != dnsmessage.RCodeServerFailure {
		t.Fatalf("expected SERVFAIL for unlisted chatgpt.com during ReconnectPause, got %v", rc)
	}
	if got := dialer.udpCalls.Load() - udpBefore; got != 0 {
		t.Fatalf("expected 0 UDP/53 calls for unlisted chatgpt.com during ReconnectPause, got %d", got)
	}

	// Explicit ActionDirect domain with dnsMode=auto still resolves via fallback.
	respDirect, err := srv.HandleQuery(context.Background(), makeQuery(t, "vohuman.co", dnsmessage.TypeA))
	if err != nil {
		t.Fatalf("HandleQuery direct: %v", err)
	}
	if rc := responseRCode(respDirect); rc != dnsmessage.RCodeSuccess {
		t.Fatalf("expected NOERROR for explicit direct vohuman.co during ReconnectPause, got %v", rc)
	}
	ips, _, err := ExtractValidARecords(respDirect, "vohuman.co")
	if err != nil || len(ips) != 1 || ips[0] != goodIP {
		t.Fatalf("expected [%v] for vohuman.co, got ips=%v err=%v", goodIP, ips, err)
	}
	if dialer.udpCalls.Load() == udpBefore {
		t.Fatal("expected UDP/53 fallback call for explicit direct vohuman.co")
	}

	// With nil policy, unlisted domain must also fail closed with 0 UDP calls.
	srvNilPol := NewServer(nil, pool, res, nil)
	srvNilPol.SetGatekeeperMode(GatekeeperModeReconnectPause)
	udpBefore = dialer.udpCalls.Load()
	respNilPol, err := srvNilPol.HandleQuery(context.Background(), makeQuery(t, "openai.com", dnsmessage.TypeA))
	if err != nil {
		t.Fatalf("HandleQuery nil policy: %v", err)
	}
	if rc := responseRCode(respNilPol); rc != dnsmessage.RCodeServerFailure {
		t.Fatalf("expected SERVFAIL for nil-policy ReconnectPause, got %v", rc)
	}
	if got := dialer.udpCalls.Load() - udpBefore; got != 0 {
		t.Fatalf("expected 0 UDP/53 calls for nil-policy ReconnectPause, got %d", got)
	}
}

func TestAllowPhysicalDHCPFallbackRequiresExplicitDirectWhenPolicySet(t *testing.T) {
	eng, err := policy.NewEngine([]policy.Rule{
		{ID: "d1", Target: "vohuman.co", Action: policy.ActionDirect, Kind: policy.KindDomain, Enabled: true, DNSMode: policy.DNSModeAuto},
		{ID: "v1", Target: "telegram.org", Action: policy.ActionVPN, Kind: policy.KindDomain, Enabled: true},
		{ID: "b1", Target: "ads.example", Action: policy.ActionBlock, Kind: policy.KindDomain, Enabled: true},
	}, false)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	dialer := &mockDialer{tcpErr: errors.New("doh down")}
	dialer.udpIP.Store(netip.MustParseAddr("185.10.10.10"))

	res := NewPhysicalDoHResolver(dialer, []netip.Addr{netip.MustParseAddr("192.168.1.1")})
	res.SetPolicy(eng)

	if res.allowPhysicalDHCPFallback("chatgpt.com", policy.DNSModeAuto) {
		t.Fatal("expected unlisted domain with policy set to deny physical DHCP fallback")
	}
	if !res.allowPhysicalDHCPFallback("vohuman.co", policy.DNSModeAuto) {
		t.Fatal("expected explicit ActionDirect domain with auto mode to allow physical DHCP fallback")
	}
	if res.allowPhysicalDHCPFallback("vohuman.co", policy.DNSModeEncrypted) {
		t.Fatal("expected explicit ActionDirect domain with encrypted mode to deny physical DHCP fallback")
	}
	if res.allowPhysicalDHCPFallback("telegram.org", policy.DNSModeAuto) {
		t.Fatal("expected explicit ActionVPN domain to deny physical DHCP fallback")
	}
	if res.allowPhysicalDHCPFallback("ads.example", policy.DNSModeAuto) {
		t.Fatal("expected explicit ActionBlock domain to deny physical DHCP fallback")
	}

	// Verify 0 UDP calls when ResolveDirectWithMode is invoked for unlisted domain with policy set.
	udpBefore := dialer.udpCalls.Load()
	if _, err := res.ResolveDirectWithMode(context.Background(), makeQuery(t, "chatgpt.com", dnsmessage.TypeA), policy.DNSModeAuto); err == nil {
		t.Fatal("expected error resolving unlisted domain during DoH/DoT outage")
	}
	if got := dialer.udpCalls.Load() - udpBefore; got != 0 {
		t.Fatalf("expected 0 UDP calls for unlisted domain when policy set, got %d", got)
	}
}

func TestQueryUDPRejectsQuestionMismatchAndNonUDPAddr(t *testing.T) {
	ep := netip.MustParseAddrPort("192.168.1.1:53")
	goodIP := netip.MustParseAddr("93.184.216.34")

	// matchesExpectedAddr must fail closed for nil, invalid wantIP, and non-*net.UDPAddr.
	if matchesExpectedAddr(nil, ep.Addr()) {
		t.Fatal("expected false for nil addr")
	}
	if matchesExpectedAddr(&net.UDPAddr{IP: ep.Addr().AsSlice(), Port: 53}, netip.Addr{}) {
		t.Fatal("expected false for invalid wantIP")
	}
	if matchesExpectedAddr(&net.TCPAddr{IP: ep.Addr().AsSlice(), Port: 53}, ep.Addr()) {
		t.Fatal("expected false for non-*net.UDPAddr (*net.TCPAddr)")
	}
	var typedNil *net.UDPAddr
	if matchesExpectedAddr(typedNil, ep.Addr()) {
		t.Fatal("expected false for typed-nil *net.UDPAddr")
	}
	if !matchesExpectedAddr(&net.UDPAddr{IP: ep.Addr().AsSlice(), Port: 53}, ep.Addr()) {
		t.Fatal("expected true for matching *net.UDPAddr")
	}

	// Non-UDPAddr connection returned by DialUDPDirect (raw net.Pipe) must fail closed.
	rawPipeDialer := &callbackDialer{
		udpFn: func(_ context.Context, _ netip.AddrPort) (net.Conn, error) {
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, nil
		},
	}
	resRaw := NewPhysicalDoHResolver(rawPipeDialer, []netip.Addr{ep.Addr()})
	if _, err := resRaw.queryUDP(context.Background(), ep, makeQuery(t, "ok.example", dnsmessage.TypeA)); err == nil {
		t.Fatal("expected queryUDP to fail closed for non-*net.UDPAddr RemoteAddr")
	}

	// Question-section mismatches (QNAME, QTYPE, QCLASS) must be rejected.
	var respFn atomic.Value
	dialer := &callbackDialer{
		udpFn: func(_ context.Context, dst netip.AddrPort) (net.Conn, error) {
			c1, c2 := newUDPPipe(dst)
			fn, _ := respFn.Load().(func([]byte) []byte)
			go func() {
				defer c2.Close()
				buf := make([]byte, 2048)
				n, err := c2.Read(buf)
				if err != nil {
					return
				}
				if fn != nil {
					_, _ = c2.Write(fn(buf[:n]))
				}
			}()
			return c1, nil
		},
	}
	res := NewPhysicalDoHResolver(dialer, []netip.Addr{ep.Addr()})
	qOrig := makeQuery(t, "want.example", dnsmessage.TypeA)

	buildSpoofed := func(q []byte, name string, qtype dnsmessage.Type, qclass dnsmessage.Class) []byte {
		var p dnsmessage.Parser
		hdr, err := p.Start(q)
		if err != nil {
			t.Fatalf("Parser.Start: %v", err)
		}
		nm, err := dnsmessage.NewName(name)
		if err != nil {
			t.Fatalf("NewName: %v", err)
		}
		spoofQ := dnsmessage.Question{Name: nm, Type: qtype, Class: qclass}
		out, err := buildEmptyResponse(hdr, spoofQ, dnsmessage.RCodeSuccess)
		if err != nil {
			t.Fatalf("buildEmptyResponse: %v", err)
		}
		return out
	}

	mismatchCases := []struct {
		name   string
		qname  string
		qtype  dnsmessage.Type
		qclass dnsmessage.Class
	}{
		{"qname", "other.example.", dnsmessage.TypeA, dnsmessage.ClassINET},
		{"qtype", "want.example.", dnsmessage.TypeAAAA, dnsmessage.ClassINET},
		{"qclass", "want.example.", dnsmessage.TypeA, dnsmessage.ClassCHAOS},
	}
	for _, tc := range mismatchCases {
		respFn.Store(func(q []byte) []byte {
			return buildSpoofed(q, tc.qname, tc.qtype, tc.qclass)
		})
		if _, err := res.queryUDP(context.Background(), ep, qOrig); err == nil {
			t.Fatalf("expected queryUDP to reject %s mismatch", tc.name)
		}
	}

	// Case-insensitive matching QNAME/QTYPE/QCLASS succeeds.
	respFn.Store(func(q []byte) []byte {
		var p dnsmessage.Parser
		hdr, _ := p.Start(q)
		nm, _ := dnsmessage.NewName("WANT.EXAMPLE.")
		out, _ := buildAResponse(hdr, dnsmessage.Question{Name: nm, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}, goodIP, 60)
		return out
	})
	if _, err := res.queryUDP(context.Background(), ep, qOrig); err != nil {
		t.Fatalf("expected matching case-insensitive question to succeed, got %v", err)
	}
}
