package dns

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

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

func (m *mockDialer) DialUDPDirect(_ context.Context, _ netip.AddrPort) (net.Conn, error) {
	m.udpCalls.Add(1)
	c1, c2 := net.Pipe()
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

	// 5. Foreign domain MUST strictly use encrypted DoH/DoT ONLY (NO UDP/53 fallback!)
	udpBefore = dialer.udpCalls.Load()
	tcpBefore := dialer.tcpCalls.Load()
	qForeign := makeQuery(t, "example.com", dnsmessage.TypeA)
	if _, err := res.ResolveDirect(context.Background(), qForeign); err == nil {
		t.Fatal("expected foreign domain to fail when DoH/DoT unreachable")
	}
	if dialer.tcpCalls.Load() <= tcpBefore {
		t.Fatal("expected foreign domain to attempt encrypted DoH/DoT")
	}
	if dialer.udpCalls.Load() != udpBefore {
		t.Fatalf("expected ZERO plaintext UDP/53 fallback for foreign domain, got +%d", dialer.udpCalls.Load()-udpBefore)
	}

	// 6. Adaptive circuit breaker trips after 4 consecutive failures with escalating cooldown 10->20->45->60s
	for i := 0; i < breakerFailThreshold-1; i++ {
		_, _ = res.ResolveDirect(context.Background(), qForeign)
	}
	if !res.IsEncryptedDegraded() {
		t.Fatal("expected IsEncryptedDegraded() == true after 4 consecutive failures")
	}

	// While open (within 10s), zero new TCP calls
	tcpBefore = dialer.tcpCalls.Load()
	if _, err := res.ResolveDirect(context.Background(), qForeign); !errors.Is(err, ErrEncryptedDNSUnavailable) {
		t.Fatalf("expected ErrEncryptedDNSUnavailable while breaker open, got %v", err)
	}
	if dialer.tcpCalls.Load() != tcpBefore {
		t.Fatalf("expected 0 TCP dials while breaker open, got +%d", dialer.tcpCalls.Load()-tcpBefore)
	}

	// Half-open probe after 10s -> fails -> escalates cooldown to 20s
	now = now.Add(11 * time.Second)
	tcpBefore = dialer.tcpCalls.Load()
	_, _ = res.ResolveDirect(context.Background(), qForeign)
	if dialer.tcpCalls.Load() <= tcpBefore {
		t.Fatal("expected half-open probe after 10s cooldown")
	}
	if !res.IsEncryptedDegraded() {
		t.Fatal("expected breaker to re-open on failed half-open probe")
	}
	// Still open at +15s (escalated 20s cooldown)
	now = now.Add(15 * time.Second)
	tcpBefore = dialer.tcpCalls.Load()
	if _, err := res.ResolveDirect(context.Background(), qForeign); !errors.Is(err, ErrEncryptedDNSUnavailable) {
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

func (s *slowDialer) DialUDPDirect(_ context.Context, _ netip.AddrPort) (net.Conn, error) {
	s.udpCalls.Add(1)
	if s.delay > 0 {
		time.Sleep(s.delay)
	}
	if s.fail.Load() {
		return nil, errors.New("transient udp failure")
	}
	c1, c2 := net.Pipe()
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
