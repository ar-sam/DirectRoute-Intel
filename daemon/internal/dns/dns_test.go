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

	// 2. VPN domain -> Fake-IP A with TTL=1, and NODATA for AAAA & HTTPS
	rVPN, err := srv.HandleQuery(context.Background(), makeQuery(t, "google.com", dnsmessage.TypeA))
	if err != nil {
		t.Fatalf("HandleQuery vpn A: %v", err)
	}
	_, _ = p.Start(rVPN)
	_, _ = p.AllQuestions()
	ans, _ := p.AllAnswers()
	if len(ans) != 1 || ans[0].Header.TTL != 1 {
		t.Fatalf("expected 1 Fake-IP answer with TTL=1, got %+v", ans)
	}
	aRes := ans[0].Body.(*dnsmessage.AResource)
	if !pool.Contains(netip.AddrFrom4(aRes.A)) {
		t.Fatalf("returned IP %v not in Fake-IP pool", aRes.A)
	}

	// 3. Direct domain A -> Fake-IP A with TTL=1 (unified Fake-IP pool)
	rDirA, err := srv.HandleQuery(context.Background(), makeQuery(t, "shaparak.ir", dnsmessage.TypeA))
	if err != nil {
		t.Fatalf("HandleQuery direct A: %v", err)
	}
	_, _ = p.Start(rDirA)
	_, _ = p.AllQuestions()
	ansDirA, _ := p.AllAnswers()
	if len(ansDirA) != 1 || ansDirA[0].Header.TTL != 1 {
		t.Fatalf("expected 1 Fake-IP answer with TTL=1 for direct domain, got %+v", ansDirA)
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

	// 1. Cold start: DoH/DoT fail -> falls back to UDP and trips breakers
	q1 := makeQuery(t, "shaparak.ir", dnsmessage.TypeA)
	resp1, err := res.ResolveDirect(context.Background(), q1)
	if err != nil {
		t.Fatalf("ResolveDirect #1 failed: %v", err)
	}
	ips1, _, err := ExtractValidARecords(resp1, "shaparak.ir")
	if err != nil || len(ips1) != 1 || ips1[0] != netip.MustParseAddr("93.184.216.34") {
		t.Fatalf("unexpected ips1=%v err=%v", ips1, err)
	}
	if dialer.tcpCalls.Load() == 0 {
		t.Fatal("expected DoH/DoT TCP attempts on cold start")
	}

	// 2. Cache hit for shaparak.ir -> zero new TCP or UDP dials
	tcpBefore := dialer.tcpCalls.Load()
	udpBefore := dialer.udpCalls.Load()
	respCached, err := res.ResolveDirect(context.Background(), q1)
	if err != nil || len(respCached) == 0 {
		t.Fatalf("ResolveDirect cached failed: %v", err)
	}
	if dialer.tcpCalls.Load() != tcpBefore || dialer.udpCalls.Load() != udpBefore {
		t.Fatal("expected cached lookup to make zero network dials")
	}

	// 3. New domain within 120s cooldown -> DoH/DoT skipped completely (0 TCP calls), <50ms via UDP
	t0 := time.Now()
	q2 := makeQuery(t, "digikala.com", dnsmessage.TypeA)
	resp2, err := res.ResolveDirect(context.Background(), q2)
	elapsed := time.Since(t0)
	if err != nil || len(resp2) == 0 {
		t.Fatalf("ResolveDirect #2 failed: %v", err)
	}
	if dialer.tcpCalls.Load() != tcpBefore {
		t.Fatalf("expected 0 TCP DoH/DoT attempts while circuit open, got +%d", dialer.tcpCalls.Load()-tcpBefore)
	}
	if elapsed > 50*time.Millisecond {
		t.Fatalf("expected <50ms fast UDP path while circuit open, took %v", elapsed)
	}

	// 4. Sinkholed answer (10.10.34.35) is rejected with ErrDNSSinkholed and NOT cached
	dialer.udpIP.Store(netip.MustParseAddr("10.10.34.35"))
	qBad := makeQuery(t, "youtube.com", dnsmessage.TypeA)
	_, err = res.ResolveDirect(context.Background(), qBad)
	if !errors.Is(err, ErrDNSSinkholed) {
		t.Fatalf("expected ErrDNSSinkholed for 10.10.34.35, got %v", err)
	}
	// Verify youtube.com was NOT cached by switching mock IP back to valid and querying again
	dialer.udpIP.Store(netip.MustParseAddr("142.250.185.78"))
	respValid, err := res.ResolveDirect(context.Background(), qBad)
	if err != nil {
		t.Fatalf("expected youtube.com not cached after sinkhole, got err=%v", err)
	}
	ipsValid, _, _ := ExtractValidARecords(respValid, "youtube.com")
	if len(ipsValid) != 1 || ipsValid[0] != netip.MustParseAddr("142.250.185.78") {
		t.Fatalf("expected fresh valid IP after sinkhole rejection, got %v", ipsValid)
	}

	// 5. Advancing past 120s (or ResetBreakers) re-opens half-open DoH/DoT probing
	now = now.Add(121 * time.Second)
	tcpBefore = dialer.tcpCalls.Load()
	_, err = res.ResolveDirect(context.Background(), makeQuery(t, "bankmellat.ir", dnsmessage.TypeA))
	if err != nil {
		t.Fatalf("ResolveDirect after cooldown failed: %v", err)
	}
	if dialer.tcpCalls.Load() <= tcpBefore {
		t.Fatal("expected DoH/DoT to be probed again after 120s cooldown")
	}

	res.ResetBreakers()
	res.ClearCache()
	udpBefore = dialer.udpCalls.Load()
	_, err = res.ResolveDirect(context.Background(), q1)
	if err != nil {
		t.Fatalf("ResolveDirect after ResetBreakers+ClearCache failed: %v", err)
	}
	if dialer.udpCalls.Load() <= udpBefore {
		t.Fatal("expected ClearCache to force fresh resolution")
	}
}

func TestSelectNonCollidingSubnetAvoidsHapp19818(t *testing.T) {
	cfg := SelectNonCollidingSubnet([]netip.Prefix{netip.MustParsePrefix("198.18.0.0/15")})
	if netip.MustParsePrefix("198.18.0.0/15").Overlaps(cfg.Prefix) {
		t.Fatalf("chosen Fake-IP prefix %v overlaps Happ 198.18.0.0/15", cfg.Prefix)
	}
	if !IsCandidateFakeIP(netip.MustParseAddr("198.19.0.17")) || !IsCandidateFakeIP(netip.MustParseAddr("100.65.0.17")) {
		t.Fatal("expected IsCandidateFakeIP to match both 198.19.0.17 and 100.65.0.17")
	}
	if IsCandidateFakeIP(netip.MustParseAddr("8.8.8.8")) {
		t.Fatal("expected IsCandidateFakeIP(8.8.8.8) == false")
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
