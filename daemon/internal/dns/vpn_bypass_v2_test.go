package dns

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"co.directroute/daemon/internal/logbuf"
	"co.directroute/daemon/internal/policy"
	"golang.org/x/net/dns/dnsmessage"
)

func makeAAAAResp(t *testing.T, rawQ []byte, ip netip.Addr, ttl uint32) []byte {
	t.Helper()
	var p dnsmessage.Parser
	hdr, err := p.Start(rawQ)
	if err != nil {
		t.Fatalf("parse query: %v", err)
	}
	qs, err := p.AllQuestions()
	if err != nil || len(qs) == 0 {
		t.Fatalf("parse questions: %v", err)
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{
		ID:                 hdr.ID,
		Response:           true,
		RecursionDesired:   true,
		RecursionAvailable: true,
		RCode:              dnsmessage.RCodeSuccess,
	})
	_ = b.StartQuestions()
	_ = b.Question(qs[0])
	_ = b.StartAnswers()
	_ = b.AAAAResource(
		dnsmessage.ResourceHeader{
			Name:  qs[0].Name,
			Type:  dnsmessage.TypeAAAA,
			Class: dnsmessage.ClassINET,
			TTL:   ttl,
		},
		dnsmessage.AAAAResource{AAAA: ip.As16()},
	)
	out, err := b.Finish()
	if err != nil {
		t.Fatalf("finish AAAA resp: %v", err)
	}
	return out
}

func makeEmptyRCodeResp(t *testing.T, rawQ []byte, rcode dnsmessage.RCode) []byte {
	t.Helper()
	var p dnsmessage.Parser
	hdr, _ := p.Start(rawQ)
	qs, _ := p.AllQuestions()
	out, err := buildEmptyResponse(hdr, qs[0], rcode)
	if err != nil {
		t.Fatalf("buildEmptyResponse: %v", err)
	}
	return out
}

func parseAnswerTTLs(t *testing.T, raw []byte) (dnsmessage.RCode, []dnsmessage.Resource) {
	t.Helper()
	var p dnsmessage.Parser
	hdr, err := p.Start(raw)
	if err != nil {
		t.Fatalf("parse header: %v", err)
	}
	_, _ = p.AllQuestions()
	ans, err := p.AllAnswers()
	if err != nil {
		t.Fatalf("parse answers: %v", err)
	}
	return hdr.RCode, ans
}

func TestBypassDoHBreakerLifecycleAndReset(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	br := NewBypassDoHBreaker()

	if st := br.State(now); st != BypassBreakerClosed {
		t.Fatalf("expected Closed, got %s", st)
	}

	// Failure 1 -> stays Closed
	br.RecordFailure(now)
	if st := br.State(now); st != BypassBreakerClosed {
		t.Fatalf("after 1 fail expected Closed, got %s", st)
	}

	// Failure 2 -> Open for 60s
	br.RecordFailure(now)
	if st := br.State(now); st != BypassBreakerOpen {
		t.Fatalf("after 2 fails expected Open, got %s", st)
	}
	if allow, probe := br.Allow(now.Add(59 * time.Second)); allow || probe {
		t.Fatalf("expected Open (false, false) at +59s, got (%v, %v)", allow, probe)
	}

	// At +60s -> HalfOpen; Allow dispatches single async probe off hot path
	allow, probe := br.Allow(now.Add(60 * time.Second))
	if allow || !probe {
		t.Fatalf("expected HalfOpen async probe (false, true) at +60s, got (%v, %v)", allow, probe)
	}
	// Concurrent caller does NOT start a second probe
	if allow2, probe2 := br.Allow(now.Add(60 * time.Second)); allow2 || probe2 {
		t.Fatalf("expected single-flight probe (false, false), got (%v, %v)", allow2, probe2)
	}

	// Probe fails -> Open for 300s
	now = now.Add(60 * time.Second)
	br.RecordFailure(now)
	if allow, probe := br.Allow(now.Add(299 * time.Second)); allow || probe {
		t.Fatalf("expected Open (300s cooldown) at +299s, got (%v, %v)", allow, probe)
	}
	if allow, probe := br.Allow(now.Add(300 * time.Second)); allow || !probe {
		t.Fatalf("expected HalfOpen async probe at +300s, got (%v, %v)", allow, probe)
	}

	// Probe fails again -> Open for 900s
	now = now.Add(300 * time.Second)
	br.RecordFailure(now)
	if allow, probe := br.Allow(now.Add(899 * time.Second)); allow || probe {
		t.Fatalf("expected Open (900s cooldown) at +899s, got (%v, %v)", allow, probe)
	}
	if allow, probe := br.Allow(now.Add(900 * time.Second)); allow || !probe {
		t.Fatalf("expected HalfOpen async probe at +900s, got (%v, %v)", allow, probe)
	}

	// Probe succeeds -> Closed, backoff reset
	br.RecordSuccess()
	if st := br.State(now); st != BypassBreakerClosed {
		t.Fatalf("expected Closed after success, got %s", st)
	}

	// Re-open then Reset() immediately restores Closed
	br.RecordFailure(now)
	br.RecordFailure(now)
	if br.State(now) != BypassBreakerOpen {
		t.Fatal("expected Open after 2 fails")
	}
	br.Reset()
	if br.State(now) != BypassBreakerClosed {
		t.Fatal("expected Closed immediately after Reset()")
	}
}

func TestResolveVPNBypassAsyncHalfOpenOffHotPath(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	var tcpBlock atomic.Bool
	var tcpStarted atomic.Int32
	tcpBlock.Store(false)

	d := &blockingMockDialer{
		onTCP: func(ctx context.Context) (net.Conn, error) {
			tcpStarted.Add(1)
			if tcpBlock.Load() {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			return nil, errors.New("doh refused")
		},
		udpIP: netip.MustParseAddr("194.39.254.87"),
	}
	res := NewPhysicalDoHResolver(d, []netip.Addr{netip.MustParseAddr("192.168.1.1")})
	res.nowFn = func() time.Time { return now }
	q := makeQuery(t, "vpn.example.org", dnsmessage.TypeA)

	// Trip breaker after 2 failed queries.
	for i := 0; i < 2; i++ {
		if _, err := res.ResolveVPNBypassRealIP(context.Background(), q); err != nil {
			t.Fatalf("trip %d failed: %v", i, err)
		}
	}
	if res.BypassDoHBreaker().State(now) != BypassBreakerOpen {
		t.Fatal("expected BypassDoHBreaker Open after 2 failures")
	}

	// While Open: hot path skips TCP completely!
	beforeTCP := tcpStarted.Load()
	if _, err := res.ResolveVPNBypassRealIP(context.Background(), q); err != nil {
		t.Fatalf("open query failed: %v", err)
	}
	if tcpStarted.Load() != beforeTCP {
		t.Fatalf("expected zero TCP dials while BypassDoHBreaker Open, delta=%d", tcpStarted.Load()-beforeTCP)
	}

	// Advance past 60s cooldown and make TCP block for full 1.5s budget:
	// incoming bootstrap query MUST return immediately via UDP without waiting 1.5s!
	now = now.Add(61 * time.Second)
	tcpBlock.Store(true)
	start := time.Now()
	if _, err := res.ResolveVPNBypassRealIP(context.Background(), q); err != nil {
		t.Fatalf("half-open hot query failed: %v", err)
	}
	elapsed := time.Since(start)
	if elapsed > 400*time.Millisecond {
		t.Fatalf("expected non-blocking HalfOpen fallback, took %v", elapsed)
	}
	// Give background probe goroutine a brief moment to launch.
	deadline := time.Now().Add(500 * time.Millisecond)
	for tcpStarted.Load() == beforeTCP && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if tcpStarted.Load() == beforeTCP {
		t.Fatal("expected background async HalfOpen probe to start")
	}
}

type blockingMockDialer struct {
	onTCP func(ctx context.Context) (net.Conn, error)
	udpIP netip.Addr
}

func (m *blockingMockDialer) DialTCPDirect(ctx context.Context, _ netip.AddrPort, _ time.Duration) (net.Conn, error) {
	return m.onTCP(ctx)
}

func (m *blockingMockDialer) DialUDPDirect(_ context.Context, dst netip.AddrPort) (net.Conn, error) {
	c1, c2 := newUDPPipe(dst)
	ip := m.udpIP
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
		resp, err := buildAResponse(hdr, qs[0], ip, 300)
		if err == nil {
			_, _ = c2.Write(resp)
		}
	}()
	return c1, nil
}

func TestIsBypassBogonOrSinkholeIP(t *testing.T) {
	fakeDNS := netip.MustParseAddr("100.126.0.2")
	bad := []string{
		"0.0.0.0",
		"10.0.0.1",
		"10.10.34.34",
		"10.10.34.35",
		"100.64.0.1",
		"100.126.0.2", // FakeDNSIP
		"127.0.0.1",
		"169.254.1.1",
		"172.16.0.1",
		"192.0.0.1",
		"192.0.2.1",
		"192.168.1.1",
		"198.18.0.1",
		"198.51.100.1",
		"203.0.113.1",
		"224.0.0.1",
		"240.0.0.1",
		"255.255.255.255",
		"::",
		"::1",
		"64:ff9b::1",
		"100::1",
		"2001:db8::1",
		"fc00::1",
		"fd12:3456::1",
		"fe80::1",
		"ff02::1",
	}
	for _, s := range bad {
		ip := netip.MustParseAddr(s)
		if !IsBypassBogonOrSinkholeIP(ip, fakeDNS) {
			t.Fatalf("expected IsBypassBogonOrSinkholeIP(%s) == true", s)
		}
	}
	good := []string{
		"194.39.254.87",
		"93.184.216.34",
		"1.1.1.1",
		"2606:2800:220:1:248:1893:25c8:1946",
	}
	for _, s := range good {
		ip := netip.MustParseAddr(s)
		if IsBypassBogonOrSinkholeIP(ip, fakeDNS) {
			t.Fatalf("expected IsBypassBogonOrSinkholeIP(%s) == false", s)
		}
	}
}

func TestResolveVPNBypassRejectsAllBogonOnPhysicalFallback(t *testing.T) {
	fakeDNS := netip.MustParseAddr("198.19.254.254")
	poisoned := []string{
		"10.10.34.34",
		"192.168.1.1",
		"100.64.0.10",
		"127.0.0.1",
		"169.254.10.10",
		"0.0.0.0",
		"224.0.0.5",
		"198.19.254.254", // FakeDNSIP
	}
	q := makeQuery(t, "vpn.example.org", dnsmessage.TypeA)
	for _, s := range poisoned {
		dialer := &mockDialer{tcpErr: errors.New("doh blocked")}
		dialer.udpIP.Store(netip.MustParseAddr(s))
		res := NewPhysicalDoHResolver(dialer, []netip.Addr{netip.MustParseAddr("192.168.1.1")})
		res.SetFakeDNSIP(fakeDNS)
		_, err := res.ResolveVPNBypassRealIP(context.Background(), q)
		if !errors.Is(err, ErrDNSSinkholed) {
			t.Fatalf("expected ErrDNSSinkholed for %s, got %v", s, err)
		}
	}
}

func TestGatekeeperFailClosedRefusesNonBypassAndCapsTTLAndSyncCallback(t *testing.T) {
	eng, _ := policy.NewEngine(nil, false)
	pool, _ := NewFakeIPPool(netip.MustParsePrefix("100.126.0.0/16"), 100)
	logs := logbuf.New(64)

	up := &mockUpstream{
		respFn: func(q []byte) []byte {
			// Upstream returns 600s TTL for Cloudflare IP
			return makeAResp(t, q, netip.MustParseAddr("104.16.132.229"), 600)
		},
	}

	srv := NewServer(eng, pool, up, logs)
	srv.SetFakeDNSIP(netip.MustParseAddr("100.126.0.2"))
	srv.SetVPNBypassDomains([]string{"vpn.example.org"})
	srv.SetGatekeeperMode(GatekeeperModeFailClosed)

	// 1. Non-VPN domain -> REFUSED + structured Warn log
	refResp, err := srv.HandleQuery(context.Background(), makeQuery(t, "leak.example.com", dnsmessage.TypeA))
	if err != nil {
		t.Fatalf("HandleQuery non-bypass: %v", err)
	}
	rc, _ := parseAnswerTTLs(t, refResp)
	if rc != dnsmessage.RCodeRefused {
		t.Fatalf("expected RCodeRefused in FailClosed, got %s", rc)
	}
	sawRefusedLog := false
	for _, ent := range logs.Tail(64) {
		if strings.Contains(ent.Message, "REFUSED") && strings.Contains(ent.Message, "leak.example.com") {
			sawRefusedLog = true
		}
	}
	if !sawRefusedLog {
		t.Fatalf("expected Warn log for REFUSED in FailClosed, got %+v", logs.Tail(64))
	}

	// 2. Allowlisted VPN bypass domain -> synchronous callback BEFORE reply, original TTL passed,
	//    isCDN=true classified, DNS reply TTL capped to 15s!
	var cbCalled bool
	var cbDomain string
	var cbIPs []netip.Addr
	var cbIsCDN bool
	var cbTTL uint32
	srv.SetOnBypassIPsResolved(func(domain string, ips []netip.Addr, isCDN bool, ttl uint32) error {
		cbCalled = true
		cbDomain = domain
		cbIPs = ips
		cbIsCDN = isCDN
		cbTTL = ttl
		return nil
	})
	resp, err := srv.HandleQuery(context.Background(), makeQuery(t, "vpn.example.org", dnsmessage.TypeA))
	if err != nil {
		t.Fatalf("HandleQuery bypass: %v", err)
	}
	if !cbCalled || cbDomain != "vpn.example.org" || !cbIsCDN || cbTTL != 600 || len(cbIPs) != 1 {
		t.Fatalf("unexpected callback args: called=%v dom=%q cdn=%v ttl=%d ips=%v", cbCalled, cbDomain, cbIsCDN, cbTTL, cbIPs)
	}
	rc, ans := parseAnswerTTLs(t, resp)
	if rc != dnsmessage.RCodeSuccess || len(ans) != 1 {
		t.Fatalf("expected NOERROR with 1 answer, got %s len=%d", rc, len(ans))
	}
	if ans[0].Header.TTL != VPNBypassFailClosedMaxTTLSec {
		t.Fatalf("expected FailClosed DNS TTL capped to %d, got %d", VPNBypassFailClosedMaxTTLSec, ans[0].Header.TTL)
	}

	// 3. Callback error -> SERVFAIL (never hand out IP that failed PF insert!)
	srv.SetOnBypassIPsResolved(func(string, []netip.Addr, bool, uint32) error {
		return errors.New("pf table full")
	})
	failResp, err := srv.HandleQuery(context.Background(), makeQuery(t, "vpn.example.org", dnsmessage.TypeA))
	if err != nil {
		t.Fatalf("HandleQuery callback fail: %v", err)
	}
	rc, _ = parseAnswerTTLs(t, failResp)
	if rc != dnsmessage.RCodeServerFailure {
		t.Fatalf("expected SERVFAIL when callback fails, got %s", rc)
	}
}

func TestGatekeeperReconnectPauseShortTTL(t *testing.T) {
	eng, _ := policy.NewEngine(nil, false)
	pool, _ := NewFakeIPPool(netip.MustParsePrefix("100.126.0.0/16"), 100)
	up := &mockUpstream{
		respFn: func(q []byte) []byte {
			return makeAResp(t, q, netip.MustParseAddr("192.168.10.1"), 300)
		},
	}
	srv := NewServer(eng, pool, up, nil)
	srv.SetGatekeeperMode(GatekeeperModeReconnectPause)

	resp, err := srv.HandleQuery(context.Background(), makeQuery(t, "captive.airport.wifi", dnsmessage.TypeA))
	if err != nil {
		t.Fatalf("ReconnectPause query failed: %v", err)
	}
	rc, ans := parseAnswerTTLs(t, resp)
	if rc != dnsmessage.RCodeSuccess || len(ans) != 1 {
		t.Fatalf("expected NOERROR with 1 answer, got %s len=%d", rc, len(ans))
	}
	if ans[0].Header.TTL < ReconnectPauseMinTTLSec || ans[0].Header.TTL > ReconnectPauseMaxTTLSec {
		t.Fatalf("expected ReconnectPause TTL in [%d,%d], got %d", ReconnectPauseMinTTLSec, ReconnectPauseMaxTTLSec, ans[0].Header.TTL)
	}
}

func TestGatekeeperSingleFlightAAAAIPv4FirstAndIPv6Only(t *testing.T) {
	eng, _ := policy.NewEngine(nil, false)
	pool, _ := NewFakeIPPool(netip.MustParsePrefix("100.126.0.0/16"), 100)

	aRelease := make(chan struct{})
	var hasIPv4 atomic.Bool
	hasIPv4.Store(true)

	up := &mockUpstream{
		respFn: func(q []byte) []byte {
			_, _, _, isA := parseSingleQuestion(q)
			if isA {
				if hasIPv4.Load() {
					<-aRelease
					return makeAResp(t, q, netip.MustParseAddr("194.39.254.87"), 120)
				}
				return makeEmptyRCodeResp(t, q, dnsmessage.RCodeSuccess)
			}
			return makeAAAAResp(t, q, netip.MustParseAddr("2606:2800:220:1:248:1893:25c8:1946"), 120)
		},
	}

	srv := NewServer(eng, pool, up, nil)
	srv.SetHasPhysicalIPv6(true)
	srv.SetVPNBypassDomains([]string{"dual.vpn.org", "v6only.vpn.org"})
	srv.SetGatekeeperMode(GatekeeperModeFailClosed)

	// Dual-stack: concurrent A + AAAA -> AAAA waits for A, then returns NODATA!
	var wg sync.WaitGroup
	var aResp, aaaaResp []byte
	wg.Add(2)
	go func() {
		defer wg.Done()
		aResp, _ = srv.HandleQuery(context.Background(), makeQuery(t, "dual.vpn.org", dnsmessage.TypeA))
	}()
	time.Sleep(25 * time.Millisecond) // ensure A is in flight first
	go func() {
		defer wg.Done()
		aaaaResp, _ = srv.HandleQuery(context.Background(), makeQuery(t, "dual.vpn.org", dnsmessage.TypeAAAA))
	}()
	time.Sleep(25 * time.Millisecond)
	close(aRelease)
	wg.Wait()

	rcA, ansA := parseAnswerTTLs(t, aResp)
	if rcA != dnsmessage.RCodeSuccess || len(ansA) != 1 {
		t.Fatalf("expected valid A response, got %s len=%d", rcA, len(ansA))
	}
	rcAAAA, ansAAAA := parseAnswerTTLs(t, aaaaResp)
	if rcAAAA != dnsmessage.RCodeSuccess || len(ansAAAA) != 0 {
		t.Fatalf("expected AAAA NODATA when A returned IPv4, got %s len=%d", rcAAAA, len(ansAAAA))
	}

	// IPv6-only endpoint: A returns empty NOERROR, hasPhysicalIPv6=true -> real AAAA returned!
	hasIPv4.Store(false)
	v6Resp, err := srv.HandleQuery(context.Background(), makeQuery(t, "v6only.vpn.org", dnsmessage.TypeAAAA))
	if err != nil {
		t.Fatalf("v6only query failed: %v", err)
	}
	rcV6, ansV6 := parseAnswerTTLs(t, v6Resp)
	if rcV6 != dnsmessage.RCodeSuccess || len(ansV6) != 1 {
		t.Fatalf("expected real AAAA for IPv6-only endpoint, got %s len=%d", rcV6, len(ansV6))
	}
	if ansV6[0].Header.TTL > VPNBypassFailClosedMaxTTLSec {
		t.Fatalf("expected FailClosed AAAA TTL <= %d, got %d", VPNBypassFailClosedMaxTTLSec, ansV6[0].Header.TTL)
	}
}

func TestIsSharedCDNIP(t *testing.T) {
	cdns := []string{
		"104.16.132.229",    // Cloudflare v4
		"2606:4700::6810:1", // Cloudflare v6
		"151.101.1.69",      // Fastly v4
		"2a04:4e42::644",    // Fastly v6
		"13.32.10.10",       // CloudFront v4
		"2600:9000::1",      // CloudFront v6
		"23.32.1.1",         // Akamai v4
		"2600:1400::1",      // Akamai v6
	}
	for _, s := range cdns {
		if !IsSharedCDNIP(netip.MustParseAddr(s)) {
			t.Fatalf("expected IsSharedCDNIP(%s) == true", s)
		}
	}
	nonCDNs := []string{
		"194.39.254.87",
		"93.184.216.34",
		"2606:2800:220:1:248:1893:25c8:1946",
	}
	for _, s := range nonCDNs {
		if IsSharedCDNIP(netip.MustParseAddr(s)) {
			t.Fatalf("expected IsSharedCDNIP(%s) == false", s)
		}
	}
}

func TestValidateBypassFQDN(t *testing.T) {
	valid := map[string]string{
		"vpn.example.org":         "vpn.example.org",
		"  US.V2.Example.COM.  ":  "us.v2.example.com",
		"a-1.b2.example-vpn.net":  "a-1.b2.example-vpn.net",
	}
	for in, want := range valid {
		got, ok := ValidateBypassFQDN(in)
		if !ok || got != want {
			t.Fatalf("ValidateBypassFQDN(%q) = (%q, %v), want (%q, true)", in, got, ok, want)
		}
	}

	invalid := []string{
		"",
		"localhost",
		"foo.localhost",
		"router.local",
		"local",
		"*.example.com",
		"1.2.3.4",
		"2001:db8::1",
		"singlelabel",
		"-bad.example.com",
		"bad-.example.com",
		"a..example.com",
		".example.com",
		"foo_bar.example.com",
		"1.2.3.999",
		strings.Repeat("a", 64) + ".example.com",
		strings.Repeat("a.", 127) + "com",
	}
	for _, in := range invalid {
		if got, ok := ValidateBypassFQDN(in); ok {
			t.Fatalf("ValidateBypassFQDN(%q) unexpectedly accepted as %q", in, got)
		}
	}
}
