package router

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"os"
	"syscall"
	"testing"
	"time"

	"co.directroute/daemon/internal/darwin"
	"co.directroute/daemon/internal/dns"
	"co.directroute/daemon/internal/policy"
	"golang.org/x/net/dns/dnsmessage"
)

type stubUpstream struct {
	lastMode string
	lastHost string
	ips      []netip.Addr
}

func (s *stubUpstream) ResolveDirect(_ context.Context, wireQuery []byte) ([]byte, error) {
	var p dnsmessage.Parser
	hdr, err := p.Start(wireQuery)
	if err != nil {
		return nil, err
	}
	q, err := p.Question()
	if err != nil {
		return nil, err
	}
	s.lastHost = q.Name.String()

	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{
		ID:                 hdr.ID,
		Response:           true,
		RecursionDesired:   hdr.RecursionDesired,
		RecursionAvailable: true,
		RCode:              dnsmessage.RCodeSuccess,
	})
	_ = b.StartQuestions()
	_ = b.Question(q)
	_ = b.StartAnswers()
	for _, ip := range s.ips {
		if ip.Is4() {
			_ = b.AResource(
				dnsmessage.ResourceHeader{
					Name:  q.Name,
					Type:  dnsmessage.TypeA,
					Class: dnsmessage.ClassINET,
					TTL:   60,
				},
				dnsmessage.AResource{A: ip.As4()},
			)
		}
	}
	return b.Finish()
}

func newTestRouterForExcluded(t *testing.T, rules []policy.Rule, strictUnlisted bool) *Router {
	t.Helper()
	pol, err := policy.NewEngine(rules, strictUnlisted)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	pool, err := dns.NewFakeIPPool(netip.MustParsePrefix("100.126.0.0/16"), 1024)
	if err != nil {
		t.Fatalf("NewFakeIPPool: %v", err)
	}
	up := &stubUpstream{ips: []netip.Addr{netip.MustParseAddr("1.2.3.4")}}
	dnsSrv := dns.NewServer(pol, pool, up, nil)
	r, err := NewRouter(nil, pol, pool, dnsSrv, nil, nil, nil)
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}
	t.Cleanup(r.Close)
	return r
}

func TestExcludedAppsPrecedenceMatrix(t *testing.T) {
	rules := []policy.Rule{
		{ID: "b1", Target: "blocked.example", Action: policy.ActionBlock, Kind: policy.KindDomain, Enabled: true, Group: "Block"},
		{ID: "v1", Target: "forced-vpn.example", Action: policy.ActionVPN, Kind: policy.KindDomain, Enabled: true, Group: "VPN"},
		{ID: "d1", Target: "direct.example", Action: policy.ActionDirect, Kind: policy.KindDomain, Enabled: true, Group: "Direct"},
	}
	r := newTestRouterForExcluded(t, rules, true) // strictUnlisted=true

	dst := netip.MustParseAddr("93.184.216.34")
	// Without any active app tracker, unlisted falls back to ActionBlock under strictUnlisted=true.
	act, _, isEx := r.evaluateFlowAction("unlisted.example", netip.Addr{}, syscall.AF_INET, syscall.IPPROTO_TCP, 50000, dst, 443)
	if act != policy.ActionBlock || isEx {
		t.Fatalf("expected strictUnlisted ActionBlock, got act=%s isEx=%v", act, isEx)
	}

	// Explicit block rule always returns ActionBlock.
	act, _, _ = r.evaluateFlowAction("blocked.example", netip.Addr{}, syscall.AF_INET, syscall.IPPROTO_TCP, 50000, dst, 443)
	if act != policy.ActionBlock {
		t.Fatalf("expected ActionBlock for blocked.example, got %s", act)
	}

	// Explicit VPN rule always returns ActionVPN.
	act, _, _ = r.evaluateFlowAction("forced-vpn.example", netip.Addr{}, syscall.AF_INET, syscall.IPPROTO_TCP, 50000, dst, 443)
	if act != policy.ActionVPN {
		t.Fatalf("expected ActionVPN for forced-vpn.example, got %s", act)
	}

	// Protected local IP always returns ActionDirect.
	lan := netip.MustParseAddr("192.168.1.10")
	act, _, _ = r.evaluateFlowAction("unlisted.example", lan, syscall.AF_INET, syscall.IPPROTO_TCP, 50000, lan, 80)
	if act != policy.ActionDirect {
		t.Fatalf("expected ActionDirect for LAN IP, got %s", act)
	}

	// Verify EvaluateExplicit distinguishes explicit rules from default fallback.
	if a, ok := r.policy.EvaluateExplicit("unlisted.example", dst); ok {
		t.Fatalf("expected unlisted.example to NOT be explicit, got (%s, true)", a)
	}
	if a, ok := r.policy.EvaluateExplicit("forced-vpn.example", dst); !ok || a != policy.ActionVPN {
		t.Fatalf("expected forced-vpn.example to be explicit ActionVPN, got (%s, %v)", a, ok)
	}
	if a, ok := r.policy.EvaluateExplicit("blocked.example", dst); !ok || a != policy.ActionBlock {
		t.Fatalf("expected blocked.example to be explicit ActionBlock, got (%s, %v)", a, ok)
	}
	if a, ok := r.policy.EvaluateExplicit("direct.example", dst); !ok || a != policy.ActionDirect {
		t.Fatalf("expected direct.example to be explicit ActionDirect, got (%s, %v)", a, ok)
	}
}

func TestCloseFlowsByExcludedAppAndEpochIsolation(t *testing.T) {
	r := newTestRouterForExcluded(t, nil, false)
	tracker := darwin.NewAppTracker()
	r.SetAppTracker(tracker)

	kEx := tcpFlowKey{
		SrcIP:   netip.MustParseAddr("100.126.0.2"),
		SrcPort: 51001,
		DstIP:   netip.MustParseAddr("1.1.1.1"),
		DstPort: 443,
	}
	kVPN := tcpFlowKey{
		SrcIP:   netip.MustParseAddr("100.126.0.2"),
		SrcPort: 51002,
		DstIP:   netip.MustParseAddr("8.8.8.8"),
		DstPort: 443,
	}

	var exCanceled, vpnCanceled bool
	r.tcpFlowsMu.Lock()
	r.activeTCPFlows[kEx] = &tcpFlowState{
		adopted:         true,
		action:          policy.ActionDirect,
		routeClass:      RouteDirect,
		excludedAppID:   "slack",
		excludedDNSMode: "auto",
		cancel:          func() { exCanceled = true },
	}
	r.activeTCPFlows[kVPN] = &tcpFlowState{
		adopted:    true,
		action:     policy.ActionVPN,
		routeClass: RouteVPN,
		cancel:     func() { vpnCanceled = true },
	}
	r.tcpFlowsMu.Unlock()

	exNAT := &NATEntry{
		Key:           NATKey{Src: netip.MustParseAddrPort("100.126.0.2:60001"), Initial: netip.MustParseAddrPort("1.1.1.1:443")},
		Action:        policy.ActionDirect,
		RouteClass:    RouteDirect,
		ExcludedAppID: "slack",
		OwnerPID:      1234,
		Decided:       true,
	}
	vpnNAT := &NATEntry{
		Key:        NATKey{Src: netip.MustParseAddrPort("100.126.0.2:60002"), Initial: netip.MustParseAddrPort("8.8.8.8:443")},
		Action:     policy.ActionVPN,
		RouteClass: RouteVPN,
		OwnerPID:   5678,
		Decided:    true,
	}
	r.nat.Insert(exNAT)
	r.nat.Insert(vpnNAT)

	if got := r.CountActiveFlowsByExcludedApp("slack"); got != 2 {
		t.Fatalf("expected 2 active flows for slack, got %d", got)
	}

	// BumpVPNEpoch must kill VPN flows ONLY, leaving excluded-app RouteDirect flows alive.
	r.BumpVPNEpoch()
	if !vpnCanceled || exCanceled {
		t.Fatalf("expected vpnCanceled=true exCanceled=false, got vpn=%v ex=%v", vpnCanceled, exCanceled)
	}
	if r.nat.CountByExcludedApp("slack") != 1 {
		t.Fatalf("expected excluded-app UDP flow to survive BumpVPNEpoch")
	}

	// CloseFlowsByExcludedApp immediately closes excluded-app TCP & UDP flows.
	closed := r.CloseFlowsByExcludedApp("slack")
	if closed != 2 || !exCanceled {
		t.Fatalf("expected CloseFlowsByExcludedApp to close 2 flows and cancel TCP, got closed=%d canceled=%v", closed, exCanceled)
	}
	if got := r.CountActiveFlowsByExcludedApp("slack"); got != 0 {
		t.Fatalf("expected 0 flows left for slack, got %d", got)
	}
}

func TestExcludedAppQuotaAndDNSMode(t *testing.T) {
	r := newTestRouterForExcluded(t, nil, false)

	// Verify egressAppSem soft quota acquires up to MaxExcludedAppTCPInflight and times out cleanly when full.
	releases := make([]func(), 0, MaxExcludedAppTCPInflight)
	for i := 0; i < MaxExcludedAppTCPInflight; i++ {
		rel, ok := r.acquireAppEgressSlot(context.Background())
		if !ok {
			t.Fatalf("expected slot %d to succeed", i)
		}
		releases = append(releases, rel)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, ok := r.acquireAppEgressSlot(ctx); ok {
		t.Fatalf("expected acquireAppEgressSlot to block/fail when quota saturated")
	}
	for _, rel := range releases {
		rel()
	}

	// Verify MaxUDPFlowsPerExcludedApp constant matches locked spec.
	if MaxUDPFlowsPerExcludedApp != 512 {
		t.Fatalf("expected MaxUDPFlowsPerExcludedApp=512, got %d", MaxUDPFlowsPerExcludedApp)
	}

	// Verify DNSMode override resolution through Router helper.
	for _, mode := range []string{"auto", "localDHCP", "encrypted"} {
		ips, err := r.resolveDirectAsWithMode(context.Background(), "example.com", mode)
		if err != nil || len(ips) == 0 || ips[0] != netip.MustParseAddr("1.2.3.4") {
			t.Fatalf("resolveDirectAsWithMode(%q) failed: ips=%v err=%v", mode, ips, err)
		}
	}

	// Verify HandleQueryWithMode returns real IP (not Fake-IP) when directRealIP=true.
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 7, RecursionDesired: true})
	_ = b.StartQuestions()
	_ = b.Question(dnsmessage.Question{
		Name:  dnsmessage.MustNewName("example.com."),
		Type:  dnsmessage.TypeA,
		Class: dnsmessage.ClassINET,
	})
	q, _ := b.Finish()
	resp, err := r.getDNS().HandleQueryWithMode(context.Background(), q, true, "localDHCP")
	if err != nil {
		t.Fatalf("HandleQueryWithMode failed: %v", err)
	}
	ips, _, err := dns.ExtractValidDomesticARecords(resp, "example.com")
	if err != nil || len(ips) != 1 || ips[0] != netip.MustParseAddr("1.2.3.4") {
		t.Fatalf("expected real IP 1.2.3.4, got ips=%v err=%v", ips, err)
	}
}

func TestCloseVPNFlowsForPIDsUntaggedUDPAndTCP(t *testing.T) {
	r := newTestRouterForExcluded(t, nil, false)
	selfPID := os.Getpid()

	kTargetTCP := tcpFlowKey{
		SrcIP:   netip.MustParseAddr("100.126.0.2"),
		SrcPort: 54001,
		DstIP:   netip.MustParseAddr("104.16.1.1"),
		DstPort: 443,
	}
	kOtherTCP := tcpFlowKey{
		SrcIP:   netip.MustParseAddr("100.126.0.2"),
		SrcPort: 54002,
		DstIP:   netip.MustParseAddr("104.16.1.2"),
		DstPort: 443,
	}
	kDirectTCP := tcpFlowKey{
		SrcIP:   netip.MustParseAddr("100.126.0.2"),
		SrcPort: 54003,
		DstIP:   netip.MustParseAddr("104.16.1.3"),
		DstPort: 443,
	}

	var targetCanceled, otherCanceled, directCanceled bool
	r.tcpFlowsMu.Lock()
	r.activeTCPFlows[kTargetTCP] = &tcpFlowState{adopted: true, action: policy.ActionVPN, routeClass: RouteVPN, cancel: func() { targetCanceled = true }}
	r.activeTCPFlows[kOtherTCP] = &tcpFlowState{adopted: true, action: policy.ActionVPN, routeClass: RouteVPN, cancel: func() { otherCanceled = true }}
	r.activeTCPFlows[kDirectTCP] = &tcpFlowState{adopted: true, action: policy.ActionDirect, routeClass: RouteDirect, cancel: func() { directCanceled = true }}
	r.tcpFlowsMu.Unlock()

	kTargetUDP := NATKey{Src: netip.MustParseAddrPort("100.126.0.2:55001"), Initial: netip.MustParseAddrPort("104.16.1.1:443")}
	kOtherUDP := NATKey{Src: netip.MustParseAddrPort("100.126.0.2:55002"), Initial: netip.MustParseAddrPort("104.16.1.2:443")}
	// Untagged (OwnerPID == 0) VPN UDP entries (realistic normal-flow state)
	r.nat.Insert(&NATEntry{Key: kTargetUDP, Action: policy.ActionVPN, RouteClass: RouteVPN, OwnerPID: 0})
	r.nat.Insert(&NATEntry{Key: kOtherUDP, Action: policy.ActionVPN, RouteClass: RouteVPN, OwnerPID: 0})

	r.pidOwnsSocketFn = func(id darwin.ProcessIdentity, proto uint8, srcPort uint16, _ netip.Addr, _ uint16) bool {
		if id.PID != selfPID {
			return false
		}
		return (proto == syscall.IPPROTO_TCP && srcPort == 54001) || (proto == syscall.IPPROTO_UDP && srcPort == 55001)
	}

	closed := r.CloseVPNFlowsForPIDs([]int{selfPID})
	if closed != 2 {
		t.Fatalf("expected 2 flows closed (1 TCP + 1 untagged UDP), got %d", closed)
	}
	if !targetCanceled {
		t.Fatal("expected target VPN TCP flow to be canceled")
	}
	if otherCanceled {
		t.Fatal("expected unrelated VPN TCP flow to remain open")
	}
	if directCanceled {
		t.Fatal("expected RouteDirect TCP flow to remain open")
	}
	if _, ok := r.nat.Get(kTargetUDP); ok {
		t.Fatal("expected target untagged VPN UDP entry to be evicted")
	}
	if _, ok := r.nat.Get(kOtherUDP); !ok {
		t.Fatal("expected unrelated VPN UDP entry to remain")
	}
}

func tcpDNSRoundTrip(t *testing.T, conn net.Conn, name string, qtype dnsmessage.Type) (dnsmessage.Header, []dnsmessage.Resource) {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 0x2222, RecursionDesired: true})
	_ = b.StartQuestions()
	_ = b.Question(dnsmessage.Question{
		Name:  dnsmessage.MustNewName(name + "."),
		Type:  qtype,
		Class: dnsmessage.ClassINET,
	})
	q, err := b.Finish()
	if err != nil {
		t.Fatalf("dns Finish: %v", err)
	}
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(q)))
	if _, err := conn.Write(lenBuf[:]); err != nil {
		t.Fatalf("write len: %v", err)
	}
	if _, err := conn.Write(q); err != nil {
		t.Fatalf("write query: %v", err)
	}
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		t.Fatalf("read resp len: %v", err)
	}
	n := int(binary.BigEndian.Uint16(lenBuf[:]))
	resp := make([]byte, n)
	if _, err := io.ReadFull(conn, resp); err != nil {
		t.Fatalf("read resp body: %v", err)
	}
	var p dnsmessage.Parser
	hdr, err := p.Start(resp)
	if err != nil {
		t.Fatalf("parse resp: %v", err)
	}
	_, _ = p.AllQuestions()
	ans, _ := p.AllAnswers()
	return hdr, ans
}

func TestServeTCPDNSConnExcludedAppParityAndPrecedence(t *testing.T) {
	rules := []policy.Rule{
		{ID: "b1", Target: "blocked.example", Action: policy.ActionBlock, Kind: policy.KindDomain, Enabled: true},
		{ID: "v1", Target: "forced-vpn.example", Action: policy.ActionVPN, Kind: policy.KindDomain, Enabled: true},
		{ID: "d1", Target: "direct.example", Action: policy.ActionDirect, Kind: policy.KindDomain, Enabled: true},
	}
	r := newTestRouterForExcluded(t, rules, true)
	dnsIP := netip.MustParseAddr("1.1.1.1")
	const excludedSrcPort uint16 = 52001

	var gotFamily, gotProto uint8
	var gotPort uint16
	var gotDstIP netip.Addr
	var gotDstPort uint16
	r.matchExcludedAppFn = func(family, proto uint8, srcPort uint16, dstIP netip.Addr, dstPort uint16) (darwin.MatchedApp, bool) {
		gotFamily, gotProto, gotPort, gotDstIP, gotDstPort = family, proto, srcPort, dstIP, dstPort
		if srcPort == excludedSrcPort {
			return darwin.MatchedApp{AppID: "slack", DNSMode: "localDHCP", PID: 4242}, true
		}
		return darwin.MatchedApp{}, false
	}

	// 1. Excluded app TCP/53 flow: pipelined queries honor Decision 1 precedence.
	client, server := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.serveTCPDNSConnForFlow(server, excludedSrcPort, dnsIP, 53)
	}()

	// Unlisted -> real IP (1.2.3.4 from stubUpstream), even under strictUnlisted=true
	hdr, ans := tcpDNSRoundTrip(t, client, "unlisted.example", dnsmessage.TypeA)
	if hdr.RCode != dnsmessage.RCodeSuccess || len(ans) != 1 || netip.AddrFrom4(ans[0].Body.(*dnsmessage.AResource).A) != netip.MustParseAddr("1.2.3.4") {
		t.Fatalf("expected real IP 1.2.3.4 for excluded unlisted.example, got rcode=%v ans=%+v", hdr.RCode, ans)
	}
	// Explicit ActionBlock -> NXDOMAIN
	hdr, _ = tcpDNSRoundTrip(t, client, "blocked.example", dnsmessage.TypeA)
	if hdr.RCode != dnsmessage.RCodeNameError {
		t.Fatalf("expected NXDOMAIN for excluded blocked.example, got %v", hdr.RCode)
	}
	// Explicit ActionVPN -> Fake-IP for A, NODATA for AAAA & TypeHTTPS
	hdr, ans = tcpDNSRoundTrip(t, client, "forced-vpn.example", dnsmessage.TypeA)
	if hdr.RCode != dnsmessage.RCodeSuccess || len(ans) != 1 {
		t.Fatalf("expected Fake-IP answer for excluded forced-vpn.example, got rcode=%v ans=%+v", hdr.RCode, ans)
	}
	fip := netip.AddrFrom4(ans[0].Body.(*dnsmessage.AResource).A)
	if !r.getPool().Contains(fip) {
		t.Fatalf("expected Fake-IP in pool for excluded forced-vpn.example, got %v", fip)
	}
	hdr, ans = tcpDNSRoundTrip(t, client, "forced-vpn.example", dnsmessage.TypeAAAA)
	if hdr.RCode != dnsmessage.RCodeSuccess || len(ans) != 0 {
		t.Fatalf("expected NODATA for excluded forced-vpn.example AAAA, got rcode=%v ans=%d", hdr.RCode, len(ans))
	}
	hdr, ans = tcpDNSRoundTrip(t, client, "forced-vpn.example", dns.TypeHTTPS)
	if hdr.RCode != dnsmessage.RCodeSuccess || len(ans) != 0 {
		t.Fatalf("expected NODATA for excluded forced-vpn.example HTTPS, got rcode=%v ans=%d", hdr.RCode, len(ans))
	}
	_ = client.Close()
	<-done

	if gotFamily != syscall.AF_INET || gotProto != syscall.IPPROTO_TCP || gotPort != excludedSrcPort || gotDstIP != dnsIP || gotDstPort != 53 {
		t.Fatalf("unexpected MatchSocket args: family=%d proto=%d srcPort=%d dst=%s:%d", gotFamily, gotProto, gotPort, gotDstIP, gotDstPort)
	}

	// 2. Non-excluded flow via serveTCPDNSConn wrapper keeps standard Fake-IP/strict behavior.
	client2, server2 := net.Pipe()
	done2 := make(chan struct{})
	go func() {
		defer close(done2)
		r.serveTCPDNSConn(server2)
	}()
	// Under strictUnlisted=true, unlisted.example is blocked with NXDOMAIN for non-excluded apps.
	hdr, _ = tcpDNSRoundTrip(t, client2, "unlisted.example", dnsmessage.TypeA)
	if hdr.RCode != dnsmessage.RCodeNameError {
		t.Fatalf("expected NXDOMAIN for non-excluded strictUnlisted unlisted.example, got %v", hdr.RCode)
	}
	// Explicit ActionDirect gets Fake-IP for non-excluded apps.
	hdr, ans = tcpDNSRoundTrip(t, client2, "direct.example", dnsmessage.TypeA)
	if hdr.RCode != dnsmessage.RCodeSuccess || len(ans) != 1 || !r.getPool().Contains(netip.AddrFrom4(ans[0].Body.(*dnsmessage.AResource).A)) {
		t.Fatalf("expected Fake-IP for non-excluded direct.example, got rcode=%v ans=%+v", hdr.RCode, ans)
	}
	_ = client2.Close()
	<-done2
}
