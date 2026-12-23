package dns

import (
	"context"
	"errors"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"co.directroute/daemon/internal/policy"
	"golang.org/x/net/dns/dnsmessage"
)

func TestVPNBypassDomainSetAndCDNDenylist(t *testing.T) {
	// CDN denylist must reject generic multi-tenant cloud/CDN domains
	denied := []string{
		"cloudflare.com",
		"api.cloudflare.com",
		"googleapis.com",
		"www.googleapis.com",
		"amazonaws.com",
		"s3.us-east-1.amazonaws.com",
		"github.com",
		"raw.github.com",
	}
	for _, d := range denied {
		if !IsMultiTenantCDNDomain(d) {
			t.Fatalf("expected IsMultiTenantCDNDomain(%q) == true", d)
		}
	}
	allowed := []string{
		"us.v2server.arthemis1994.com",
		"vpn.example.org",
		"gw.mycorp.net",
	}
	for _, d := range allowed {
		if IsMultiTenantCDNDomain(d) {
			t.Fatalf("expected IsMultiTenantCDNDomain(%q) == false", d)
		}
	}

	eng, _ := policy.NewEngine(nil, false)
	pool, _ := NewFakeIPPool(netip.MustParsePrefix("100.126.0.0/16"), 100)
	up := &mockUpstream{
		respFn: func(q []byte) []byte {
			return makeAResp(t, q, netip.MustParseAddr("194.39.254.87"), 300)
		},
	}
	srv := NewServer(eng, pool, up, nil)

	// SetVPNBypassDomains filters out CDN domains
	srv.SetVPNBypassDomains([]string{"us.v2server.arthemis1994.com", "cloudflare.com", "googleapis.com"})
	if !srv.IsVPNBypassDomain("us.v2server.arthemis1994.com") {
		t.Fatal("expected VPN server domain in VPNBypassDomainSet")
	}
	if srv.IsVPNBypassDomain("cloudflare.com") || srv.IsVPNBypassDomain("googleapis.com") {
		t.Fatal("expected CDN domains rejected from VPNBypassDomainSet")
	}

	// LearnVPNBypassDomain enforces CDN denylist
	if srv.LearnVPNBypassDomain("github.com") {
		t.Fatal("expected github.com rejected by LearnVPNBypassDomain")
	}
	if !srv.LearnVPNBypassDomain("learned-vpn.example.net") {
		t.Fatal("expected learned-vpn.example.net accepted")
	}
	if !srv.IsVPNBypassDomain("learned-vpn.example.net") {
		t.Fatal("expected learned-vpn.example.net present in IsVPNBypassDomain")
	}

	// HandleQuery returns Real IP with TTL capped at 60s across Armed and FailClosed states
	for _, restricted := range []bool{false, true} {
		srv.SetRestrictedState(restricted)
		resp, err := srv.HandleQuery(context.Background(), makeQuery(t, "us.v2server.arthemis1994.com", dnsmessage.TypeA))
		if err != nil {
			t.Fatalf("HandleQuery bypass restricted=%v err=%v", restricted, err)
		}
		ips, ttl, err := ExtractValidARecords(resp, "us.v2server.arthemis1994.com")
		if err != nil || len(ips) != 1 || ips[0] != netip.MustParseAddr("194.39.254.87") {
			t.Fatalf("expected real IP 194.39.254.87, got %v err=%v", ips, err)
		}
		if ttl > VPNBypassRealIPMaxTTLSec {
			t.Fatalf("expected bypass TTL <= %d, got %d", VPNBypassRealIPMaxTTLSec, ttl)
		}
	}
}

func TestLearnedVPNBypassLRUAndTTLEviction(t *testing.T) {
	now := time.Unix(1000, 0)
	l := NewLearnedVPNBypassSet(2, 24*time.Hour)
	l.nowFn = func() time.Time { return now }

	l.Add("a.vpn.example")
	l.Add("b.vpn.example")
	// Touch a so b is LRU
	if !l.Contains("a.vpn.example") {
		t.Fatal("expected a present")
	}
	l.Add("c.vpn.example")
	if l.Contains("b.vpn.example") {
		t.Fatal("expected b evicted by LRU cap=2")
	}
	if !l.Contains("a.vpn.example") || !l.Contains("c.vpn.example") {
		t.Fatal("expected a and c still present")
	}
	// Advance past 24h TTL
	now = now.Add(25 * time.Hour)
	if l.Contains("a.vpn.example") || l.Contains("c.vpn.example") {
		t.Fatal("expected entries expired after 24h TTL")
	}
}

func TestAdaptiveFakeIPTTLAndRateLimitedFlush(t *testing.T) {
	eng, _ := policy.NewEngine(nil, false)
	pool, _ := NewFakeIPPool(netip.MustParsePrefix("100.126.0.0/16"), 100)
	srv := NewServer(eng, pool, nil, nil)

	// Armed -> TTL=5s
	srv.SetRestrictedState(false)
	respArmed, err := srv.HandleQuery(context.Background(), makeQuery(t, "example.org", dnsmessage.TypeA))
	if err != nil {
		t.Fatalf("HandleQuery armed: %v", err)
	}
	var p dnsmessage.Parser
	_, _ = p.Start(respArmed)
	_, _ = p.AllQuestions()
	ans, _ := p.AllAnswers()
	if len(ans) != 1 || ans[0].Header.TTL != 5 {
		t.Fatalf("expected Armed Fake-IP TTL=5, got %+v", ans)
	}
	fip := netip.AddrFrom4(ans[0].Body.(*dnsmessage.AResource).A)
	if dom, ok := srv.LookupFakeIP(fip); !ok || dom != "example.org" {
		t.Fatalf("LookupFakeIP(%s) = (%q, %v), want (example.org, true)", fip, dom, ok)
	}

	// Grace / FailClosed -> TTL=1s
	srv.SetRestrictedState(true)
	respRestricted, err := srv.HandleQuery(context.Background(), makeQuery(t, "example.org", dnsmessage.TypeA))
	if err != nil {
		t.Fatalf("HandleQuery restricted: %v", err)
	}
	_, _ = p.Start(respRestricted)
	_, _ = p.AllQuestions()
	ans, _ = p.AllAnswers()
	if len(ans) != 1 || ans[0].Header.TTL != 1 {
		t.Fatalf("expected Restricted Fake-IP TTL=1, got %+v", ans)
	}

	// Rate-limited flush: <= 1x per 3s
	now := time.Unix(5000, 0)
	srv.nowFn = func() time.Time { return now }
	var flushes atomic.Int32
	srv.SetFlushDNSFunc(func() { flushes.Add(1) })

	if !srv.FlushDNSRateLimited() {
		t.Fatal("expected first flush to run")
	}
	if srv.FlushDNSRateLimited() {
		t.Fatal("expected second flush within 3s to be rate-limited")
	}
	now = now.Add(2 * time.Second)
	if srv.FlushDNSRateLimited() {
		t.Fatal("expected flush at +2s to be rate-limited")
	}
	now = now.Add(2 * time.Second) // +4s total
	if !srv.FlushDNSRateLimited() {
		t.Fatal("expected flush at +4s to run")
	}
	if got := flushes.Load(); got != 2 {
		t.Fatalf("expected 2 flushes executed, got %d", got)
	}
}

func TestResolveVPNBypassRealIPFallbackAndSinkholeFilter(t *testing.T) {
	dialer := &mockDialer{tcpErr: errors.New("doh blocked")}
	dialer.udpIP.Store(netip.MustParseAddr("194.39.254.87"))

	res := NewPhysicalDoHResolver(dialer, []netip.Addr{netip.MustParseAddr("192.168.1.1")})
	q := makeQuery(t, "us.v2server.arthemis1994.com", dnsmessage.TypeA)

	// DoH/DoT fails -> falls back quickly to physical en0 DHCP DNS
	resp, err := res.ResolveVPNBypassRealIP(context.Background(), q)
	if err != nil {
		t.Fatalf("ResolveVPNBypassRealIP fallback failed: %v", err)
	}
	ips, _, err := ExtractValidDomesticARecords(resp, "us.v2server.arthemis1994.com")
	if err != nil || len(ips) != 1 || ips[0] != netip.MustParseAddr("194.39.254.87") {
		t.Fatalf("expected 194.39.254.87, got %v err=%v", ips, err)
	}
	if dialer.tcpCalls.Load() == 0 {
		t.Fatal("expected encrypted DoH/DoT attempt before DHCP fallback")
	}
	if dialer.udpCalls.Load() == 0 {
		t.Fatal("expected physical DHCP fallback after encrypted failure")
	}

	// Sinkhole 10.10.34.34 must be rejected even on fallback
	dialer.udpIP.Store(netip.MustParseAddr("10.10.34.34"))
	if _, err := res.ResolveVPNBypassRealIP(context.Background(), q); !errors.Is(err, ErrDNSSinkholed) {
		t.Fatalf("expected ErrDNSSinkholed for 10.10.34.34, got %v", err)
	}
}
