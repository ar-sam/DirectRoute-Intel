package router

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"

	"co.directroute/daemon/internal/dns"
	"co.directroute/daemon/internal/policy"
)

func TestHookB2PromotesDomainFlushesAndNotifiesWatchdog(t *testing.T) {
	eng, err := policy.NewEngine([]policy.Rule{
		{ID: "1", Target: "direct.example.org", Action: policy.ActionDirect, Kind: policy.KindDomain, Enabled: true},
	}, false)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	pool, err := dns.NewFakeIPPool(netip.MustParsePrefix("100.126.0.0/16"), 100)
	if err != nil {
		t.Fatalf("NewFakeIPPool: %v", err)
	}
	fip, err := pool.Allocate("us.v2server.arthemis1994.com")
	if err != nil {
		t.Fatalf("Allocate: %v", err)
	}

	dnsSrv := dns.NewServer(eng, pool, nil, nil)
	var flushes atomic.Int32
	dnsSrv.SetFlushDNSFunc(func() { flushes.Add(1) })

	r := &Router{
		policy: eng,
		ctx:    context.Background(),
		pool:   pool,
		dnsSrv: dnsSrv,
	}

	var gotEvt VPNBypassDropEvent
	target := RouteTarget{
		BlockDoH: true,
		OnVPNBypassDrop: func(evt VPNBypassDropEvent) {
			gotEvt = evt
		},
	}

	// Trigger Hook B2 directly as handleTCPForward/relayTCPFlow/handleUDPv4 do
	r.triggerHookB2(target, 4242, "", fip, "tcp")

	if !dnsSrv.IsVPNBypassDomain("us.v2server.arthemis1994.com") {
		t.Fatal("expected Hook B2 to promote domain to LearnedVPNBypassSet")
	}
	if flushes.Load() != 1 {
		t.Fatalf("expected 1 rate-limited DNS flush, got %d", flushes.Load())
	}
	if gotEvt.PID != 4242 || gotEvt.Domain != "us.v2server.arthemis1994.com" || gotEvt.DstIP != fip || gotEvt.Proto != "tcp" {
		t.Fatalf("unexpected watchdog drop event: %+v", gotEvt)
	}

	// Verify CDN denylist prevents promoting generic CDN domains even via Hook B2
	cdnIP, err := pool.Allocate("api.cloudflare.com")
	if err != nil {
		t.Fatalf("Allocate CDN: %v", err)
	}
	r.triggerHookB2(target, 4242, "", cdnIP, "udp")
	if dnsSrv.IsVPNBypassDomain("api.cloudflare.com") {
		t.Fatal("expected CDN domain api.cloudflare.com NOT to be promoted by Hook B2")
	}

	// Verify R1: explicit ActionDirect rules still evaluate to ActionDirect while unlisted evaluates to ActionVPN
	if got := eng.Evaluate("direct.example.org", netip.Addr{}); got != policy.ActionDirect {
		t.Fatalf("R1 violated: explicit direct rule evaluated to %s", got)
	}
	if got := eng.Evaluate("unlisted.example.net", netip.Addr{}); got != policy.ActionVPN {
		t.Fatalf("expected unlisted domain to evaluate to ActionVPN, got %s", got)
	}
}
