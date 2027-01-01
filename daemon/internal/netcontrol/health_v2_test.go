package netcontrol

import (
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

func TestAdvisoryTunnelHealthNeverSelfHealsOrDegrades(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	h := NewAdvisoryTunnelHealth()
	h.nowFn = func() time.Time { return now }
	h.rxBytesFn = func(string) (uint64, bool) { return 0, true }
	if !h.IsAdvisoryMode() {
		t.Fatal("expected NewAdvisoryTunnelHealth to start with advisoryMode=true")
	}

	h.UpdateTunnel("utun17", 42, []netip.Addr{netip.MustParseAddr("1.1.1.1")})

	for i := 0; i < 12; i++ {
		now = now.Add(10 * time.Second)
		act := h.RecordProbeResult("utun17", 42, false)
		if act == HealthActionSelfHeal || act == HealthActionMarkDegraded {
			t.Fatalf("advisory mode must never return SelfHeal or MarkDegraded, got %v at iter %d", act, i)
		}
		if h.IsDegraded() {
			t.Fatalf("advisory mode must never mark tunnel degraded at iter %d", i)
		}
	}

	// Toggling advisory mode off restores legacy action reporting.
	h.SetAdvisoryMode(false)
	if h.IsAdvisoryMode() {
		t.Fatal("expected advisoryMode=false after SetAdvisoryMode(false)")
	}
	_ = h.RecordProbeResult("utun17", 42, false)
	_ = h.RecordProbeResult("utun17", 42, false)
	if act := h.RecordProbeResult("utun17", 42, false); act != HealthActionSelfHeal {
		t.Fatalf("expected HealthActionSelfHeal when advisory mode disabled, got %v", act)
	}
}

func TestTunnelHealthPassiveStallDetector(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	var rx atomic.Uint64
	var tx atomic.Uint64

	h := NewAdvisoryTunnelHealth()
	h.nowFn = func() time.Time { return now }
	h.rxBytesFn = func(string) (uint64, bool) { return rx.Load(), true }
	h.SetTXBytesFn(func(string) (uint64, bool) { return tx.Load(), true })

	h.UpdateTunnel("utun17", 42, nil)

	// Warmup period (0..29s): advancing TX with RX==0 must NOT stall.
	tx.Store(1000)
	now = now.Add(15 * time.Second)
	if h.CheckStall(now) || h.IsStalled() {
		t.Fatal("must not stall during 30s post-connect warmup (t=15s)")
	}
	tx.Store(2000)
	now = now.Add(14 * time.Second) // t=29s
	if h.CheckStall(now) || h.IsStalled() {
		t.Fatal("must not stall during 30s post-connect warmup (t=29s)")
	}

	// At t=30s warmup finishes; TX advancing starts the stall clock.
	tx.Store(3000)
	now = now.Add(1 * time.Second) // t=30s
	if h.CheckStall(now) || h.IsStalled() {
		t.Fatal("must not stall immediately when warmup ends (0s elapsed)")
	}

	// At t=54s (24s of continuous TX advancing, RX unchanged): still not stalled.
	tx.Store(4000)
	now = now.Add(24 * time.Second) // t=54s
	if h.CheckStall(now) || h.IsStalled() {
		t.Fatal("must not stall at 24s (< 25s threshold)")
	}

	// At t=55s (25s of continuous TX advancing, RX unchanged): STALLED!
	tx.Store(5000)
	now = now.Add(1 * time.Second) // t=55s
	if !h.CheckStall(now) || !h.IsStalled() {
		t.Fatal("expected stall at 25s of TX advancing with RX unchanged")
	}

	// Even a single RX byte increase clears stall immediately.
	rx.Store(1)
	now = now.Add(1 * time.Second)
	if h.CheckStall(now) || h.IsStalled() {
		t.Fatal("expected RX byte increase to clear stall immediately")
	}

	// Non-zero RX baseline stalling later: TX advances >= 25s while RX stays at 1.
	tx.Store(6000)
	if h.CheckStall(now) {
		t.Fatal("should restart stall clock cleanly after RX recovery")
	}
	tx.Store(7000)
	now = now.Add(25 * time.Second)
	if !h.CheckStall(now) || !h.IsStalled() {
		t.Fatal("expected stall when TX advances >= 25s with RX unchanged at baseline=1")
	}

	// Reset clears stall state.
	h.Reset()
	if h.IsStalled() {
		t.Fatal("expected Reset to clear IsStalled()")
	}
}

func TestTunnelHealthIdleTXDoesNotFalseStall(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	var rx atomic.Uint64
	var tx atomic.Uint64

	h := NewAdvisoryTunnelHealth()
	h.nowFn = func() time.Time { return now }
	h.rxBytesFn = func(string) (uint64, bool) { return rx.Load(), true }
	h.SetTXBytesFn(func(string) (uint64, bool) { return tx.Load(), true })
	h.UpdateTunnel("utun17", 42, nil)

	// Past warmup, one TX packet at t=30s, then idle (TX unchanged) for 60s.
	tx.Store(512)
	now = now.Add(30 * time.Second)
	if h.CheckStall(now) {
		t.Fatal("unexpected stall at t=30s")
	}
	now = now.Add(60 * time.Second)
	if h.CheckStall(now) || h.IsStalled() {
		t.Fatal("idle tunnel with unchanging TX must not trigger stall")
	}
}
