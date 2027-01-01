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

	// At t=30s warmup finishes; continuous TX advancing (every <=5s) starts the stall clock.
	tx.Store(3000)
	now = now.Add(1 * time.Second) // t=30s
	if h.CheckStall(now) || h.IsStalled() {
		t.Fatal("must not stall immediately when warmup ends (0s elapsed)")
	}

	// Continuous TX advancing across t=35, 40, 45, 50, 54s (24s elapsed): still not stalled.
	for _, step := range []struct {
		dt time.Duration
		b  uint64
	}{
		{5 * time.Second, 3200}, // t=35s
		{5 * time.Second, 3400}, // t=40s
		{5 * time.Second, 3600}, // t=45s
		{5 * time.Second, 3800}, // t=50s
		{4 * time.Second, 4000}, // t=54s
	} {
		tx.Store(step.b)
		now = now.Add(step.dt)
		if h.CheckStall(now) || h.IsStalled() {
			t.Fatalf("must not stall before 25s threshold (tx=%d)", step.b)
		}
	}

	// At t=55s (25s of continuous TX advancing, RX unchanged): STALLED!
	tx.Store(5000)
	now = now.Add(1 * time.Second) // t=55s
	if !h.CheckStall(now) || !h.IsStalled() {
		t.Fatal("expected stall at 25s of continuous TX advancing with RX unchanged")
	}

	// Even a single RX byte increase clears stall immediately.
	rx.Store(1)
	now = now.Add(1 * time.Second)
	if h.CheckStall(now) || h.IsStalled() {
		t.Fatal("expected RX byte increase to clear stall immediately")
	}

	// Non-zero RX baseline stalling later: continuous TX advances >= 25s while RX stays at 1.
	tx.Store(6000)
	if h.CheckStall(now) {
		t.Fatal("should restart stall clock cleanly after RX recovery")
	}
	for i := 1; i <= 5; i++ {
		tx.Store(6000 + uint64(i)*200)
		now = now.Add(5 * time.Second)
		got := h.CheckStall(now)
		if i < 5 && got {
			t.Fatalf("must not stall at %ds (< 25s)", i*5)
		}
		if i == 5 && (!got || !h.IsStalled()) {
			t.Fatal("expected stall when continuous TX advances >= 25s with RX unchanged at baseline=1")
		}
	}

	// Reset clears stall state.
	h.Reset()
	if h.IsStalled() {
		t.Fatal("expected Reset to clear IsStalled()")
	}
}

func TestTunnelHealthIsolatedPacketsDoNotFalseStall(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	var rx atomic.Uint64
	var tx atomic.Uint64

	h := NewAdvisoryTunnelHealth()
	h.nowFn = func() time.Time { return now }
	h.rxBytesFn = func(string) (uint64, bool) { return rx.Load(), true }
	h.SetTXBytesFn(func(string) (uint64, bool) { return tx.Load(), true })
	h.UpdateTunnel("utun17", 42, nil)

	// Case 1: Two isolated TX packets 25s apart with no TX activity in between.
	tx.Store(100)
	now = now.Add(30 * time.Second) // t=30s (warmup complete)
	if h.CheckStall(now) || h.IsStalled() {
		t.Fatal("unexpected stall on first isolated packet")
	}
	tx.Store(200)
	now = now.Add(25 * time.Second) // t=55s (gap > healthStallMaxTXGap)
	if h.CheckStall(now) || h.IsStalled() {
		t.Fatal("two isolated TX packets 25s apart must NOT trip stall")
	}

	// Case 2: Periodic 3s polls seeing idle gap > 10s reset the stall window cleanly.
	tx.Store(300)
	now = now.Add(5 * time.Second) // t=60s (5s after packet at t=55s)
	if h.CheckStall(now) || h.IsStalled() {
		t.Fatal("unexpected stall at t=60s")
	}
	for i := 0; i < 4; i++ { // 12s of flat TX -> resets stall window
		now = now.Add(3 * time.Second)
		if h.CheckStall(now) || h.IsStalled() {
			t.Fatal("unexpected stall during idle gap")
		}
	}
	tx.Store(400)
	now = now.Add(15 * time.Second) // t=87s, well past original t=55s+25s=80s
	if h.CheckStall(now) || h.IsStalled() {
		t.Fatal("TX resuming after idle gap must restart stall clock, not trip stall")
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
