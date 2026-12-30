package capture

import (
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeTempApex struct {
	mu      sync.Mutex
	domain  string
	expires time.Time
	gen     uint64
	nextGen uint64
	clears  int
}

func (f *fakeTempApex) SetTempApexDirect(domain string, expiresAt time.Time) error {
	_, err := f.SetTempApexDirectWithToken(domain, expiresAt)
	return err
}

func (f *fakeTempApex) SetTempApexDirectWithToken(domain string, expiresAt time.Time) (uint64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextGen++
	f.gen = f.nextGen
	f.domain = domain
	f.expires = expiresAt
	return f.gen, nil
}

func (f *fakeTempApex) ClearTempApexDirect() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.domain = ""
	f.gen = 0
	f.clears++
}

func (f *fakeTempApex) ClearTempApexDirectIfToken(gen uint64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if gen == 0 || f.gen != gen {
		return
	}
	f.domain = ""
	f.gen = 0
	f.clears++
}

func (f *fakeTempApex) snapshot() (string, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.domain, f.clears
}

func TestBaselineSubtractionAndFlags(t *testing.T) {
	var clockMu sync.Mutex
	now := time.Unix(1_700_000_000, 0)
	getNow := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	apex := &fakeTempApex{}
	mgr := NewManager(apex, func() (bool, bool) { return true, false })
	mgr.SetClocks(getNow, getNow)
	defer mgr.Close()

	res, err := mgr.Start(StartConfig{
		TargetHost:     "rtl-theme.com",
		BaselineSec:    6,
		DurationSec:    60,
		TempApexDirect: true,
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if res.Phase != PhaseBaseline || !res.TempApexActive || res.TempApexDomain != "rtl-theme.com" {
		t.Fatalf("unexpected start result: %+v", res)
	}

	// Background noise during baseline
	mgr.Record(FlowEvent{Domain: "apple.com", Source: SourceDNS, Action: "vpn"})
	mgr.Record(FlowEvent{Domain: "icloud.com", Source: SourceTLS, Action: "vpn"})

	// Advance past baseline into capturing (stay under 5s tick jump threshold)
	advance(3 * time.Second)
	mgr.Tick()
	advance(4 * time.Second)
	mgr.Tick()

	p := mgr.Poll()
	if p.Phase != PhaseCapturing {
		t.Fatalf("expected phase capturing, got %s", p.Phase)
	}

	// Record baseline noise again (must be subtracted) + real target deps + ECH/DoH flags
	mgr.Record(FlowEvent{Domain: "apple.com", Source: SourceDNS, Action: "vpn"})
	mgr.Record(FlowEvent{Domain: "media.rtlcdn.com", Source: SourceDNS, Action: "vpn"})
	mgr.Record(FlowEvent{Domain: "media.rtlcdn.com", Source: SourceTLS, Action: "vpn", HasECH: true})
	mgr.Record(FlowEvent{Domain: "dns.google", Source: SourceTLS, Action: "block", DoHSuspected: true})

	p = mgr.Poll()
	if !p.ECHWarning || !p.DoHWarning {
		t.Fatalf("expected ECHWarning and DoHWarning true, got ech=%v doh=%v", p.ECHWarning, p.DoHWarning)
	}
	if len(p.Observations) != 2 {
		t.Fatalf("expected 2 observations after baseline subtraction, got %+v", p.Observations)
	}

	stopped := mgr.Stop("user_done")
	if stopped.Phase != PhaseStopped || stopped.TempApexActive {
		t.Fatalf("expected stopped & tempApex inactive, got %+v", stopped)
	}
	if dom, clears := apex.snapshot(); dom != "" || clears == 0 {
		t.Fatalf("expected tempApex cleared, got dom=%q clears=%d", dom, clears)
	}
}

func TestTeardownChaosConditions(t *testing.T) {
	cases := []struct {
		name       string
		trigger    func(advanceWall, advanceMono func(time.Duration), vpnUp, kill *atomic.Bool, mgr *Manager)
		wantReason string
	}{
		{
			name: "poll_silence_12s",
			trigger: func(advW, advM func(time.Duration), _, _ *atomic.Bool, mgr *Manager) {
				for i := 0; i < 4; i++ {
					advW(3 * time.Second)
					advM(3 * time.Second)
					mgr.Tick()
				}
			},
			wantReason: "poll_timeout",
		},
		{
			name: "sleep_jump_over_5s",
			trigger: func(advW, _ func(time.Duration), _, _ *atomic.Bool, mgr *Manager) {
				// Wall jumps 10s while monotonic stays still (macOS sleep)
				advW(10 * time.Second)
				mgr.Tick()
			},
			wantReason: "sleep_detected",
		},
		{
			name: "vpn_disconnect",
			trigger: func(_, _ func(time.Duration), vpnUp, _ *atomic.Bool, mgr *Manager) {
				vpnUp.Store(false)
				mgr.Tick()
			},
			wantReason: "vpn_disconnected",
		},
		{
			name: "strict_kill_switch",
			trigger: func(_, _ func(time.Duration), _, kill *atomic.Bool, mgr *Manager) {
				kill.Store(true)
				mgr.Tick()
			},
			wantReason: "strict_kill_switch",
		},
		{
			name: "hard_ttl_expired",
			trigger: func(advW, advM func(time.Duration), _, _ *atomic.Bool, mgr *Manager) {
				for i := 0; i < 40; i++ {
					advW(3 * time.Second)
					advM(3 * time.Second)
					mgr.Poll()
					mgr.Tick()
				}
			},
			wantReason: "ttl_expired",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			wall := time.Unix(1_700_000_000, 0)
			mono := time.Unix(1_700_000_000, 0)
			advW := func(d time.Duration) { mu.Lock(); wall = wall.Add(d); mu.Unlock() }
			advM := func(d time.Duration) { mu.Lock(); mono = mono.Add(d); mu.Unlock() }

			var vpnUp, kill atomic.Bool
			vpnUp.Store(true)

			apex := &fakeTempApex{}
			mgr := NewManager(apex, func() (bool, bool) { return vpnUp.Load(), kill.Load() })
			mgr.SetClocks(
				func() time.Time { mu.Lock(); defer mu.Unlock(); return wall },
				func() time.Time { mu.Lock(); defer mu.Unlock(); return mono },
			)
			defer mgr.Close()

			if _, err := mgr.Start(StartConfig{
				TargetHost:     "example.ir",
				BaselineSec:    5,
				DurationSec:    60,
				TempApexDirect: true,
			}); err != nil {
				t.Fatalf("Start: %v", err)
			}

			tc.trigger(advW, advM, &vpnUp, &kill, mgr)

			p := mgr.Poll()
			if p.Phase != PhaseStopped {
				t.Fatalf("expected phase stopped, got %s", p.Phase)
			}
			if p.TempApexActive {
				t.Fatalf("expected TempApexActive=false after %s", tc.name)
			}
			if p.TempApexRevertReason != tc.wantReason {
				t.Fatalf("revertReason = %q, want %q", p.TempApexRevertReason, tc.wantReason)
			}
			if dom, clears := apex.snapshot(); dom != "" || clears == 0 {
				t.Fatalf("expected overlay cleared, got dom=%q clears=%d", dom, clears)
			}
		})
	}
}

func TestOverflowAt5000FlowsPerSecond(t *testing.T) {
	var mu sync.Mutex
	now := time.Unix(1_700_000_000, 0)
	mgr := NewManager(nil, func() (bool, bool) { return true, false })
	mgr.SetClocks(
		func() time.Time { mu.Lock(); defer mu.Unlock(); return now },
		func() time.Time { mu.Lock(); defer mu.Unlock(); return now },
	)
	defer mgr.Close()

	if _, err := mgr.Start(StartConfig{TargetHost: "flood.ir", BaselineSec: 5, DurationSec: 60}); err != nil {
		t.Fatalf("Start: %v", err)
	}
	// Advance into capturing phase
	mu.Lock()
	now = now.Add(6 * time.Second)
	mu.Unlock()
	_ = mgr.Poll()

	// Feed 5000 distinct domains
	for i := 0; i < 5000; i++ {
		mgr.Record(FlowEvent{
			Domain: fmt.Sprintf("d%d.example.com", i),
			Source: SourceDNS,
			Action: "vpn",
		})
	}

	p := mgr.Poll()
	if len(p.Observations) != MaxObservations {
		t.Fatalf("expected observations capped at %d, got %d", MaxObservations, len(p.Observations))
	}
	wantDropped := uint64(5000 - MaxObservations)
	if p.DroppedOverflowCount != wantDropped {
		t.Fatalf("DroppedOverflowCount = %d, want %d", p.DroppedOverflowCount, wantDropped)
	}
}

func TestPassiveCaptureSurvivesStrictKillSwitchAndDisconnect(t *testing.T) {
	var mu sync.Mutex
	now := time.Unix(1_700_000_000, 0)
	var vpnUp, kill atomic.Bool
	vpnUp.Store(true)
	kill.Store(true)

	mgr := NewManager(nil, func() (bool, bool) { return vpnUp.Load(), kill.Load() })
	mgr.SetClocks(
		func() time.Time { mu.Lock(); defer mu.Unlock(); return now },
		func() time.Time { mu.Lock(); defer mu.Unlock(); return now },
	)
	defer mgr.Close()

	// Purely passive capture (TempApexDirect=false) must NOT abort when killSwitch=true or vpnUp=false.
	res, err := mgr.Start(StartConfig{
		TargetHost:     "passive.ir",
		BaselineSec:    5,
		DurationSec:    60,
		TempApexDirect: false,
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if res.TempApexActive {
		t.Fatalf("expected TempApexActive=false")
	}

	mu.Lock()
	now = now.Add(3 * time.Second)
	mu.Unlock()
	mgr.Tick()
	vpnUp.Store(false)
	mu.Lock()
	now = now.Add(3 * time.Second)
	mu.Unlock()
	mgr.Tick()

	p := mgr.Poll()
	if p.Phase != PhaseCapturing {
		t.Fatalf("expected passive capture to remain in capturing phase, got %s (reason=%q)", p.Phase, p.TempApexRevertReason)
	}
}

func TestCaptureSessionIDMismatchAndHostValidation(t *testing.T) {
	mgr := NewManager(nil, func() (bool, bool) { return true, false })
	defer mgr.Close()

	badHosts := []string{
		"",
		"example.com\n",
		"example.com\x00",
		"singlelabel",
		"-bad.com",
		"bad-.com",
		"127.0.0.1",
		"bad host.com",
		"bad/host.com",
	}
	for _, h := range badHosts {
		if _, err := mgr.Start(StartConfig{TargetHost: h}); err == nil {
			t.Fatalf("expected Start to reject invalid host %q", h)
		}
	}

	startRes, err := mgr.Start(StartConfig{TargetHost: "valid-site.ir", BaselineSec: 5, DurationSec: 30})
	if err != nil {
		t.Fatalf("Start valid-site.ir: %v", err)
	}

	if _, err := mgr.PollSession("cap-wrong"); err != ErrSessionMismatch {
		t.Fatalf("expected ErrSessionMismatch on PollSession, got %v", err)
	}
	if _, err := mgr.StopSession("cap-wrong", "stale"); err != ErrSessionMismatch {
		t.Fatalf("expected ErrSessionMismatch on StopSession, got %v", err)
	}
	if !mgr.IsActive() {
		t.Fatal("mismatched StopSession must NOT stop active session")
	}

	res, err := mgr.PollSession(startRes.SessionID)
	if err != nil || res.SessionID != startRes.SessionID {
		t.Fatalf("matching PollSession failed: res=%+v err=%v", res, err)
	}
	if _, err := mgr.StopSession(startRes.SessionID, "done"); err != nil {
		t.Fatalf("matching StopSession failed: %v", err)
	}
	if mgr.IsActive() {
		t.Fatal("expected session inactive after matching StopSession")
	}
}

func TestWatchdogLoopExitsWhenTickStopsSession(t *testing.T) {
	var mu sync.Mutex
	wall := time.Unix(1_700_000_000, 0)
	mono := time.Unix(1_700_000_000, 0)
	apex := &fakeTempApex{}
	mgr := NewManager(apex, func() (bool, bool) { return true, false })
	mgr.SetClocks(
		func() time.Time { mu.Lock(); defer mu.Unlock(); return wall },
		func() time.Time { mu.Lock(); defer mu.Unlock(); return mono },
	)
	defer mgr.Close()

	if _, err := mgr.Start(StartConfig{TargetHost: "watch.ir", BaselineSec: 5, DurationSec: 60, TempApexDirect: true}); err != nil {
		t.Fatalf("Start: %v", err)
	}
	mgr.mu.Lock()
	wd := mgr.watchDone
	mgr.mu.Unlock()
	if wd == nil {
		t.Fatal("expected watchDone channel")
	}

	// Trigger sleep jump so the next watchdog tick stops the session and exits.
	mu.Lock()
	wall = wall.Add(15 * time.Second)
	mu.Unlock()

	select {
	case <-wd:
	case <-time.After(3 * time.Second):
		t.Fatal("watchdogLoop did not exit after Tick() transitioned session to PhaseStopped")
	}
	if dom, clears := apex.snapshot(); dom != "" || clears == 0 {
		t.Fatalf("expected tempApex cleared, got dom=%q clears=%d", dom, clears)
	}
}

func TestSessionATeardownDoesNotClearSessionBOverlay(t *testing.T) {
	apex := &fakeTempApex{}
	mgr := NewManager(apex, func() (bool, bool) { return true, false })
	defer mgr.Close()

	// Start Session A and capture the generation token it installed.
	resA, err := mgr.Start(StartConfig{
		TargetHost:     "session-a.ir",
		BaselineSec:    5,
		DurationSec:    30,
		TempApexDirect: true,
	})
	if err != nil {
		t.Fatalf("Start A: %v", err)
	}
	mgr.mu.Lock()
	tokA, clearedA := mgr.stopLocked(mgr.sess, "delayed_watchdog_a")
	mgr.mu.Unlock()
	if !clearedA || tokA == 0 {
		t.Fatalf("expected Session A to have active token, got tok=%d cleared=%v", tokA, clearedA)
	}

	// Before Session A's unlocked clearTempApex(tokA) executes, Session B starts.
	resB, err := mgr.Start(StartConfig{
		TargetHost:     "session-b.ir",
		BaselineSec:    5,
		DurationSec:    30,
		TempApexDirect: true,
	})
	if err != nil {
		t.Fatalf("Start B: %v", err)
	}
	if resB.SessionID == resA.SessionID || resB.TempApexDomain != "session-b.ir" {
		t.Fatalf("unexpected Session B result: %+v", resB)
	}

	// Delayed Session A teardown clears tokA (and stale StopSession for A fails).
	mgr.clearTempApex(tokA)
	if _, err := mgr.StopSession(resA.SessionID, "late_stop_a"); err != ErrSessionMismatch {
		t.Fatalf("expected ErrSessionMismatch for stale Session A stop, got %v", err)
	}

	// Session B's overlay MUST remain intact.
	if dom, clears := apex.snapshot(); dom != "session-b.ir" || clears != 0 {
		t.Fatalf("expected Session B overlay intact after delayed Session A clear, got dom=%q clears=%d", dom, clears)
	}

	// Stopping Session B cleanly clears Session B's overlay.
	if _, err := mgr.StopSession(resB.SessionID, "done_b"); err != nil {
		t.Fatalf("StopSession B: %v", err)
	}
	if dom, clears := apex.snapshot(); dom != "" || clears != 1 {
		t.Fatalf("expected Session B overlay cleared, got dom=%q clears=%d", dom, clears)
	}
}
