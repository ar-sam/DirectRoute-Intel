package netcontrol

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"co.directroute/daemon/internal/ipc"
)

func TestEnsureIfScopeRoutesReinstallsAfterSameNameUTUNRecreate(t *testing.T) {
	ctx := context.Background()
	mr := &mockRouteRunner{}
	rm := NewRouteManager(mr)
	gw := netip.MustParseAddr("192.168.0.1")
	vpnIP := netip.MustParseAddr("172.16.3.47")

	curVPNIdx := 30
	curRoutes := []routeEntry{}
	rm.ifaceIndexByName = func(name string) int {
		switch name {
		case "en0":
			return 5
		case "utun17":
			return curVPNIdx
		default:
			return 0
		}
	}
	rm.listV4Routes = func() []routeEntry { return curRoutes }

	// Initial arm installs both -ifscope en0 and -ifscope utun17
	if err := rm.EnsureIfScopeRoutesWithIP(ctx, "en0", gw, "utun17", vpnIP); err != nil {
		t.Fatalf("initial EnsureIfScopeRoutesWithIP: %v", err)
	}
	if !mr.hasCall("route -n add -net default -interface utun17 -ifscope utun17") {
		t.Fatalf("expected initial -ifscope utun17 add, got %v", mr.calls)
	}

	// Simulate OpenVPN destroying & recreating utun17 (SAME NAME, NEW ifIndex=39, XNU purged route!)
	mr.calls = nil
	curVPNIdx = 39
	curRoutes = []routeEntry{}
	if err := rm.EnsureIfScopeRoutesWithIP(ctx, "en0", gw, "utun17", netip.MustParseAddr("172.16.4.97")); err != nil {
		t.Fatalf("recreate EnsureIfScopeRoutesWithIP: %v", err)
	}
	if !mr.hasCall("route -n add -net default -interface utun17 -ifscope utun17") {
		t.Fatalf("expected -ifscope utun17 RE-ADDED after same-name recreate, got %v", mr.calls)
	}
	if !mr.hasCall("route -n add -net default 192.168.0.1 -ifscope en0") {
		t.Fatalf("expected -ifscope en0 RE-ADDED when missing from live RIB, got %v", mr.calls)
	}

	// When BOTH are present in live RIB on the same ifIndex -> zero mutations
	mr.calls = nil
	curRoutes = []routeEntry{
		{dst: netip.MustParsePrefix("0.0.0.0/0"), gateway: gw, ifIndex: 5, flags: syscall.RTF_IFSCOPE},
		{dst: netip.MustParsePrefix("0.0.0.0/0"), ifIndex: 39, flags: syscall.RTF_IFSCOPE},
	}
	if err := rm.EnsureIfScopeRoutesWithIP(ctx, "en0", gw, "utun17", vpnIP); err != nil {
		t.Fatalf("idempotent EnsureIfScopeRoutesWithIP: %v", err)
	}
	if len(mr.calls) != 0 {
		t.Fatalf("expected zero mutations when live RIB has both scoped routes, got %v", mr.calls)
	}
}

type failingV6RouteRunner struct {
	mu    sync.Mutex
	calls []string
}

func (f *failingV6RouteRunner) RunRoute(_ context.Context, args ...string) error {
	f.mu.Lock()
	f.calls = append(f.calls, "route "+strings.Join(args, " "))
	f.mu.Unlock()
	if len(args) >= 4 && args[1] == "add" && args[2] == "-inet6" {
		return errors.New("simulated ipv6 route failure")
	}
	return nil
}

func (f *failingV6RouteRunner) RunIfconfig(_ context.Context, args ...string) error {
	f.mu.Lock()
	f.calls = append(f.calls, "ifconfig "+strings.Join(args, " "))
	f.mu.Unlock()
	return nil
}

func TestInstallCaptureRoutesRollsBackOnV6Failure(t *testing.T) {
	fr := &failingV6RouteRunner{}
	rm := NewRouteManager(fr)
	err := rm.InstallCaptureRoutes(context.Background(), "utun8")
	if err == nil {
		t.Fatal("expected IPv6 error")
	}
	if rm.captureInstalled {
		t.Fatal("captureInstalled must NOT latch true when InstallCaptureRoutes fails")
	}
	// Must have rolled back IPv4 quadrants after failure
	sawDelete := false
	for _, c := range fr.calls {
		if c == "route -n delete -net 0.0.0.0/2" {
			sawDelete = true
		}
	}
	if !sawDelete {
		t.Fatalf("expected rollback delete of 0.0.0.0/2, got %v", fr.calls)
	}
}

func TestFlushAllBringsUTUNDownAndDeletesLiveVPNIfScope(t *testing.T) {
	ctx := context.Background()
	mr := &mockRouteRunner{}
	rm := NewRouteManager(mr)
	rm.ifaceIndexByName = func(name string) int {
		if name == "en0" {
			return 5
		}
		if name == "utun17" {
			return 39
		}
		return 0
	}
	rm.listV4Routes = func() []routeEntry { return nil }

	_, _ = rm.ConfigureUTUN(ctx, "utun8", netip.MustParseAddr("100.126.0.1"), netip.MustParseAddr("100.126.0.2"), netip.MustParsePrefix("100.126.0.0/16"), 1280)
	_ = rm.EnsureIfScopeRoutesWithIP(ctx, "en0", netip.MustParseAddr("192.168.0.1"), "utun17", netip.MustParseAddr("172.16.3.47"))

	// BringUTUNDown must bring utun8 down WITHOUT clearing vpnIfScope tracking
	mr.calls = nil
	rm.BringUTUNDown(ctx)
	if !mr.hasCall("ifconfig utun8 down") {
		t.Fatalf("expected ifconfig utun8 down, got %v", mr.calls)
	}
	if rm.vpnIfScope != "utun17" || !rm.vpnIfScopeCreatedByUs {
		t.Fatalf("BringUTUNDown must preserve vpnIfScope metadata while utun17 lives, got %q created=%v", rm.vpnIfScope, rm.vpnIfScopeCreatedByUs)
	}

	// FlushAll must delete both DirectRoute-created -ifscope routes AND bring utun8 down
	mr.calls = nil
	rm.FlushAll(ctx)
	if !mr.hasCall("route -n delete -net default -ifscope utun17") {
		t.Fatalf("expected FlushAll to delete live -ifscope utun17, got %v", mr.calls)
	}
	if !mr.hasCall("route -n delete -net default -ifscope en0") {
		t.Fatalf("expected FlushAll to delete -ifscope en0, got %v", mr.calls)
	}
	if !mr.hasCall("ifconfig utun8 down") {
		t.Fatalf("expected FlushAll to call ifconfig utun8 down, got %v", mr.calls)
	}
}

func TestCosmeticVPNKindFlipDoesNotTriggerGrace(t *testing.T) {
	ctx := context.Background()
	mr := &mockRouteRunner{}
	rm := NewRouteManager(mr)
	rm.ifaceIndexByName = func(name string) int {
		if name == "en0" {
			return 5
		}
		if name == "utun17" {
			return 39
		}
		return 0
	}
	rm.listV4Routes = func() []routeEntry { return nil }
	pf := NewPFCoordinator(&mockPFRunner{})

	utun := "utun17"
	snap := Snapshot{
		ActiveVPN:       ipc.ActiveVPNInfo{Kind: ipc.VPNKindOpenVPN, Name: "OpenVPN (utun17)", Interface: &utun},
		PhysicalIF:      "en0",
		PhysicalIfIndex: 5,
		PhysicalGateway: netip.MustParseAddr("192.168.0.1"),
		VPNIfIndex:      39,
		VPNIP:           netip.MustParseAddr("172.16.3.47"),
	}
	var snapMu sync.Mutex
	cur := snap

	sm := NewStateMachine(rm, pf, nil, func(Snapshot) error { return nil }, nil)
	sm.SetUTUNInfo("utun8", "100.126.0.0/16")
	sm.flushDNSFn = func() {}
	sm.discoverFn = func(string, bool, bool) Snapshot {
		snapMu.Lock()
		defer snapMu.Unlock()
		return cur
	}
	sm.Enable(ctx)
	if st, _, _, _, _, _, _, _ := sm.Snapshot(); st != ipc.StateArmed {
		t.Fatalf("expected armed, got %s", st)
	}

	// Flip Kind from OpenVPN -> Other while keeping EXACT same (utun17, ifIndex=39, VPNIP=172.16.3.47)
	snapMu.Lock()
	cur.ActiveVPN.Kind = ipc.VPNKindOther
	cur.ActiveVPN.Name = "VPN (utun17)"
	snapMu.Unlock()

	sm.handleTransitionEvent(ctx, false, false)
	if sm.TransitionGraceActive() {
		t.Fatal("cosmetic ActiveVPN.Kind flip on same (utun17, ifIndex, VPNIP) must NOT enter grace")
	}
	if st, _, _, _, _, _, _, _ := sm.Snapshot(); st != ipc.StateArmed {
		t.Fatalf("expected daemon to remain Armed, got %s", st)
	}
}

func TestDisableZerosSnapshotAndClearsDegraded(t *testing.T) {
	ctx := context.Background()
	mr := &mockRouteRunner{}
	rm := NewRouteManager(mr)
	rm.ifaceIndexByName = func(string) int { return 5 }
	rm.listV4Routes = func() []routeEntry { return nil }
	pf := NewPFCoordinator(&mockPFRunner{})

	var gotZero atomic.Bool
	utun := "utun17"
	snap := Snapshot{
		ActiveVPN:       ipc.ActiveVPNInfo{Kind: ipc.VPNKindOpenVPN, Name: "OpenVPN", Interface: &utun},
		PhysicalIF:      "en0",
		PhysicalIfIndex: 5,
		PhysicalGateway: netip.MustParseAddr("192.168.0.1"),
		VPNIfIndex:      39,
		VPNIP:           netip.MustParseAddr("172.16.3.47"),
	}
	sm := NewStateMachine(rm, pf, nil, func(Snapshot) error { return nil }, nil)
	sm.SetUTUNInfo("utun8", "100.126.0.0/16")
	sm.flushDNSFn = func() {}
	sm.discoverFn = func(string, bool, bool) Snapshot { return snap }
	sm.SetOnTransitionChange(func(transitioning bool, s Snapshot) {
		if !transitioning && s.VPNIfIndex == 0 && s.ActiveVPN.Kind == ipc.VPNKindNone {
			gotZero.Store(true)
		}
	})
	sm.Enable(ctx)
	sm.mu.Lock()
	sm.vpnDegraded = true
	sm.mu.Unlock()

	sm.Disable(ctx)
	if !gotZero.Load() {
		t.Fatal("Disable must notify onTransitionChange(false, Snapshot{}) with zeroed VPNIfIndex")
	}
	if sm.VPNDegraded() {
		t.Fatal("Disable must clear vpnDegraded")
	}
}

func TestTunnelHealthSelfHealThenDegradedThenRecover(t *testing.T) {
	now := time.Date(2026, 12, 24, 8, 0, 0, 0, time.UTC)
	h := NewTunnelHealth()
	h.nowFn = func() time.Time { return now }
	h.rxBytesFn = func(string) (uint64, bool) { return 100, true }
	h.UpdateTunnel("utun17", 39, []netip.Addr{netip.MustParseAddr("8.8.8.8")})

	// Ignored errors must not trigger immediate probing
	if h.RecordPassiveError(context.Canceled) {
		t.Fatal("context.Canceled must be ignored")
	}
	if h.RecordPassiveError(syscall.ECONNREFUSED) {
		t.Fatal("ECONNREFUSED must be ignored")
	}

	// 3 consecutive probe failures -> SelfHeal first
	if a := h.RecordProbeResult("utun17", 39, false); a != HealthActionNone {
		t.Fatalf("fail 1: expected None, got %v", a)
	}
	if a := h.RecordProbeResult("utun17", 39, false); a != HealthActionNone {
		t.Fatalf("fail 2: expected None, got %v", a)
	}
	if a := h.RecordProbeResult("utun17", 39, false); a != HealthActionSelfHeal {
		t.Fatalf("fail 3: expected SelfHeal, got %v", a)
	}

	// Within 30s self-heal cooldown, 3 more failures -> MarkDegraded
	now = now.Add(5 * time.Second)
	_ = h.RecordProbeResult("utun17", 39, false)
	_ = h.RecordProbeResult("utun17", 39, false)
	if a := h.RecordProbeResult("utun17", 39, false); a != HealthActionMarkDegraded {
		t.Fatalf("expected MarkDegraded during cooldown, got %v", a)
	}
	if !h.IsDegraded() {
		t.Fatal("expected IsDegraded() true")
	}

	// Recovery probe succeeds -> HealthActionRecovered
	if a := h.RecordProbeResult("utun17", 39, true); a != HealthActionRecovered {
		t.Fatalf("expected Recovered, got %v", a)
	}
	if h.IsDegraded() {
		t.Fatal("expected IsDegraded() false after recovery")
	}

	// Single-flight probeInFlight guard prevents overlapping probe stampede
	now = now.Add(healthIdleProbeAfter + time.Second)
	ok1, _, _, _ := h.ShouldProbe(now)
	ok2, _, _, _ := h.ShouldProbe(now)
	if !ok1 || ok2 {
		t.Fatalf("expected single-flight ShouldProbe (first=true second=false), got %v, %v", ok1, ok2)
	}
	h.RecordProbeResult("utun17", 39, true)
}

func TestOpenVPNSetupDNSDiscovery(t *testing.T) {
	deps := discoverDeps{
		ifaces: func() []ifaceSnapshot {
			return []ifaceSnapshot{
				{Name: "en0", Index: 5, Flags: net.FlagUp, Addrs: []netip.Prefix{netip.MustParsePrefix("192.168.0.2/24")}},
				{Name: "utun17", Index: 39, Flags: net.FlagUp, Addrs: []netip.Prefix{netip.MustParsePrefix("172.16.3.47/22")}},
			}
		},
		v4Routes: func() []routeEntry {
			return []routeEntry{
				{dst: netip.MustParsePrefix("0.0.0.0/0"), gateway: netip.MustParseAddr("192.168.0.1"), ifIndex: 5},
				{dst: netip.MustParsePrefix("0.0.0.0/1"), gateway: netip.MustParseAddr("172.16.0.1"), ifIndex: 39},
			}
		},
		v6Routes:   func() []routeEntry { return nil },
		hasOpenVPN: func() bool { return true },
		getDNS: func(ifName string, _ ...netip.Addr) []netip.Addr {
			if ifName == "en0" {
				return []netip.Addr{netip.MustParseAddr("192.168.0.1")}
			}
			return nil
		},
		getSetupDNSIF: func(string, ...netip.Addr) []netip.Addr { return nil },
		getOpenVPNDNS: func(...netip.Addr) []netip.Addr {
			return []netip.Addr{netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("1.1.1.1")}
		},
		littleSnitch: func() bool { return false },
	}
	snap := discoverWithDeps("utun8", false, false, deps)
	if len(snap.VPNDNS) != 2 || snap.VPNDNS[0] != netip.MustParseAddr("8.8.8.8") || snap.VPNDNS[1] != netip.MustParseAddr("1.1.1.1") {
		t.Fatalf("expected OpenVPN setup DNS [8.8.8.8 1.1.1.1], got %v", snap.VPNDNS)
	}
}
