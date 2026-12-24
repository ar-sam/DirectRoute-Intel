package netcontrol

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"co.directroute/daemon/internal/darwin"
	"co.directroute/daemon/internal/ipc"
)

type netipAddrAlias = netip.Addr

type mockRouteRunner struct {
	mu    sync.Mutex
	calls []string
}

func (m *mockRouteRunner) RunRoute(_ context.Context, args ...string) error {
	m.mu.Lock()
	m.calls = append(m.calls, "route "+strings.Join(args, " "))
	m.mu.Unlock()
	return nil
}

func (m *mockRouteRunner) RunIfconfig(_ context.Context, args ...string) error {
	m.mu.Lock()
	m.calls = append(m.calls, "ifconfig "+strings.Join(args, " "))
	m.mu.Unlock()
	return nil
}

func (m *mockRouteRunner) hasCall(sub string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, c := range m.calls {
		if strings.Contains(c, sub) {
			return true
		}
	}
	return false
}

type mockPFRunner struct {
	enabled   bool
	anchors   []string
	installed bool
}

func (m *mockPFRunner) QueryInfo(context.Context) (bool, []string, error) {
	return m.enabled, m.anchors, nil
}
func (m *mockPFRunner) InstallBypassAnchor(context.Context, string, string) error {
	m.installed = true
	return nil
}
func (m *mockPFRunner) RemoveBypassAnchor(context.Context) error {
	m.installed = false
	return nil
}

func TestProxyPeerExemptionDiffing(t *testing.T) {
	mr := &mockRouteRunner{}
	rm := NewRouteManager(mr)
	ctx := context.Background()
	gw := netip.MustParseAddr("192.168.0.1")

	p1 := netip.MustParseAddr("1.2.3.4")
	p2 := netip.MustParseAddr("5.6.7.8")
	lan := netip.MustParseAddr("192.168.0.50") // must NOT add /32 for LAN

	rm.ReconcileProxyPeerExemptions(ctx, []netip.Addr{p1, p2, lan}, "en0", gw)
	if !mr.hasCall("route -n add -host 1.2.3.4 192.168.0.1") || !mr.hasCall("route -n add -host 5.6.7.8 192.168.0.1") {
		t.Fatalf("expected /32 exemptions for proxy peers, got %v", mr.calls)
	}
	if mr.hasCall("192.168.0.50") {
		t.Fatalf("should not exempt LAN IP, got %v", mr.calls)
	}

	// Remove p1, keep p2
	mr.calls = nil
	rm.ReconcileProxyPeerExemptions(ctx, []netip.Addr{p2}, "en0", gw)
	if !mr.hasCall("route -n delete -host 1.2.3.4") {
		t.Fatalf("expected stale /32 deletion for 1.2.3.4, got %v", mr.calls)
	}
	if mr.hasCall("5.6.7.8") {
		t.Fatalf("expected unchanged 5.6.7.8 not re-added, got %v", mr.calls)
	}
}

func TestPFCoordinatorEPERMCheck(t *testing.T) {
	ctx := context.Background()
	pfOff := &mockPFRunner{enabled: false}
	coordOff := NewPFCoordinator(pfOff)
	installed, enabled, err := coordOff.HandleDirectEPERM(ctx, "en0")
	if err != nil || installed || enabled {
		t.Fatalf("expected no pf install when pf disabled, got installed=%v enabled=%v err=%v", installed, enabled, err)
	}

	pfOn := &mockPFRunner{enabled: true, anchors: []string{"amn"}}
	coordOn := NewPFCoordinator(pfOn)
	installed, enabled, err = coordOn.HandleDirectEPERM(ctx, "en0")
	if err != nil || !installed || !enabled || !pfOn.installed {
		t.Fatalf("expected pf bypass install when pf enabled, got installed=%v enabled=%v err=%v", installed, enabled, err)
	}
}

func TestCaptureRoutesNotInstalledInStandby(t *testing.T) {
	mr := &mockRouteRunner{}
	rm := NewRouteManager(mr)
	pf := NewPFCoordinator(&mockPFRunner{})
	sm := NewStateMachine(rm, pf, nil, nil, nil)
	sm.Reconcile(context.Background())

	st, en, _, _, _, _, _, _ := sm.Snapshot()
	if en || st != "standby" {
		t.Fatalf("expected standby disabled state, got state=%s enabled=%v", st, en)
	}
	if mr.hasCall("add -net 0.0.0.0/2") {
		t.Fatal("capture routes must never be installed in standby")
	}
}

func TestRouteManagerIdempotentNoSelfChurn(t *testing.T) {
	mr := &mockRouteRunner{}
	rm := NewRouteManager(mr)
	ctx := context.Background()
	gw := netip.MustParseAddr("100.65.0.1")
	peer := netip.MustParseAddr("100.65.0.2")
	pfx := netip.MustParsePrefix("100.65.0.0/16")

	mut1, err := rm.ConfigureUTUN(ctx, "utun7", gw, peer, pfx, 1400)
	if err != nil || !mut1 {
		t.Fatalf("first ConfigureUTUN: mut=%v err=%v", mut1, err)
	}
	if err := rm.InstallCaptureRoutes(ctx, "utun7"); err != nil {
		t.Fatalf("first InstallCaptureRoutes: %v", err)
	}
	countAfterFirst := len(mr.calls)

	mut2, err := rm.ConfigureUTUN(ctx, "utun7", gw, peer, pfx, 1400)
	if err != nil || mut2 {
		t.Fatalf("second ConfigureUTUN should be no-op, got mut=%v err=%v", mut2, err)
	}
	if err := rm.InstallCaptureRoutes(ctx, "utun7"); err != nil {
		t.Fatalf("second InstallCaptureRoutes: %v", err)
	}
	if len(mr.calls) != countAfterFirst {
		t.Fatalf("expected zero route/ifconfig calls on idempotent reconcile, got %d -> %d", countAfterFirst, len(mr.calls))
	}
}

func TestTUNModeZeroSlash32PollutionAndDynamicDNS(t *testing.T) {
	proxyScanCalled := false
	deps := discoverDeps{
		ifaces: func() []ifaceSnapshot {
			return []ifaceSnapshot{
				{
					Name:  "en0",
					Index: 5,
					Flags: net.FlagUp,
					Addrs: []netip.Prefix{netip.MustParsePrefix("192.168.1.5/24")},
				},
				{
					Name:  "utun4",
					Index: 12,
					Flags: net.FlagUp,
					Addrs: []netip.Prefix{netip.MustParsePrefix("198.18.0.1/15")},
				},
			}
		},
		v4Routes: func() []routeEntry {
			return []routeEntry{
				{dst: netip.MustParsePrefix("0.0.0.0/0"), gateway: netip.MustParseAddr("192.168.1.1"), ifIndex: 5},
				// Pre-existing /32 VPN server route on en0 that DirectRoute must NOT scrape or delete
				{dst: netip.MustParsePrefix("203.0.113.9/32"), gateway: netip.MustParseAddr("192.168.1.1"), ifIndex: 5},
				{dst: netip.MustParsePrefix("0.0.0.0/1"), ifIndex: 12},
			}
		},
		v6Routes: func() []routeEntry { return nil },
		proxyScan: func(_ []uint16) (uint16, int, string, []netip.Addr, error) {
			proxyScanCalled = true
			return 10808, 999, "happ", []netip.Addr{netip.MustParseAddr("1.2.3.4")}, nil
		},
		getDNS: func(ifName string, _ ...netip.Addr) []netip.Addr {
			switch ifName {
			case "en0":
				return []netip.Addr{netip.MustParseAddr("192.168.1.1")}
			case "utun4":
				return []netip.Addr{netip.MustParseAddr("198.18.0.2")}
			default:
				return nil
			}
		},
		littleSnitch: func() bool { return false },
	}

	snap := discoverWithDeps("utun9", false, false, deps)
	if proxyScanCalled {
		t.Fatal("DiscoverProxyListenersAndPeers must NOT be called when TUN VPN interface is active")
	}
	if snap.ProxyPID != 0 || len(snap.ProxyRemoteIPs) != 0 || snap.ActiveVPN.ProxyPort != nil {
		t.Fatalf("expected zero proxy state in TUN mode, got pid=%d peers=%v port=%v", snap.ProxyPID, snap.ProxyRemoteIPs, snap.ActiveVPN.ProxyPort)
	}
	if len(snap.PhysicalDNS) != 1 || snap.PhysicalDNS[0] != netip.MustParseAddr("192.168.1.1") {
		t.Fatalf("unexpected PhysicalDNS: %v", snap.PhysicalDNS)
	}
	if len(snap.VPNDNS) != 1 || snap.VPNDNS[0] != netip.MustParseAddr("198.18.0.2") {
		t.Fatalf("unexpected VPNDNS: %v", snap.VPNDNS)
	}

	mr := &mockRouteRunner{}
	rm := NewRouteManager(mr)
	rm.SetManagedExemptsPath(filepath.Join(t.TempDir(), "managed_exempts.json"))
	pf := NewPFCoordinator(&mockPFRunner{})
	sm := NewStateMachine(rm, pf, nil, func(Snapshot) error {
		return nil
	}, nil)
	sm.SetUTUNInfo("utun9", "198.19.0.0/16")
	sm.discoverFn = func(string, bool, bool) Snapshot { return snap }
	sm.Enable(context.Background())

	if mr.hasCall("-host") {
		t.Fatalf("TUN mode must produce zero /32 -host route mutations, got %v", mr.calls)
	}
}

func TestManagedExemptsPersistenceAndOrphanSweep(t *testing.T) {
	exemptPath := filepath.Join(t.TempDir(), "managed_exempts.json")
	mr1 := &mockRouteRunner{}
	rm1 := NewRouteManager(mr1)
	rm1.SetManagedExemptsPath(exemptPath)

	ctx := context.Background()
	gw := netip.MustParseAddr("192.168.1.1")
	rm1.ReconcileProxyPeerExemptions(ctx, []netip.Addr{
		netip.MustParseAddr("1.2.3.4"),
		netip.MustParseAddr("5.6.7.8"),
	}, "en0", gw)

	raw, err := os.ReadFile(exemptPath)
	if err != nil {
		t.Fatalf("expected managed_exempts.json to be persisted: %v", err)
	}
	if !strings.Contains(string(raw), "1.2.3.4") || !strings.Contains(string(raw), "5.6.7.8") {
		t.Fatalf("unexpected managed_exempts.json contents: %s", string(raw))
	}

	// Simulate daemon restart orphan sweep with fresh RouteManager
	mr2 := &mockRouteRunner{}
	rm2 := NewRouteManager(mr2)
	rm2.SetManagedExemptsPath(exemptPath)
	rm2.StartupOrphanSweep(ctx, "utun9")

	if !mr2.hasCall("route -n delete -host 1.2.3.4") || !mr2.hasCall("route -n delete -host 5.6.7.8") {
		t.Fatalf("expected StartupOrphanSweep to delete persisted DirectRoute /32 routes, got %v", mr2.calls)
	}
	if _, err := os.Stat(exemptPath); !os.IsNotExist(err) {
		t.Fatal("expected managed_exempts.json to be removed after StartupOrphanSweep")
	}
}

func TestEnsureIfScopePreservesMacOSConfigdRoute(t *testing.T) {
	ctx := context.Background()
	gw := netip.MustParseAddr("192.168.1.1")

	// Case 1: macOS configd already has default -ifscope en0 -> gw AND utun4 has -ifscope utun4
	mr := &mockRouteRunner{}
	rm := NewRouteManager(mr)
	rm.ifaceIndexByName = func(name string) int {
		switch name {
		case "en0":
			return 5
		case "utun4":
			return 12
		default:
			return 0
		}
	}
	rm.listV4Routes = func() []routeEntry {
		return []routeEntry{
			{dst: netip.MustParsePrefix("0.0.0.0/0"), gateway: gw, ifIndex: 5, flags: syscall.RTF_IFSCOPE},
			{dst: netip.MustParsePrefix("0.0.0.0/0"), ifIndex: 12, flags: syscall.RTF_IFSCOPE},
		}
	}

	if err := rm.EnsureIfScopeRoutes(ctx, "en0", gw, "utun4"); err != nil {
		t.Fatalf("EnsureIfScopeRoutes: %v", err)
	}
	if len(mr.calls) != 0 {
		t.Fatalf("expected ZERO route mutations when macOS -ifscope routes already exist, got %v", mr.calls)
	}
	if rm.phyIfScopeCreatedByUs || rm.vpnIfScopeCreatedByUs {
		t.Fatalf("expected createdByUs flags false, got phy=%v vpn=%v", rm.phyIfScopeCreatedByUs, rm.vpnIfScopeCreatedByUs)
	}

	// FlushAll MUST NOT delete macOS's own -ifscope routes!
	rm.FlushAll(ctx)
	if mr.hasCall("-ifscope") {
		t.Fatalf("FlushAll must NEVER delete macOS configd -ifscope routes, got %v", mr.calls)
	}

	// Case 2: No pre-existing -ifscope routes -> DirectRoute creates them and FlushAll deletes them
	mr2 := &mockRouteRunner{}
	rm2 := NewRouteManager(mr2)
	rm2.ifaceIndexByName = rm.ifaceIndexByName
	rm2.listV4Routes = func() []routeEntry { return nil }

	if err := rm2.EnsureIfScopeRoutes(ctx, "en0", gw, "utun4"); err != nil {
		t.Fatalf("EnsureIfScopeRoutes case 2: %v", err)
	}
	if !mr2.hasCall("route -n add -net default 192.168.1.1 -ifscope en0") {
		t.Fatalf("expected add -ifscope en0, got %v", mr2.calls)
	}
	if !mr2.hasCall("route -n add -net default -interface utun4 -ifscope utun4") {
		t.Fatalf("expected add -ifscope utun4, got %v", mr2.calls)
	}
	if !rm2.phyIfScopeCreatedByUs || !rm2.vpnIfScopeCreatedByUs {
		t.Fatalf("expected createdByUs flags true, got phy=%v vpn=%v", rm2.phyIfScopeCreatedByUs, rm2.vpnIfScopeCreatedByUs)
	}

	mr2.calls = nil
	rm2.FlushAll(ctx)
	if !mr2.hasCall("route -n delete -net default -ifscope en0") || !mr2.hasCall("route -n delete -net default -ifscope utun4") {
		t.Fatalf("expected FlushAll to delete DirectRoute-created -ifscope routes, got %v", mr2.calls)
	}
}

func TestIfaceSnapHasRoutableTunnelRequiresDefaultOrSplitDefault(t *testing.T) {
	utun := ifaceSnapshot{
		Name:  "utun4",
		Index: 12,
		Flags: net.FlagUp,
		Addrs: []netip.Prefix{netip.MustParsePrefix("198.18.0.1/15")},
	}
	// Half-initialized: only local /16 route -> must be false
	if ifaceSnapHasRoutableTunnel(utun, []routeEntry{{dst: netip.MustParsePrefix("198.18.0.0/16"), ifIndex: 12}}, nil) {
		t.Fatal("half-initialized /16 route must NOT count as routable tunnel")
	}
	// DirectRoute-style /2 route -> must be false
	if ifaceSnapHasRoutableTunnel(utun, []routeEntry{{dst: netip.MustParsePrefix("0.0.0.0/2"), ifIndex: 12}}, nil) {
		t.Fatal("/2 quadrant route must NOT count as routable VPN tunnel")
	}
	// Real 0/1 or 128/1 or default -> true
	if !ifaceSnapHasRoutableTunnel(utun, []routeEntry{{dst: netip.MustParsePrefix("128.0.0.0/1"), ifIndex: 12}}, nil) {
		t.Fatal("128.0.0.0/1 must count as routable tunnel")
	}
	if !ifaceSnapHasRoutableTunnel(utun, nil, []routeEntry{{dst: netip.MustParsePrefix("::/1"), ifIndex: 12}}) {
		t.Fatal("IPv6 ::/1 must count as routable tunnel")
	}
}

func TestDiscoverPopulatesVPNPIDsAndIPsInBothModes(t *testing.T) {
	deps := discoverDeps{
		ifaces: func() []ifaceSnapshot {
			return []ifaceSnapshot{
				{Name: "en0", Index: 5, Flags: net.FlagUp, Addrs: []netip.Prefix{netip.MustParsePrefix("192.168.1.5/24")}},
				{Name: "utun4", Index: 12, Flags: net.FlagUp, Addrs: []netip.Prefix{netip.MustParsePrefix("198.18.0.1/15")}},
			}
		},
		v4Routes: func() []routeEntry {
			return []routeEntry{
				{dst: netip.MustParsePrefix("0.0.0.0/0"), gateway: netip.MustParseAddr("192.168.1.1"), ifIndex: 5},
				{dst: netip.MustParsePrefix("0.0.0.0/1"), ifIndex: 12},
			}
		},
		v6Routes:     func() []routeEntry { return nil },
		vpnPIDs:      func(_ []uint16) []int { return []int{4242, 4243} },
		getDNS:       func(string, ...netip.Addr) []netip.Addr { return nil },
		littleSnitch: func() bool { return false },
	}
	snap := discoverWithDeps("utun9", false, false, deps)
	if snap.PhysicalIP != netip.MustParseAddr("192.168.1.5") || snap.VPNIP != netip.MustParseAddr("198.18.0.1") {
		t.Fatalf("unexpected PhyIP=%v VPNIP=%v", snap.PhysicalIP, snap.VPNIP)
	}
	if len(snap.VPNPIDs) != 2 || snap.VPNPIDs[0] != 4242 {
		t.Fatalf("expected VPNPIDs populated in TUN mode, got %v", snap.VPNPIDs)
	}
}

func TestOrderIndependentStateMachineSettleAndImmediateFlush(t *testing.T) {
	mr := &mockRouteRunner{}
	rm := NewRouteManager(mr)
	rm.SetManagedExemptsPath(filepath.Join(t.TempDir(), "managed_exempts.json"))
	pf := NewPFCoordinator(&mockPFRunner{})

	var armed atomic.Bool
	var armCount atomic.Int32
	var disarmCount atomic.Int32

	var snapMu sync.Mutex
	curSnap := Snapshot{
		ActiveVPN:       ipc.ActiveVPNInfo{Kind: ipc.VPNKindNone},
		PhysicalIF:      "en0",
		PhysicalIfIndex: 5,
		PhysicalGateway: netip.MustParseAddr("192.168.1.1"),
	}

	sm := NewStateMachine(rm, pf, nil, func(s Snapshot) error {
		armCount.Add(1)
		armed.Store(true)
		return nil
	}, func() {
		disarmCount.Add(1)
		armed.Store(false)
	})
	sm.SetUTUNInfo("utun9", "198.19.0.0/16")
	sm.settleQuiet = 120 * time.Millisecond
	sm.settleMax = 450 * time.Millisecond
	sm.transitionGrace = 100 * time.Millisecond
	sm.flushDNSFn = func() {}
	sm.discoverFn = func(string, bool, bool) Snapshot {
		snapMu.Lock()
		defer snapMu.Unlock()
		return curSnap
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sm.StartWatcher(ctx)
	defer sm.StopWatcher()

	// 1. DirectRoute ON before VPN -> stays in standby with enabled=true and no capture routes
	sm.Enable(ctx)
	st, en, _, _, _, _, _, _ := sm.Snapshot()
	if !en || st != ipc.StateStandby || armed.Load() {
		t.Fatalf("expected enabled standby before VPN connects, got state=%s en=%v armed=%v", st, en, armed.Load())
	}

	// 2. VPN connects -> emits rapid events; must NOT arm before quiet window
	utunName := "utun4"
	snapMu.Lock()
	curSnap.ActiveVPN = ipc.ActiveVPNInfo{Kind: ipc.VPNKindHappTun, Name: "Happ", Interface: &utunName}
	curSnap.VPNIfIndex = 12
	curSnap.VPNPIDs = []int{555}
	snapMu.Unlock()

	sm.injectEventCh <- watchSignal{fromSCDynamicStore: false}
	time.Sleep(40 * time.Millisecond)
	if armed.Load() {
		t.Fatal("must wait for quiet-window settle before arming")
	}

	// Wait past settleQuiet (120ms) -> should now be Armed
	deadline := time.Now().Add(600 * time.Millisecond)
	for time.Now().Before(deadline) {
		curSt, _, _, _, _, _, _, _ := sm.Snapshot()
		if armed.Load() && curSt == ipc.StateArmed {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	curSt, _, _, _, _, _, _, _ := sm.Snapshot()
	if !armed.Load() || curSt != ipc.StateArmed {
		t.Fatalf("expected StateMachine to arm after quiet window, got state=%s armed=%v", curSt, armed.Load())
	}

	// 3. In-place VPN node switch via SCDynamicStore -> refreshes VPNPIDs WITHOUT disarming!
	disarmsBefore := disarmCount.Load()
	armsBefore := armCount.Load()
	snapMu.Lock()
	curSnap.VPNPIDs = []int{555, 556}
	curSnap.VPNDNS = []netip.Addr{netip.MustParseAddr("198.18.0.2")}
	snapMu.Unlock()
	sm.injectEventCh <- watchSignal{fromSCDynamicStore: true}
	deadline = time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) && armCount.Load() == armsBefore {
		time.Sleep(10 * time.Millisecond)
	}
	if armCount.Load() == armsBefore {
		t.Fatal("expected SCDynamicStore in-place node switch to refresh onArm")
	}
	if disarmCount.Load() != disarmsBefore {
		t.Fatal("in-place node switch must NOT disarm capture routes")
	}

	// 4. VPN drops -> enters D1 two-phase fail-closed grace window, then disarms cleanly after grace expiry!
	snapMu.Lock()
	curSnap.ActiveVPN = ipc.ActiveVPNInfo{Kind: ipc.VPNKindNone}
	curSnap.VPNIfIndex = 0
	snapMu.Unlock()
	sm.injectEventCh <- watchSignal{fromSCDynamicStore: false}
	deadline = time.Now().Add(300 * time.Millisecond)
	for time.Now().Before(deadline) && !sm.TransitionGraceActive() {
		time.Sleep(5 * time.Millisecond)
	}
	if !sm.TransitionGraceActive() {
		t.Fatal("expected VPN drop to enter two-phase grace window")
	}
	deadline = time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) && armed.Load() {
		time.Sleep(5 * time.Millisecond)
	}
	if armed.Load() {
		t.Fatal("expected clean disarm/flush after grace window expiry")
	}
}

func TestOwnUTUNRouteExcludedFromBusyPrefixesAndUnchangedFromSCIgnored(t *testing.T) {
	deps := discoverDeps{
		ifaces: func() []ifaceSnapshot {
			return []ifaceSnapshot{
				{Name: "en0", Index: 5, Flags: net.FlagUp, Addrs: []netip.Prefix{netip.MustParsePrefix("192.168.0.2/24")}},
				{Name: "utun8", Index: 15, Flags: net.FlagUp, Addrs: []netip.Prefix{netip.MustParsePrefix("198.19.0.1/16")}},
				{Name: "utun11", Index: 18, Flags: net.FlagUp, Addrs: []netip.Prefix{netip.MustParsePrefix("172.16.7.21/22")}},
			}
		},
		v4Routes: func() []routeEntry {
			return []routeEntry{
				{dst: netip.MustParsePrefix("0.0.0.0/0"), gateway: netip.MustParseAddr("192.168.0.1"), ifIndex: 5},
				// DirectRoute's own Fake-IP /16 route on utun8 must NEVER cause a self-collision!
				{dst: netip.MustParsePrefix("198.19.0.0/16"), ifIndex: 15},
				{dst: netip.MustParsePrefix("0.0.0.0/1"), gateway: netip.MustParseAddr("172.16.0.1"), ifIndex: 18},
				{dst: netip.MustParsePrefix("172.16.4.0/22"), gateway: netip.MustParseAddr("172.16.7.21"), ifIndex: 18},
			}
		},
		v6Routes:     func() []routeEntry { return nil },
		hasOpenVPN:   func() bool { return true },
		getDNS:       func(string, ...netip.Addr) []netip.Addr { return nil },
		littleSnitch: func() bool { return false },
	}
	snap := discoverWithDeps("utun8", false, false, deps)
	if snap.ActiveVPN.Kind != ipc.VPNKindOpenVPN {
		t.Fatalf("expected OpenVPN classification, got %v (%s)", snap.ActiveVPN.Kind, snap.ActiveVPN.Name)
	}
	ownPfx := netip.MustParsePrefix("198.19.0.0/16")
	for _, b := range snap.BusyPrefixes {
		if b.Overlaps(ownPfx) {
			t.Fatalf("own utun8 Fake-IP prefix %s leaked into BusyPrefixes: %v", ownPfx, snap.BusyPrefixes)
		}
	}

	// Verify fromSC without target changes does not re-arm in StateArmed
	mr := &mockRouteRunner{}
	rm := NewRouteManager(mr)
	pf := NewPFCoordinator(&mockPFRunner{})
	var armCount atomic.Int32
	sm := NewStateMachine(rm, pf, nil, func(Snapshot) error {
		armCount.Add(1)
		return nil
	}, nil)
	sm.SetUTUNInfo("utun8", "198.19.0.0/16")
	sm.discoverFn = func(string, bool, bool) Snapshot { return snap }
	ctx := context.Background()
	sm.Enable(ctx)
	before := armCount.Load()
	needSettle, refreshNow := sm.handleTransitionEvent(ctx, true, false)
	if needSettle || refreshNow || armCount.Load() != before {
		t.Fatalf("unchanged fromSC event must not re-reconcile (needSettle=%v refreshNow=%v arms=%d->%d)", needSettle, refreshNow, before, armCount.Load())
	}
}

func TestOpenVPNSetupDNSFallbackAndGatewayExclusion(t *testing.T) {
	var excluded []netip.Addr
	deps := discoverDeps{
		ifaces: func() []ifaceSnapshot {
			return []ifaceSnapshot{
				{Name: "en0", Index: 5, Flags: net.FlagUp, Addrs: []netip.Prefix{netip.MustParsePrefix("192.168.0.2/24")}},
				{Name: "utun11", Index: 18, Flags: net.FlagUp, Addrs: []netip.Prefix{netip.MustParsePrefix("172.16.7.21/22")}},
			}
		},
		v4Routes: func() []routeEntry {
			return []routeEntry{
				{dst: netip.MustParsePrefix("0.0.0.0/0"), gateway: netip.MustParseAddr("192.168.0.1"), ifIndex: 5},
				{dst: netip.MustParsePrefix("0.0.0.0/1"), gateway: netip.MustParseAddr("172.16.0.1"), ifIndex: 18},
				{dst: netip.MustParsePrefix("172.16.4.0/22"), gateway: netip.MustParseAddr("172.16.7.21"), ifIndex: 18},
			}
		},
		v6Routes:   func() []routeEntry { return nil },
		hasOpenVPN: func() bool { return true },
		getDNS: func(ifName string, _ ...netip.Addr) []netip.Addr {
			if ifName == "en0" {
				return []netip.Addr{netip.MustParseAddr("192.168.0.1"), netip.MustParseAddr("1.1.1.1")}
			}
			// OpenVPN Connect does not bind State:/.../DNS to utun11
			return nil
		},
		getSetupDNS: func(ex ...netip.Addr) []netip.Addr {
			excluded = append(excluded, ex...)
			exSet := make(map[netip.Addr]struct{}, len(ex))
			for _, ip := range ex {
				exSet[ip] = struct{}{}
			}
			var out []netip.Addr
			for _, cand := range []string{"192.168.0.1", "8.8.8.8", "1.1.1.1"} {
				ip := netip.MustParseAddr(cand)
				if _, skip := exSet[ip]; !skip {
					out = append(out, ip)
				}
			}
			return out
		},
		littleSnitch: func() bool { return false },
	}

	snap := discoverWithDeps("utun8", false, false, deps)
	if len(snap.VPNDNS) != 2 || snap.VPNDNS[0] != netip.MustParseAddr("8.8.8.8") || snap.VPNDNS[1] != netip.MustParseAddr("1.1.1.1") {
		t.Fatalf("expected OpenVPN Setup DNS fallback [8.8.8.8 1.1.1.1], got %v (excluded=%v)", snap.VPNDNS, excluded)
	}
}

type threadSafePFRunner struct {
	mu           sync.Mutex
	enabled      bool
	anchors      []string
	queryCalls   int
	installCalls int
	installIFs   []string
	removeCalls  int
	queryDelay   time.Duration
	onQuery      func(call int)
}

func (m *threadSafePFRunner) QueryInfo(context.Context) (bool, []string, error) {
	m.mu.Lock()
	m.queryCalls++
	call := m.queryCalls
	delay := m.queryDelay
	hook := m.onQuery
	m.mu.Unlock()

	if delay > 0 {
		time.Sleep(delay)
	}
	if hook != nil {
		hook(call)
	}

	m.mu.Lock()
	en := m.enabled
	anc := append([]string(nil), m.anchors...)
	m.mu.Unlock()
	return en, anc, nil
}

func (m *threadSafePFRunner) InstallBypassAnchor(_ context.Context, phyIF string, _ string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.installCalls++
	m.installIFs = append(m.installIFs, phyIF)
	if !strings.Contains(strings.Join(m.anchors, ","), DirectBypassAnchor) {
		m.anchors = append(m.anchors, DirectBypassAnchor)
	}
	return nil
}

func (m *threadSafePFRunner) RemoveBypassAnchor(context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.removeCalls++
	var kept []string
	for _, a := range m.anchors {
		if a != DirectBypassAnchor {
			kept = append(kept, a)
		}
	}
	m.anchors = kept
	return nil
}

func (m *threadSafePFRunner) counts() (queries, installs int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.queryCalls, m.installCalls
}

func TestPFCoordinatorSingleflightBackoffAndCacheInvalidation(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 19, 1, 0, 0, 0, time.UTC)
	var nowMu sync.Mutex

	runner := &threadSafePFRunner{
		enabled:    true,
		anchors:    []string{},
		queryDelay: 25 * time.Millisecond,
	}
	// Simulate AmneziaVPN anchor appearing right as dr_bypass is installed
	runner.onQuery = func(call int) {
		if call >= 2 {
			runner.mu.Lock()
			hasAmn := false
			for _, a := range runner.anchors {
				if a == "amn" {
					hasAmn = true
				}
			}
			if !hasAmn {
				runner.anchors = append(runner.anchors, "amn")
			}
			runner.mu.Unlock()
		}
	}

	coord := NewPFCoordinator(runner)
	coord.nowFn = func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}
	var statusUpdates atomic.Int32
	coord.SetOnStatusChange(func(active, amn, inst bool) {
		statusUpdates.Add(1)
	})

	// 1. Singleflight: 8 concurrent EPERM calls produce 1 install + 1 post-install amn refresh
	var wg sync.WaitGroup
	var installedCount atomic.Int32
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			inst, en, err := coord.HandleDirectEPERM(ctx, "en0")
			if err != nil || !en {
				t.Errorf("unexpected EPERM result: inst=%v en=%v err=%v", inst, en, err)
			}
			if inst {
				installedCount.Add(1)
			}
		}()
	}
	wg.Wait()

	q, inst := runner.counts()
	if q != 2 || inst != 1 || installedCount.Load() != 8 {
		t.Fatalf("expected singleflight (queries=2 installs=1 waiters=8), got q=%d inst=%d waiters=%d", q, inst, installedCount.Load())
	}
	if pfAct, amn, ancInst := coord.Snapshot(); !pfAct || !amn || !ancInst {
		t.Fatalf("expected post-install refresh to capture amnAnchor, got active=%v amn=%v installed=%v", pfAct, amn, ancInst)
	}
	if statusUpdates.Load() == 0 {
		t.Fatal("expected onStatusChange notification after HandleDirectEPERM")
	}

	// 2. dr_bypass is already present -> backs off 5s -> 15s -> 60s
	runner.queryDelay = 0
	qBefore, _ := runner.counts()
	if _, _, _ = coord.HandleDirectEPERM(ctx, "en0"); true {
		qAfter, instAfter := runner.counts()
		if qAfter != qBefore+1 || instAfter != 1 {
			t.Fatalf("expected 1 probe verifying dr_bypass present without reinstall, got q=%d->%d inst=%d", qBefore, qAfter, instAfter)
		}
	}
	// Within 5s backoff -> 0 extra queries
	nowMu.Lock()
	now = now.Add(4 * time.Second)
	nowMu.Unlock()
	_, _, _ = coord.HandleDirectEPERM(ctx, "en0")
	if qNow, _ := runner.counts(); qNow != qBefore+1 {
		t.Fatalf("expected backoff to suppress query within 5s, got q=%d->%d", qBefore+1, qNow)
	}

	// After 5s -> probes once, enters 15s backoff
	nowMu.Lock()
	now = now.Add(2 * time.Second)
	nowMu.Unlock()
	_, _, _ = coord.HandleDirectEPERM(ctx, "en0")
	if qNow, _ := runner.counts(); qNow != qBefore+2 {
		t.Fatalf("expected probe after 5s backoff, got q=%d->%d", qBefore+1, qNow)
	}
	nowMu.Lock()
	now = now.Add(14 * time.Second)
	nowMu.Unlock()
	_, _, _ = coord.HandleDirectEPERM(ctx, "en0")
	if qNow, _ := runner.counts(); qNow != qBefore+2 {
		t.Fatalf("expected 15s backoff to suppress query at +14s, got q=%d->%d", qBefore+2, qNow)
	}

	// After 15s -> probes once, enters 60s backoff
	nowMu.Lock()
	now = now.Add(2 * time.Second)
	nowMu.Unlock()
	_, _, _ = coord.HandleDirectEPERM(ctx, "en0")
	if qNow, _ := runner.counts(); qNow != qBefore+3 {
		t.Fatalf("expected probe after 15s backoff, got q=%d->%d", qBefore+2, qNow)
	}
	nowMu.Lock()
	now = now.Add(59 * time.Second)
	nowMu.Unlock()
	_, _, _ = coord.HandleDirectEPERM(ctx, "en0")
	if qNow, _ := runner.counts(); qNow != qBefore+3 {
		t.Fatalf("expected 60s backoff to suppress query at +59s, got q=%d->%d", qBefore+3, qNow)
	}

	// 3. ResetEPERMBackoff + external PF reload wiping dr_bypass -> invalidates cache & reinstalls
	runner.mu.Lock()
	runner.anchors = []string{"amn"}
	runner.mu.Unlock()
	coord.ResetEPERMBackoff()
	reinstalled, _, err := coord.HandleDirectEPERM(ctx, "en0")
	if err != nil || !reinstalled {
		t.Fatalf("expected reinstall after ResetEPERMBackoff and wiped dr_bypass, got reinstalled=%v err=%v", reinstalled, err)
	}
	if _, instAfter := runner.counts(); instAfter != 2 {
		t.Fatalf("expected 2 total installs, got %d", instAfter)
	}

	// 4. PF disabled backoff
	offRunner := &threadSafePFRunner{enabled: false}
	offCoord := NewPFCoordinator(offRunner)
	offCoord.nowFn = func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}
	_, _, _ = offCoord.HandleDirectEPERM(ctx, "en0")
	_, _, _ = offCoord.HandleDirectEPERM(ctx, "en0")
	if qOff, iOff := offRunner.counts(); qOff != 1 || iOff != 0 {
		t.Fatalf("expected PF-disabled backoff to cap queries at 1, got q=%d inst=%d", qOff, iOff)
	}
}

func TestPFCoordinatorSyncBypassAnchorOnPhyIFChange(t *testing.T) {
	ctx := context.Background()
	runner := &threadSafePFRunner{enabled: true, anchors: []string{"amn"}}
	coord := NewPFCoordinator(runner)

	// Not installed yet -> no-op
	synced, err := coord.SyncBypassAnchorIfInstalled(ctx, "en1")
	if err != nil || synced {
		t.Fatalf("expected no-op before dr_bypass is installed, got synced=%v err=%v", synced, err)
	}
	if q, inst := runner.counts(); q != 0 || inst != 0 {
		t.Fatalf("expected 0 calls when not installed, got q=%d inst=%d", q, inst)
	}

	// Install on en0
	if inst, _, err := coord.HandleDirectEPERM(ctx, "en0"); err != nil || !inst {
		t.Fatalf("initial install failed: inst=%v err=%v", inst, err)
	}
	// Same phyIF -> no-op
	if synced, err := coord.SyncBypassAnchorIfInstalled(ctx, "en0"); err != nil || synced {
		t.Fatalf("expected no-op on unchanged phyIF, got synced=%v err=%v", synced, err)
	}
	// Switch to en1 -> re-sync!
	if synced, err := coord.SyncBypassAnchorIfInstalled(ctx, "en1"); err != nil || !synced {
		t.Fatalf("expected re-sync on en0->en1, got synced=%v err=%v", synced, err)
	}
	runner.mu.Lock()
	ifs := append([]string(nil), runner.installIFs...)
	runner.mu.Unlock()
	if len(ifs) != 2 || ifs[0] != "en0" || ifs[1] != "en1" {
		t.Fatalf("expected installs [en0 en1], got %v", ifs)
	}

	// PF turned off before next phyIF change -> clears anchorInstalled without reinstalling
	runner.mu.Lock()
	runner.enabled = false
	runner.mu.Unlock()
	if synced, err := coord.SyncBypassAnchorIfInstalled(ctx, "en2"); err != nil || synced {
		t.Fatalf("expected no reinstall when PF disabled, got synced=%v err=%v", synced, err)
	}
	if _, _, ancInst := coord.Snapshot(); ancInst {
		t.Fatal("expected anchorInstalled cleared when PF turned off")
	}
}

func TestSinglePassDiscoverAndClassifyPriority(t *testing.T) {
	var listProcsCalls int
	var proxyScanCalls int
	tunUp := true

	deps := discoverDeps{
		ifaces: func() []ifaceSnapshot {
			out := []ifaceSnapshot{
				{Name: "en0", Index: 5, Flags: net.FlagUp, Addrs: []netip.Prefix{netip.MustParsePrefix("192.168.1.5/24")}},
			}
			if tunUp {
				out = append(out, ifaceSnapshot{
					Name:  "utun4",
					Index: 12,
					Flags: net.FlagUp,
					Addrs: []netip.Prefix{netip.MustParsePrefix("198.18.0.1/15")},
				})
			}
			return out
		},
		v4Routes: func() []routeEntry {
			out := []routeEntry{{dst: netip.MustParsePrefix("0.0.0.0/0"), gateway: netip.MustParseAddr("192.168.1.1"), ifIndex: 5}}
			if tunUp {
				out = append(out, routeEntry{dst: netip.MustParsePrefix("0.0.0.0/1"), ifIndex: 12})
			}
			return out
		},
		v6Routes: func() []routeEntry { return nil },
		listProcs: func() ([]darwin.ProcessInfo, error) {
			listProcsCalls++
			return []darwin.ProcessInfo{
				{PID: 201, Name: "openvpn", Path: "/Applications/OpenVPN Connect.app/Contents/MacOS/openvpn"},
				{PID: 302, Name: "Little Snitch Agent", Path: "/Library/Little Snitch/Little Snitch Agent"},
			}, nil
		},
		proxyScan: func(_ []uint16) (uint16, int, string, []netip.Addr, error) {
			proxyScanCalls++
			return 10808, 777, "Tunnel", []netip.Addr{netip.MustParseAddr("9.9.9.9"), netip.MustParseAddr("1.1.1.1")}, nil
		},
		globalProxies: func() []darwin.GlobalProxyEntry {
			return []darwin.GlobalProxyEntry{{Kind: "socks", Host: "127.0.0.1", Port: 10808}}
		},
		probeProxy: func(port uint16) bool { return port == 10808 },
		getDNS:     func(string, ...netip.Addr) []netip.Addr { return nil },
	}

	// 1. TUN active with stale amnAnchor and pfActive=false:
	//    - listProcs called ONCE
	//    - proxyScan NOT called (TUN > Proxy)
	//    - Happ 198.18.0.0/15 beats amnAnchor
	//    - KillSwitchActive is false because pfActive is false
	snap := discoverWithDeps("utun9", false, true, deps)
	if listProcsCalls != 1 {
		t.Fatalf("expected single-pass listProcs=1, got %d", listProcsCalls)
	}
	if proxyScanCalls != 0 {
		t.Fatalf("expected 0 proxyScan calls in TUN mode, got %d", proxyScanCalls)
	}
	if snap.ActiveVPN.Kind != ipc.VPNKindHappTun || snap.ActiveVPN.KillSwitchActive {
		t.Fatalf("expected Happ TUN with KillSwitchActive=false, got %+v", snap.ActiveVPN)
	}
	if !snap.LittleSnitch {
		t.Fatal("expected LittleSnitch detected from single-pass listProcs")
	}
	if len(snap.VPNPIDs) != 1 || snap.VPNPIDs[0] != 201 {
		t.Fatalf("expected openvpn PID 201 from single-pass listProcs, got %v", snap.VPNPIDs)
	}

	// 2. TUN teardown -> proxyScan runs immediately and ProxyRemoteIPs are sorted!
	tunUp = false
	snap2 := discoverWithDeps("utun9", false, false, deps)
	if proxyScanCalls != 1 {
		t.Fatalf("expected immediate proxyScan on TUN teardown, got %d", proxyScanCalls)
	}
	if snap2.ActiveVPN.Kind != ipc.VPNKindHappProxy || len(snap2.ProxyRemoteIPs) != 2 || snap2.ProxyRemoteIPs[0] != netip.MustParseAddr("1.1.1.1") {
		t.Fatalf("unexpected proxy fallback snap: %+v peers=%v", snap2.ActiveVPN, snap2.ProxyRemoteIPs)
	}

	// 3. Classify priority check: OpenVPN beats stale amnAnchor; pfActive+amnAnchor classifies Amnezia when no stronger signal.
	if k, _ := classifyVPNInterfaceWithSignals("utun5", []netip.Prefix{netip.MustParsePrefix("172.16.0.2/24")}, true, true, true, false); k != ipc.VPNKindOpenVPN {
		t.Fatalf("expected OpenVPN to beat amnAnchor, got %v", k)
	}
	if k, _ := classifyVPNInterfaceWithSignals("utun5", []netip.Prefix{netip.MustParsePrefix("10.8.0.2/24")}, true, true, false, false); k != ipc.VPNKindAmnezia {
		t.Fatalf("expected Amnezia when pfActive && amnAnchor and no stronger signal, got %v", k)
	}
	if k, _ := classifyVPNInterfaceWithSignals("utun5", []netip.Prefix{netip.MustParsePrefix("10.8.0.2/24")}, false, true, false, false); k != ipc.VPNKindOther {
		t.Fatalf("expected VPNKindOther when pfActive==false and only amnAnchor present, got %v", k)
	}
}

func TestFourStatePollingPolicy(t *testing.T) {
	mr := &mockRouteRunner{}
	rm := NewRouteManager(mr)
	rm.SetManagedExemptsPath(filepath.Join(t.TempDir(), "managed_exempts.json"))
	pfRunner := &threadSafePFRunner{enabled: false}
	pf := NewPFCoordinator(pfRunner)

	var (
		discoverCalls atomic.Int32
		proxyCalls    atomic.Int32
		pidSweepCalls atomic.Int32
		epochBumps    atomic.Int32
		mu            sync.Mutex
		curSnap       = Snapshot{
			ActiveVPN:       ipc.ActiveVPNInfo{Kind: ipc.VPNKindNone},
			PhysicalIF:      "en0",
			PhysicalIfIndex: 5,
			PhysicalGateway: netip.MustParseAddr("192.168.1.1"),
		}
		proxyPort  uint16
		proxyPID   = 500
		proxyPeers = []netip.Addr{netip.MustParseAddr("203.0.113.10")}
	)

	sm := NewStateMachine(rm, pf, nil, func(Snapshot) error { return nil }, nil)
	sm.SetUTUNInfo("utun9", "198.19.0.0/16")
	sm.eventDebounce = 30 * time.Millisecond
	sm.settleQuiet = 40 * time.Millisecond
	sm.settleMax = 120 * time.Millisecond
	sm.tunRecheckDelay = 80 * time.Millisecond
	sm.pfSweepActive = 90 * time.Millisecond
	sm.pfSweepUI = 60 * time.Millisecond
	sm.proxyWaitFast = 50 * time.Millisecond
	sm.proxyWaitSlow = 120 * time.Millisecond
	sm.proxyWaitFastDur = 10 * time.Second
	sm.proxyActiveInt = 50 * time.Millisecond
	sm.pidSweepInt = 70 * time.Millisecond
	sm.SetOnPolicyEpochBump(func(string) { epochBumps.Add(1) })
	sm.discoverFn = func(string, bool, bool) Snapshot {
		discoverCalls.Add(1)
		mu.Lock()
		defer mu.Unlock()
		return curSnap
	}
	sm.proxyScanFn = func([]uint16) (uint16, int, string, []netip.Addr, error) {
		proxyCalls.Add(1)
		mu.Lock()
		defer mu.Unlock()
		return proxyPort, proxyPID, "Tunnel", append([]netip.Addr(nil), proxyPeers...), nil
	}
	sm.listProcsFn = func() ([]darwin.ProcessInfo, error) {
		pidSweepCalls.Add(1)
		return []darwin.ProcessInfo{{PID: 701, Name: "Tunnel"}}, nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sm.StartWatcher(ctx)
	defer sm.StopWatcher()

	// 1. Standby: 0 polls even on injected events!
	sm.injectEventCh <- watchSignal{fromSCDynamicStore: false}
	time.Sleep(160 * time.Millisecond)
	q0, _ := pfRunner.counts()
	if q0 != 0 || discoverCalls.Load() != 0 || proxyCalls.Load() != 0 || pidSweepCalls.Load() != 0 {
		t.Fatalf("Standby must perform 0 polls, got pf=%d discover=%d proxy=%d pidSweep=%d", q0, discoverCalls.Load(), proxyCalls.Load(), pidSweepCalls.Load())
	}

	// 2. Armed + WaitingForVPN: proxy scan runs; 0 periodic pfctl after entry
	sm.Enable(ctx)
	qAfterEnable, _ := pfRunner.counts()
	time.Sleep(160 * time.Millisecond)
	qWaitEnd, _ := pfRunner.counts()
	if qWaitEnd != qAfterEnable {
		t.Fatalf("WaitingForVPN must do 0 periodic pfctl, got %d -> %d", qAfterEnable, qWaitEnd)
	}
	if proxyCalls.Load() < 2 {
		t.Fatalf("expected fast proxy scanning in WaitingForVPN, got %d", proxyCalls.Load())
	}

	// 3. Armed + Active TUN (PF off, UI closed):
	//    - one-shot +tunRecheckDelay PF check fires once
	//    - 0 proxy scans
	//    - pidSafetySweep runs
	//    - after one-shot, 0 additional periodic pfctl calls!
	utun4 := "utun4"
	mu.Lock()
	curSnap.ActiveVPN = ipc.ActiveVPNInfo{Kind: ipc.VPNKindHappTun, Name: "Happ", Interface: &utun4}
	curSnap.VPNIfIndex = 12
	curSnap.VPNPIDs = []int{701}
	mu.Unlock()
	proxyBeforeTUN := proxyCalls.Load()
	sm.Reconcile(ctx)
	qAfterTUNEntry, _ := pfRunner.counts()
	proxyAfterTUNEntry := proxyCalls.Load()
	_ = proxyBeforeTUN

	// Wait past tunRecheckDelay (80ms) + two extra sweep intervals (220ms total)
	time.Sleep(240 * time.Millisecond)
	qAfterRecheck, _ := pfRunner.counts()
	if qAfterRecheck != qAfterTUNEntry+1 {
		t.Fatalf("expected exactly 1 one-shot PF re-check after TUN-up (PF off, UI closed), got %d -> %d", qAfterTUNEntry, qAfterRecheck)
	}
	if proxyCalls.Load() != proxyAfterTUNEntry {
		t.Fatalf("expected 0 proxy scans in Active TUN mode, got %d -> %d", proxyAfterTUNEntry, proxyCalls.Load())
	}
	if pidSweepCalls.Load() == 0 {
		t.Fatal("expected pidSafetySweep to run in Active TUN mode")
	}

	// Opening UI in Active TUN enables pfSweepUI
	sm.SetUIActive(true)
	time.Sleep(150 * time.Millisecond)
	qWithUI, _ := pfRunner.counts()
	if qWithUI <= qAfterRecheck {
		t.Fatalf("expected periodic PF sweep when uiActive=true, got %d -> %d", qAfterRecheck, qWithUI)
	}
	sm.SetUIActive(false)

	// 4. Armed + Active Proxy: 0 periodic pfctl; proxy scan catches peer rotation & disconnect
	p := 10808
	mu.Lock()
	curSnap.ActiveVPN = ipc.ActiveVPNInfo{Kind: ipc.VPNKindHappProxy, Name: "Happ (Proxy)", ProxyPort: &p}
	curSnap.VPNIfIndex = 0
	curSnap.ProxyPID = proxyPID
	curSnap.ProxyRemoteIPs = append([]netip.Addr(nil), proxyPeers...)
	proxyPort = 10808
	mu.Unlock()
	sm.Reconcile(ctx)
	qProxyEntry, _ := pfRunner.counts()
	epBeforeRot := epochBumps.Load()

	// Rotate proxy peer IP
	mu.Lock()
	proxyPeers = []netip.Addr{netip.MustParseAddr("198.51.100.77")}
	mu.Unlock()
	deadline := time.Now().Add(400 * time.Millisecond)
	for time.Now().Before(deadline) && epochBumps.Load() == epBeforeRot {
		time.Sleep(10 * time.Millisecond)
	}
	if epochBumps.Load() == epBeforeRot {
		t.Fatal("expected proxy peer rotation to bump PolicyEpoch")
	}
	if qNow, _ := pfRunner.counts(); qNow != qProxyEntry {
		t.Fatalf("expected 0 periodic pfctl in Active Proxy mode, got %d -> %d", qProxyEntry, qNow)
	}

	// In-process proxy disconnect (port == 0)
	mu.Lock()
	proxyPort = 0
	curSnap.ActiveVPN = ipc.ActiveVPNInfo{Kind: ipc.VPNKindNone}
	mu.Unlock()
	deadline = time.Now().Add(400 * time.Millisecond)
	for time.Now().Before(deadline) {
		_, _, s, _, _, _, _, _ := sm.Snapshot()
		if s.ActiveVPN.Kind == ipc.VPNKindNone {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	_, _, sAfter, _, _, _, _, _ := sm.Snapshot()
	if sAfter.ActiveVPN.Kind != ipc.VPNKindNone {
		t.Fatalf("expected in-process proxy disconnect to clear ActiveVPN, got %+v", sAfter.ActiveVPN)
	}
}

func TestDebouncedSingleReconcileOnEventBurst(t *testing.T) {
	mr := &mockRouteRunner{}
	rm := NewRouteManager(mr)
	rm.SetManagedExemptsPath(filepath.Join(t.TempDir(), "managed_exempts.json"))
	pfRunner := &threadSafePFRunner{enabled: false}
	pf := NewPFCoordinator(pfRunner)

	utun4 := "utun4"
	var (
		discoverCalls atomic.Int32
		mu            sync.Mutex
		curSnap       = Snapshot{
			ActiveVPN:       ipc.ActiveVPNInfo{Kind: ipc.VPNKindHappTun, Name: "Happ", Interface: &utun4},
			PhysicalIF:      "en0",
			PhysicalIfIndex: 5,
			PhysicalGateway: netip.MustParseAddr("192.168.1.1"),
			VPNIfIndex:      12,
			VPNPIDs:         []int{400},
		}
	)

	sm := NewStateMachine(rm, pf, nil, func(Snapshot) error { return nil }, nil)
	sm.SetUTUNInfo("utun9", "198.19.0.0/16")
	sm.eventDebounce = 150 * time.Millisecond
	sm.tunRecheckDelay = 5 * time.Second
	sm.pidSweepInt = 5 * time.Second
	sm.discoverFn = func(string, bool, bool) Snapshot {
		discoverCalls.Add(1)
		mu.Lock()
		defer mu.Unlock()
		return curSnap
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sm.StartWatcher(ctx)
	defer sm.StopWatcher()

	sm.Enable(ctx)
	// Wait past routes.RecentlyMutated(500ms) self-mutation suppression window from Enable's route install.
	time.Sleep(520 * time.Millisecond)
	qBefore, _ := pfRunner.counts()
	dBefore := discoverCalls.Load()

	// Mutate target and send burst of 5 events inside debounce window.
	mu.Lock()
	curSnap.VPNPIDs = []int{400, 401}
	mu.Unlock()
	for i := 0; i < 5; i++ {
		sm.injectEventCh <- watchSignal{fromSCDynamicStore: i%2 == 0}
		time.Sleep(10 * time.Millisecond)
	}

	// Wait past 150ms debounce.
	time.Sleep(240 * time.Millisecond)
	qAfter, _ := pfRunner.counts()
	dAfter := discoverCalls.Load()
	if qAfter != qBefore+1 || dAfter != dBefore+1 {
		t.Fatalf("expected debounced burst to run exactly 1 pf.Refresh and 1 discover, got pf=%d->%d discover=%d->%d", qBefore, qAfter, dBefore, dAfter)
	}

	// NotifyPIDExit schedules a debounced liveness check without wiping UDP NAT via PolicyEpoch bump.
	ep0 := sm.PolicyEpoch()
	sm.NotifyPIDExit(401)
	if sm.PolicyEpoch() != ep0 {
		t.Fatalf("expected NotifyPIDExit NOT to blindly bump PolicyEpoch, got %d -> %d", ep0, sm.PolicyEpoch())
	}
}

func TestMultiUTUNDeterministicElection(t *testing.T) {
	ifaces := []ifaceSnapshot{
		{Name: "en0", Index: 4, Flags: net.FlagUp, Addrs: []netip.Prefix{netip.MustParsePrefix("192.168.1.10/24")}},
		{Name: "utun2", Index: 10, Flags: net.FlagUp, Addrs: []netip.Prefix{netip.MustParsePrefix("10.8.0.2/24")}},
		{Name: "utun5", Index: 15, Flags: net.FlagUp, Addrs: []netip.Prefix{netip.MustParsePrefix("172.16.0.2/24")}},
		{Name: "utun8", Index: 20, Flags: net.FlagUp, Addrs: []netip.Prefix{netip.MustParsePrefix("198.18.0.2/15")}},
	}
	v4 := []routeEntry{
		{dst: netip.MustParsePrefix("0.0.0.0/0"), gateway: netip.MustParseAddr("192.168.1.1"), ifIndex: 4},
		{dst: netip.MustParsePrefix("0.0.0.0/1"), ifIndex: 10},
		{dst: netip.MustParsePrefix("0.0.0.0/1"), ifIndex: 15},
		{dst: netip.MustParsePrefix("128.0.0.0/1"), ifIndex: 15},
		{dst: netip.MustParsePrefix("0.0.0.0/1"), ifIndex: 20},
		{dst: netip.MustParsePrefix("128.0.0.0/1"), ifIndex: 20},
	}

	// Tier 1: PrimaryInterface wins
	deps := discoverDeps{
		ifaces:        func() []ifaceSnapshot { return ifaces },
		v4Routes:      func() []routeEntry { return v4 },
		v6Routes:      func() []routeEntry { return nil },
		primaryIface:  func() string { return "utun2" },
		svcIPv4Ifaces: func() []string { return []string{"utun5"} },
		listProcs: func() ([]darwin.ProcessInfo, error) {
			return []darwin.ProcessInfo{
				{PID: 101, Name: "openvpn"},
				{PID: 202, Name: "amneziavpn-service"},
				{PID: 303, Name: "Tunnel"},
			}, nil
		},
		utunOwnerPID: func(name string) (int, bool) {
			if name == "utun2" {
				return 202, true
			}
			return 0, false
		},
	}
	snap := discoverWithDeps("utun9", false, false, deps)
	if snap.ActiveVPN.Interface == nil || *snap.ActiveVPN.Interface != "utun2" {
		t.Fatalf("expected PrimaryInterface utun2 elected, got %+v", snap.ActiveVPN)
	}
	if snap.ActiveVPN.Kind != ipc.VPNKindAmnezia {
		t.Fatalf("expected utun2 owner PID 202 (amneziavpn-service) to classify as Amnezia, got %s", snap.ActiveVPN.Kind)
	}

	// Tier 2: Service IPv4 wins when PrimaryInterface is empty/physical
	deps.primaryIface = func() string { return "en0" }
	deps.utunOwnerPID = func(name string) (int, bool) {
		if name == "utun5" {
			return 101, true
		}
		return 0, false
	}
	snap2 := discoverWithDeps("utun9", false, false, deps)
	if snap2.ActiveVPN.Interface == nil || *snap2.ActiveVPN.Interface != "utun5" {
		t.Fatalf("expected Service IPv4 utun5 elected, got %+v", snap2.ActiveVPN)
	}
	if snap2.ActiveVPN.Kind != ipc.VPNKindOpenVPN {
		t.Fatalf("expected utun5 owner PID 101 (openvpn) to classify as OpenVPN, got %s", snap2.ActiveVPN.Kind)
	}

	// Tier 3: Dual 0/1+128/1 with newer index wins when no Primary/Service matches
	deps.svcIPv4Ifaces = nil
	snap3 := discoverWithDeps("utun9", false, false, deps)
	if snap3.ActiveVPN.Interface == nil || *snap3.ActiveVPN.Interface != "utun8" {
		t.Fatalf("expected dual 0/1+128/1 newer index utun8 elected, got %+v", snap3.ActiveVPN)
	}
}

func TestTwoPhaseGraceWindowAndTransitionEpochRace(t *testing.T) {
	mr := &mockRouteRunner{}
	rm := NewRouteManager(mr)
	rm.SetManagedExemptsPath(filepath.Join(t.TempDir(), "managed_exempts.json"))
	pf := NewPFCoordinator(&threadSafePFRunner{enabled: false})

	utun4 := "utun4"
	var mu sync.Mutex
	curSnap := Snapshot{
		ActiveVPN:       ipc.ActiveVPNInfo{Kind: ipc.VPNKindHappTun, Name: "Happ", Interface: &utun4},
		PhysicalIF:      "en0",
		PhysicalIfIndex: 5,
		PhysicalGateway: netip.MustParseAddr("192.168.1.1"),
		VPNIfIndex:      12,
		VPNPIDs:         []int{400},
	}
	var transStates []bool
	var disarmCalls atomic.Int32
	sm := NewStateMachine(rm, pf, nil, func(Snapshot) error {
		smSetUTUN := "utun9"
		_ = smSetUTUN
		return nil
	}, func() {
		disarmCalls.Add(1)
	})
	sm.SetUTUNInfo("utun9", "100.126.0.0/16")
	sm.transitionGrace = 120 * time.Millisecond
	sm.flushDNSFn = func() {}
	sm.SetOnTransitionChange(func(transitioning bool, _ Snapshot) {
		mu.Lock()
		transStates = append(transStates, transitioning)
		mu.Unlock()
	})
	sm.discoverFn = func(string, bool, bool) Snapshot {
		mu.Lock()
		defer mu.Unlock()
		return curSnap
	}

	ctx := context.Background()
	sm.Enable(ctx)
	if st, _, _, _, _, _, _, _ := sm.Snapshot(); st != ipc.StateArmed {
		t.Fatalf("expected StateArmed, got %s", st)
	}

	// Drop VPN -> must enter grace window WITHOUT disarming/flushing
	mu.Lock()
	curSnap.ActiveVPN = ipc.ActiveVPNInfo{Kind: ipc.VPNKindNone}
	curSnap.VPNIfIndex = 0
	mu.Unlock()
	sm.handleTransitionEvent(ctx, false, false)

	if !sm.TransitionGraceActive() {
		t.Fatal("expected TransitionGraceActive=true on drop from Armed")
	}
	if disarmCalls.Load() != 0 {
		t.Fatalf("must NOT disarm during grace window, got %d disarms", disarmCalls.Load())
	}
	staleEpoch := sm.TransitionEpoch()

	// Re-arm BEFORE grace expires -> must cancel stale teardown via transitionEpoch
	utun5 := "utun5"
	mu.Lock()
	curSnap.ActiveVPN = ipc.ActiveVPNInfo{Kind: ipc.VPNKindOpenVPN, Name: "OpenVPN", Interface: &utun5}
	curSnap.VPNIfIndex = 13
	mu.Unlock()
	sm.Reconcile(ctx)
	if sm.TransitionGraceActive() {
		t.Fatal("expected TransitionGraceActive=false after re-arm")
	}

	// Simulate delayed stale grace timer firing with old epoch -> MUST be a no-op!
	sm.handleTransitionGraceExpired(ctx, staleEpoch)
	if st, _, _, _, _, _, _, _ := sm.Snapshot(); st != ipc.StateArmed {
		t.Fatalf("stale grace teardown clobbered concurrent re-arm: state=%s", st)
	}
	if disarmCalls.Load() != 0 {
		t.Fatalf("stale grace teardown must not call onDisarm, got %d", disarmCalls.Load())
	}

	// Now drop again and let grace expire cleanly -> ordered Standby teardown
	mu.Lock()
	curSnap.ActiveVPN = ipc.ActiveVPNInfo{Kind: ipc.VPNKindNone}
	curSnap.VPNIfIndex = 0
	mu.Unlock()
	sm.handleTransitionEvent(ctx, false, false)
	time.Sleep(220 * time.Millisecond)
	if st, _, _, _, _, _, _, _ := sm.Snapshot(); st != ipc.StateStandby {
		t.Fatalf("expected StateStandby after grace expiry, got %s", st)
	}
	if disarmCalls.Load() == 0 {
		t.Fatal("expected onDisarm after grace expiry")
	}
}

func TestStateRetryingRecovery(t *testing.T) {
	mr := &mockRouteRunner{}
	rm := NewRouteManager(mr)
	rm.SetManagedExemptsPath(filepath.Join(t.TempDir(), "managed_exempts.json"))
	pf := NewPFCoordinator(&threadSafePFRunner{enabled: false})

	utun4 := "utun4"
	var armAttempts atomic.Int32
	sm := NewStateMachine(rm, pf, nil, func(Snapshot) error {
		if armAttempts.Add(1) == 1 {
			return fmt.Errorf("transient utun error")
		}
		return nil
	}, nil)
	sm.SetUTUNInfo("utun9", "100.126.0.0/16")
	sm.flushDNSFn = func() {}
	sm.discoverFn = func(string, bool, bool) Snapshot {
		return Snapshot{
			ActiveVPN:       ipc.ActiveVPNInfo{Kind: ipc.VPNKindHappTun, Name: "Happ", Interface: &utun4},
			PhysicalIF:      "en0",
			PhysicalIfIndex: 5,
			PhysicalGateway: netip.MustParseAddr("192.168.1.1"),
			VPNIfIndex:      12,
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sm.Enable(ctx)
	if st, _, _, _, _, _, _, _ := sm.Snapshot(); st != ipc.StateRetrying {
		t.Fatalf("expected StateRetrying on transient arm error (not dead-end StateError), got %s", st)
	}

	deadline := time.Now().Add(1500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if st, _, _, _, _, _, _, _ := sm.Snapshot(); st == ipc.StateArmed {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	st, _, _, _, _, _, _, _ := sm.Snapshot()
	t.Fatalf("expected StateRetrying to auto-recover to StateArmed, got %s (attempts=%d)", st, armAttempts.Load())
}

func TestStartupOrphanSweepLegacy19819(t *testing.T) {
	mr := &mockRouteRunner{}
	rm := NewRouteManager(mr)
	rm.SetManagedExemptsPath(filepath.Join(t.TempDir(), "none.json"))
	rm.listIfaces = func() []net.Interface {
		return []net.Interface{{Index: 9, Name: "utun9"}}
	}
	rm.listV4Routes = func() []routeEntry {
		return []routeEntry{
			{dst: netip.MustParsePrefix("198.19.0.0/16"), ifIndex: 9},
			{dst: netip.MustParsePrefix("100.126.0.0/16"), ifIndex: 9},
			{dst: netip.MustParsePrefix("0.0.0.0/2"), ifIndex: 9},
		}
	}
	rm.listV6Routes = func() []routeEntry { return nil }
	rm.StartupOrphanSweep(context.Background(), "utun9")

	joined := strings.Join(mr.calls, "\n")
	for _, want := range []string{"198.19.0.0/16", "100.126.0.0/16", "0.0.0.0/2"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected StartupOrphanSweep to delete %s, got:\n%s", want, joined)
		}
	}
}

func TestV121EdgeTriggeredFSMNoGraceStorm(t *testing.T) {
	mr := &mockRouteRunner{}
	rm := NewRouteManager(mr)
	rm.SetManagedExemptsPath(filepath.Join(t.TempDir(), "managed_exempts.json"))
	pf := NewPFCoordinator(&threadSafePFRunner{enabled: false})

	utun4 := "utun4"
	var mu sync.Mutex
	curSnap := Snapshot{
		ActiveVPN:       ipc.ActiveVPNInfo{Kind: ipc.VPNKindOpenVPN, Name: "OpenVPN", Interface: &utun4},
		PhysicalIF:      "en0",
		PhysicalIfIndex: 5,
		PhysicalGateway: netip.MustParseAddr("192.168.1.1"),
		VPNIfIndex:      12,
	}
	sm := NewStateMachine(rm, pf, nil, func(Snapshot) error { return nil }, nil)
	sm.SetUTUNInfo("utun8", "100.126.0.0/16")
	sm.SetStrictKillSwitch(true)
	sm.transitionGrace = 150 * time.Millisecond
	sm.flushDNSFn = func() {}
	sm.discoverFn = func(string, bool, bool) Snapshot {
		mu.Lock()
		defer mu.Unlock()
		return curSnap
	}

	ctx := context.Background()
	sm.Enable(ctx)

	// Drop VPN -> enters Grace ONCE.
	mu.Lock()
	curSnap.ActiveVPN = ipc.ActiveVPNInfo{Kind: ipc.VPNKindNone}
	curSnap.VPNIfIndex = 0
	mu.Unlock()
	sm.handleTransitionEvent(ctx, false, false)
	epAfterFirstDrop := sm.TransitionEpoch()
	peAfterFirstDrop := sm.PolicyEpoch()

	// Simulate 20 repeated transition events while already in Grace/FailClosed -> delta MUST be 0!
	for i := 0; i < 20; i++ {
		sm.handleTransitionEvent(ctx, false, false)
	}
	if sm.TransitionEpoch() != epAfterFirstDrop {
		t.Fatalf("T-02 failed: repeated VPNKindNone bumped transitionEpoch %d -> %d", epAfterFirstDrop, sm.TransitionEpoch())
	}
	if sm.PolicyEpoch() != peAfterFirstDrop {
		t.Fatalf("T-02 failed: repeated VPNKindNone bumped policyEpoch %d -> %d", peAfterFirstDrop, sm.PolicyEpoch())
	}
}

func TestV121HookB1WatchdogAndPauseAutoRearm(t *testing.T) {
	mr := &mockRouteRunner{}
	rm := NewRouteManager(mr)
	rm.SetManagedExemptsPath(filepath.Join(t.TempDir(), "managed_exempts.json"))
	pf := NewPFCoordinator(&threadSafePFRunner{enabled: false})

	now := time.Now()
	var learned []string
	var mu sync.Mutex
	var flushCount atomic.Int32
	utun4 := "utun4"
	curSnap := Snapshot{
		ActiveVPN:       ipc.ActiveVPNInfo{Kind: ipc.VPNKindOpenVPN, Name: "OpenVPN", Interface: &utun4},
		PhysicalIF:      "en0",
		PhysicalIfIndex: 5,
		PhysicalGateway: netip.MustParseAddr("192.168.1.1"),
		VPNIfIndex:      12,
	}

	sm := NewStateMachine(rm, pf, nil, func(Snapshot) error { return nil }, nil)
	sm.SetUTUNInfo("utun8", "100.126.0.0/16")
	sm.SetStrictKillSwitch(true)
	sm.nowFn = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	sm.flushDNSFn = func() { flushCount.Add(1) }
	sm.SetOnHookB1Trap(func(ip netip.Addr) string {
		if ip == netip.MustParseAddr("100.126.0.215") {
			learned = append(learned, "us.v2server.arthemis1994.com")
			return "us.v2server.arthemis1994.com"
		}
		return ""
	})
	sm.discoverFn = func(string, bool, bool) Snapshot {
		mu.Lock()
		defer mu.Unlock()
		return curSnap
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sm.Enable(ctx)

	// Enter Grace/FailClosed
	mu.Lock()
	curSnap.ActiveVPN = ipc.ActiveVPNInfo{Kind: ipc.VPNKindNone}
	curSnap.VPNIfIndex = 0
	mu.Unlock()
	sm.handleTransitionEvent(ctx, false, false)

	// Advance past 20s fail-closed threshold so Watchdog fires.
	mu.Lock()
	now = now.Add(25 * time.Second)
	mu.Unlock()

	epBefore := sm.TransitionEpoch()
	sm.HandleHookB1(ctx, netip.MustParseAddr("100.126.0.215"))
	sm.HandleHookB1(ctx, netip.MustParseAddr("100.126.0.215"))

	if sm.TransitionEpoch() != epBefore {
		t.Fatalf("Hook B1 must NOT bump transitionEpoch: %d -> %d", epBefore, sm.TransitionEpoch())
	}
	if len(learned) != 2 || learned[0] != "us.v2server.arthemis1994.com" {
		t.Fatalf("expected Hook B1 to learn domain, got %v", learned)
	}
	alert := sm.VPNBlockAlert()
	if alert == nil || alert.Reason != "fakeip_host_route_trap" || alert.Domain != "us.v2server.arthemis1994.com" {
		t.Fatalf("T-06 failed: expected Watchdog fakeip_host_route_trap alert, got %+v", alert)
	}

	// Pause kill switch briefly and verify auto-rearm.
	mu.Lock()
	curSnap.ActiveVPN = ipc.ActiveVPNInfo{Kind: ipc.VPNKindOpenVPN, Name: "OpenVPN", Interface: &utun4}
	curSnap.VPNIfIndex = 12
	mu.Unlock()
	sm.PauseKillSwitch(ctx, 120*time.Millisecond)
	if st, en, _, _, _, _, _, _ := sm.Snapshot(); st != ipc.StateStandby || en {
		t.Fatalf("expected Standby disabled during pause, got state=%s en=%v", st, en)
	}
	deadline := time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) {
		if st, en, _, _, _, _, _, _ := sm.Snapshot(); en && st == ipc.StateArmed {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	st, en, _, _, _, _, _, _ := sm.Snapshot()
	t.Fatalf("expected pause_kill_switch auto-rearm to Armed, got state=%s en=%v", st, en)
}
