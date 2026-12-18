package netcontrol

import (
	"context"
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

	// 4. VPN drops -> immediate <200ms flush!
	snapMu.Lock()
	curSnap.ActiveVPN = ipc.ActiveVPNInfo{Kind: ipc.VPNKindNone}
	curSnap.VPNIfIndex = 0
	snapMu.Unlock()
	tDrop := time.Now()
	sm.injectEventCh <- watchSignal{fromSCDynamicStore: false}
	deadline = time.Now().Add(200 * time.Millisecond)
	for time.Now().Before(deadline) && armed.Load() {
		time.Sleep(5 * time.Millisecond)
	}
	if armed.Load() {
		t.Fatal("expected immediate (<200ms) disarm/flush on VPN drop")
	}
	if time.Since(tDrop) > 200*time.Millisecond {
		t.Fatalf("VPN drop flush exceeded 200ms: %v", time.Since(tDrop))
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
