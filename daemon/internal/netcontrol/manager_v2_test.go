package netcontrol

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"co.directroute/daemon/internal/darwin"
	"co.directroute/daemon/internal/ipc"
	"co.directroute/daemon/internal/logbuf"
	"golang.org/x/net/route"
)

type recordingPFRunner struct {
	mu           sync.Mutex
	events       *[]string
	calls        []string
	enabled      bool
	anchors      []string
	failApplyFC  bool
	failApplyRP  bool
	failLiveRoot bool
	liveRefs     string
}

func (r *recordingPFRunner) record(entry string) {
	r.mu.Lock()
	r.calls = append(r.calls, entry)
	if r.events != nil {
		*r.events = append(*r.events, entry)
	}
	r.mu.Unlock()
}

func (r *recordingPFRunner) QueryInfo(_ context.Context) (bool, []string, error) {
	return r.enabled, r.anchors, nil
}

func (r *recordingPFRunner) InstallBypassAnchor(_ context.Context, phyIF, user string) error {
	r.record("pf_legacy_install:" + phyIF + ":" + user)
	return nil
}

func (r *recordingPFRunner) RemoveBypassAnchor(_ context.Context) error {
	r.record("pf_legacy_remove")
	return nil
}

func (r *recordingPFRunner) RunPFCTL(_ context.Context, stdin string, args ...string) (PFCommandResult, error) {
	joined := strings.Join(args, " ")
	tag := "pfctl " + joined
	if strings.Contains(joined, "-a co.directroute/policy -f -") {
		switch {
		case strings.Contains(stdin, `label "dr_reconnect_pause"`):
			tag = "pf_apply:reconnect_pause"
			if r.failApplyRP {
				r.record(tag + ":err")
				return PFCommandResult{Stderr: "simulated pfctl reconnect_pause failure"}, errors.New("exit status 1")
			}
		case strings.Contains(stdin, `label "dr_fail_closed_block"`):
			tag = "pf_apply:fail_closed"
			if r.failApplyFC {
				r.record(tag + ":err")
				return PFCommandResult{Stderr: "simulated pfctl failure"}, errors.New("exit status 1")
			}
		case strings.Contains(stdin, `label "dr_armed_direct"`):
			tag = "pf_apply:armed"
		}
	}
	r.record(tag)

	switch joined {
	case "-E":
		r.mu.Lock()
		r.liveRefs = "Token : 424242\n"
		r.mu.Unlock()
		return PFCommandResult{Stdout: "Token : 424242\n"}, nil
	case "-s References":
		r.mu.Lock()
		refs := r.liveRefs
		r.mu.Unlock()
		return PFCommandResult{Stdout: "No ALTQ support in kernel\n" + refs}, nil
	case "-sr":
		if r.failLiveRoot {
			return PFCommandResult{Stderr: "simulated pfctl -sr failure"}, errors.New("exit status 1")
		}
		return PFCommandResult{Stdout: "anchor \"co.directroute/*\"\nanchor \"com.apple/*\"\n"}, nil
	default:
		if strings.HasPrefix(joined, "-X ") {
			r.mu.Lock()
			r.liveRefs = ""
			r.mu.Unlock()
		}
		return PFCommandResult{}, nil
	}
}

type recordingRouteRunner struct {
	mu     sync.Mutex
	events *[]string
	calls  []string
}

func (r *recordingRouteRunner) record(entry string) {
	r.mu.Lock()
	r.calls = append(r.calls, entry)
	if r.events != nil {
		*r.events = append(*r.events, entry)
	}
	r.mu.Unlock()
}

func (r *recordingRouteRunner) RunRoute(_ context.Context, args ...string) error {
	r.record("route " + strings.Join(args, " "))
	return nil
}

func (r *recordingRouteRunner) RunIfconfig(_ context.Context, args ...string) error {
	r.record("ifconfig " + strings.Join(args, " "))
	return nil
}

func indexMatching(events []string, substr string) int {
	for i, e := range events {
		if strings.Contains(e, substr) {
			return i
		}
	}
	return -1
}

func TestFailClosedRefreshesPhysicalPlaneAndResetsBreakerAfterPF(t *testing.T) {
	ctx := context.Background()
	var events []string
	pfr := &recordingPFRunner{events: &events, enabled: true}
	rr := &recordingRouteRunner{events: &events}
	rm := NewRouteManager(rr)
	rm.ifaceIndexByName = func(string) int { return 5 }
	rm.listV4Routes = func() []routeEntry { return nil }
	rm.listV6Routes = func() []routeEntry { return nil }

	tmpDir := t.TempDir()
	pfConf := filepath.Join(tmpDir, "pf.conf")
	_ = os.WriteFile(pfConf, []byte("scrub-anchor \"com.apple/*\"\nanchor \"com.apple/*\"\n"), 0o644)

	pf := NewPFCoordinator(pfr)
	pf.SetTokenPaths(filepath.Join(tmpDir, "pf.token"), filepath.Join(tmpDir, "pf.token.lock"))

	vpnIF := "utun17"
	var snapMu sync.Mutex
	cur := Snapshot{
		ActiveVPN:       ipc.ActiveVPNInfo{Kind: ipc.VPNKindOpenVPN, Name: "OpenVPN", Interface: &vpnIF},
		PhysicalIF:      "en0",
		PhysicalIfIndex: 5,
		PhysicalIP:      netip.MustParseAddr("192.168.1.10"),
		PhysicalGateway: netip.MustParseAddr("192.168.1.1"),
		PhysicalDNS:     []netip.Addr{netip.MustParseAddr("192.168.1.1")},
		HasPhysicalIPv6: true,
		VPNIfIndex:      12,
		VPNIP:           netip.MustParseAddr("10.8.0.2"),
		VPNPIDs:         []int{101},
	}

	sm := NewStateMachine(rm, pf, logbuf.New(50), func(Snapshot) error { return nil }, nil)
	sm.SetUTUNInfo("utun8", "198.19.0.0/16")
	sm.SetPFConfPath(pfConf)
	sm.SetPFFailClosedEnabled(true)
	sm.SetFakeDNSIP(netip.MustParseAddr("198.19.0.1"))
	sm.flushDNSFn = func() {}
	sm.discoverFn = func(string, bool, bool) Snapshot {
		snapMu.Lock()
		defer snapMu.Unlock()
		return cur
	}
	sm.BypassTable().Add("vpn.example.com", []netip.Addr{netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("203.0.113.5")}, false, 600*time.Second)

	var physSnapshots []Snapshot
	sm.SetOnPhysicalChange(func(s Snapshot) {
		physSnapshots = append(physSnapshots, s)
	})
	sm.SetOnResetBypassDoHBreaker(func() {
		pfr.record("breaker_reset")
	})

	sm.Enable(ctx)

	// Drop VPN -> enters fail-closed.
	snapMu.Lock()
	cur.ActiveVPN = ipc.ActiveVPNInfo{Kind: ipc.VPNKindNone}
	cur.VPNIfIndex = 0
	cur.VPNIP = netip.Addr{}
	snapMu.Unlock()
	sm.handleTransitionEvent(ctx, false, false)

	// Clear events before physical plane change in fail-closed.
	pfr.mu.Lock()
	events = nil
	pfr.mu.Unlock()

	// Change physical interface en0 -> en7, lose IPv6, and change VPNPIDs while STILL fail-closed!
	snapMu.Lock()
	cur.PhysicalIF = "en7"
	cur.PhysicalIfIndex = 9
	cur.PhysicalIP = netip.MustParseAddr("10.20.30.40")
	cur.PhysicalGateway = netip.MustParseAddr("10.20.30.1")
	cur.PhysicalDNS = []netip.Addr{netip.MustParseAddr("10.20.30.1")}
	cur.HasPhysicalIPv6 = false
	cur.VPNPIDs = []int{202, 303}
	snapMu.Unlock()

	sm.handleTransitionEvent(ctx, false, false)

	_, _, snap, _, _, _, _, _ := sm.Snapshot()
	if snap.PhysicalIF != "en7" || snap.PhysicalIfIndex != 9 || !slices.Equal(snap.VPNPIDs, []int{202, 303}) || snap.HasPhysicalIPv6 {
		t.Fatalf("physical plane / VPNPIDs froze in fail-closed: %+v", snap)
	}
	if len(physSnapshots) == 0 {
		t.Fatal("expected onPhysicalChange callback in fail-closed")
	}
	// IPv6 entry must have been purged from BypassTable!
	btSnap := sm.BypassTable().Snapshot()
	if len(btSnap.DedicatedV6) != 0 {
		t.Fatalf("expected IPv6 bypass entries purged when HasPhysicalIPv6 flipped false, got %v", btSnap.DedicatedV6)
	}
	pfApplyIdx := indexMatching(events, "pf_apply:fail_closed")
	resetIdx := indexMatching(events, "breaker_reset")
	if pfApplyIdx < 0 || resetIdx < 0 || resetIdx <= pfApplyIdx {
		t.Fatalf("expected breaker_reset strictly AFTER pf_apply:fail_closed, events=%v", events)
	}

	// Also verify reconcileLightFailClosed refreshes physical plane when VPN is still None.
	snapMu.Lock()
	cur.PhysicalIF = "en8"
	cur.PhysicalIfIndex = 11
	cur.VPNPIDs = []int{404}
	snapMu.Unlock()
	sm.reconcileLightFailClosed(ctx)

	_, _, snap2, _, _, _, _, _ := sm.Snapshot()
	if snap2.PhysicalIF != "en8" || !slices.Equal(snap2.VPNPIDs, []int{404}) {
		t.Fatalf("reconcileLightFailClosed failed to refresh physical/VPNPIDs: %+v", snap2)
	}
}

func TestPIDSafetySweepRunsInWaitingForVPN(t *testing.T) {
	ctx := context.Background()
	rm := NewRouteManager(&recordingRouteRunner{})
	rm.listV4Routes = func() []routeEntry { return nil }
	rm.listV6Routes = func() []routeEntry { return nil }
	pf := NewPFCoordinator(&recordingPFRunner{})

	sm := NewStateMachine(rm, pf, logbuf.New(20), func(Snapshot) error { return nil }, nil)
	sm.discoverFn = func(string, bool, bool) Snapshot {
		return Snapshot{
			ActiveVPN:       ipc.ActiveVPNInfo{Kind: ipc.VPNKindNone},
			PhysicalIF:      "en0",
			PhysicalIfIndex: 5,
			PhysicalGateway: netip.MustParseAddr("192.168.1.1"),
		}
	}
	sm.listProcsFn = func() ([]darwin.ProcessInfo, error) {
		return []darwin.ProcessInfo{
			{PID: 777, Name: "ovpnagent"},
		}, nil
	}
	var gotPIDs []int
	sm.SetOnPhysicalChange(func(s Snapshot) {
		gotPIDs = append([]int(nil), s.VPNPIDs...)
	})

	sm.Enable(ctx)
	sm.pidSafetySweep(ctx)

	_, _, snap, _, _, _, _, _ := sm.Snapshot()
	if !slices.Equal(snap.VPNPIDs, []int{777}) {
		t.Fatalf("expected VPNPIDs=[777] in modeWaitingForVPN, got %v", snap.VPNPIDs)
	}
	if !slices.Equal(gotPIDs, []int{777}) {
		t.Fatalf("expected onPhysicalChange with [777], got %v", gotPIDs)
	}
}

func TestAdvisoryHealthNeverKillsOrDegradesTunnel(t *testing.T) {
	ctx := context.Background()
	rm := NewRouteManager(&recordingRouteRunner{})
	rm.ifaceIndexByName = func(string) int { return 5 }
	rm.listV4Routes = func() []routeEntry { return nil }
	rm.listV6Routes = func() []routeEntry { return nil }
	pf := NewPFCoordinator(&recordingPFRunner{})

	vpnIF := "utun17"
	var discoverCalls atomic.Int32
	sm := NewStateMachine(rm, pf, logbuf.New(20), func(Snapshot) error { return nil }, nil)
	sm.SetUTUNInfo("utun8", "198.19.0.0/16")
	sm.SetAdvisoryHealth(true)
	sm.flushDNSFn = func() {}
	sm.discoverFn = func(string, bool, bool) Snapshot {
		discoverCalls.Add(1)
		return Snapshot{
			ActiveVPN:       ipc.ActiveVPNInfo{Kind: ipc.VPNKindOpenVPN, Name: "OpenVPN", Interface: &vpnIF},
			PhysicalIF:      "en0",
			PhysicalIfIndex: 5,
			PhysicalGateway: netip.MustParseAddr("192.168.1.1"),
			VPNIfIndex:      12,
			VPNIP:           netip.MustParseAddr("10.8.0.2"),
		}
	}

	now := time.Unix(1000, 0)
	sm.nowFn = func() time.Time { return now }
	sm.health.nowFn = func() time.Time { return now }
	var tx, rx uint64 = 100, 50
	sm.health.rxBytesFn = func(string) (uint64, bool) { return rx, true }
	sm.SetHealthTXBytesFn(func(string) (uint64, bool) { return tx, true })
	sm.health.probeFn = func(context.Context, uint32, []netip.Addr) bool {
		t.Fatal("advisory mode should not need active destructive probe")
		return false
	}

	sm.Enable(ctx)
	beforeCalls := discoverCalls.Load()

	// Advance past 30s warmup, then continuously advance TX every 5s with RX flat (>= 25s).
	now = now.Add(31 * time.Second)
	tx = 200
	sm.runHealthProbeStep(ctx)
	if sm.VPNStalled() {
		t.Fatal("should not report stalled on first sample")
	}

	for i := 1; i <= 6; i++ {
		now = now.Add(5 * time.Second)
		tx += 50
		sm.runHealthProbeStep(ctx)
	}
	if !sm.VPNStalled() {
		t.Fatal("expected VPNStalled() == true after 30s continuous TX advancing with RX flat")
	}
	if sm.VPNDegraded() {
		t.Fatal("advisory mode must never mark VPNDegraded")
	}
	_, _, snap, _, _, _, _, _ := sm.Snapshot()
	if snap.VPNIfIndex != 12 {
		t.Fatalf("advisory mode must never zero VPNIfIndex, got %d", snap.VPNIfIndex)
	}
	if discoverCalls.Load() != beforeCalls {
		t.Fatal("advisory mode must never call sm.Reconcile")
	}

	// RX advances -> stall clears immediately.
	rx = 60
	sm.runHealthProbeStep(ctx)
	if sm.VPNStalled() {
		t.Fatal("expected VPNStalled() cleared immediately on RX increase")
	}
}

func TestArmedFailClosedReconnectPauseExactOrdering(t *testing.T) {
	ctx := context.Background()
	var events []string
	pfr := &recordingPFRunner{events: &events, enabled: true}
	rr := &recordingRouteRunner{events: &events}
	rm := NewRouteManager(rr)
	rm.ifaceIndexByName = func(string) int { return 5 }
	rm.listV4Routes = func() []routeEntry { return nil }
	rm.listV6Routes = func() []routeEntry { return nil }

	tmpDir := t.TempDir()
	pfConf := filepath.Join(tmpDir, "pf.conf")
	_ = os.WriteFile(pfConf, []byte("scrub-anchor \"com.apple/*\"\nanchor \"com.apple/*\"\n"), 0o644)

	pf := NewPFCoordinator(pfr)
	pf.SetTokenPaths(filepath.Join(tmpDir, "pf.token"), filepath.Join(tmpDir, "pf.token.lock"))

	vpnIF := "utun17"
	var snapMu sync.Mutex
	cur := Snapshot{
		ActiveVPN:       ipc.ActiveVPNInfo{Kind: ipc.VPNKindOpenVPN, Name: "OpenVPN", Interface: &vpnIF},
		PhysicalIF:      "en0",
		PhysicalIfIndex: 5,
		PhysicalGateway: netip.MustParseAddr("192.168.1.1"),
		VPNIfIndex:      12,
		VPNIP:           netip.MustParseAddr("10.8.0.2"),
	}

	sm := NewStateMachine(rm, pf, logbuf.New(50), func(Snapshot) error { return nil }, nil)
	sm.SetUTUNInfo("utun8", "198.19.0.0/16")
	sm.SetPFConfPath(pfConf)
	sm.SetPFFailClosedEnabled(true)
	sm.SetFakeDNSIP(netip.MustParseAddr("198.19.0.1"))
	sm.SetVPNPeerIPsFn(func(s Snapshot) []netip.Addr {
		if s.VPNIfIndex == 13 {
			return []netip.Addr{netip.MustParseAddr("198.51.100.78")}
		}
		return []netip.Addr{netip.MustParseAddr("198.51.100.77")}
	})
	sm.flushDNSFn = func() {
		pfr.record("flush_dns")
	}
	var modeChanges []PolicyMode
	sm.SetOnPolicyModeChange(func(m PolicyMode) {
		modeChanges = append(modeChanges, m)
		pfr.record("mode:" + string(m))
	})
	sm.discoverFn = func(string, bool, bool) Snapshot {
		snapMu.Lock()
		defer snapMu.Unlock()
		return cur
	}

	// 1. Arm.
	sm.Enable(ctx)
	pfr.mu.Lock()
	events = nil
	pfr.mu.Unlock()

	// 2. Armed -> Fail-Closed ordering.
	snapMu.Lock()
	cur.ActiveVPN = ipc.ActiveVPNInfo{Kind: ipc.VPNKindNone}
	cur.VPNIfIndex = 0
	cur.VPNIP = netip.Addr{}
	snapMu.Unlock()
	sm.handleTransitionEvent(ctx, false, false)

	iTok := indexMatching(events, "pfctl -E")
	if iTok < 0 {
		iTok = indexMatching(events, "pfctl -s References")
	}
	iApplyFC := indexMatching(events, "pf_apply:fail_closed")
	iKillArmed := indexMatching(events, "pfctl -k label -k dr_armed_direct")
	iFlushCap := indexMatching(events, "route -n delete -net 0.0.0.0/2")
	if iApplyFC < 0 || iKillArmed < 0 || iFlushCap < 0 {
		t.Fatalf("missing fail-closed steps in %v", events)
	}
	if !(iTok < iApplyFC && iApplyFC < iKillArmed && iKillArmed < iFlushCap) {
		t.Fatalf("wrong Armed -> Fail-Closed order: tok=%d applyFC=%d killArmed=%d flushCap=%d events=%v",
			iTok, iApplyFC, iKillArmed, iFlushCap, events)
	}

	// 3. ReconnectPause (Q4) retains token & anchor.
	pfr.mu.Lock()
	events = nil
	pfr.mu.Unlock()
	sm.PauseKillSwitch(ctx, 60*time.Second)

	active, rem := sm.ReconnectPauseStatus()
	if !active || rem == nil || *rem <= 0 {
		t.Fatalf("expected active ReconnectPause with remaining>0, got active=%v rem=%v", active, rem)
	}
	if indexMatching(events, "pf_apply:reconnect_pause") < 0 {
		t.Fatalf("expected pf_apply:reconnect_pause, got %v", events)
	}
	if indexMatching(events, "pfctl -X") >= 0 {
		t.Fatalf("ReconnectPause must NOT release pf.token, got %v", events)
	}

	// 4. VPN UP -> auto-cancel ReconnectPause and follow exact Fail-Closed -> Armed ordering.
	pfr.mu.Lock()
	events = nil
	pfr.mu.Unlock()
	snapMu.Lock()
	cur.ActiveVPN = ipc.ActiveVPNInfo{Kind: ipc.VPNKindOpenVPN, Name: "OpenVPN", Interface: &vpnIF}
	cur.VPNIfIndex = 13
	cur.VPNIP = netip.MustParseAddr("10.8.0.3")
	snapMu.Unlock()
	sm.Reconcile(ctx)

	if active, _ := sm.ReconnectPauseStatus(); active {
		t.Fatal("expected ReconnectPause auto-cancelled on VPN UP")
	}
	btSnap := sm.BypassTable().Snapshot()
	if !slices.Contains(btSnap.PinnedV4, netip.MustParseAddr("198.51.100.78")) {
		t.Fatalf("expected active VPN peer pinned outside LRU cap, got %v", btSnap.PinnedV4)
	}
	iPinSync := indexMatching(events, "-t vpn_bypass_pinned -T replace")
	iInstallCap := indexMatching(events, "route -n add -net 0.0.0.0/2")
	iApplyArmed := indexMatching(events, "pf_apply:armed")
	iKillPause := indexMatching(events, "pfctl -k label -k dr_reconnect_pause")
	iFlushDNS := indexMatching(events, "flush_dns")
	if iPinSync < 0 || iInstallCap < 0 || iApplyArmed < 0 || iKillPause < 0 || iFlushDNS < 0 {
		t.Fatalf("missing Fail-Closed -> Armed steps in %v", events)
	}
	if !(iPinSync < iInstallCap && iInstallCap < iApplyArmed && iApplyArmed < iKillPause && iKillPause < iFlushDNS) {
		t.Fatalf("wrong Fail-Closed -> Armed order: pin=%d installCap=%d applyArmed=%d killPause=%d flushDNS=%d events=%v",
			iPinSync, iInstallCap, iApplyArmed, iKillPause, iFlushDNS, events)
	}

	// 5. Shutdown (SIGTERM) MUST flush co.directroute/policy + legacy dr_bypass WITHOUT releasing pf.token;
	//    explicit Disable MUST flush policy + dr_bypass AND release token via pfctl -X.
	pfr.mu.Lock()
	events = nil
	pfr.mu.Unlock()
	sm.Shutdown(ctx)
	if indexMatching(events, "-a co.directroute/policy -F all") < 0 {
		t.Fatalf("Shutdown must flush co.directroute/policy to avoid lockout on restart, got %v", events)
	}
	if indexMatching(events, "-a dr_bypass -F all") < 0 {
		t.Fatalf("Shutdown must flush legacy dr_bypass, got %v", events)
	}
	if indexMatching(events, "pfctl -X") >= 0 {
		t.Fatalf("Shutdown must NOT release pf.token, got %v", events)
	}

	pfr.mu.Lock()
	events = nil
	pfr.mu.Unlock()
	sm.Disable(ctx)
	if indexMatching(events, "-a co.directroute/policy -F all") < 0 {
		t.Fatalf("Disable must flush co.directroute/policy, got %v", events)
	}
	if indexMatching(events, "-a dr_bypass -F all") < 0 {
		t.Fatalf("Disable must flush legacy dr_bypass, got %v", events)
	}
	if indexMatching(events, "pfctl -X 424242") < 0 {
		t.Fatalf("Disable must release pf.token via pfctl -X, got %v", events)
	}
}

func TestEnterFailClosedDoesNotFlushCaptureRoutesOnApplyError(t *testing.T) {
	ctx := context.Background()
	var events []string
	pfr := &recordingPFRunner{events: &events, enabled: true, failApplyFC: true}
	rr := &recordingRouteRunner{events: &events}
	rm := NewRouteManager(rr)
	rm.ifaceIndexByName = func(string) int { return 5 }
	rm.listV4Routes = func() []routeEntry { return nil }
	rm.listV6Routes = func() []routeEntry { return nil }

	tmpDir := t.TempDir()
	pfConf := filepath.Join(tmpDir, "pf.conf")
	_ = os.WriteFile(pfConf, []byte("scrub-anchor \"com.apple/*\"\nanchor \"com.apple/*\"\n"), 0o644)

	pf := NewPFCoordinator(pfr)
	pf.SetTokenPaths(filepath.Join(tmpDir, "pf.token"), filepath.Join(tmpDir, "pf.token.lock"))

	vpnIF := "utun17"
	cur := Snapshot{
		ActiveVPN:       ipc.ActiveVPNInfo{Kind: ipc.VPNKindOpenVPN, Name: "OpenVPN", Interface: &vpnIF},
		PhysicalIF:      "en0",
		PhysicalIfIndex: 5,
		PhysicalGateway: netip.MustParseAddr("192.168.1.1"),
		VPNIfIndex:      12,
		VPNIP:           netip.MustParseAddr("10.8.0.2"),
	}

	sm := NewStateMachine(rm, pf, logbuf.New(50), func(Snapshot) error { return nil }, nil)
	sm.SetUTUNInfo("utun8", "198.19.0.0/16")
	sm.SetPFConfPath(pfConf)
	sm.SetPFFailClosedEnabled(true)
	sm.SetFakeDNSIP(netip.MustParseAddr("198.19.0.1"))
	sm.flushDNSFn = func() {}
	var gotModes []PolicyMode
	sm.SetOnPolicyModeChange(func(m PolicyMode) {
		gotModes = append(gotModes, m)
	})
	sm.discoverFn = func(string, bool, bool) Snapshot { return cur }

	sm.enterFailClosedPFLocked(ctx, cur)

	if indexMatching(events, "pf_apply:fail_closed:err") < 0 {
		t.Fatalf("expected simulated ApplyPolicy(fail_closed) failure, got events=%v", events)
	}
	if indexMatching(events, "route -n delete -net 0.0.0.0/2") >= 0 {
		t.Fatalf("FlushCaptureRoutes MUST NOT run when ApplyPolicy(fail_closed) fails, got events=%v", events)
	}
	sm.mu.RLock()
	active := sm.pfFailClosedActive
	sm.mu.RUnlock()
	if active {
		t.Fatal("pfFailClosedActive must remain false when ApplyPolicy(fail_closed) fails so fail-closed stays retryable")
	}
	if !slices.Contains(gotModes, PolicyModeFailClosed) {
		t.Fatalf("expected PolicyModeFailClosed emitted on failure, got %v", gotModes)
	}
}

func TestExtractTUNOuterPeerIPsFromRIBFiltersAndCaps(t *testing.T) {
	mkRoute := func(ip [4]byte, ifIdx int, flags int) route.Message {
		return &route.RouteMessage{
			Index: ifIdx,
			Flags: flags,
			Addrs: []route.Addr{
				syscall.RTAX_DST: &route.Inet4Addr{IP: ip},
			},
		}
	}
	const hostGW = syscall.RTF_HOST | syscall.RTF_GATEWAY
	msgs := []route.Message{
		// Should be filtered out:
		mkRoute([4]byte{192, 168, 1, 1}, 5, hostGW),     // PhysicalGW + RFC1918
		mkRoute([4]byte{1, 1, 1, 1}, 5, hostGW),         // PhysicalDNS
		mkRoute([4]byte{8, 8, 8, 8}, 5, hostGW),         // CustomDoHBootstrapIP
		mkRoute([4]byte{198, 19, 0, 1}, 5, hostGW),      // FakeDNSIP
		mkRoute([4]byte{10, 0, 0, 1}, 5, hostGW),        // RFC1918
		mkRoute([4]byte{172, 16, 0, 1}, 5, hostGW),      // RFC1918
		mkRoute([4]byte{10, 10, 34, 2}, 5, hostGW),      // 10.10.34.x
		mkRoute([4]byte{127, 0, 0, 1}, 5, hostGW),       // loopback
		mkRoute([4]byte{169, 254, 1, 1}, 5, hostGW),     // link-local
		mkRoute([4]byte{224, 0, 0, 1}, 5, hostGW),       // multicast
		mkRoute([4]byte{198, 51, 100, 99}, 9, hostGW),   // wrong ifIndex
		mkRoute([4]byte{198, 51, 100, 98}, 5, syscall.RTF_GATEWAY), // not RTF_HOST
		mkRoute([4]byte{198, 51, 100, 97}, 5, syscall.RTF_HOST),    // not RTF_GATEWAY
		// Duplicate valid IP:
		mkRoute([4]byte{203, 0, 113, 20}, 5, hostGW),
		mkRoute([4]byte{203, 0, 113, 20}, 5, hostGW),
	}
	// Add 14 more unique public IPs (total 15 unique valid -> must cap at 12, sorted ascending).
	for i := 1; i <= 14; i++ {
		msgs = append(msgs, mkRoute([4]byte{198, 51, 100, byte(30 - i)}, 5, hostGW))
	}

	got := extractTUNOuterPeerIPsFromRIB(
		msgs,
		5,
		netip.MustParseAddr("192.168.1.1"),
		netip.MustParseAddr("1.1.1.1"),
		netip.MustParseAddr("8.8.8.8"),
		netip.MustParseAddr("198.19.0.1"),
	)
	if len(got) != 12 {
		t.Fatalf("expected cap at 12 IPs, got %d: %v", len(got), got)
	}
	if got[0] != netip.MustParseAddr("198.51.100.16") || got[11] != netip.MustParseAddr("198.51.100.27") {
		t.Fatalf("expected sorted first 12 public IPs [198.51.100.16..27], got %v", got)
	}
}

func TestPauseKillSwitchApplyPolicyFailureKeepsRoutes(t *testing.T) {
	ctx := context.Background()
	var events []string
	pfr := &recordingPFRunner{events: &events, enabled: true, failApplyRP: true}
	rr := &recordingRouteRunner{events: &events}
	rm := NewRouteManager(rr)
	tmpDir := t.TempDir()
	pfConf := filepath.Join(tmpDir, "pf.conf")
	_ = os.WriteFile(pfConf, []byte("scrub-anchor \"com.apple/*\"\nanchor \"com.apple/*\"\n"), 0o644)
	pf := NewPFCoordinator(pfr)
	pf.SetTokenPaths(filepath.Join(tmpDir, "pf.token"), filepath.Join(tmpDir, "pf.token.lock"))

	sm := NewStateMachine(rm, pf, logbuf.New(50), func(Snapshot) error { return nil }, nil)
	sm.SetUTUNInfo("utun8", "198.19.0.0/16")
	sm.SetPFConfPath(pfConf)
	sm.SetPFFailClosedEnabled(true)
	sm.SetFakeDNSIP(netip.MustParseAddr("198.19.0.1"))
	sm.mu.Lock()
	sm.enabled = true
	sm.state = ipc.StateArmed
	sm.pfFailClosedActive = true
	sm.snap = Snapshot{
		ActiveVPN:       ipc.ActiveVPNInfo{Kind: ipc.VPNKindNone},
		PhysicalIF:      "en0",
		PhysicalIfIndex: 5,
		PhysicalGateway: netip.MustParseAddr("192.168.1.1"),
	}
	sm.mu.Unlock()

	sm.PauseKillSwitch(ctx, 60*time.Second)

	if indexMatching(events, "pf_apply:reconnect_pause:err") < 0 {
		t.Fatalf("expected simulated ApplyPolicy(reconnect_pause) error, got %v", events)
	}
	if indexMatching(events, "route -n delete -net 0.0.0.0/2") >= 0 {
		t.Fatalf("FlushCaptureRoutes MUST NOT run when ApplyPolicy(reconnect_pause) fails, got %v", events)
	}
	if active, _ := sm.ReconnectPauseStatus(); active {
		t.Fatal("reconnectPauseActive must remain false when ApplyPolicy(reconnect_pause) fails")
	}
	sm.mu.RLock()
	st := sm.state
	sm.mu.RUnlock()
	if st != ipc.StateArmed {
		t.Fatalf("expected state to remain Armed on pause failure, got %s", st)
	}
}

func TestPauseKillSwitchWallClockExpiryAcrossSleep(t *testing.T) {
	ctx := context.Background()
	var events []string
	pfr := &recordingPFRunner{events: &events, enabled: true}
	rr := &recordingRouteRunner{events: &events}
	rm := NewRouteManager(rr)
	tmpDir := t.TempDir()
	pfConf := filepath.Join(tmpDir, "pf.conf")
	_ = os.WriteFile(pfConf, []byte("scrub-anchor \"com.apple/*\"\nanchor \"com.apple/*\"\n"), 0o644)
	pf := NewPFCoordinator(pfr)
	pf.SetTokenPaths(filepath.Join(tmpDir, "pf.token"), filepath.Join(tmpDir, "pf.token.lock"))

	var clockMu sync.Mutex
	curNow := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	sm := NewStateMachine(rm, pf, logbuf.New(50), func(Snapshot) error { return nil }, nil)
	sm.nowFn = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curNow
	}
	sm.SetUTUNInfo("utun8", "198.19.0.0/16")
	sm.SetPFConfPath(pfConf)
	sm.SetPFFailClosedEnabled(true)
	sm.SetStrictKillSwitch(true)
	sm.SetFakeDNSIP(netip.MustParseAddr("198.19.0.1"))
	downSnap := Snapshot{
		ActiveVPN:       ipc.ActiveVPNInfo{Kind: ipc.VPNKindNone},
		PhysicalIF:      "en0",
		PhysicalIfIndex: 5,
		PhysicalGateway: netip.MustParseAddr("192.168.1.1"),
	}
	sm.discoverFn = func(string, bool, bool) Snapshot { return downSnap }
	sm.mu.Lock()
	sm.enabled = true
	sm.state = ipc.StateReconciling
	sm.pfFailClosedActive = true
	sm.snap = downSnap
	sm.mu.Unlock()

	// Start a 60s pause (monotonic timer won't fire in this test).
	sm.PauseKillSwitch(ctx, 60*time.Second)
	if active, rem := sm.ReconnectPauseStatus(); !active || rem == nil || *rem != 60 {
		t.Fatalf("expected active=true rem=60, got active=%v rem=%v", active, rem)
	}

	// Simulate macOS sleep advancing wall clock by 75s without firing time.AfterFunc.
	clockMu.Lock()
	curNow = curNow.Add(75 * time.Second)
	clockMu.Unlock()
	pfr.mu.Lock()
	events = nil
	pfr.mu.Unlock()

	sm.Reconcile(ctx)

	if active, _ := sm.ReconnectPauseStatus(); active {
		t.Fatal("expected ReconnectPause expired via wall-clock deadline on Reconcile after sleep")
	}
	if indexMatching(events, "pf_apply:fail_closed") < 0 {
		t.Fatalf("expected pf_apply:fail_closed after wall-clock expiry, got %v", events)
	}
	if indexMatching(events, "pfctl -k label -k dr_reconnect_pause") < 0 {
		t.Fatalf("expected KillStatesByLabel(dr_reconnect_pause) after expiry, got %v", events)
	}
}

func TestPauseKillSwitchStaleTimerEpochIgnored(t *testing.T) {
	ctx := context.Background()
	var events []string
	pfr := &recordingPFRunner{events: &events, enabled: true}
	rr := &recordingRouteRunner{events: &events}
	rm := NewRouteManager(rr)
	tmpDir := t.TempDir()
	pfConf := filepath.Join(tmpDir, "pf.conf")
	_ = os.WriteFile(pfConf, []byte("scrub-anchor \"com.apple/*\"\nanchor \"com.apple/*\"\n"), 0o644)
	pf := NewPFCoordinator(pfr)
	pf.SetTokenPaths(filepath.Join(tmpDir, "pf.token"), filepath.Join(tmpDir, "pf.token.lock"))

	sm := NewStateMachine(rm, pf, logbuf.New(50), func(Snapshot) error { return nil }, nil)
	sm.SetUTUNInfo("utun8", "198.19.0.0/16")
	sm.SetPFConfPath(pfConf)
	sm.SetPFFailClosedEnabled(true)
	sm.SetFakeDNSIP(netip.MustParseAddr("198.19.0.1"))
	sm.mu.Lock()
	sm.enabled = true
	sm.pfFailClosedActive = true
	sm.snap = Snapshot{
		ActiveVPN:       ipc.ActiveVPNInfo{Kind: ipc.VPNKindNone},
		PhysicalIF:      "en0",
		PhysicalIfIndex: 5,
		PhysicalGateway: netip.MustParseAddr("192.168.1.1"),
	}
	sm.mu.Unlock()

	sm.PauseKillSwitch(ctx, 60*time.Second)
	staleEpoch := sm.transitionEpoch.Load() - 1
	pfr.mu.Lock()
	events = nil
	pfr.mu.Unlock()

	sm.handleReconnectPauseExpired(ctx, staleEpoch)

	if active, _ := sm.ReconnectPauseStatus(); !active {
		t.Fatal("stale timer epoch must NOT cancel active ReconnectPause")
	}
	if indexMatching(events, "pf_apply:fail_closed") >= 0 {
		t.Fatalf("stale timer epoch must NOT apply fail_closed, got %v", events)
	}
}

func TestExtractTUNOuterPeerIPsUGScAndFlagFiltering(t *testing.T) {
	mkHost := func(ip [4]byte, ifIdx int, flags int) route.Message {
		return &route.RouteMessage{
			Index: ifIdx,
			Flags: flags,
			Addrs: []route.Addr{
				syscall.RTAX_DST: &route.Inet4Addr{IP: ip},
			},
		}
	}
	mkNet := func(ip [4]byte, mask [4]byte, ifIdx int, flags int) route.Message {
		return &route.RouteMessage{
			Index: ifIdx,
			Flags: flags,
			Addrs: []route.Addr{
				syscall.RTAX_DST:     &route.Inet4Addr{IP: ip},
				syscall.RTAX_NETMASK: &route.Inet4Addr{IP: mask},
			},
		}
	}

	const (
		ugsc    = syscall.RTF_UP | syscall.RTF_GATEWAY | syscall.RTF_STATIC | syscall.RTF_CLONING // OpenVPN real /32 peer (no RTF_HOST!)
		ughwiig = syscall.RTF_UP | syscall.RTF_GATEWAY | syscall.RTF_HOST | syscall.RTF_WASCLONED | syscall.RTF_IFSCOPE
		hostGW  = syscall.RTF_UP | syscall.RTF_HOST | syscall.RTF_GATEWAY
	)

	msgs := []route.Message{
		// Real OpenVPN UGSc /32 route WITHOUT RTF_HOST -> MUST be accepted!
		mkNet([4]byte{194, 39, 254, 87}, [4]byte{255, 255, 255, 255}, 5, ugsc),
		// Cloned / scoped DoH & IMAP routes -> MUST be rejected!
		mkHost([4]byte{1, 1, 1, 1}, 5, ughwiig),
		mkHost([4]byte{8, 8, 8, 8}, 5, ughwiig),
		mkHost([4]byte{9, 9, 9, 9}, 5, ughwiig),
		mkHost([4]byte{86, 107, 47, 172}, 5, ughwiig),
		// Other forbidden flags -> MUST be rejected!
		mkHost([4]byte{198, 51, 100, 1}, 5, hostGW|syscall.RTF_LOCAL),
		mkHost([4]byte{198, 51, 100, 2}, 5, hostGW|syscall.RTF_LLINFO),
		mkHost([4]byte{198, 51, 100, 3}, 5, hostGW|syscall.RTF_REJECT),
		mkHost([4]byte{198, 51, 100, 4}, 5, hostGW|syscall.RTF_BLACKHOLE),
		mkHost([4]byte{198, 51, 100, 5}, 5, hostGW|syscall.RTF_MULTICAST),
		mkHost([4]byte{198, 51, 100, 6}, 5, hostGW|syscall.RTF_WASCLONED),
		mkHost([4]byte{198, 51, 100, 7}, 5, hostGW|syscall.RTF_IFSCOPE),
		// Non-/32 netmask without RTF_HOST -> MUST be rejected!
		mkNet([4]byte{198, 51, 100, 0}, [4]byte{255, 255, 255, 0}, 5, ugsc),
	}

	got := extractTUNOuterPeerIPsFromRIB(msgs, 5)
	want := []netip.Addr{netip.MustParseAddr("194.39.254.87")}
	if !slices.Equal(got, want) {
		t.Fatalf("expected only OpenVPN UGSc /32 peer %v, got %v", want, got)
	}
}

func TestExtractVPNPeerIPsExcludesDefaultAndCustomDoH(t *testing.T) {
	sm := NewStateMachine(NewRouteManager(&recordingRouteRunner{}), NewPFCoordinator(&recordingPFRunner{}), logbuf.New(10), nil, nil)
	sm.SetCustomDoHBootstrapIP(netip.MustParseAddr("203.0.113.53"))
	sm.SetFakeDNSIP(netip.MustParseAddr("198.19.0.1"))
	sm.SetDoHPinnedIPs([]netip.Addr{netip.MustParseAddr("203.0.113.88")})

	snap := Snapshot{
		PhysicalIF:      "en0",
		PhysicalGateway: netip.MustParseAddr("192.168.0.1"),
		PhysicalDNS:     []netip.Addr{netip.MustParseAddr("203.0.113.9")},
		ProxyRemoteIPs: []netip.Addr{
			netip.MustParseAddr("1.1.1.1"),         // DefaultDoHPinnedIPs
			netip.MustParseAddr("8.8.8.8"),         // DefaultDoHPinnedIPs
			netip.MustParseAddr("9.9.9.9"),         // DefaultDoHPinnedIPs
			netip.MustParseAddr("149.112.112.112"), // DefaultDoHPinnedIPs
			netip.MustParseAddr("203.0.113.88"),    // sm.dohPinnedIPs
			netip.MustParseAddr("203.0.113.53"),    // customDoHBootstrapIP
			netip.MustParseAddr("198.19.0.1"),      // fakeDNSIP
			netip.MustParseAddr("192.168.0.1"),     // PhysicalGateway
			netip.MustParseAddr("203.0.113.9"),     // PhysicalDNS
			netip.MustParseAddr("194.39.254.87"),   // valid VPN/proxy peer
		},
	}

	got := sm.extractVPNPeerIPs(snap)
	want := []netip.Addr{netip.MustParseAddr("194.39.254.87")}
	if !slices.Equal(got, want) {
		t.Fatalf("expected only %v after DoH/infra exclusions, got %v", want, got)
	}
}

func TestColdStartApplyPolicyBeforeSyncAndPinnedLifecycle(t *testing.T) {
	ctx := context.Background()
	var events []string
	pfr := &recordingPFRunner{events: &events, enabled: true}
	rr := &recordingRouteRunner{events: &events}
	rm := NewRouteManager(rr)
	rm.ifaceIndexByName = func(string) int { return 5 }
	rm.listV4Routes = func() []routeEntry { return nil }
	rm.listV6Routes = func() []routeEntry { return nil }

	tmpDir := t.TempDir()
	pfConf := filepath.Join(tmpDir, "pf.conf")
	_ = os.WriteFile(pfConf, []byte("scrub-anchor \"com.apple/*\"\nanchor \"com.apple/*\"\n"), 0o644)
	pf := NewPFCoordinator(pfr)
	pf.SetTokenPaths(filepath.Join(tmpDir, "pf.token"), filepath.Join(tmpDir, "pf.token.lock"))

	vpnIF := "utun17"
	var snapMu sync.Mutex
	cur := Snapshot{
		ActiveVPN:       ipc.ActiveVPNInfo{Kind: ipc.VPNKindOpenVPN, Name: "OpenVPN", Interface: &vpnIF},
		PhysicalIF:      "en0",
		PhysicalIfIndex: 5,
		PhysicalGateway: netip.MustParseAddr("192.168.1.1"),
		VPNIfIndex:      12,
		VPNIP:           netip.MustParseAddr("10.8.0.2"),
	}
	peer := netip.MustParseAddr("194.39.254.87")

	sm := NewStateMachine(rm, pf, logbuf.New(50), func(Snapshot) error { return nil }, nil)
	sm.SetUTUNInfo("utun8", "198.19.0.0/16")
	sm.SetPFConfPath(pfConf)
	sm.SetPFFailClosedEnabled(true)
	sm.SetFakeDNSIP(netip.MustParseAddr("198.19.0.1"))
	sm.SetVPNPeerIPsFn(func(Snapshot) []netip.Addr { return []netip.Addr{peer} })
	sm.flushDNSFn = func() {}
	sm.discoverFn = func(string, bool, bool) Snapshot {
		snapMu.Lock()
		defer snapMu.Unlock()
		return cur
	}

	// Cold-start Enable: ApplyPolicy(armed) MUST run before any `-t vpn_bypass_pinned -T replace`.
	sm.Enable(ctx)
	iApply := indexMatching(events, "pf_apply:armed")
	iPin := indexMatching(events, "-t vpn_bypass_pinned -T replace")
	if iApply < 0 || iPin < 0 || iPin <= iApply {
		t.Fatalf("cold start must run ApplyPolicy before vpn_bypass_pinned replace: apply=%d pin=%d events=%v", iApply, iPin, events)
	}
	if !slices.Equal(sm.BypassTable().Snapshot().PinnedV4, []netip.Addr{peer}) {
		t.Fatalf("expected pinned=%v, got %v", peer, sm.BypassTable().Snapshot().PinnedV4)
	}

	// VPN drop into FailClosed retains last verified pinned peer.
	snapMu.Lock()
	cur.ActiveVPN = ipc.ActiveVPNInfo{Kind: ipc.VPNKindNone}
	cur.VPNIfIndex = 0
	cur.VPNIP = netip.Addr{}
	snapMu.Unlock()
	sm.handleTransitionEvent(ctx, false, false)
	if !slices.Equal(sm.BypassTable().Snapshot().PinnedV4, []netip.Addr{peer}) {
		t.Fatalf("FailClosed must retain last verified pinned peer %v, got %v", peer, sm.BypassTable().Snapshot().PinnedV4)
	}

	// Active non-empty discovery replaces (never unions) pinned peers.
	newPeer := netip.MustParseAddr("198.51.100.42")
	sm.SetVPNPeerIPsFn(func(Snapshot) []netip.Addr { return []netip.Addr{newPeer} })
	snapMu.Lock()
	cur.ActiveVPN = ipc.ActiveVPNInfo{Kind: ipc.VPNKindOpenVPN, Name: "OpenVPN", Interface: &vpnIF}
	cur.VPNIfIndex = 13
	cur.VPNIP = netip.MustParseAddr("10.8.0.3")
	snapMu.Unlock()
	sm.Reconcile(ctx)
	if !slices.Equal(sm.BypassTable().Snapshot().PinnedV4, []netip.Addr{newPeer}) {
		t.Fatalf("SetPinned must replace (not union) pinned peers: want [%v], got %v", newPeer, sm.BypassTable().Snapshot().PinnedV4)
	}

	// Disable clears pinned peers.
	sm.Disable(ctx)
	if got := sm.BypassTable().Snapshot().PinnedV4; len(got) != 0 {
		t.Fatalf("Disable must clear pinned peers, got %v", got)
	}
}

func TestPauseKillSwitchRollbackWhenNotFailClosed(t *testing.T) {
	cases := []struct {
		name           string
		preExistingTok bool
		failLiveRoot   bool
		failApplyRP    bool
		wantRelease    bool
	}{
		{name: "ApplyPolicyFailureReleasesNewToken", failApplyRP: true, wantRelease: true},
		{name: "EnsureLiveRootFailureReleasesNewToken", failLiveRoot: true, wantRelease: true},
		{name: "ApplyPolicyFailureKeepsAdoptedToken", preExistingTok: true, failApplyRP: true, wantRelease: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			var events []string
			pfr := &recordingPFRunner{
				events:       &events,
				enabled:      true,
				failLiveRoot: tc.failLiveRoot,
				failApplyRP:  tc.failApplyRP,
			}
			rr := &recordingRouteRunner{events: &events}
			rm := NewRouteManager(rr)
			tmpDir := t.TempDir()
			pfConf := filepath.Join(tmpDir, "pf.conf")
			_ = os.WriteFile(pfConf, []byte("scrub-anchor \"com.apple/*\"\nanchor \"com.apple/*\"\n"), 0o644)
			tokPath := filepath.Join(tmpDir, "pf.token")
			lockPath := filepath.Join(tmpDir, "pf.token.lock")
			if tc.preExistingTok {
				_ = os.WriteFile(tokPath, []byte("424242\n"), 0o600)
				pfr.liveRefs = "Token : 424242\n"
			}
			pf := NewPFCoordinator(pfr)
			pf.SetTokenPaths(tokPath, lockPath)

			sm := NewStateMachine(rm, pf, logbuf.New(50), func(Snapshot) error { return nil }, nil)
			sm.SetUTUNInfo("utun8", "198.19.0.0/16")
			sm.SetPFConfPath(pfConf)
			sm.SetPFFailClosedEnabled(true)
			sm.SetFakeDNSIP(netip.MustParseAddr("198.19.0.1"))
			sm.mu.Lock()
			sm.enabled = true
			sm.state = ipc.StateArmed
			sm.pfFailClosedActive = false
			sm.snap = Snapshot{
				ActiveVPN:       ipc.ActiveVPNInfo{Kind: ipc.VPNKindNone},
				PhysicalIF:      "en0",
				PhysicalIfIndex: 5,
				PhysicalGateway: netip.MustParseAddr("192.168.1.1"),
			}
			sm.mu.Unlock()

			sm.PauseKillSwitch(ctx, 60*time.Second)

			gotRelease := indexMatching(events, "pfctl -X 424242") >= 0
			if gotRelease != tc.wantRelease {
				t.Fatalf("release token mismatch: got=%v want=%v events=%v", gotRelease, tc.wantRelease, events)
			}
			_, err := os.Stat(tokPath)
			if tc.wantRelease && !os.IsNotExist(err) {
				t.Fatalf("expected token file removed on rollback, err=%v", err)
			}
			if !tc.wantRelease && err != nil {
				t.Fatalf("expected pre-existing token file kept, err=%v", err)
			}
		})
	}
}

type slowFlushRouteRunner struct {
	delay time.Duration
	mu    sync.Mutex
	calls int
}

func (r *slowFlushRouteRunner) RunRoute(_ context.Context, _ ...string) error {
	r.mu.Lock()
	first := r.calls == 0
	r.calls++
	r.mu.Unlock()
	if first && r.delay > 0 {
		time.Sleep(r.delay)
	}
	return nil
}

func (r *slowFlushRouteRunner) RunIfconfig(_ context.Context, _ ...string) error {
	return nil
}

type deadlineCheckingPFRunner struct {
	mu               sync.Mutex
	flushAllAttempts int
	sawPolicyFlush   bool
	sawLegacyFlush   bool
	sawRelease       bool
	sawTableFlush    bool
	minFlushRem      time.Duration
	failAttempts     int
	liveRefs         string
}

func (r *deadlineCheckingPFRunner) QueryInfo(context.Context) (bool, []string, error) {
	return true, nil, nil
}
func (r *deadlineCheckingPFRunner) InstallBypassAnchor(context.Context, string, string) error {
	return nil
}
func (r *deadlineCheckingPFRunner) RemoveBypassAnchor(context.Context) error { return nil }

func (r *deadlineCheckingPFRunner) RunPFCTL(ctx context.Context, _ string, args ...string) (PFCommandResult, error) {
	joined := strings.Join(args, " ")
	r.mu.Lock()
	defer r.mu.Unlock()
	if strings.Contains(joined, "-T flush") {
		r.sawTableFlush = true
	}
	switch {
	case joined == "-a co.directroute/policy -F all":
		r.flushAllAttempts++
		if dl, ok := ctx.Deadline(); ok {
			rem := time.Until(dl)
			if r.minFlushRem == 0 || rem < r.minFlushRem {
				r.minFlushRem = rem
			}
		}
		if r.flushAllAttempts <= r.failAttempts {
			return PFCommandResult{ExitCode: 1, Stderr: "simulated busy"}, errors.New("exit status 1")
		}
		r.sawPolicyFlush = true
		return PFCommandResult{}, nil
	case joined == "-a dr_bypass -F all":
		r.sawLegacyFlush = true
		return PFCommandResult{}, nil
	case strings.HasPrefix(joined, "-X "):
		r.sawRelease = true
		r.liveRefs = ""
		return PFCommandResult{}, nil
	case joined == "-s References":
		return PFCommandResult{Stdout: r.liveRefs}, nil
	default:
		return PFCommandResult{}, nil
	}
}

func TestDisableSlowPFCTLAndSlowRouteFlushIndependentBudgets(t *testing.T) {
	dir := t.TempDir()
	tokPath := filepath.Join(dir, "pf.token")
	lockPath := filepath.Join(dir, "pf.token.lock")
	if err := os.WriteFile(tokPath, []byte("555555\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	rr := &slowFlushRouteRunner{delay: 1500 * time.Millisecond}
	rm := NewRouteManager(rr)
	rm.mu.Lock()
	rm.captureInstalled = true
	rm.mu.Unlock()

	pfr := &deadlineCheckingPFRunner{liveRefs: "Token : 555555\n"}
	pf := NewPFCoordinator(pfr)
	pf.SetCommandRunner(pfr)
	pf.SetTokenPaths(tokPath, lockPath)
	pf.mu.Lock()
	pf.token = 555555
	pf.anchorInstalled = true
	pf.mu.Unlock()

	sm := NewStateMachine(rm, pf, logbuf.New(50), nil, nil)
	sm.flushDNSFn = func() {}
	sm.SetPFFailClosedEnabled(true)

	// Pass an already-canceled context to prove explicit Disable detaches via WithoutCancel.
	cctx, ccancel := context.WithCancel(context.Background())
	ccancel()

	if err := sm.DisableWithError(cctx); err != nil {
		t.Fatalf("DisableWithError: %v", err)
	}

	pfr.mu.Lock()
	defer pfr.mu.Unlock()
	if pfr.sawTableFlush {
		t.Fatal("Cleanup must emit zero -T flush calls")
	}
	if !pfr.sawPolicyFlush || !pfr.sawLegacyFlush || !pfr.sawRelease {
		t.Fatalf("missing teardown calls: policy=%v legacy=%v release=%v",
			pfr.sawPolicyFlush, pfr.sawLegacyFlush, pfr.sawRelease)
	}
	if pfr.minFlushRem < 4*time.Second {
		t.Fatalf("expected pfctl flush ctx remaining deadline >= 4s despite slow FlushAll, got %v", pfr.minFlushRem)
	}
	if sm.PFDirty() {
		t.Fatal("expected PFDirty=false after successful Disable")
	}
}

func TestDisableCleanupRetryAndNoFalseGreen(t *testing.T) {
	t.Run("transient fail on attempt 1 succeeds on attempt 2", func(t *testing.T) {
		dir := t.TempDir()
		tokPath := filepath.Join(dir, "pf.token")
		lockPath := filepath.Join(dir, "pf.token.lock")
		if err := os.WriteFile(tokPath, []byte("777777\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		pfr := &deadlineCheckingPFRunner{failAttempts: 1, liveRefs: "Token : 777777\n"}
		pf := NewPFCoordinator(pfr)
		pf.SetCommandRunner(pfr)
		pf.SetTokenPaths(tokPath, lockPath)
		pf.mu.Lock()
		pf.token = 777777
		pf.anchorInstalled = true
		pf.mu.Unlock()

		rm := NewRouteManager(&recordingRouteRunner{})
		sm := NewStateMachine(rm, pf, logbuf.New(50), nil, nil)
		sm.flushDNSFn = func() {}
		sm.SetPFFailClosedEnabled(true)

		if err := sm.DisableWithError(context.Background()); err != nil {
			t.Fatalf("expected nil after retry success, got %v", err)
		}
		if pfr.flushAllAttempts != 2 {
			t.Fatalf("expected 2 flush attempts, got %d", pfr.flushAllAttempts)
		}
		if !pfr.sawRelease {
			t.Fatal("expected token released after retry success")
		}
		if sm.PFDirty() {
			t.Fatal("expected PFDirty=false after retry success")
		}
	})

	t.Run("persistent failure returns error and sets pfDirty and lastError", func(t *testing.T) {
		dir := t.TempDir()
		tokPath := filepath.Join(dir, "pf.token")
		lockPath := filepath.Join(dir, "pf.token.lock")
		if err := os.WriteFile(tokPath, []byte("888888\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		pfr := &deadlineCheckingPFRunner{failAttempts: 5, liveRefs: "Token : 888888\n"}
		pf := NewPFCoordinator(pfr)
		pf.SetCommandRunner(pfr)
		pf.SetTokenPaths(tokPath, lockPath)
		pf.mu.Lock()
		pf.token = 888888
		pf.anchorInstalled = true
		pf.mu.Unlock()

		rm := NewRouteManager(&recordingRouteRunner{})
		sm := NewStateMachine(rm, pf, logbuf.New(50), nil, nil)
		sm.flushDNSFn = func() {}
		sm.SetPFFailClosedEnabled(true)

		err := sm.DisableWithError(context.Background())
		if err == nil {
			t.Fatal("expected non-nil error on persistent flush failure")
		}
		if pfr.flushAllAttempts != 2 {
			t.Fatalf("expected 2 flush attempts, got %d", pfr.flushAllAttempts)
		}
		if !sm.PFDirty() {
			t.Fatal("expected PFDirty=true on persistent flush failure")
		}
		_, _, _, _, _, lastErr, _, _ := sm.Snapshot()
		if lastErr == "" {
			t.Fatal("expected non-empty lastError on failed Disable")
		}
	})
}

func TestSetDoHPinnedIPsStateGating(t *testing.T) {
	var events []string
	pfr := &recordingPFRunner{events: &events, enabled: true}
	pf := NewPFCoordinator(pfr)
	pf.SetCommandRunner(pfr)
	rm := NewRouteManager(&recordingRouteRunner{})
	sm := NewStateMachine(rm, pf, logbuf.New(50), nil, nil)
	sm.flushDNSFn = func() {}
	sm.SetPFFailClosedEnabled(true)

	countDoHSyncs := func() int {
		pfr.mu.Lock()
		defer pfr.mu.Unlock()
		n := 0
		for _, c := range pfr.calls {
			if strings.Contains(c, TableDoHPinnedIPs) {
				n++
			}
		}
		return n
	}

	// 1. Standby -> 0 pfctl calls even if anchorInstalled were true.
	pf.mu.Lock()
	pf.anchorInstalled = true
	pf.mu.Unlock()
	sm.mu.Lock()
	sm.enabled = false
	sm.state = ipc.StateStandby
	sm.pfFailClosedActive = false
	sm.mu.Unlock()
	sm.SetDoHPinnedIPs([]netip.Addr{netip.MustParseAddr("1.1.1.1")})
	if got := countDoHSyncs(); got != 0 {
		t.Fatalf("Standby must emit 0 doh_pinned_ips syncs, got %d", got)
	}

	// 2. Armed (pfFailClosedActive == false, anchorInstalled == true) -> syncs <doh_pinned_ips>.
	sm.mu.Lock()
	sm.enabled = true
	sm.state = ipc.StateArmed
	sm.pfFailClosedActive = false
	sm.mu.Unlock()
	sm.SetDoHPinnedIPs([]netip.Addr{netip.MustParseAddr("8.8.8.8")})
	if got := countDoHSyncs(); got != 1 {
		t.Fatalf("Armed must sync doh_pinned_ips (want 1), got %d", got)
	}

	// 3. FailClosed (pfFailClosedActive == true, anchorInstalled == true) -> syncs <doh_pinned_ips>.
	sm.mu.Lock()
	sm.pfFailClosedActive = true
	sm.mu.Unlock()
	sm.SetDoHPinnedIPs([]netip.Addr{netip.MustParseAddr("9.9.9.9")})
	if got := countDoHSyncs(); got != 2 {
		t.Fatalf("FailClosed must sync doh_pinned_ips (want 2), got %d", got)
	}
}

type capturingPolicyPFRunner struct {
	mu       sync.Mutex
	policies []string
	liveRefs string
}

func (r *capturingPolicyPFRunner) QueryInfo(_ context.Context) (bool, []string, error) {
	return true, nil, nil
}
func (r *capturingPolicyPFRunner) InstallBypassAnchor(context.Context, string, string) error {
	return nil
}
func (r *capturingPolicyPFRunner) RemoveBypassAnchor(context.Context) error { return nil }
func (r *capturingPolicyPFRunner) RunPFCTL(_ context.Context, stdin string, args ...string) (PFCommandResult, error) {
	joined := strings.Join(args, " ")
	if strings.Contains(joined, "-a co.directroute/policy -f -") {
		r.mu.Lock()
		r.policies = append(r.policies, stdin)
		r.mu.Unlock()
	}
	switch joined {
	case "-E":
		r.mu.Lock()
		r.liveRefs = "Token : 919191\n"
		r.mu.Unlock()
		return PFCommandResult{Stdout: "Token : 919191\n"}, nil
	case "-s References":
		r.mu.Lock()
		refs := r.liveRefs
		r.mu.Unlock()
		return PFCommandResult{Stdout: refs}, nil
	case "-sr":
		return PFCommandResult{Stdout: "anchor \"co.directroute/*\"\nanchor \"com.apple/*\"\n"}, nil
	default:
		if strings.HasPrefix(joined, "-X ") {
			r.mu.Lock()
			r.liveRefs = ""
			r.mu.Unlock()
		}
		return PFCommandResult{}, nil
	}
}

func (r *capturingPolicyPFRunner) lastPolicy() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.policies) == 0 {
		return ""
	}
	return r.policies[len(r.policies)-1]
}

func TestPinnedEndpointsRetainOnDropClearOnPhysChangeAndDisable(t *testing.T) {
	ctx := context.Background()
	pfr := &capturingPolicyPFRunner{}
	rr := &recordingRouteRunner{}
	rm := NewRouteManager(rr)
	rm.ifaceIndexByName = func(string) int { return 5 }
	rm.listV4Routes = func() []routeEntry { return nil }
	rm.listV6Routes = func() []routeEntry { return nil }

	tmpDir := t.TempDir()
	pfConf := filepath.Join(tmpDir, "pf.conf")
	_ = os.WriteFile(pfConf, []byte("scrub-anchor \"com.apple/*\"\nanchor \"com.apple/*\"\n"), 0o644)
	pf := NewPFCoordinator(pfr)
	pf.SetTokenPaths(filepath.Join(tmpDir, "pf.token"), filepath.Join(tmpDir, "pf.token.lock"))

	vpnIF := "utun11"
	happEP := darwin.PeerEndpoint{Proto: "tcp", IP: netip.MustParseAddr("94.184.10.211"), Port: 2086}
	var snapMu sync.Mutex
	cur := Snapshot{
		ActiveVPN:       ipc.ActiveVPNInfo{Kind: ipc.VPNKindHappTun, Name: "Happ (utun11)", Interface: &vpnIF},
		PhysicalIF:      "en0",
		PhysicalIfIndex: 5,
		PhysicalIP:      netip.MustParseAddr("192.168.1.10"),
		PhysicalGateway: netip.MustParseAddr("192.168.1.1"),
		VPNIfIndex:      15,
		VPNIP:           netip.MustParseAddr("198.18.0.1"),
		VPNUTUNOwnerPID: 4242,
	}

	sm := NewStateMachine(rm, pf, logbuf.New(50), func(Snapshot) error { return nil }, nil)
	sm.SetUTUNInfo("utun8", "198.19.0.0/16")
	sm.SetPFConfPath(pfConf)
	sm.SetPFFailClosedEnabled(true)
	sm.SetFakeDNSIP(netip.MustParseAddr("198.19.0.1"))
	sm.flushDNSFn = func() {}
	sm.SetVPNPeerIPsFn(func(Snapshot) []netip.Addr { return nil })
	sm.SetVPNPeerEndpointsFn(func(s Snapshot) []darwin.PeerEndpoint {
		if s.VPNUTUNOwnerPID == 4242 {
			return []darwin.PeerEndpoint{happEP}
		}
		return nil
	})
	sm.discoverFn = func(string, bool, bool) Snapshot {
		snapMu.Lock()
		defer snapMu.Unlock()
		return cur
	}

	// 1. Arm with Happ ownerPID=4242 -> endpoint discovered, NOT added to <vpn_bypass_pinned>.
	sm.Enable(ctx)
	if btSnap := sm.BypassTable().Snapshot(); len(btSnap.PinnedV4) != 0 || len(btSnap.PinnedV6) != 0 {
		t.Fatalf("ownerPID socket peer must NOT be dumped into <vpn_bypass_pinned>: %+v", btSnap)
	}

	// 2. Armed -> FailClosed (PID exited / VPN dropped, same en0 + gw) -> retains Happ endpoint.
	snapMu.Lock()
	cur.ActiveVPN = ipc.ActiveVPNInfo{Kind: ipc.VPNKindNone}
	cur.VPNIfIndex = 0
	cur.VPNIP = netip.Addr{}
	cur.VPNUTUNOwnerPID = 0
	snapMu.Unlock()
	sm.handleTransitionEvent(ctx, false, false)

	wantRule := `pass out quick on en0 proto tcp to 94.184.10.211 port 2086 keep state label "dr_vpn_bootstrap"`
	if pol := pfr.lastPolicy(); !strings.Contains(pol, wantRule) {
		t.Fatalf("expected retained Happ pinned endpoint rule in FailClosed policy:\n%s", pol)
	}

	// 3. PhysicalGateway change in FailClosed -> clears pinnedEndpoints and re-renders policy without it.
	snapMu.Lock()
	cur.PhysicalGateway = netip.MustParseAddr("192.168.1.254")
	snapMu.Unlock()
	sm.handleTransitionEvent(ctx, false, false)

	if pol := pfr.lastPolicy(); strings.Contains(pol, "94.184.10.211") {
		t.Fatalf("expected pinnedEndpoints cleared after PhysicalGateway change:\n%s", pol)
	}

	// 4. Re-arm -> PhysicalIF change in FailClosed -> clears pinnedEndpoints and re-renders without it.
	snapMu.Lock()
	cur.ActiveVPN = ipc.ActiveVPNInfo{Kind: ipc.VPNKindHappTun, Name: "Happ (utun11)", Interface: &vpnIF}
	cur.VPNIfIndex = 16
	cur.VPNIP = netip.MustParseAddr("198.18.0.1")
	cur.VPNUTUNOwnerPID = 4242
	snapMu.Unlock()
	sm.Reconcile(ctx)

	snapMu.Lock()
	cur.ActiveVPN = ipc.ActiveVPNInfo{Kind: ipc.VPNKindNone}
	cur.VPNIfIndex = 0
	cur.VPNIP = netip.Addr{}
	cur.VPNUTUNOwnerPID = 0
	snapMu.Unlock()
	sm.handleTransitionEvent(ctx, false, false)
	if pol := pfr.lastPolicy(); !strings.Contains(pol, wantRule) {
		t.Fatalf("expected Happ endpoint re-pinned after re-arm + drop:\n%s", pol)
	}

	snapMu.Lock()
	cur.PhysicalIF = "en7"
	cur.PhysicalIfIndex = 9
	snapMu.Unlock()
	sm.handleTransitionEvent(ctx, false, false)
	if pol := pfr.lastPolicy(); strings.Contains(pol, "94.184.10.211") {
		t.Fatalf("expected pinnedEndpoints cleared after PhysicalIF change:\n%s", pol)
	}

	// 5. Re-arm -> Disable() clears pinnedEndpoints.
	snapMu.Lock()
	cur.ActiveVPN = ipc.ActiveVPNInfo{Kind: ipc.VPNKindHappTun, Name: "Happ (utun11)", Interface: &vpnIF}
	cur.VPNIfIndex = 17
	cur.VPNIP = netip.MustParseAddr("198.18.0.1")
	cur.VPNUTUNOwnerPID = 4242
	snapMu.Unlock()
	sm.Reconcile(ctx)
	sm.mu.RLock()
	beforeDisable := len(sm.pinnedEndpoints)
	sm.mu.RUnlock()
	if beforeDisable != 1 {
		t.Fatalf("expected 1 pinned endpoint before Disable, got %d", beforeDisable)
	}
	sm.Disable(ctx)
	sm.mu.RLock()
	afterDisable := len(sm.pinnedEndpoints)
	sm.mu.RUnlock()
	if afterDisable != 0 {
		t.Fatalf("expected 0 pinned endpoints after Disable, got %d", afterDisable)
	}
}

func TestStandbyDropSkipsTeardownAndSpamLog(t *testing.T) {
	ctx := context.Background()
	rr := &recordingRouteRunner{}
	rm := NewRouteManager(rr)
	pf := NewPFCoordinator(&recordingPFRunner{})
	logs := logbuf.New(50)

	var disarmCalls int
	sm := NewStateMachine(rm, pf, logs, func(Snapshot) error { return nil }, func() { disarmCalls++ })
	sm.flushDNSFn = func() {}
	sm.discoverFn = func(string, bool, bool) Snapshot {
		return Snapshot{
			ActiveVPN:       ipc.ActiveVPNInfo{Kind: ipc.VPNKindNone},
			PhysicalIF:      "en0",
			PhysicalIfIndex: 5,
			PhysicalGateway: netip.MustParseAddr("192.168.1.1"),
		}
	}
	sm.mu.Lock()
	sm.enabled = true
	sm.state = ipc.StateStandby
	sm.snap = Snapshot{ActiveVPN: ipc.ActiveVPNInfo{Kind: ipc.VPNKindNone}}
	sm.mu.Unlock()

	for i := 0; i < 5; i++ {
		needSettle, refreshNow := sm.handleTransitionEvent(ctx, false, false)
		if needSettle || refreshNow {
			t.Fatalf("iter %d: expected (false, false) in clean Standby, got (%v, %v)", i, needSettle, refreshNow)
		}
	}
	if disarmCalls != 0 {
		t.Fatalf("clean Standby must NOT call onDisarm/orderedStandbyTeardownLocked, got %d calls", disarmCalls)
	}
	rr.mu.Lock()
	routeCalls := append([]string(nil), rr.calls...)
	rr.mu.Unlock()
	if len(routeCalls) != 0 {
		t.Fatalf("clean Standby must NOT run route teardown commands, got %v", routeCalls)
	}
	for _, entry := range logs.Tail(50) {
		if strings.Contains(entry.Message, "VPN transition detected (dropped=true switched=false)") {
			t.Fatalf("clean Standby must NOT spam transition log, got: %s", entry.Message)
		}
	}
}

func TestFlappingUTUNWithoutFlagUpRejected(t *testing.T) {
	// macOS flags=8050 = IFF_POINTOPOINT (0x10) | IFF_RUNNING (0x40) | IFF_MULTICAST (0x8000), missing IFF_UP (0x1).
	flapping := ifaceSnapshot{
		Name:  "utun11",
		Index: 15,
		Flags: net.Flags(0x8050),
		Addrs: []netip.Prefix{netip.MustParsePrefix("198.18.0.1/15")},
	}
	routes := []routeEntry{
		{dst: netip.MustParsePrefix("0.0.0.0/1"), ifIndex: 15},
		{dst: netip.MustParsePrefix("128.0.0.0/1"), ifIndex: 15},
	}
	if ifaceSnapHasRoutableTunnel(flapping, routes, nil) {
		t.Fatal("utun lacking net.FlagUp (flags=8050) must NOT be considered routable")
	}
	name, idx, _ := electActiveVPNInterface("utun8", []ifaceSnapshot{flapping}, routes, nil, "utun11", map[string]struct{}{"utun11": {}})
	if name != "" || idx != 0 {
		t.Fatalf("electActiveVPNInterface must skip utun lacking net.FlagUp, got name=%q idx=%d", name, idx)
	}
}
