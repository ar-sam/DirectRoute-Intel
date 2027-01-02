package netcontrol

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"co.directroute/daemon/internal/darwin"
	"co.directroute/daemon/internal/ipc"
	"co.directroute/daemon/internal/logbuf"
	"golang.org/x/net/route"
)

const (
	defaultSettleQuietWindow    = 500 * time.Millisecond
	defaultSettleMaxWait        = 3 * time.Second
	defaultEventDebounce        = 150 * time.Millisecond
	defaultTUNRecheckDelay      = 2 * time.Second
	defaultPFSweepActiveInterval = 60 * time.Second
	defaultPFSweepUIInterval    = 30 * time.Second
	defaultProxyWaitingFast     = 2 * time.Second
	defaultProxyWaitingSlow     = 5 * time.Second
	defaultProxyWaitingFastDur  = 60 * time.Second
	defaultProxyActiveInterval  = 4 * time.Second
	defaultPIDSweepInterval     = 60 * time.Second
	defaultTransitionGrace      = 6 * time.Second
	watchdogFailClosedMinDur    = 20 * time.Second
	watchdogDropWindow          = 15 * time.Second
	watchdogTrapWindow          = 15 * time.Second
	watchdogFlapWindow          = 30 * time.Second
	watchdogDropThreshold       = 3
	watchdogTrapThreshold       = 2
	watchdogFlapThreshold       = 3
	wakeWaitPhysicalMax         = 15 * time.Second
)

var retryBackoffSchedule = []time.Duration{
	250 * time.Millisecond,
	500 * time.Millisecond,
	1 * time.Second,
	2 * time.Second,
	5 * time.Second,
}

type pollMode uint8

const (
	modeStandby pollMode = iota
	modeWaitingForVPN
	modeActiveTUN
	modeActiveProxy
)

type StateMachine struct {
	reconcileMu       sync.Mutex // serializes all state transitions (Enable/Disable/Power/Reconcile)
	mu                sync.RWMutex
	state             ipc.DaemonState
	enabled           bool
	quiesced          bool
	uiActive          bool
	waitingSince      time.Time
	lastError         string
	snap              Snapshot
	routes            *RouteManager
	pf                *PFCoordinator
	logs              *logbuf.Buffer
	utunName          string
	fakeIPRange       string
	pfActive          bool
	amnAnchor         bool
	pfInstalled       bool
	onArm              func(Snapshot) error
	onDisarm           func()
	onTransitionChange func(transitioning bool, snap Snapshot)
	onHookB1Trap       func(fakeIP netip.Addr) string // returns learned domain
	onStatusChange     func()
	onPolicyEpochBump  func(reason string)
	policyEpoch        atomic.Uint64
	transitionEpoch    atomic.Uint64

	strictKillSwitch       bool
	customProxyPort        int
	transitionGraceActive  bool
	vpnDegraded            bool
	vpnStalled             bool
	transitionGrace        time.Duration
	graceDeadline          time.Time
	failClosedSince        time.Time
	pausedUntil            time.Time
	pauseTimer             *time.Timer
	reconnectPauseActive   bool
	reconnectPauseDeadline time.Time
	reconnectPauseTimer    *time.Timer
	pfFailClosedEnabled    bool
	pfFailClosedActive     bool
	pfDirty                bool
	pfConfPath             string
	bypassTable            *BypassTable
	dohPinnedIPs           []netip.Addr
	fakeDNSIP              netip.Addr
	customDoHBootstrapIP   netip.Addr
	retryAttempt           int
	flushDNSFn             func()
	transitionTimer        *time.Timer
	health                 *TunnelHealth
	healthWakeCh           chan struct{}
	selfHealFn             func(ctx context.Context, snap Snapshot)
	onFailClosedEntry      func()
	onPhysicalChange       func(Snapshot)
	onPolicyModeChange     func(PolicyMode)
	onResetBypassDoHBreaker func()
	vpnPeerIPsFn            func(Snapshot) []netip.Addr
	vpnPeerEndpointsFn      func(Snapshot) []darwin.PeerEndpoint
	pinnedEndpoints         []darwin.PeerEndpoint
	failClosedCheckCount    int

	watchdogMu    sync.Mutex
	wdDrops       []time.Time
	wdTraps       []time.Time
	wdFlaps       []time.Time
	wdLastPID     int
	wdLastProc    string
	wdLastDomain  string
	wdLastDstIP   string
	wdAlert       *ipc.VPNBlockAlert
	wdFlushedOnce bool

	discoverFn    func(ownUTUN string, pfActive bool, amnAnchor bool) Snapshot
	discoverOptFn func(ownUTUN string, pfActive bool, amnAnchor bool, opts DiscoverOptions) Snapshot
	proxyScanFn   func([]uint16) (uint16, int, string, []netip.Addr, error)
	listProcsFn   func() ([]darwin.ProcessInfo, error)
	nowFn         func() time.Time

	routeSockFD      int
	stopWatch        chan struct{}
	watchStopped     chan struct{}
	injectEventCh    chan watchSignal
	modeChangeCh     chan struct{}
	pidExitCh        chan int
	procWatcher      *darwin.ProcWatcher
	settleQuiet      time.Duration
	settleMax        time.Duration
	eventDebounce    time.Duration
	tunRecheckDelay  time.Duration
	pfSweepActive    time.Duration
	pfSweepUI        time.Duration
	proxyWaitFast    time.Duration
	proxyWaitSlow    time.Duration
	proxyWaitFastDur time.Duration
	proxyActiveInt   time.Duration
	pidSweepInt      time.Duration
	lastSelfDNSAt    time.Time
}

type watchSignal struct {
	fromSCDynamicStore bool
}

// DefaultDoHPinnedIPs returns the built-in public DoH resolver IPs permitted inside
// <doh_pinned_ips> for _directroute_direct.
func DefaultDoHPinnedIPs() []netip.Addr {
	return []netip.Addr{
		netip.MustParseAddr("1.1.1.1"),
		netip.MustParseAddr("1.0.0.1"),
		netip.MustParseAddr("8.8.8.8"),
		netip.MustParseAddr("8.8.4.4"),
		netip.MustParseAddr("9.9.9.9"),
		netip.MustParseAddr("149.112.112.112"),
		netip.MustParseAddr("2606:4700:4700::1111"),
		netip.MustParseAddr("2606:4700:4700::1001"),
		netip.MustParseAddr("2001:4860:4860::8888"),
		netip.MustParseAddr("2001:4860:4860::8844"),
		netip.MustParseAddr("2620:fe::fe"),
		netip.MustParseAddr("2620:fe::9"),
	}
}

func defaultDoHPinnedIPs() []netip.Addr {
	return DefaultDoHPinnedIPs()
}

func NewStateMachine(routes *RouteManager, pf *PFCoordinator, logs *logbuf.Buffer, onArm func(Snapshot) error, onDisarm func()) *StateMachine {
	sm := &StateMachine{
		state:            ipc.StateStandby,
		routes:           routes,
		pf:               pf,
		logs:             logs,
		onArm:            onArm,
		onDisarm:         onDisarm,
		pfConfPath:       DefaultPFConfPath,
		bypassTable:      NewBypassTable(),
		dohPinnedIPs:     defaultDoHPinnedIPs(),
		proxyScanFn:      darwin.DiscoverProxyListenersAndPeers,
		listProcsFn:      darwin.ListProcesses,
		nowFn:            time.Now,
		routeSockFD:      -1,
		injectEventCh:    make(chan watchSignal, 32),
		modeChangeCh:     make(chan struct{}, 8),
		pidExitCh:        make(chan int, 32),
		settleQuiet:      defaultSettleQuietWindow,
		settleMax:        defaultSettleMaxWait,
		eventDebounce:    defaultEventDebounce,
		tunRecheckDelay:  defaultTUNRecheckDelay,
		pfSweepActive:    defaultPFSweepActiveInterval,
		pfSweepUI:        defaultPFSweepUIInterval,
		proxyWaitFast:    defaultProxyWaitingFast,
		proxyWaitSlow:    defaultProxyWaitingSlow,
		proxyWaitFastDur: defaultProxyWaitingFastDur,
		proxyActiveInt:   defaultProxyActiveInterval,
		pidSweepInt:      defaultPIDSweepInterval,
		transitionGrace:  defaultTransitionGrace,
		flushDNSFn:       darwin.FlushSystemDNSCache,
		health:           NewTunnelHealth(),
		healthWakeCh:     make(chan struct{}, 4),
	}
	if pf != nil {
		pf.SetOnStatusChange(sm.handlePFStatusChange)
	}
	return sm
}

func (sm *StateMachine) now() time.Time {
	if sm.nowFn != nil {
		return sm.nowFn()
	}
	return time.Now()
}

// SetOnStatusChange registers a callback invoked outside locks whenever daemon
// state, VPN info, PF state, or lastError changes (used by IPC push streams).
func (sm *StateMachine) SetOnStatusChange(fn func()) {
	sm.mu.Lock()
	sm.onStatusChange = fn
	sm.mu.Unlock()
}

// SetOnPolicyEpochBump registers a callback invoked outside locks whenever policyEpoch
// advances (VPN change, arm, disarm, PID exit, Enable, Disable).
func (sm *StateMachine) SetOnPolicyEpochBump(fn func(reason string)) {
	sm.mu.Lock()
	sm.onPolicyEpochBump = fn
	sm.mu.Unlock()
}

// SetOnTransitionChange registers a callback invoked when entering/exiting the
// two-phase fail-closed VPN transition grace window.
func (sm *StateMachine) SetOnTransitionChange(fn func(transitioning bool, snap Snapshot)) {
	sm.mu.Lock()
	sm.onTransitionChange = fn
	sm.mu.Unlock()
}

// SetOnHookB1Trap registers the callback invoked when AF_ROUTE catches a bogus /32
// route inside the Fake-IP prefix. It returns the reverse-looked-up domain (if any).
func (sm *StateMachine) SetOnHookB1Trap(fn func(fakeIP netip.Addr) string) {
	sm.mu.Lock()
	sm.onHookB1Trap = fn
	sm.mu.Unlock()
}

// SetOnFailClosedEntry registers an optional callback run when entering fail-closed/grace
// (used to refresh autonomous VPN bypass discovery).
func (sm *StateMachine) SetOnFailClosedEntry(fn func()) {
	sm.mu.Lock()
	sm.onFailClosedEntry = fn
	sm.mu.Unlock()
}

// SetOnPhysicalChange registers a callback invoked whenever physical-plane fields or
// VPNPIDs refresh while in fail-closed / grace / waiting mode.
func (sm *StateMachine) SetOnPhysicalChange(fn func(Snapshot)) {
	sm.mu.Lock()
	sm.onPhysicalChange = fn
	sm.mu.Unlock()
}

// SetOnPolicyModeChange registers a callback invoked on PF PolicyMode transitions so
// DNS GatekeeperMode stays synchronized (Armed -> Off, FailClosed, ReconnectPause).
func (sm *StateMachine) SetOnPolicyModeChange(fn func(PolicyMode)) {
	sm.mu.Lock()
	sm.onPolicyModeChange = fn
	sm.mu.Unlock()
}

// SetOnResetBypassDoHBreaker registers a callback invoked AFTER PF $phys_if rules update
// on a physical-plane change.
func (sm *StateMachine) SetOnResetBypassDoHBreaker(fn func()) {
	sm.mu.Lock()
	sm.onResetBypassDoHBreaker = fn
	sm.mu.Unlock()
}

// SetVPNPeerIPsFn overrides extraction of active VPN outer peer IPs pinned outside the LRU cap.
func (sm *StateMachine) SetVPNPeerIPsFn(fn func(Snapshot) []netip.Addr) {
	sm.mu.Lock()
	sm.vpnPeerIPsFn = fn
	sm.mu.Unlock()
}

// SetVPNPeerEndpointsFn overrides discovery of proto+port-scoped active VPN peer endpoints.
func (sm *StateMachine) SetVPNPeerEndpointsFn(fn func(Snapshot) []darwin.PeerEndpoint) {
	sm.mu.Lock()
	sm.vpnPeerEndpointsFn = fn
	sm.mu.Unlock()
}

// SetPFFailClosedEnabled enables v1.5.0 atomic co.directroute/policy fail-closed & ReconnectPause mode.
func (sm *StateMachine) SetPFFailClosedEnabled(enabled bool) {
	sm.mu.Lock()
	sm.pfFailClosedEnabled = enabled
	sm.mu.Unlock()
}

// PFFailClosedEnabled reports whether v1.5.0 PF fail-closed mode is enabled.
func (sm *StateMachine) PFFailClosedEnabled() bool {
	sm.mu.RLock()
	v := sm.pfFailClosedEnabled
	sm.mu.RUnlock()
	return v
}

// SetPFConfPath overrides /etc/pf.conf path (primarily for unit tests).
func (sm *StateMachine) SetPFConfPath(path string) {
	sm.mu.Lock()
	if path != "" {
		sm.pfConfPath = path
	}
	sm.mu.Unlock()
}

// SetFakeDNSIP stores the FakeDNS listen IP included in rendered PF rules.
func (sm *StateMachine) SetFakeDNSIP(ip netip.Addr) {
	if ip.IsValid() {
		ip = ip.Unmap()
	}
	sm.mu.Lock()
	sm.fakeDNSIP = ip
	sm.mu.Unlock()
}

// SetCustomDoHBootstrapIP stores the user-configured DoH bootstrap IP excluded from
// TUN outer VPN peer route discovery.
func (sm *StateMachine) SetCustomDoHBootstrapIP(ip netip.Addr) {
	if ip.IsValid() {
		ip = ip.Unmap()
	}
	sm.mu.Lock()
	sm.customDoHBootstrapIP = ip
	sm.mu.Unlock()
}

// DoHPinnedIPs returns a copy of the currently configured <doh_pinned_ips> list.
func (sm *StateMachine) DoHPinnedIPs() []netip.Addr {
	sm.mu.RLock()
	out := append([]netip.Addr(nil), sm.dohPinnedIPs...)
	sm.mu.RUnlock()
	return out
}

// SetDoHPinnedIPs overrides the pinned DoH server IPs rendered in <doh_pinned_ips>
// and immediately syncs the PF table whenever PF policy is active (Armed, FailClosed,
// or ReconnectPause — never Standby).
func (sm *StateMachine) SetDoHPinnedIPs(ips []netip.Addr) {
	sm.mu.Lock()
	sm.dohPinnedIPs = append([]netip.Addr(nil), ips...)
	pfEnabled := sm.pfFailClosedEnabled
	enabled := sm.enabled
	quiesced := sm.quiesced
	sm.mu.Unlock()

	if pfEnabled && enabled && !quiesced && sm.pf != nil && sm.pf.AnchorInstalled() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		cidrs := formatDoHCIDRs(ips)
		if err := sm.pf.SyncSingleBypassTable(ctx, TableDoHPinnedIPs, cidrs); err != nil && sm.logs != nil {
			sm.logs.Warn("pf", "SyncSingleBypassTable(%s) failed: %v", TableDoHPinnedIPs, err)
		}
	}
}

// PFDirty reports whether the last PF teardown or token release failed.
func (sm *StateMachine) PFDirty() bool {
	sm.mu.RLock()
	v := sm.pfDirty
	sm.mu.RUnlock()
	return v
}

func (sm *StateMachine) clearPFDirty() {
	sm.mu.Lock()
	sm.pfDirty = false
	sm.mu.Unlock()
}

// BypassTable returns the bounded PF bypass table manager.
func (sm *StateMachine) BypassTable() *BypassTable {
	return sm.bypassTable
}

// SetAdvisoryHealth toggles advisory-only tunnel health monitoring (passive TX/RX stall detection).
func (sm *StateMachine) SetAdvisoryHealth(enabled bool) {
	if sm.health != nil {
		sm.health.SetAdvisoryMode(enabled)
	}
	if enabled {
		sm.mu.Lock()
		sm.vpnDegraded = false
		sm.mu.Unlock()
	}
}

// SetHealthTXBytesFn injects the TX byte counter reader for passive stall detection.
func (sm *StateMachine) SetHealthTXBytesFn(fn func(string) (uint64, bool)) {
	if sm.health != nil {
		sm.health.SetTXBytesFn(fn)
	}
}

// VPNStalled reports whether the advisory passive TX-advancing/RX-unchanged stall detector tripped.
func (sm *StateMachine) VPNStalled() bool {
	sm.mu.RLock()
	v := sm.vpnStalled
	sm.mu.RUnlock()
	return v
}

// ReconnectPauseStatus returns whether the scoped 60s ReconnectPause window is active
// along with remaining whole seconds (nil when inactive).
func (sm *StateMachine) ReconnectPauseStatus() (active bool, remainingSec *int) {
	sm.mu.RLock()
	active = sm.reconnectPauseActive
	dl := sm.reconnectPauseDeadline
	sm.mu.RUnlock()
	if !active || dl.IsZero() {
		return false, nil
	}
	rem := int((dl.Round(0).Sub(sm.now().Round(0)) + time.Second - 1) / time.Second)
	if rem < 0 {
		rem = 0
	}
	return true, &rem
}

// VPNDegraded reports whether the active tunnel health probe has marked the tunnel degraded.
func (sm *StateMachine) VPNDegraded() bool {
	sm.mu.RLock()
	v := sm.vpnDegraded
	sm.mu.RUnlock()
	return v
}

// RecordVPNDialError feeds a passive VPN dial/DNS failure into the tunnel health probe.
func (sm *StateMachine) RecordVPNDialError(err error) {
	if sm.health == nil {
		return
	}
	if sm.health.RecordPassiveError(err) {
		select {
		case sm.healthWakeCh <- struct{}{}:
		default:
		}
	}
}

// RecordVPNRXSuccess notifies tunnel health that real VPN traffic received data.
func (sm *StateMachine) RecordVPNRXSuccess() {
	if sm.health == nil {
		return
	}
	if sm.health.RecordRXSuccess() {
		sm.clearDegradedAndNotify()
	}
}

func (sm *StateMachine) clearDegradedAndNotify() {
	sm.mu.Lock()
	was := sm.vpnDegraded
	sm.vpnDegraded = false
	grace := sm.transitionGraceActive
	cb := sm.onTransitionChange
	snap := sm.snap
	sm.mu.Unlock()
	if was {
		if sm.flushDNSFn != nil {
			sm.flushDNSFn()
		}
		if cb != nil {
			cb(grace, snap)
		}
		if sm.logs != nil {
			sm.logs.Info("health", "VPN tunnel recovered from degraded state")
		}
		sm.notifyStatusChange()
	}
}

// ClearVPNBlockAlert clears any active Watchdog alert.
func (sm *StateMachine) ClearVPNBlockAlert() {
	sm.watchdogMu.Lock()
	changed := sm.wdAlert != nil
	sm.wdAlert = nil
	sm.wdDrops = nil
	sm.wdTraps = nil
	sm.wdFlaps = nil
	sm.wdFlushedOnce = false
	sm.watchdogMu.Unlock()
	if changed {
		sm.notifyStatusChange()
	}
}

// VPNBlockAlert returns a copy of the active Watchdog alert if any.
func (sm *StateMachine) VPNBlockAlert() *ipc.VPNBlockAlert {
	sm.watchdogMu.Lock()
	defer sm.watchdogMu.Unlock()
	if sm.wdAlert == nil {
		return nil
	}
	cp := *sm.wdAlert
	return &cp
}

func pruneEvents(ts []time.Time, cutoff time.Time) []time.Time {
	keep := ts[:0]
	for _, t := range ts {
		if !t.Before(cutoff) {
			keep = append(keep, t)
		}
	}
	return keep
}

// RecordVPNDrop records a Hook B2 VPN RST/drop event for Watchdog telemetry.
func (sm *StateMachine) RecordVPNDrop(pid int, procPath, domain, dstIP string) {
	now := sm.now()
	sm.watchdogMu.Lock()
	sm.wdDrops = append(pruneEvents(sm.wdDrops, now.Add(-watchdogDropWindow)), now)
	if pid > 0 {
		sm.wdLastPID = pid
	}
	if procPath != "" {
		sm.wdLastProc = procPath
	}
	if domain != "" {
		sm.wdLastDomain = domain
	}
	if dstIP != "" {
		sm.wdLastDstIP = dstIP
	}
	sm.watchdogMu.Unlock()
	sm.evaluateWatchdog(now)
}

// RecordHookB1Trap records a Hook B1 /32 trap event for Watchdog telemetry.
func (sm *StateMachine) RecordHookB1Trap(domain, dstIP string) {
	now := sm.now()
	sm.watchdogMu.Lock()
	sm.wdTraps = append(pruneEvents(sm.wdTraps, now.Add(-watchdogTrapWindow)), now)
	if domain != "" {
		sm.wdLastDomain = domain
	}
	if dstIP != "" {
		sm.wdLastDstIP = dstIP
	}
	sm.watchdogMu.Unlock()
	sm.evaluateWatchdog(now)
}

// RecordUTUNFlap records a utun interface flap event for Watchdog telemetry.
func (sm *StateMachine) RecordUTUNFlap() {
	now := sm.now()
	sm.watchdogMu.Lock()
	sm.wdFlaps = append(pruneEvents(sm.wdFlaps, now.Add(-watchdogFlapWindow)), now)
	sm.watchdogMu.Unlock()
	sm.evaluateWatchdog(now)
}

func (sm *StateMachine) evaluateWatchdog(now time.Time) {
	sm.mu.RLock()
	graceActive := sm.transitionGraceActive
	fcSince := sm.failClosedSince
	enabled := sm.enabled
	sm.mu.RUnlock()
	if !enabled || (!graceActive && fcSince.IsZero()) {
		return
	}
	if !fcSince.IsZero() && now.Sub(fcSince) < watchdogFailClosedMinDur {
		return
	}

	sm.watchdogMu.Lock()
	sm.wdDrops = pruneEvents(sm.wdDrops, now.Add(-watchdogDropWindow))
	sm.wdTraps = pruneEvents(sm.wdTraps, now.Add(-watchdogTrapWindow))
	sm.wdFlaps = pruneEvents(sm.wdFlaps, now.Add(-watchdogFlapWindow))
	var reason string
	switch {
	case len(sm.wdDrops) >= watchdogDropThreshold:
		reason = "vpn_rst_or_drop_loop"
	case len(sm.wdTraps) >= watchdogTrapThreshold:
		reason = "fakeip_host_route_trap"
	case len(sm.wdFlaps) >= watchdogFlapThreshold:
		reason = "utun_flap_loop"
	default:
		sm.watchdogMu.Unlock()
		return
	}
	needFlush := !sm.wdFlushedOnce
	sm.wdFlushedOnce = true
	alert := &ipc.VPNBlockAlert{
		PID:       sm.wdLastPID,
		ProcPath:  sm.wdLastProc,
		Domain:    sm.wdLastDomain,
		DstIP:     sm.wdLastDstIP,
		Reason:    reason,
		Timestamp: now.UTC().Format(time.RFC3339),
	}
	sm.wdAlert = alert
	sm.watchdogMu.Unlock()

	if needFlush && sm.flushDNSFn != nil {
		sm.flushDNSFn()
	}
	if sm.logs != nil {
		sm.logs.Warn("watchdog", "VPN block alert (%s): pid=%d proc=%s domain=%s dst=%s", alert.Reason, alert.PID, alert.ProcPath, alert.Domain, alert.DstIP)
	}
	sm.notifyStatusChange()
}

// HandleHookB1 executes Hook B1 atomically without entering the transition FSM:
//  1. Reverse-lookup Fake-IP & promote domain (via callback)
//  2. Delete bogus /32 host route
//  3. Flush mDNSResponder (rate-limited via callback / flushDNSFn)
//  4. Record Watchdog trap telemetry
func (sm *StateMachine) HandleHookB1(ctx context.Context, fakeIP netip.Addr) {
	sm.mu.RLock()
	cb := sm.onHookB1Trap
	sm.mu.RUnlock()

	domain := ""
	if cb != nil {
		domain = cb(fakeIP)
	}
	_ = sm.routes.DeleteHostRoute(ctx, fakeIP)
	if sm.logs != nil {
		sm.logs.Info("hook_b1", "removed bogus /32 %s (domain=%q)", fakeIP, domain)
	}
	sm.RecordHookB1Trap(domain, fakeIP.String())
}

func (sm *StateMachine) buildPolicySpecLocked(mode PolicyMode, snap Snapshot) PolicySpec {
	return PolicySpec{
		Mode:            mode,
		PhysicalIF:      snap.PhysicalIF,
		VPNIF:           strPtrVal(snap.ActiveVPN.Interface),
		UTUNName:        sm.utunName,
		FakeDNSIP:       sm.fakeDNSIP,
		DirectUser:      DirectUserName,
		DoHPinnedIPs:    append([]netip.Addr(nil), sm.dohPinnedIPs...),
		PinnedEndpoints: append([]darwin.PeerEndpoint(nil), sm.pinnedEndpoints...),
		HasPhysicalIPv6: snap.HasPhysicalIPv6,
	}
}

func (sm *StateMachine) emitPolicyModeChange(mode PolicyMode) {
	sm.mu.RLock()
	cb := sm.onPolicyModeChange
	sm.mu.RUnlock()
	if cb != nil {
		cb(mode)
	}
}

const maxTUNOuterPeerIPs = 12

var reservedVPNProbePrefix = netip.MustParsePrefix("10.10.34.0/24")

// DiscoverTUNOuterPeerIPs extracts explicit /32 host gateway routes bound to phyIfIndex
// from the XNU AF_INET routing table, filtering out non-global, private, 10.10.34.0/24,
// and excluded addresses. Results are deduplicated, sorted, and capped at 12 IPs.
func DiscoverTUNOuterPeerIPs(phyIfIndex uint32, exclude ...netip.Addr) []netip.Addr {
	if phyIfIndex == 0 {
		return nil
	}
	rib, err := route.FetchRIB(syscall.AF_INET, route.RIBTypeRoute, 0)
	if err != nil {
		return nil
	}
	msgs, err := route.ParseRIB(route.RIBTypeRoute, rib)
	if err != nil {
		return nil
	}
	return extractTUNOuterPeerIPsFromRIB(msgs, phyIfIndex, exclude...)
}

func extractTUNOuterPeerIPsFromRIB(msgs []route.Message, phyIfIndex uint32, exclude ...netip.Addr) []netip.Addr {
	if phyIfIndex == 0 || len(msgs) == 0 {
		return nil
	}
	const rejectFlags = syscall.RTF_WASCLONED |
		syscall.RTF_IFSCOPE |
		syscall.RTF_REJECT |
		syscall.RTF_BLACKHOLE |
		syscall.RTF_LOCAL |
		syscall.RTF_MULTICAST |
		syscall.RTF_LLINFO
	excl := make(map[netip.Addr]struct{}, len(exclude))
	for _, ip := range exclude {
		if ip.IsValid() {
			excl[ip.Unmap()] = struct{}{}
		}
	}
	seen := make(map[netip.Addr]struct{})
	var out []netip.Addr
	for _, m := range msgs {
		rm, ok := m.(*route.RouteMessage)
		if !ok || len(rm.Addrs) <= syscall.RTAX_DST {
			continue
		}
		if (rm.Flags&syscall.RTF_GATEWAY) == 0 || rm.Index != int(phyIfIndex) {
			continue
		}
		// Do NOT reject RTF_CLONING (0x100): real OpenVPN UGSc /32 routes carry it.
		if (rm.Flags & rejectFlags) != 0 {
			continue
		}
		// Accept either explicit RTF_HOST or an IPv4 /32 netmask (OpenVPN UGSc lacks RTF_HOST).
		if (rm.Flags & syscall.RTF_HOST) == 0 {
			if len(rm.Addrs) <= syscall.RTAX_NETMASK {
				continue
			}
			nm, ok := rm.Addrs[syscall.RTAX_NETMASK].(*route.Inet4Addr)
			if !ok || nm.IP != [4]byte{255, 255, 255, 255} {
				continue
			}
		}
		dstAddr, ok := rm.Addrs[syscall.RTAX_DST].(*route.Inet4Addr)
		if !ok {
			continue
		}
		ip := netip.AddrFrom4(dstAddr.IP).Unmap()
		if !ip.IsValid() || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
			continue
		}
		if reservedVPNProbePrefix.Contains(ip) {
			continue
		}
		if _, skip := excl[ip]; skip {
			continue
		}
		if _, dup := seen[ip]; dup {
			continue
		}
		seen[ip] = struct{}{}
		out = append(out, ip)
	}
	slices.SortFunc(out, func(a, b netip.Addr) int { return a.Compare(b) })
	if len(out) > maxTUNOuterPeerIPs {
		out = out[:maxTUNOuterPeerIPs]
	}
	return out
}

func buildVPNPeerExcludeList(snap Snapshot, bootstrapIP, fakeDNSIP netip.Addr, dohPinned []netip.Addr) []netip.Addr {
	defaults := DefaultDoHPinnedIPs()
	exclude := make([]netip.Addr, 0, len(snap.PhysicalDNS)+len(defaults)+len(dohPinned)+3)
	if snap.PhysicalGateway.IsValid() {
		exclude = append(exclude, snap.PhysicalGateway)
	}
	exclude = append(exclude, snap.PhysicalDNS...)
	if bootstrapIP.IsValid() {
		exclude = append(exclude, bootstrapIP)
	}
	if fakeDNSIP.IsValid() {
		exclude = append(exclude, fakeDNSIP)
	}
	exclude = append(exclude, defaults...)
	exclude = append(exclude, dohPinned...)
	return exclude
}

func (sm *StateMachine) extractVPNPeerIPs(snap Snapshot) []netip.Addr {
	sm.mu.RLock()
	fn := sm.vpnPeerIPsFn
	bootstrapIP := sm.customDoHBootstrapIP
	fakeDNSIP := sm.fakeDNSIP
	dohPinned := append([]netip.Addr(nil), sm.dohPinnedIPs...)
	sm.mu.RUnlock()
	if fn != nil {
		return fn(snap)
	}
	exclude := buildVPNPeerExcludeList(snap, bootstrapIP, fakeDNSIP, dohPinned)
	if snap.ActiveVPN.Interface != nil && *snap.ActiveVPN.Interface != "" && snap.PhysicalIfIndex > 0 {
		if peers := DiscoverTUNOuterPeerIPs(snap.PhysicalIfIndex, exclude...); len(peers) > 0 {
			return peers
		}
	}
	if len(snap.ProxyRemoteIPs) > 0 {
		excl := make(map[netip.Addr]struct{}, len(exclude))
		for _, ip := range exclude {
			if ip.IsValid() {
				excl[ip.Unmap()] = struct{}{}
			}
		}
		out := make([]netip.Addr, 0, len(snap.ProxyRemoteIPs))
		for _, ip := range snap.ProxyRemoteIPs {
			if !ip.IsValid() {
				continue
			}
			if _, skip := excl[ip.Unmap()]; skip {
				continue
			}
			out = append(out, ip)
		}
		return out
	}
	return nil
}

func (sm *StateMachine) extractVPNPeerEndpoints(snap Snapshot) []darwin.PeerEndpoint {
	sm.mu.RLock()
	fn := sm.vpnPeerEndpointsFn
	bootstrapIP := sm.customDoHBootstrapIP
	fakeDNSIP := sm.fakeDNSIP
	dohPinned := append([]netip.Addr(nil), sm.dohPinnedIPs...)
	sm.mu.RUnlock()
	if fn != nil {
		return fn(snap)
	}
	if snap.VPNUTUNOwnerPID <= 0 || snap.ActiveVPN.Interface == nil || *snap.ActiveVPN.Interface == "" {
		return nil
	}
	exclude := buildVPNPeerExcludeList(snap, bootstrapIP, fakeDNSIP, dohPinned)
	return darwin.DiscoverRemotePeerEndpointsForPID(snap.VPNUTUNOwnerPID, snap.PhysicalIP, exclude...)
}

func (sm *StateMachine) updatePinnedVPNPeers(snap Snapshot) {
	if peers := sm.extractVPNPeerIPs(snap); len(peers) > 0 {
		sm.bypassTable.SetPinned(peers...)
	}
	if eps := sm.extractVPNPeerEndpoints(snap); len(eps) > 0 {
		sm.mu.Lock()
		sm.pinnedEndpoints = append([]darwin.PeerEndpoint(nil), eps...)
		sm.mu.Unlock()
	}
}

func (sm *StateMachine) pinActiveVPNPeersLocked(ctx context.Context, snap Snapshot) {
	sm.updatePinnedVPNPeers(snap)
	if err := sm.pf.SyncBypassTables(ctx, sm.bypassTable); err != nil && sm.logs != nil {
		sm.logs.Warn("pf", "SyncBypassTables failed pinning active VPN peers: %v", err)
	}
}

// enterFailClosedPFLocked enforces the Q1 Armed -> Fail-Closed ordering:
//  1. AcquireToken + EnsureRootAnchorInPFConf + EnsureLiveRootAnchor + ApplyPolicy(FailClosed) + SyncBypassTables
//  2. KillStatesByLabel("dr_armed_direct")
//  3. routes.FlushCaptureRoutes (keep utun8 /16 Fake-IP route UP!)
func (sm *StateMachine) enterFailClosedPFLocked(ctx context.Context, snap Snapshot) {
	sm.mu.RLock()
	pfEnabled := sm.pfFailClosedEnabled
	pfConfPath := sm.pfConfPath
	spec := sm.buildPolicySpecLocked(PolicyModeFailClosed, snap)
	sm.mu.RUnlock()
	if !pfEnabled || sm.pf == nil {
		return
	}
	if _, _, err := sm.pf.AcquireToken(ctx); err != nil && sm.logs != nil {
		sm.logs.Warn("pf", "AcquireToken failed entering fail-closed: %v", err)
	}
	if _, err := sm.pf.EnsureRootAnchorInPFConf(ctx, pfConfPath); err != nil && sm.logs != nil {
		sm.logs.Warn("pf", "EnsureRootAnchorInPFConf failed: %v", err)
	}
	if _, err := sm.pf.EnsureLiveRootAnchor(ctx); err != nil && sm.logs != nil {
		sm.logs.Warn("pf", "EnsureLiveRootAnchor failed: %v", err)
	}
	if err := sm.pf.ApplyPolicy(ctx, spec, sm.bypassTable); err != nil {
		if sm.logs != nil {
			sm.logs.Warn("pf", "ApplyPolicy(fail_closed) failed: %v (keeping capture routes active)", err)
		}
		sm.emitPolicyModeChange(PolicyModeFailClosed)
		return
	}
	if err := sm.pf.SyncBypassTables(ctx, sm.bypassTable); err != nil && sm.logs != nil {
		sm.logs.Warn("pf", "SyncBypassTables failed entering fail-closed: %v", err)
	}
	if err := sm.pf.KillStatesByLabel(ctx, LabelArmedDirect); err != nil && sm.logs != nil {
		sm.logs.Warn("pf", "KillStatesByLabel(%s) failed: %v", LabelArmedDirect, err)
	}
	sm.routes.FlushCaptureRoutes(ctx)
	sm.mu.Lock()
	sm.pfFailClosedActive = true
	sm.pfDirty = false
	sm.mu.Unlock()
	sm.emitPolicyModeChange(PolicyModeFailClosed)
}

func (sm *StateMachine) handleReconnectPauseExpired(ctx context.Context, expectedEpoch uint64) {
	sm.reconcileMu.Lock()
	defer sm.reconcileMu.Unlock()

	if sm.transitionEpoch.Load() != expectedEpoch {
		return
	}
	sm.mu.Lock()
	if !sm.reconnectPauseActive || !sm.enabled || sm.quiesced {
		sm.mu.Unlock()
		return
	}
	sm.reconnectPauseActive = false
	sm.reconnectPauseDeadline = time.Time{}
	sm.reconnectPauseTimer = nil
	snap := sm.snap
	pfEnabled := sm.pfFailClosedEnabled
	spec := sm.buildPolicySpecLocked(PolicyModeFailClosed, snap)
	sm.mu.Unlock()

	if pfEnabled && sm.pf != nil {
		if err := sm.pf.ApplyPolicy(ctx, spec, sm.bypassTable); err != nil {
			if sm.logs != nil {
				sm.logs.Warn("pf", "ApplyPolicy(fail_closed) after ReconnectPause expiry failed: %v", err)
			}
		} else {
			sm.clearPFDirty()
		}
		if err := sm.pf.KillStatesByLabel(ctx, LabelReconnectPause); err != nil && sm.logs != nil {
			sm.logs.Warn("pf", "KillStatesByLabel(%s) failed: %v", LabelReconnectPause, err)
		}
	}
	sm.emitPolicyModeChange(PolicyModeFailClosed)
	sm.notifyStatusChange()
	if sm.logs != nil {
		sm.logs.Info("netcontrol", "ReconnectPause expired -> returned to PolicyModeFailClosed (epoch=%d)", expectedEpoch)
	}
}

// expireReconnectPauseIfWallClockPastLocked enforces the monotonic-stripped wall-clock
// ReconnectPause deadline across macOS sleep/wake (where time.AfterFunc freezes on
// CLOCK_UPTIME_RAW). Caller must hold sm.reconcileMu. Returns true if it expired.
func (sm *StateMachine) expireReconnectPauseIfWallClockPastLocked(ctx context.Context) bool {
	sm.mu.Lock()
	if !sm.reconnectPauseActive || !sm.enabled || sm.quiesced || sm.reconnectPauseDeadline.IsZero() {
		sm.mu.Unlock()
		return false
	}
	if sm.now().Round(0).Before(sm.reconnectPauseDeadline.Round(0)) {
		sm.mu.Unlock()
		return false
	}
	if sm.reconnectPauseTimer != nil {
		sm.reconnectPauseTimer.Stop()
		sm.reconnectPauseTimer = nil
	}
	sm.reconnectPauseActive = false
	sm.reconnectPauseDeadline = time.Time{}
	snap := sm.snap
	pfEnabled := sm.pfFailClosedEnabled
	spec := sm.buildPolicySpecLocked(PolicyModeFailClosed, snap)
	sm.mu.Unlock()

	if pfEnabled && sm.pf != nil {
		if err := sm.pf.ApplyPolicy(ctx, spec, sm.bypassTable); err != nil {
			if sm.logs != nil {
				sm.logs.Warn("pf", "ApplyPolicy(fail_closed) after wall-clock ReconnectPause expiry failed: %v", err)
			}
		} else {
			sm.clearPFDirty()
		}
		if err := sm.pf.KillStatesByLabel(ctx, LabelReconnectPause); err != nil && sm.logs != nil {
			sm.logs.Warn("pf", "KillStatesByLabel(%s) failed: %v", LabelReconnectPause, err)
		}
	}
	sm.emitPolicyModeChange(PolicyModeFailClosed)
	sm.notifyStatusChange()
	if sm.logs != nil {
		sm.logs.Info("netcontrol", "ReconnectPause wall-clock deadline expired -> returned to PolicyModeFailClosed")
	}
	return true
}

// PauseKillSwitch enters PolicyModeReconnectPause (Q4) when pfFailClosedEnabled is true,
// retaining the PF anchor + token and auto-cancelling immediately on VPN UP or returning
// to PolicyModeFailClosed after duration. In legacy mode it retains the Standby teardown path.
func (sm *StateMachine) PauseKillSwitch(ctx context.Context, duration time.Duration) {
	if duration <= 0 {
		duration = 60 * time.Second
	}
	sm.reconcileMu.Lock()
	sm.mu.Lock()
	pfEnabled := sm.pfFailClosedEnabled
	if pfEnabled {
		snap := sm.snap
		pfConfPath := sm.pfConfPath
		wasActive := sm.pfFailClosedActive
		spec := sm.buildPolicySpecLocked(PolicyModeReconnectPause, snap)
		cb := sm.onTransitionChange
		sm.mu.Unlock()

		// Fail-closed guard: install PF ReconnectPause policy BEFORE flushing capture routes,
		// bumping transitionEpoch, starting timers, or flipping reconnectPauseActive.
		if sm.pf != nil {
			acquiredToken := false
			if !wasActive {
				_, adopted, err := sm.pf.AcquireToken(ctx)
				if err != nil {
					if sm.logs != nil {
						sm.logs.Warn("pf", "AcquireToken failed entering ReconnectPause: %v (aborting pause)", err)
					}
					sm.reconcileMu.Unlock()
					return
				}
				acquiredToken = !adopted
				if _, err := sm.pf.EnsureRootAnchorInPFConf(ctx, pfConfPath); err != nil && sm.logs != nil {
					sm.logs.Warn("pf", "EnsureRootAnchorInPFConf failed: %v", err)
				}
				if _, err := sm.pf.EnsureLiveRootAnchor(ctx); err != nil {
					if sm.logs != nil {
						sm.logs.Warn("pf", "EnsureLiveRootAnchor failed entering ReconnectPause: %v (aborting pause)", err)
					}
					if acquiredToken {
						if rErr := sm.pf.ReleaseToken(ctx); rErr != nil && sm.logs != nil {
							sm.logs.Warn("pf", "ReleaseToken rollback failed after EnsureLiveRootAnchor error: %v", rErr)
						}
					}
					sm.reconcileMu.Unlock()
					return
				}
			}
			if err := sm.pf.ApplyPolicy(ctx, spec, sm.bypassTable); err != nil {
				if sm.logs != nil {
					sm.logs.Warn("pf", "ApplyPolicy(reconnect_pause) failed: %v (keeping capture routes active)", err)
				}
				if acquiredToken {
					if rErr := sm.pf.ReleaseToken(ctx); rErr != nil && sm.logs != nil {
						sm.logs.Warn("pf", "ReleaseToken rollback failed after ApplyPolicy(reconnect_pause) error: %v", rErr)
					}
				}
				sm.reconcileMu.Unlock()
				return
			}
			sm.clearPFDirty()
		}

		myEpoch := sm.transitionEpoch.Add(1)
		sm.mu.Lock()
		sm.cancelTransitionTimerLocked()
		if sm.pauseTimer != nil {
			sm.pauseTimer.Stop()
			sm.pauseTimer = nil
		}
		if sm.reconnectPauseTimer != nil {
			sm.reconnectPauseTimer.Stop()
			sm.reconnectPauseTimer = nil
		}
		sm.reconnectPauseActive = true
		// Strip monotonic reading so macOS sleep/wake cannot freeze deadline comparisons.
		sm.reconnectPauseDeadline = sm.now().Round(0).Add(duration)
		sm.transitionGraceActive = true
		if sm.failClosedSince.IsZero() {
			sm.failClosedSince = sm.now()
		}
		sm.enabled = true
		sm.state = ipc.StateReconciling
		sm.pfFailClosedActive = true
		// Keep time.AfterFunc as a monotonic upper bound against backward NTP jumps.
		sm.reconnectPauseTimer = time.AfterFunc(duration, func() {
			sm.handleReconnectPauseExpired(ctx, myEpoch)
		})
		sm.mu.Unlock()

		sm.routes.FlushCaptureRoutes(ctx)
		sm.emitPolicyModeChange(PolicyModeReconnectPause)
		if cb != nil {
			cb(true, snap)
		}
		sm.reconcileMu.Unlock()

		sm.bumpPolicyEpoch("reconnect_pause")
		sm.signalModeChange()
		sm.notifyStatusChange()
		if sm.logs != nil {
			sm.logs.Info("netcontrol", "ReconnectPause active for %s (PF anchor & token retained)", duration)
		}
		return
	}

	myEpoch := sm.transitionEpoch.Add(1)
	sm.cancelTransitionTimerLocked()
	if sm.pauseTimer != nil {
		sm.pauseTimer.Stop()
		sm.pauseTimer = nil
	}
	if sm.reconnectPauseTimer != nil {
		sm.reconnectPauseTimer.Stop()
		sm.reconnectPauseTimer = nil
	}

	sm.transitionGraceActive = false
	sm.failClosedSince = time.Time{}
	sm.graceDeadline = time.Time{}
	sm.pausedUntil = sm.now().Add(duration)
	sm.enabled = false
	sm.state = ipc.StateStandby
	cb := sm.onTransitionChange
	snap := sm.snap
	sm.pauseTimer = time.AfterFunc(duration, func() {
		sm.mu.Lock()
		if sm.transitionEpoch.Load() != myEpoch {
			sm.mu.Unlock()
			return
		}
		sm.pausedUntil = time.Time{}
		sm.pauseTimer = nil
		sm.mu.Unlock()
		if sm.logs != nil {
			sm.logs.Info("netcontrol", "pause_kill_switch expired (%s) -> auto-rearming", duration)
		}
		sm.Enable(ctx)
	})
	sm.mu.Unlock()

	if cb != nil {
		cb(false, snap)
	}
	sm.orderedStandbyTeardownLocked(ctx, myEpoch, true)
	sm.reconcileMu.Unlock()

	sm.bumpPolicyEpoch("pause_kill_switch")
	sm.signalModeChange()
	sm.notifyStatusChange()
	if sm.logs != nil {
		sm.logs.Info("netcontrol", "Kill switch paused for %s (auto-rearm scheduled)", duration)
	}
}

// SetStrictKillSwitch toggles D1 strictKillSwitch mode (stay fail-closed past grace window).
func (sm *StateMachine) SetStrictKillSwitch(v bool) {
	sm.mu.Lock()
	changed := sm.strictKillSwitch != v
	sm.strictKillSwitch = v
	sm.mu.Unlock()
	if changed {
		sm.notifyStatusChange()
	}
}

// StrictKillSwitch returns whether strictKillSwitch is enabled.
func (sm *StateMachine) StrictKillSwitch() bool {
	sm.mu.RLock()
	v := sm.strictKillSwitch
	sm.mu.RUnlock()
	return v
}

// SetCustomProxyPort configures an optional user-specified loopback proxy port (0 clears).
func (sm *StateMachine) SetCustomProxyPort(port int) {
	sm.mu.Lock()
	sm.customProxyPort = port
	sm.mu.Unlock()
}

// TransitionGraceActive reports whether the fail-closed VPN transition grace window is active.
func (sm *StateMachine) TransitionGraceActive() bool {
	sm.mu.RLock()
	v := sm.transitionGraceActive
	sm.mu.RUnlock()
	return v
}

// TransitionEpoch returns the monotonic epoch guarding transition teardown vs concurrent re-arm.
func (sm *StateMachine) TransitionEpoch() uint64 {
	return sm.transitionEpoch.Load()
}

func (sm *StateMachine) cancelTransitionTimerLocked() {
	if sm.transitionTimer != nil {
		sm.transitionTimer.Stop()
		sm.transitionTimer = nil
	}
}

func (sm *StateMachine) nextRetryDelayLocked() time.Duration {
	idx := sm.retryAttempt
	if idx >= len(retryBackoffSchedule) {
		idx = len(retryBackoffSchedule) - 1
	}
	sm.retryAttempt++
	return retryBackoffSchedule[idx]
}

func (sm *StateMachine) resetRetryBackoffLocked() {
	sm.retryAttempt = 0
}

func (sm *StateMachine) enterRetryingLocked(ctx context.Context, err error) {
	delay := sm.nextRetryDelayLocked()
	sm.mu.Lock()
	sm.state = ipc.StateRetrying
	if err != nil {
		sm.lastError = err.Error()
	}
	sm.mu.Unlock()
	sm.notifyStatusChange()
	sm.signalModeChange()
	myEpoch := sm.transitionEpoch.Load()
	go func() {
		t := time.NewTimer(delay)
		defer t.Stop()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			sm.reconcileMu.Lock()
			if sm.transitionEpoch.Load() != myEpoch {
				sm.reconcileMu.Unlock()
				return
			}
			sm.mu.RLock()
			enabled := sm.enabled
			quiesced := sm.quiesced
			st := sm.state
			sm.mu.RUnlock()
			if enabled && !quiesced && st == ipc.StateRetrying {
				sm.reconcileLocked(ctx)
			}
			sm.reconcileMu.Unlock()
		}
	}()
}

// orderedStandbyTeardownLocked performs the single-owner ordered Standby teardown:
//  1. ClearEphemeralDNS (single owner)
//  2. FlushCaptureRoutes (/2 quadrants) + BringUTUNDown (/16 Fake-IP + ifconfig down)
//  3. FlushSystemDNSCache
//  4. onDisarm hook
// Checks transitionEpoch before every route/ifconfig mutation so a delayed teardown
// can never clobber a concurrent re-arm.
func (sm *StateMachine) orderedStandbyTeardownLocked(ctx context.Context, expectedEpoch uint64, flushDNS bool) bool {
	if expectedEpoch != 0 && sm.transitionEpoch.Load() != expectedEpoch {
		return false
	}
	_ = darwin.ClearEphemeralDNS()
	if expectedEpoch != 0 && sm.transitionEpoch.Load() != expectedEpoch {
		return false
	}
	sm.routes.FlushCaptureRoutes(ctx)
	if expectedEpoch != 0 && sm.transitionEpoch.Load() != expectedEpoch {
		return false
	}
	sm.routes.BringUTUNDown(ctx)
	if flushDNS && sm.flushDNSFn != nil {
		sm.flushDNSFn()
	}
	if sm.onDisarm != nil {
		sm.onDisarm()
	}
	return true
}

// PolicyEpoch returns the monotonic epoch counter incremented on every policy/VPN/PID transition.
func (sm *StateMachine) PolicyEpoch() uint64 {
	return sm.policyEpoch.Load()
}

func (sm *StateMachine) bumpPolicyEpoch(reason string) {
	sm.policyEpoch.Add(1)
	sm.mu.RLock()
	cb := sm.onPolicyEpochBump
	sm.mu.RUnlock()
	if cb != nil {
		cb(reason)
	}
}

func (sm *StateMachine) notifyStatusChange() {
	sm.mu.RLock()
	cb := sm.onStatusChange
	sm.mu.RUnlock()
	if cb != nil {
		cb()
	}
}

func (sm *StateMachine) signalModeChange() {
	select {
	case sm.modeChangeCh <- struct{}{}:
	default:
	}
}

func (sm *StateMachine) handlePFStatusChange(pfActive bool, amnPresent bool, anchorInstalled bool) {
	sm.mu.Lock()
	changed := sm.pfActive != pfActive || sm.amnAnchor != amnPresent || sm.pfInstalled != anchorInstalled
	sm.pfActive = pfActive
	sm.amnAnchor = amnPresent
	sm.pfInstalled = anchorInstalled
	if sm.snap.ActiveVPN.Kind != ipc.VPNKindNone {
		sm.snap.ActiveVPN.KillSwitchActive = pfActive && amnPresent
	}
	sm.mu.Unlock()
	if changed {
		sm.signalModeChange()
		sm.notifyStatusChange()
	}
}

// SetUIActive updates whether a UI client window/popover is actively open.
// In Active TUN mode this adjusts the PF sweep interval (30s open vs 60s hidden when PF is on).
func (sm *StateMachine) SetUIActive(active bool) {
	sm.mu.Lock()
	changed := sm.uiActive != active
	sm.uiActive = active
	sm.mu.Unlock()
	if changed {
		sm.signalModeChange()
	}
}

// ResetEPERMBackoff clears PFCoordinator's HandleDirectEPERM backoff.
func (sm *StateMachine) ResetEPERMBackoff() {
	if sm.pf != nil {
		sm.pf.ResetEPERMBackoff()
	}
}

// PFSnapshot returns cached PF state without executing pfctl.
func (sm *StateMachine) PFSnapshot() (pfActive bool, amnAnchor bool, pfInstalled bool) {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	return sm.pfActive, sm.amnAnchor, sm.pfInstalled
}

// AmnAnchorActive returns the cached AmneziaVPN anchor presence bit.
func (sm *StateMachine) AmnAnchorActive() bool {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	return sm.amnAnchor
}

// NotifyPIDExit notifies the state machine that a tracked VPN PID exited/exec'd/forked
// (fed by darwin.ProcWatcher EVFILT_PROC). Intentionally does NOT bump policyEpoch (avoids
// wiping all UDP NAT entries on unrelated helper exits) — instead schedules a debounced
// Discover() check to verify actual interface liveness.
func (sm *StateMachine) NotifyPIDExit(pid int) {
	sm.ResetEPERMBackoff()
	select {
	case sm.pidExitCh <- pid:
	default:
	}
}

// RefreshOnDemand performs a single explicit pf.Refresh + Discover update without
// installing capture routes when disabled (safe for Standby UI open / manual refresh).
func (sm *StateMachine) RefreshOnDemand(ctx context.Context) {
	sm.reconcileMu.Lock()
	defer sm.reconcileMu.Unlock()

	sm.mu.RLock()
	enabled := sm.enabled
	quiesced := sm.quiesced
	utun := sm.utunName
	prevState := sm.state
	prevSnap := sm.snap
	sm.mu.RUnlock()

	pfActive, amnAnchor, pfInstalled := sm.pf.Refresh(ctx)
	snap := sm.discoverOpts(utun, pfActive, amnAnchor, DiscoverOptions{SkipProxyScan: !enabled})
	if !enabled || quiesced {
		sm.mu.Lock()
		changed := sm.pfActive != pfActive || sm.amnAnchor != amnAnchor || sm.pfInstalled != pfInstalled || snapshotStatusChanged(sm.snap, snap)
		sm.snap = snap
		sm.pfActive = pfActive
		sm.amnAnchor = amnAnchor
		sm.pfInstalled = pfInstalled
		sm.mu.Unlock()
		if changed {
			sm.notifyStatusChange()
		}
		return
	}
	sm.applyReconcileLocked(ctx, pfActive, amnAnchor, pfInstalled, snap, prevState, prevSnap)
}

func (sm *StateMachine) MarkSelfDNSMutation() {
	sm.mu.Lock()
	sm.lastSelfDNSAt = sm.now()
	sm.mu.Unlock()
}

func (sm *StateMachine) recentlySelfDNS(within time.Duration) bool {
	sm.mu.RLock()
	t := sm.lastSelfDNSAt
	sm.mu.RUnlock()
	return !t.IsZero() && sm.now().Sub(t) < within
}

func (sm *StateMachine) discover(ownUTUN string, pfActive bool, amnAnchor bool) Snapshot {
	return sm.discoverOpts(ownUTUN, pfActive, amnAnchor, DiscoverOptions{})
}

func (sm *StateMachine) discoverOpts(ownUTUN string, pfActive bool, amnAnchor bool, opts DiscoverOptions) Snapshot {
	if opts.CustomProxyPort == 0 {
		sm.mu.RLock()
		opts.CustomProxyPort = sm.customProxyPort
		sm.mu.RUnlock()
	}
	if sm.discoverFn != nil {
		return sm.discoverFn(ownUTUN, pfActive, amnAnchor)
	}
	if sm.discoverOptFn != nil {
		return sm.discoverOptFn(ownUTUN, pfActive, amnAnchor, opts)
	}
	return DiscoverWithOptions(ownUTUN, pfActive, amnAnchor, opts)
}

func (sm *StateMachine) SetUTUNInfo(utunName, fakeIPRange string) {
	sm.mu.Lock()
	sm.utunName = utunName
	sm.fakeIPRange = fakeIPRange
	sm.mu.Unlock()
}

func (sm *StateMachine) updateWatchedPIDs(pids []int) {
	sm.mu.RLock()
	pw := sm.procWatcher
	sm.mu.RUnlock()
	if pw != nil {
		pw.WatchPIDs(pids)
	}
}

func (sm *StateMachine) StartWatcher(ctx context.Context) {
	sm.mu.Lock()
	if sm.stopWatch != nil {
		sm.mu.Unlock()
		return
	}
	stopCh := make(chan struct{})
	doneCh := make(chan struct{})
	sm.stopWatch = stopCh
	sm.watchStopped = doneCh
	sm.mu.Unlock()

	go sm.watchLoop(ctx, stopCh, doneCh)
}

func (sm *StateMachine) StopWatcher() {
	sm.mu.Lock()
	ch := sm.stopWatch
	done := sm.watchStopped
	fd := sm.routeSockFD
	pw := sm.procWatcher
	sm.cancelTransitionTimerLocked()
	if sm.pauseTimer != nil {
		sm.pauseTimer.Stop()
		sm.pauseTimer = nil
	}
	if sm.reconnectPauseTimer != nil {
		sm.reconnectPauseTimer.Stop()
		sm.reconnectPauseTimer = nil
	}
	sm.stopWatch = nil
	sm.watchStopped = nil
	sm.routeSockFD = -1
	sm.procWatcher = nil
	sm.mu.Unlock()

	if pw != nil {
		pw.Stop()
	}
	if ch != nil {
		close(ch)
	}
	if fd >= 0 {
		_ = syscall.Close(fd)
	}
	if done != nil {
		<-done
	}
}

func (sm *StateMachine) pollState() (mode pollMode, pfActive bool, uiActive bool, waitingSince time.Time) {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	if !sm.enabled || sm.quiesced {
		return modeStandby, sm.pfActive, sm.uiActive, sm.waitingSince
	}
	if sm.snap.ActiveVPN.Kind == ipc.VPNKindNone {
		return modeWaitingForVPN, sm.pfActive, sm.uiActive, sm.waitingSince
	}
	if sm.snap.ActiveVPN.Interface != nil && *sm.snap.ActiveVPN.Interface != "" {
		return modeActiveTUN, sm.pfActive, sm.uiActive, sm.waitingSince
	}
	return modeActiveProxy, sm.pfActive, sm.uiActive, sm.waitingSince
}

func stopTimer(t **time.Timer) {
	if *t != nil {
		if !(*t).Stop() {
			select {
			case <-(*t).C:
			default:
			}
		}
		*t = nil
	}
}

func resetTimer(t **time.Timer, d time.Duration) <-chan time.Time {
	if d <= 0 {
		d = time.Millisecond
	}
	if *t != nil {
		if !(*t).Stop() {
			select {
			case <-(*t).C:
			default:
			}
		}
		(*t).Reset(d)
	} else {
		*t = time.NewTimer(d)
	}
	return (*t).C
}

func (sm *StateMachine) watchLoop(ctx context.Context, stopCh chan struct{}, doneCh chan struct{}) {
	defer close(doneCh)

	fd, err := syscall.Socket(syscall.AF_ROUTE, syscall.SOCK_RAW, 0)
	if err == nil {
		sm.mu.Lock()
		sm.routeSockFD = fd
		sm.mu.Unlock()
	}

	routeEvCh := make(chan struct{}, 16)
	if fd >= 0 {
		go func() {
			buf := make([]byte, 4096)
			for {
				n, rerr := syscall.Read(fd, buf)
				if rerr != nil {
					return
				}
				if n <= 0 {
					continue
				}
				raw := buf[:n]
				sm.mu.RLock()
				fakeStr := sm.fakeIPRange
				sm.mu.RUnlock()
				if fakeStr != "" {
					if fp, perr := netip.ParsePrefix(fakeStr); perr == nil {
						if bogusIP, hit := ParseAFRouteHostAdd(raw, fp); hit {
							go sm.HandleHookB1(ctx, bogusIP)
							continue
						}
					}
				}
				// Filter /32 host routes out of VPN transition triggers (avoids ovpnagent add/del storms).
				if IsAFRouteHostOnlyMessage(raw) {
					continue
				}
				select {
				case routeEvCh <- struct{}{}:
				default:
				}
			}
		}()
	}

	netEvCh := make(chan struct{}, 16)
	netMon := darwin.NewNetConfigMonitor(func() {
		select {
		case netEvCh <- struct{}{}:
		default:
		}
	})
	if merr := netMon.Start(); merr == nil {
		defer netMon.Stop()
	}

	if pw, perr := darwin.NewProcWatcher(func(pid int, _ uint32) {
		sm.NotifyPIDExit(pid)
	}); perr == nil {
		sm.mu.Lock()
		sm.procWatcher = pw
		curPIDs := append([]int(nil), sm.snap.VPNPIDs...)
		sm.mu.Unlock()
		if len(curPIDs) > 0 {
			pw.WatchPIDs(curPIDs)
		}
		pw.Start()
		defer func() {
			sm.mu.Lock()
			if sm.procWatcher == pw {
				sm.procWatcher = nil
			}
			sm.mu.Unlock()
			pw.Stop()
		}()
	}

	sm.mu.RLock()
	quietDur := sm.settleQuiet
	maxDur := sm.settleMax
	debounceDur := sm.eventDebounce
	tunRecheckDur := sm.tunRecheckDelay
	pfSweepActiveDur := sm.pfSweepActive
	pfSweepUIDur := sm.pfSweepUI
	proxyWaitFastDur := sm.proxyWaitFast
	proxyWaitSlowDur := sm.proxyWaitSlow
	proxyWaitCutoff := sm.proxyWaitFastDur
	proxyActiveDur := sm.proxyActiveInt
	pidSweepDur := sm.pidSweepInt
	sm.mu.RUnlock()

	if quietDur <= 0 {
		quietDur = defaultSettleQuietWindow
	}
	if maxDur <= 0 {
		maxDur = defaultSettleMaxWait
	}
	if debounceDur <= 0 {
		debounceDur = defaultEventDebounce
	}
	if tunRecheckDur <= 0 {
		tunRecheckDur = defaultTUNRecheckDelay
	}
	if pfSweepActiveDur <= 0 {
		pfSweepActiveDur = defaultPFSweepActiveInterval
	}
	if pfSweepUIDur <= 0 {
		pfSweepUIDur = defaultPFSweepUIInterval
	}
	if proxyWaitFastDur <= 0 {
		proxyWaitFastDur = defaultProxyWaitingFast
	}
	if proxyWaitSlowDur <= 0 {
		proxyWaitSlowDur = defaultProxyWaitingSlow
	}
	if proxyWaitCutoff <= 0 {
		proxyWaitCutoff = defaultProxyWaitingFastDur
	}
	if proxyActiveDur <= 0 {
		proxyActiveDur = defaultProxyActiveInterval
	}
	if pidSweepDur <= 0 {
		pidSweepDur = defaultPIDSweepInterval
	}

	var (
		debounceTimer  *time.Timer
		debounceC      <-chan time.Time
		pendingEvent   bool
		pendingAllSC   = true
		pendingSC      bool
		pendingRoute   bool
		pendingPIDExit bool

		settleTimer *time.Timer
		settleC     <-chan time.Time
		maxTimer    *time.Timer
		maxC        <-chan time.Time

		tunRecheckTimer *time.Timer
		tunRecheckC     <-chan time.Time
		pfSweepTimer    *time.Timer
		pfSweepC        <-chan time.Time
		proxyScanTimer   *time.Timer
		proxyScanC       <-chan time.Time
		pidSweepTimer    *time.Timer
		pidSweepC        <-chan time.Time
		fcRecheckTimer   *time.Timer
		fcRecheckC       <-chan time.Time
		deferredRouteTimer *time.Timer
		deferredRouteC   <-chan time.Time
		healthTimer      *time.Timer
		healthC          <-chan time.Time

		lastMode     = modeStandby
		lastPFSweep  time.Duration
		lastProxyInt time.Duration
	)

	clearSettle := func() {
		stopTimer(&settleTimer)
		settleC = nil
		stopTimer(&maxTimer)
		maxC = nil
	}
	defer func() {
		stopTimer(&debounceTimer)
		clearSettle()
		stopTimer(&tunRecheckTimer)
		stopTimer(&pfSweepTimer)
		stopTimer(&proxyScanTimer)
		stopTimer(&pidSweepTimer)
		stopTimer(&fcRecheckTimer)
		stopTimer(&deferredRouteTimer)
		stopTimer(&healthTimer)
	}()

	scheduleSettle := func() {
		settleC = resetTimer(&settleTimer, quietDur)
		if maxTimer == nil {
			maxC = resetTimer(&maxTimer, maxDur)
		}
	}

	syncModeTimers := func() {
		mode, pfOn, uiOn, waitSince := sm.pollState()

		if mode != lastMode {
			// Entering Active TUN schedules one-shot +2s PF anchor re-check (AmneziaVPN load race).
			if mode == modeActiveTUN {
				tunRecheckC = resetTimer(&tunRecheckTimer, tunRecheckDur)
			} else {
				stopTimer(&tunRecheckTimer)
				tunRecheckC = nil
			}
			// Reset mode-specific periodic timers so they re-arm immediately with new intervals.
			stopTimer(&pfSweepTimer)
			pfSweepC = nil
			lastPFSweep = 0
			stopTimer(&proxyScanTimer)
			proxyScanC = nil
			lastProxyInt = 0
			stopTimer(&pidSweepTimer)
			pidSweepC = nil
			if mode == modeStandby {
				stopTimer(&debounceTimer)
				debounceC = nil
				pendingEvent = false
				clearSettle()
			}
			lastMode = mode
		}

		// PF periodic sweep policy: ONLY in Active TUN when pfActive (60s) or uiActive (30s).
		var wantPFSweep time.Duration
		if mode == modeActiveTUN {
			if uiOn {
				wantPFSweep = pfSweepUIDur
			} else if pfOn {
				wantPFSweep = pfSweepActiveDur
			}
		}
		if wantPFSweep != lastPFSweep {
			if wantPFSweep > 0 {
				pfSweepC = resetTimer(&pfSweepTimer, wantPFSweep)
			} else {
				stopTimer(&pfSweepTimer)
				pfSweepC = nil
			}
			lastPFSweep = wantPFSweep
		}

		// Proxy scan policy: 0 Hz in Standby and Active TUN; 2s->5s in WaitingForVPN; 4s in Active Proxy.
		var wantProxy time.Duration
		switch mode {
		case modeWaitingForVPN:
			if !waitSince.IsZero() && sm.now().Sub(waitSince) >= proxyWaitCutoff {
				wantProxy = proxyWaitSlowDur
			} else {
				wantProxy = proxyWaitFastDur
			}
		case modeActiveProxy:
			wantProxy = proxyActiveDur
		}
		if wantProxy != lastProxyInt {
			if wantProxy > 0 {
				proxyScanC = resetTimer(&proxyScanTimer, wantProxy)
			} else {
				stopTimer(&proxyScanTimer)
				proxyScanC = nil
			}
			lastProxyInt = wantProxy
		}

		// Safety PID reconciliation sweep: keep running in Active TUN AND WaitingForVPN / fail-closed
		// (single-pass listProcs, zero pfctl) so VPNPIDs never freeze when VPN drops.
		sm.mu.RLock()
		en := sm.enabled
		quiesced := sm.quiesced
		graceOn := sm.transitionGraceActive
		fcCnt := sm.failClosedCheckCount
		sm.mu.RUnlock()
		if mode == modeActiveTUN || (en && !quiesced && (mode == modeWaitingForVPN || graceOn)) {
			if pidSweepTimer == nil {
				pidSweepC = resetTimer(&pidSweepTimer, pidSweepDur)
			}
		} else {
			stopTimer(&pidSweepTimer)
			pidSweepC = nil
		}
		if mode == modeActiveTUN {
			if healthTimer == nil {
				healthC = resetTimer(&healthTimer, healthCheckTick)
			}
		} else {
			stopTimer(&healthTimer)
			healthC = nil
		}

		// Fail-closed / Waiting periodic safety re-check (2s -> 5s, zero pfctl fork) so
		// missed/coalesced AF_ROUTE or SCDynamicStore events never trap the host overnight.
		if en && !quiesced && (graceOn || mode == modeWaitingForVPN) {
			if fcRecheckTimer == nil {
				d := 2 * time.Second
				if fcCnt >= 3 {
					d = 5 * time.Second
				}
				fcRecheckC = resetTimer(&fcRecheckTimer, d)
			}
		} else {
			stopTimer(&fcRecheckTimer)
			fcRecheckC = nil
		}
	}

	queueEvent := func(fromSC bool, isRoute bool, isPIDExit bool) {
		mode, _, _, _ := sm.pollState()
		if mode == modeStandby {
			return
		}
		if isRoute {
			sm.ResetEPERMBackoff()
			pendingRoute = true
		}
		if fromSC {
			pendingSC = true
		}
		if isPIDExit {
			pendingPIDExit = true
		}
		if !pendingEvent {
			pendingEvent = true
			pendingAllSC = fromSC
		} else if !fromSC {
			pendingAllSC = false
		}
		if debounceTimer == nil {
			debounceC = resetTimer(&debounceTimer, debounceDur)
		}
	}

	syncModeTimers()

	for {
		select {
		case <-stopCh:
			return
		case <-ctx.Done():
			return
		case <-sm.modeChangeCh:
			drainChan(sm.modeChangeCh)
			syncModeTimers()
		case <-routeEvCh:
			drainChan(routeEvCh)
			queueEvent(false, true, false)
		case <-netEvCh:
			drainChan(netEvCh)
			queueEvent(true, false, false)
		case <-sm.pidExitCh:
			drainIntChan(sm.pidExitCh)
			queueEvent(false, false, true)
		case sig := <-sm.injectEventCh:
			queueEvent(sig.fromSCDynamicStore, !sig.fromSCDynamicStore, false)
		case <-debounceC:
			stopTimer(&debounceTimer)
			debounceC = nil
			if !pendingEvent {
				continue
			}
			isRoute := pendingRoute
			hasSC := pendingSC
			isPIDExit := pendingPIDExit
			fromSC := pendingAllSC && !isRoute && !isPIDExit
			pendingEvent = false
			pendingAllSC = true
			pendingSC = false
			pendingRoute = false
			pendingPIDExit = false

			recentlySelf := false
			if isPIDExit {
				recentlySelf = false
			} else if sm.TransitionGraceActive() {
				// Never suppress AF_ROUTE/SC events while in Grace or FailClosed!
				recentlySelf = false
			} else if hasSC && !sm.recentlySelfDNS(1500*time.Millisecond) {
				// Genuine non-self SCDynamicStore event (e.g. VPN node switch) must not be
				// masked by a concurrent AF_ROUTE self-mutation echo in the same debounce window.
				recentlySelf = false
			} else if isRoute && sm.routes.RecentlyMutated(500*time.Millisecond) {
				// Coalesce instead of dropping so real VPN crashes 100ms after arming are never lost.
				recentlySelf = true
				deferredRouteC = resetTimer(&deferredRouteTimer, 600*time.Millisecond)
			} else if fromSC {
				recentlySelf = sm.recentlySelfDNS(1500 * time.Millisecond)
			}

			needSettle, _ := sm.handleTransitionEvent(ctx, fromSC, recentlySelf)
			if needSettle {
				scheduleSettle()
			}
			syncModeTimers()
		case <-deferredRouteC:
			stopTimer(&deferredRouteTimer)
			deferredRouteC = nil
			if mode, _, _, _ := sm.pollState(); mode != modeStandby {
				needSettle, _ := sm.handleTransitionEvent(ctx, false, false)
				if needSettle {
					scheduleSettle()
				}
			}
			syncModeTimers()
		case <-fcRecheckC:
			stopTimer(&fcRecheckTimer)
			fcRecheckC = nil
			sm.mu.Lock()
			sm.failClosedCheckCount++
			sm.mu.Unlock()
			if mode, _, _, _ := sm.pollState(); mode != modeStandby {
				sm.reconcileLightFailClosed(ctx)
			}
			syncModeTimers()
		case <-healthC:
			stopTimer(&healthTimer)
			healthC = nil
			if mode, _, _, _ := sm.pollState(); mode == modeActiveTUN && settleTimer == nil {
				go sm.runHealthProbeStep(ctx)
			}
			syncModeTimers()
		case <-sm.healthWakeCh:
			drainChan(sm.healthWakeCh)
			if mode, _, _, _ := sm.pollState(); mode == modeActiveTUN && settleTimer == nil {
				go sm.runHealthProbeStep(ctx)
			}
			syncModeTimers()
		case <-settleC:
			clearSettle()
			sm.Reconcile(ctx)
			syncModeTimers()
		case <-maxC:
			clearSettle()
			sm.Reconcile(ctx)
			syncModeTimers()
		case <-tunRecheckC:
			stopTimer(&tunRecheckTimer)
			tunRecheckC = nil
			if mode, _, _, _ := sm.pollState(); mode == modeActiveTUN {
				sm.refreshPFAndAnchor(ctx)
			}
			syncModeTimers()
		case <-pfSweepC:
			stopTimer(&pfSweepTimer)
			pfSweepC = nil
			lastPFSweep = 0
			if mode, _, _, _ := sm.pollState(); mode == modeActiveTUN {
				sm.refreshPFAndAnchor(ctx)
			}
			syncModeTimers()
		case <-proxyScanC:
			stopTimer(&proxyScanTimer)
			proxyScanC = nil
			lastProxyInt = 0
			if settleTimer == nil {
				mode, _, _, _ := sm.pollState()
				switch mode {
				case modeWaitingForVPN:
					if sm.proxyTickWaiting(ctx) {
						sm.Reconcile(ctx)
					}
				case modeActiveProxy:
					sm.proxyTickActive(ctx)
				}
			}
			syncModeTimers()
		case <-pidSweepC:
			stopTimer(&pidSweepTimer)
			pidSweepC = nil
			if settleTimer == nil {
				if mode, _, _, _ := sm.pollState(); mode == modeActiveTUN || mode == modeWaitingForVPN || sm.TransitionGraceActive() {
					sm.pidSafetySweep(ctx)
				}
			}
			syncModeTimers()
		}
	}
}

func drainChan(ch chan struct{}) {
	for {
		select {
		case <-ch:
		default:
			return
		}
	}
}

func drainIntChan(ch chan int) {
	for {
		select {
		case <-ch:
		default:
			return
		}
	}
}

func (sm *StateMachine) refreshPFAndAnchor(ctx context.Context) {
	sm.reconcileMu.Lock()
	defer sm.reconcileMu.Unlock()

	sm.mu.RLock()
	enabled := sm.enabled
	quiesced := sm.quiesced
	vpnKind := sm.snap.ActiveVPN.Kind
	vpnIF := sm.snap.ActiveVPN.Interface
	sm.mu.RUnlock()
	if !enabled || quiesced || vpnKind == ipc.VPNKindNone || vpnIF == nil || *vpnIF == "" {
		return
	}

	pfActive, amnAnchor, pfInstalled := sm.pf.Refresh(ctx)
	sm.mu.Lock()
	changed := sm.pfActive != pfActive || sm.amnAnchor != amnAnchor || sm.pfInstalled != pfInstalled
	sm.pfActive = pfActive
	sm.amnAnchor = amnAnchor
	sm.pfInstalled = pfInstalled
	if sm.snap.ActiveVPN.Kind != ipc.VPNKindNone {
		wantKS := pfActive && amnAnchor
		if sm.snap.ActiveVPN.KillSwitchActive != wantKS {
			sm.snap.ActiveVPN.KillSwitchActive = wantKS
			changed = true
		}
	}
	sm.mu.Unlock()
	if changed {
		sm.notifyStatusChange()
	}
}

func (sm *StateMachine) proxyTickWaiting(ctx context.Context) bool {
	if sm.proxyScanFn == nil {
		return false
	}
	port, _, _, _, err := sm.proxyScanFn(DefaultProxyPorts)
	return err == nil && port > 0
}

func (sm *StateMachine) proxyTickActive(ctx context.Context) {
	if sm.proxyScanFn == nil {
		return
	}
	port, pid, procName, peers, err := sm.proxyScanFn(DefaultProxyPorts)
	if err != nil {
		return
	}
	sortAddrs(peers)

	sm.reconcileMu.Lock()
	defer sm.reconcileMu.Unlock()

	sm.mu.RLock()
	enabled := sm.enabled
	quiesced := sm.quiesced
	prevSnap := sm.snap
	curState := sm.state
	sm.mu.RUnlock()
	if !enabled || quiesced || prevSnap.ActiveVPN.Kind == ipc.VPNKindNone || prevSnap.ActiveVPN.Interface != nil {
		return
	}

	if port == 0 {
		// In-process proxy disconnect -> flush immediately & return to WaitingForVPN.
		sm.routes.FlushCaptureRoutes(ctx)
		_ = darwin.ClearEphemeralDNS()
		sm.ResetEPERMBackoff()
		if sm.onDisarm != nil {
			sm.onDisarm()
		}
		sm.mu.Lock()
		sm.state = ipc.StateStandby
		sm.waitingSince = sm.now()
		sm.snap.ActiveVPN = ipc.ActiveVPNInfo{Kind: ipc.VPNKindNone}
		sm.snap.ProxyPID = 0
		sm.snap.ProxyRemoteIPs = nil
		sm.mu.Unlock()
		sm.updateWatchedPIDs(nil)
		sm.bumpPolicyEpoch("proxy_drop")
		sm.notifyStatusChange()
		if sm.logs != nil {
			sm.logs.Info("netcontrol", "Proxy VPN disconnected, flushed capture routes")
		}
		return
	}

	p := int(port)
	if prevSnap.ProxyPID == pid && equalIntPtr(prevSnap.ActiveVPN.ProxyPort, &p) && equalAddrSlices(prevSnap.ProxyRemoteIPs, peers) {
		return
	}

	newSnap := prevSnap
	newSnap.ProxyPID = pid
	newSnap.ProxyRemoteIPs = peers
	newSnap.ActiveVPN.ProxyPort = &p
	if procName != "" {
		// Preserve kind classification if process matches Happ/Tunnel vs other.
		if !stringsContainsFold(procName, "tunnel") && !stringsContainsFold(procName, "happ") {
			newSnap.ActiveVPN.Kind = ipc.VPNKindOther
			newSnap.ActiveVPN.Name = procName + " (Proxy)"
		}
	}
	if pid > 0 {
		newSnap.VPNPIDs = mergeUniquePIDs(prevSnap.VPNPIDs, []int{pid})
	}

	if curState == ipc.StateArmed && newSnap.PhysicalIF != "" && newSnap.PhysicalGateway.IsValid() {
		sm.routes.ReconcileProxyPeerExemptions(ctx, newSnap.ProxyRemoteIPs, newSnap.PhysicalIF, newSnap.PhysicalGateway)
		if sm.onArm != nil {
			if err := sm.onArm(newSnap); err != nil && sm.logs != nil {
				sm.logs.Warn("netcontrol", "proxy peer refresh onArm failed: %v", err)
			}
		}
	}

	sm.mu.Lock()
	sm.snap = newSnap
	sm.mu.Unlock()
	sm.updateWatchedPIDs(newSnap.VPNPIDs)
	sm.bumpPolicyEpoch("proxy_peer_update")
	sm.notifyStatusChange()
}

func (sm *StateMachine) pidSafetySweep(ctx context.Context) {
	if sm.listProcsFn == nil {
		return
	}
	procs, err := sm.listProcsFn()
	if err != nil {
		return
	}
	_, _, littleSnitch, vpnPIDs := scanProcsForDiscovery(procs)

	sm.reconcileMu.Lock()
	defer sm.reconcileMu.Unlock()

	sm.mu.RLock()
	enabled := sm.enabled
	quiesced := sm.quiesced
	curState := sm.state
	prevSnap := sm.snap
	physCB := sm.onPhysicalChange
	sm.mu.RUnlock()
	if !enabled || quiesced {
		return
	}

	if prevSnap.ProxyPID > 0 {
		vpnPIDs = mergeUniquePIDs(vpnPIDs, []int{prevSnap.ProxyPID})
	}
	if slices.Equal(prevSnap.VPNPIDs, vpnPIDs) && prevSnap.LittleSnitch == littleSnitch {
		return
	}

	newSnap := prevSnap
	newSnap.VPNPIDs = vpnPIDs
	newSnap.LittleSnitch = littleSnitch
	if curState == ipc.StateArmed && sm.onArm != nil {
		if err := sm.onArm(newSnap); err != nil && sm.logs != nil {
			sm.logs.Warn("netcontrol", "pid safety sweep onArm failed: %v", err)
		}
	}

	sm.mu.Lock()
	sm.snap = newSnap
	sm.mu.Unlock()
	if curState != ipc.StateArmed && physCB != nil {
		physCB(newSnap)
	}
	sm.updateWatchedPIDs(vpnPIDs)
	sm.bumpPolicyEpoch("pid_sweep")
	sm.notifyStatusChange()
}

func mergePhysicalAndPIDs(prev, cur Snapshot) (merged Snapshot, physChanged bool, pidsChanged bool, v6Lost bool) {
	merged = prev
	physChanged = prev.PhysicalIF != cur.PhysicalIF ||
		prev.PhysicalIfIndex != cur.PhysicalIfIndex ||
		prev.PhysicalIP != cur.PhysicalIP ||
		prev.PhysicalGateway != cur.PhysicalGateway ||
		!equalAddrSlices(prev.PhysicalDNS, cur.PhysicalDNS) ||
		prev.HasPhysicalIPv6 != cur.HasPhysicalIPv6
	pidsChanged = !slices.Equal(prev.VPNPIDs, cur.VPNPIDs)
	v6Lost = prev.HasPhysicalIPv6 && !cur.HasPhysicalIPv6

	merged.PhysicalIF = cur.PhysicalIF
	merged.PhysicalIfIndex = cur.PhysicalIfIndex
	merged.PhysicalIP = cur.PhysicalIP
	merged.PhysicalGateway = cur.PhysicalGateway
	merged.PhysicalDNS = append([]netip.Addr(nil), cur.PhysicalDNS...)
	merged.HasPhysicalIPv6 = cur.HasPhysicalIPv6
	merged.VPNPIDs = append([]int(nil), cur.VPNPIDs...)
	merged.LittleSnitch = cur.LittleSnitch
	return merged, physChanged, pidsChanged, v6Lost
}

// refreshFailClosedPhysicalAndPIDsLocked keeps physical-plane fields and VPNPIDs live
// during fail-closed / grace / waiting mode. On HasPhysicalIPv6 true->false it immediately
// purges IPv6 bypass table entries. On any physical change it updates PF $phys_if rules
// FIRST and only THEN resets the bypass DoH circuit breaker.
func (sm *StateMachine) refreshFailClosedPhysicalAndPIDsLocked(ctx context.Context, cur, prev Snapshot) {
	sm.expireReconnectPauseIfWallClockPastLocked(ctx)
	merged, physChanged, pidsChanged, v6Lost := mergePhysicalAndPIDs(prev, cur)
	if !physChanged && !pidsChanged && prev.LittleSnitch == cur.LittleSnitch {
		return
	}

	sm.mu.Lock()
	sm.snap = merged
	if prev.PhysicalIF != cur.PhysicalIF || prev.PhysicalGateway != cur.PhysicalGateway {
		sm.pinnedEndpoints = nil
	}
	pfEnabled := sm.pfFailClosedEnabled
	pfActive := sm.pfFailClosedActive
	pauseActive := sm.reconnectPauseActive
	mode := PolicyModeFailClosed
	if pauseActive {
		mode = PolicyModeReconnectPause
	}
	spec := sm.buildPolicySpecLocked(mode, merged)
	physCB := sm.onPhysicalChange
	resetBreakerCB := sm.onResetBypassDoHBreaker
	sm.mu.Unlock()

	if pidsChanged {
		sm.updateWatchedPIDs(merged.VPNPIDs)
	}
	if v6Lost && pfEnabled && sm.pf != nil {
		if _, err := sm.pf.PurgeIPv6AndSync(ctx, sm.bypassTable); err != nil && sm.logs != nil {
			sm.logs.Warn("pf", "PurgeIPv6AndSync failed: %v", err)
		}
	}
	if physChanged && pfEnabled && pfActive && sm.pf != nil {
		if err := sm.pf.ApplyPolicy(ctx, spec, sm.bypassTable); err != nil {
			if sm.logs != nil {
				sm.logs.Warn("pf", "ApplyPolicy(%s) on physical change failed: %v", mode, err)
			}
		} else {
			sm.clearPFDirty()
		}
	}
	// Reset DoH breaker STRICTLY AFTER updating PF $phys_if rules!
	if physChanged && resetBreakerCB != nil {
		resetBreakerCB()
	}
	if physCB != nil && (physChanged || pidsChanged) {
		physCB(merged)
	}
	if snapshotStatusChanged(prev, merged) {
		sm.notifyStatusChange()
	}
}

// handleTransitionEvent runs once per debounced AF_ROUTE, SCDynamicStore, or EVFILT_PROC event.
// It performs a single pf.Refresh + single Discover (zero double work) and applies target updates
// directly when already Armed. Returns (needSettle, refreshNow).
func (sm *StateMachine) handleTransitionEvent(ctx context.Context, fromSC bool, recentlySelf bool) (bool, bool) {
	sm.reconcileMu.Lock()
	defer sm.reconcileMu.Unlock()

	sm.mu.RLock()
	enabled := sm.enabled
	quiesced := sm.quiesced
	curState := sm.state
	prevVPN := sm.snap.ActiveVPN.Interface
	prevKind := sm.snap.ActiveVPN.Kind
	prevSnap := sm.snap
	utun := sm.utunName
	pfActive, amnAnchor, pfInstalled := sm.pfActive, sm.amnAnchor, sm.pfInstalled
	sm.mu.RUnlock()

	if !enabled || quiesced {
		return false, false
	}

	// Skip pfctl in WaitingForVPN (prevKind == VPNKindNone) and on self-triggered mutations.
	// If a VPN emerges, the quiet-window settle calls reconcileLocked, which refreshes PF on entry.
	if !recentlySelf && prevKind != ipc.VPNKindNone {
		pfActive, amnAnchor, pfInstalled = sm.pf.Refresh(ctx)
	}
	// SkipProxyScan is false so that upon TUN teardown, Discover immediately scans proxy ports.
	// When TUN is still active, strict TUN > Proxy precedence inside Discover skips proxyScan.
	snap := sm.discoverOpts(utun, pfActive, amnAnchor, DiscoverOptions{SkipProxyScan: false})

	vpnDropped := snap.ActiveVPN.Kind == ipc.VPNKindNone
	// Define a real data-plane VPN switch by egress identity — NOT cosmetic ActiveVPN.Kind flips
	// on the exact same (Interface, VPNIfIndex, VPNIP, ProxyPort).
	vpnSwitched := prevKind != ipc.VPNKindNone && !vpnDropped && (
		!equalStrPtr(prevVPN, snap.ActiveVPN.Interface) ||
			prevSnap.VPNIfIndex != snap.VPNIfIndex ||
			prevSnap.VPNIP != snap.VPNIP ||
			!equalIntPtr(prevSnap.ActiveVPN.ProxyPort, snap.ActiveVPN.ProxyPort))

	if vpnDropped || vpnSwitched {
		darwin.InvalidateUTUNOwnerCache("")
		if vpnDropped && sm.health != nil {
			sm.health.Reset()
		}
		if vpnDropped {
			sm.mu.Lock()
			sm.vpnStalled = false
			sm.mu.Unlock()
		}
		// Edge-triggered FSM (v1.2.1), decoupled physical plane (v1.5.0):
		// If already in Grace or FailClosed and VPN is still None: NEVER freeze physical plane
		// or VPNPIDs — refresh them without bumping transitionEpoch or resetting the grace timer.
		if vpnDropped && curState != ipc.StateArmed && sm.TransitionGraceActive() {
			sm.refreshFailClosedPhysicalAndPIDsLocked(ctx, snap, prevSnap)
			return false, false
		}

		sm.ResetEPERMBackoff()
		wasArmed := curState == ipc.StateArmed
		wasGrace := sm.TransitionGraceActive()
		if wasArmed || (vpnSwitched && wasGrace) {
			// Two-phase grace window (D1) / Q1 PF fail-closed:
			// Keep utun8 /16 Fake-IP route UP, apply PF fail-closed, kill dr_armed_direct, remove /2 quadrants.
			myEpoch := sm.transitionEpoch.Add(1)
			now := sm.now()
			sm.mu.Lock()
			sm.state = ipc.StateReconciling
			sm.transitionGraceActive = true
			sm.vpnDegraded = false
			sm.failClosedCheckCount = 0
			if sm.failClosedSince.IsZero() {
				sm.failClosedSince = now
			}
			if vpnDropped {
				sm.waitingSince = now
			}
			if (prevSnap.PhysicalIF != "" && snap.PhysicalIF != "" && prevSnap.PhysicalIF != snap.PhysicalIF) ||
				(prevSnap.PhysicalGateway.IsValid() && snap.PhysicalGateway.IsValid() && prevSnap.PhysicalGateway != snap.PhysicalGateway) {
				sm.pinnedEndpoints = nil
			}
			sm.snap = snap
			sm.pfActive = pfActive
			sm.amnAnchor = amnAnchor
			sm.pfInstalled = pfInstalled
			grace := sm.transitionGrace
			if grace <= 0 {
				grace = defaultTransitionGrace
			}
			sm.graceDeadline = now.Add(grace)
			cb := sm.onTransitionChange
			fcCB := sm.onFailClosedEntry
			pfEnabled := sm.pfFailClosedEnabled
			v6Lost := prevSnap.HasPhysicalIPv6 && !snap.HasPhysicalIPv6
			sm.cancelTransitionTimerLocked()
			if vpnDropped {
				sm.transitionTimer = time.AfterFunc(grace, func() {
					sm.handleTransitionGraceExpired(ctx, myEpoch)
				})
			}
			sm.mu.Unlock()
			sm.RecordUTUNFlap()
			if v6Lost && pfEnabled && sm.pf != nil {
				_, _ = sm.pf.PurgeIPv6AndSync(ctx, sm.bypassTable)
			}
			// Q1 Armed -> Fail-Closed ordering: PF FailClosed + table sync -> KillStates(dr_armed_direct) -> FlushCaptureRoutes(/2).
			if pfEnabled {
				sm.enterFailClosedPFLocked(ctx, snap)
			}
			if fcCB != nil {
				go fcCB()
			}
			if cb != nil {
				cb(true, snap)
			}
			sm.updateWatchedPIDs(snap.VPNPIDs)
			sm.bumpPolicyEpoch("vpn_transition_grace")
			sm.notifyStatusChange()
			if sm.logs != nil {
				sm.logs.Info("netcontrol", "VPN transition grace active (dropped=%v switched=%v prevIf=%v/%d nextIf=%v/%d epoch=%d)",
					vpnDropped, vpnSwitched, strPtrVal(prevVPN), prevSnap.VPNIfIndex, strPtrVal(snap.ActiveVPN.Interface), snap.VPNIfIndex, myEpoch)
			}
			return !vpnDropped, false
		}

		// Not previously Armed: transition cleanly without disturbing an already-clean Standby.
		if vpnDropped && curState == ipc.StateStandby {
			hooksActive := (sm.pf != nil && sm.pf.AnchorInstalled()) || (sm.routes != nil && sm.routes.HasCaptureInstalled())
			if !hooksActive {
				sm.mu.Lock()
				statusChanged := sm.pfActive != pfActive || sm.amnAnchor != amnAnchor || sm.pfInstalled != pfInstalled || snapshotStatusChanged(sm.snap, snap)
				sm.snap = snap
				sm.pfActive = pfActive
				sm.amnAnchor = amnAnchor
				sm.pfInstalled = pfInstalled
				if sm.waitingSince.IsZero() {
					sm.waitingSince = sm.now()
				}
				sm.mu.Unlock()
				if statusChanged {
					sm.notifyStatusChange()
				}
				return false, false
			}
		}

		myEpoch := sm.transitionEpoch.Add(1)
		sm.mu.Lock()
		sm.cancelTransitionTimerLocked()
		sm.transitionGraceActive = false
		sm.failClosedSince = time.Time{}
		sm.graceDeadline = time.Time{}
		if vpnDropped {
			sm.state = ipc.StateStandby
			sm.waitingSince = sm.now()
		} else {
			sm.state = ipc.StateReconciling
		}
		sm.snap = snap
		sm.pfActive = pfActive
		sm.amnAnchor = amnAnchor
		sm.pfInstalled = pfInstalled
		sm.mu.Unlock()
		if vpnDropped {
			sm.orderedStandbyTeardownLocked(ctx, myEpoch, true)
		}
		sm.updateWatchedPIDs(snap.VPNPIDs)
		sm.bumpPolicyEpoch("vpn_transition")
		sm.notifyStatusChange()
		if sm.logs != nil {
			sm.logs.Info("netcontrol", "VPN transition detected (dropped=%v switched=%v)", vpnDropped, vpnSwitched)
		}
		return !vpnDropped, false
	}

	if recentlySelf {
		return false, false
	}

	// Already armed with same VPN interface/kind: apply update inline when targets changed
	// (single pf.Refresh + single Discover; avoids double work and self-triggered storms).
	if curState == ipc.StateArmed {
		if snapshotTargetsChanged(prevSnap, snap) {
			sm.applyReconcileLocked(ctx, pfActive, amnAnchor, pfInstalled, snap, curState, prevSnap)
			return false, false
		}
		// Still keep cached PF / KillSwitchActive fresh.
		sm.mu.Lock()
		statusChanged := sm.pfActive != pfActive || sm.amnAnchor != amnAnchor || sm.pfInstalled != pfInstalled || snapshotStatusChanged(sm.snap, snap)
		sm.pfActive = pfActive
		sm.amnAnchor = amnAnchor
		sm.pfInstalled = pfInstalled
		sm.snap.ActiveVPN.KillSwitchActive = snap.ActiveVPN.KillSwitchActive
		sm.mu.Unlock()
		if statusChanged {
			sm.notifyStatusChange()
		}
		return false, false
	}

	// In standby/reconciling with an emerging VPN: wait for quiet window before arming.
	if snap.ActiveVPN.Kind != ipc.VPNKindNone {
		sm.mu.Lock()
		changed := false
		if sm.state == ipc.StateStandby {
			sm.state = ipc.StateReconciling
			changed = true
		}
		sm.mu.Unlock()
		if changed {
			sm.notifyStatusChange()
		}
		return true, false
	}
	return false, false
}

func (sm *StateMachine) handleTransitionGraceExpired(ctx context.Context, expectedEpoch uint64) {
	sm.reconcileMu.Lock()
	defer sm.reconcileMu.Unlock()

	if sm.transitionEpoch.Load() != expectedEpoch {
		return
	}
	sm.mu.RLock()
	enabled := sm.enabled
	quiesced := sm.quiesced
	strictKS := sm.strictKillSwitch
	graceActive := sm.transitionGraceActive
	snap := sm.snap
	cb := sm.onTransitionChange
	sm.mu.RUnlock()

	if !enabled || quiesced || !graceActive {
		return
	}
	sm.mu.RLock()
	pauseActive := sm.reconnectPauseActive
	sm.mu.RUnlock()
	if pauseActive {
		return
	}
	if strictKS {
		// D1 strictKillSwitch: stay fail-closed while keeping VPN daemon PIDs exempted.
		if sm.logs != nil {
			sm.logs.Info("netcontrol", "grace expired with strictKillSwitch active; remaining fail-closed (epoch=%d)", expectedEpoch)
		}
		if cb != nil {
			cb(true, snap)
		}
		sm.notifyStatusChange()
		return
	}

	if !sm.orderedStandbyTeardownLocked(ctx, expectedEpoch, true) {
		return
	}
	sm.mu.Lock()
	if sm.transitionEpoch.Load() != expectedEpoch {
		sm.mu.Unlock()
		return
	}
	sm.transitionGraceActive = false
	sm.cancelTransitionTimerLocked()
	sm.state = ipc.StateStandby
	sm.mu.Unlock()
	if cb != nil {
		cb(false, snap)
	}
	sm.bumpPolicyEpoch("grace_expired_standby")
	sm.signalModeChange()
	sm.notifyStatusChange()
	if sm.logs != nil {
		sm.logs.Info("netcontrol", "grace window expired -> ordered Standby teardown complete (epoch=%d)", expectedEpoch)
	}
}

func (sm *StateMachine) Enable(ctx context.Context) {
	sm.reconcileMu.Lock()
	sm.transitionEpoch.Add(1)
	sm.mu.Lock()
	sm.enabled = true
	sm.waitingSince = sm.now()
	sm.lastError = ""
	sm.resetRetryBackoffLocked()
	sm.cancelTransitionTimerLocked()
	if sm.pauseTimer != nil {
		sm.pauseTimer.Stop()
		sm.pauseTimer = nil
	}
	sm.pausedUntil = time.Time{}
	sm.mu.Unlock()
	sm.ResetEPERMBackoff()
	sm.reconcileLocked(ctx)
	sm.reconcileMu.Unlock()

	sm.bumpPolicyEpoch("enable")
	sm.signalModeChange()
	sm.notifyStatusChange()
}

func (sm *StateMachine) Disable(ctx context.Context) {
	_ = sm.DisableWithError(ctx)
}

// DisableWithError performs explicit teardown and returns any PF cleanup or token release error.
func (sm *StateMachine) DisableWithError(ctx context.Context) error {
	return sm.teardown(ctx, true)
}

// Shutdown tears down watchers, routes, utun, and DNS on normal daemon restart/SIGTERM
// WITHOUT releasing the persistent pf.token (only explicit Disable/SelfUninstall releases it).
func (sm *StateMachine) Shutdown(ctx context.Context) {
	_ = sm.teardown(ctx, false)
}

func (sm *StateMachine) teardown(ctx context.Context, explicitDisable bool) error {
	baseCtx := ctx
	if explicitDisable {
		baseCtx = context.WithoutCancel(ctx)
	}

	sm.reconcileMu.Lock()
	sm.transitionEpoch.Add(1)
	sm.mu.Lock()
	sm.enabled = false
	sm.state = ipc.StateStandby
	sm.waitingSince = time.Time{}
	sm.failClosedSince = time.Time{}
	sm.graceDeadline = time.Time{}
	sm.lastError = ""
	sm.transitionGraceActive = false
	sm.vpnDegraded = false
	sm.vpnStalled = false
	sm.reconnectPauseActive = false
	sm.reconnectPauseDeadline = time.Time{}
	sm.pfFailClosedActive = false
	sm.failClosedCheckCount = 0
	sm.pinnedEndpoints = nil
	sm.resetRetryBackoffLocked()
	sm.cancelTransitionTimerLocked()
	if sm.pauseTimer != nil {
		sm.pauseTimer.Stop()
		sm.pauseTimer = nil
	}
	if sm.reconnectPauseTimer != nil {
		sm.reconnectPauseTimer.Stop()
		sm.reconnectPauseTimer = nil
	}
	pfEnabled := sm.pfFailClosedEnabled
	sm.snap = Snapshot{}
	cb := sm.onTransitionChange
	sm.mu.Unlock()

	if sm.health != nil {
		sm.health.Reset()
	}
	darwin.InvalidateUTUNOwnerCache("")
	sm.emitPolicyModeChange(PolicyModeArmed)

	// Strict zero-lockout teardown order with independent child timeouts:
	// 1. Clear ephemeral DNS + flush mDNSResponder BEFORE stopping dnsSrv (avoids ECONNREFUSED negative cache).
	// 2. Notify zeroed Snapshot{} so router drops targets & stops dialing.
	// 3. Flush capture routes, DirectRoute-owned -ifscope routes, and bring utun8 down (4s).
	// 4. PF cleanup (12s) + on explicit Disable/SelfUninstall ReleaseToken (6s independent budget);
	//    normal SIGTERM/Shutdown NEVER calls ReleaseToken!
	_ = darwin.ClearEphemeralDNS()
	if sm.flushDNSFn != nil {
		sm.flushDNSFn()
	}
	if cb != nil {
		cb(false, Snapshot{ActiveVPN: ipc.ActiveVPNInfo{Kind: ipc.VPNKindNone}})
	}
	fctx, fcancel := context.WithTimeout(baseCtx, 4*time.Second)
	sm.routes.FlushAll(fctx)
	fcancel()
	sm.bypassTable.SetPinned()

	var joinedErr error
	if sm.pf != nil {
		var errs []error
		cleanupCtx, cleanupCancel := context.WithTimeout(baseCtx, 12*time.Second)
		if err := sm.pf.CleanupWithError(cleanupCtx); err != nil {
			errs = append(errs, err)
			if sm.logs != nil {
				sm.logs.Warn("pf", "[ERROR] CleanupWithError failed: %v", err)
			}
		}
		cleanupCancel()

		if explicitDisable && pfEnabled {
			releaseCtx, releaseCancel := context.WithTimeout(baseCtx, 6*time.Second)
			if err := sm.pf.ReleaseToken(releaseCtx); err != nil {
				errs = append(errs, err)
				if sm.logs != nil {
					sm.logs.Warn("pf", "[ERROR] ReleaseToken failed: %v", err)
				}
			}
			releaseCancel()
		}

		if len(errs) > 0 {
			joinedErr = errors.Join(errs...)
			sm.mu.Lock()
			sm.pfDirty = true
			sm.lastError = joinedErr.Error()
			sm.mu.Unlock()
		} else {
			sm.mu.Lock()
			sm.pfDirty = false
			sm.mu.Unlock()
		}
	} else {
		sm.mu.Lock()
		sm.pfDirty = false
		sm.mu.Unlock()
	}
	if sm.onDisarm != nil {
		sm.onDisarm()
	}
	sm.updateWatchedPIDs(nil)
	sm.reconcileMu.Unlock()

	sm.bumpPolicyEpoch("disable")
	sm.signalModeChange()
	sm.notifyStatusChange()
	return joinedErr
}

func (sm *StateMachine) OnPowerEvent(ctx context.Context, ev darwin.PowerEvent) {
	sm.reconcileMu.Lock()
	switch ev {
	case darwin.PowerWillSleep:
		sm.mu.Lock()
		sm.quiesced = true
		sm.cancelTransitionTimerLocked()
		if sm.enabled {
			sm.state = ipc.StateQuiesced
		}
		sm.mu.Unlock()
		sm.routes.FlushCaptureRoutes(ctx)
		_ = darwin.ClearEphemeralDNS()
		if sm.onDisarm != nil {
			sm.onDisarm()
		}
		sm.reconcileMu.Unlock()
		sm.bumpPolicyEpoch("sleep")
		sm.signalModeChange()
		sm.notifyStatusChange()
		if sm.logs != nil {
			sm.logs.Info("power", "system sleeping -> quiesced (grace frozen)")
		}
	case darwin.PowerDidWake:
		sm.mu.Lock()
		sm.quiesced = false
		sm.waitingSince = sm.now()
		sm.failClosedCheckCount = 0
		sm.cancelTransitionTimerLocked()
		fcCB := sm.onFailClosedEntry
		sm.mu.Unlock()
		if sm.health != nil {
			sm.health.SetWakeGrace(healthPostWakeGrace)
		}
		darwin.InvalidateUTUNOwnerCache("")
		sm.ResetEPERMBackoff()
		if fcCB != nil {
			go fcCB()
		}
		// Wait briefly for en0 gateway to come back up (max 15s) before starting a fresh Grace + DNS flush.
		deadline := sm.now().Add(wakeWaitPhysicalMax)
		for sm.now().Before(deadline) {
			s := sm.discoverOpts(sm.utunName, false, false, DiscoverOptions{SkipProxyScan: true, SkipPIDScan: true})
			if s.PhysicalIF != "" && s.PhysicalGateway.IsValid() {
				break
			}
			select {
			case <-ctx.Done():
				sm.reconcileMu.Unlock()
				return
			case <-time.After(250 * time.Millisecond):
			}
		}
		if sm.flushDNSFn != nil {
			sm.flushDNSFn()
		}
		if sm.logs != nil {
			sm.logs.Info("power", "system woke -> reconciling with fresh DNS flush")
		}
		sm.reconcileLocked(ctx)
		sm.reconcileMu.Unlock()
		sm.bumpPolicyEpoch("wake")
		sm.signalModeChange()
		sm.notifyStatusChange()
	default:
		sm.reconcileMu.Unlock()
	}
}

func (sm *StateMachine) Reconcile(ctx context.Context) {
	sm.reconcileMu.Lock()
	defer sm.reconcileMu.Unlock()
	sm.reconcileLocked(ctx)
}

func (sm *StateMachine) reconcileLocked(ctx context.Context) {
	sm.mu.RLock()
	enabled := sm.enabled
	quiesced := sm.quiesced
	utun := sm.utunName
	prevState := sm.state
	prevSnap := sm.snap
	sm.mu.RUnlock()

	if !enabled && !quiesced {
		// In Standby, never fork pfctl or scan proxies during background reconcile calls.
		sm.routes.FlushCaptureRoutes(ctx)
		sm.mu.Lock()
		changed := sm.state != ipc.StateStandby
		sm.state = ipc.StateStandby
		sm.mu.Unlock()
		if changed {
			sm.signalModeChange()
			sm.notifyStatusChange()
		}
		return
	}

	pfActive, amnAnchor, pfInstalled := sm.pf.Refresh(ctx)
	snap := sm.discoverOpts(utun, pfActive, amnAnchor, DiscoverOptions{SkipProxyScan: false})
	sm.applyReconcileLocked(ctx, pfActive, amnAnchor, pfInstalled, snap, prevState, prevSnap)
}

func (sm *StateMachine) applyReconcileLocked(ctx context.Context, pfActive, amnAnchor, pfInstalled bool, snap Snapshot, prevState ipc.DaemonState, prevSnap Snapshot) {
	sm.mu.RLock()
	enabled := sm.enabled
	quiesced := sm.quiesced
	utun := sm.utunName
	sm.mu.RUnlock()

	if quiesced {
		sm.mu.Lock()
		sm.snap = snap
		sm.pfActive = pfActive
		sm.amnAnchor = amnAnchor
		sm.pfInstalled = pfInstalled
		if enabled {
			sm.state = ipc.StateQuiesced
		}
		sm.mu.Unlock()
		sm.notifyStatusChange()
		return
	}

	if !enabled {
		sm.routes.FlushCaptureRoutes(ctx)
		sm.mu.Lock()
		sm.snap = snap
		sm.pfActive = pfActive
		sm.amnAnchor = amnAnchor
		sm.pfInstalled = pfInstalled
		sm.state = ipc.StateStandby
		sm.mu.Unlock()
		sm.signalModeChange()
		sm.notifyStatusChange()
		return
	}

	// Proactively re-sync dr_bypass when PhyIFName changes while installed.
	if prevSnap.PhysicalIF != "" && snap.PhysicalIF != "" && prevSnap.PhysicalIF != snap.PhysicalIF {
		sm.ResetEPERMBackoff()
		if synced, serr := sm.pf.SyncBypassAnchorIfInstalled(ctx, snap.PhysicalIF); serr != nil {
			if sm.logs != nil {
				sm.logs.Warn("pf", "failed to re-sync dr_bypass for %s: %v", snap.PhysicalIF, serr)
			}
		} else if synced {
			pfActive, amnAnchor, pfInstalled = sm.pf.Snapshot()
			snap.ActiveVPN.KillSwitchActive = pfActive && amnAnchor
		}
	}

	if snap.ActiveVPN.Kind == ipc.VPNKindNone || snap.PhysicalIF == "" || !snap.PhysicalGateway.IsValid() {
		sm.expireReconnectPauseIfWallClockPastLocked(ctx)
		sm.mu.RLock()
		strictKS := sm.strictKillSwitch
		graceActive := sm.transitionGraceActive
		cb := sm.onTransitionChange
		sm.mu.RUnlock()

		if strictKS && (prevState == ipc.StateArmed || graceActive) {
			sm.mu.Lock()
			sm.snap = snap
			sm.pfActive = pfActive
			sm.amnAnchor = amnAnchor
			sm.pfInstalled = pfInstalled
			sm.transitionGraceActive = true
			sm.state = ipc.StateReconciling
			sm.mu.Unlock()
			if cb != nil {
				cb(true, snap)
			}
			sm.updateWatchedPIDs(snap.VPNPIDs)
			sm.notifyStatusChange()
			return
		}

		myEpoch := sm.transitionEpoch.Add(1)
		sm.mu.Lock()
		sm.cancelTransitionTimerLocked()
		sm.transitionGraceActive = false
		sm.mu.Unlock()
		if cb != nil {
			cb(false, snap)
		}
		if prevState == ipc.StateArmed || graceActive {
			sm.orderedStandbyTeardownLocked(ctx, myEpoch, true)
		}
		sm.mu.Lock()
		wasArmed := sm.state == ipc.StateArmed
		sm.snap = snap
		sm.pfActive = pfActive
		sm.amnAnchor = amnAnchor
		sm.pfInstalled = pfInstalled
		sm.state = ipc.StateStandby
		if snap.ActiveVPN.Kind == ipc.VPNKindNone && sm.waitingSince.IsZero() {
			sm.waitingSince = sm.now()
		}
		sm.mu.Unlock()
		sm.updateWatchedPIDs(snap.VPNPIDs)
		if wasArmed {
			sm.bumpPolicyEpoch("disarm")
		}
		sm.signalModeChange()
		sm.notifyStatusChange()
		return
	}

	// Cancel any pending grace-window Standby teardown before re-arming.
	myEpoch := sm.transitionEpoch.Add(1)
	vpnIF := ""
	if snap.ActiveVPN.Interface != nil {
		vpnIF = *snap.ActiveVPN.Interface
	}
	prevVPNIF := ""
	if prevSnap.ActiveVPN.Interface != nil {
		prevVPNIF = *prevSnap.ActiveVPN.Interface
	}
	tunnelIdentityChanged := prevVPNIF != vpnIF || prevSnap.VPNIfIndex != snap.VPNIfIndex

	sm.mu.Lock()
	wasGrace := sm.transitionGraceActive
	wasDegraded := sm.vpnDegraded
	wasPause := sm.reconnectPauseActive
	wasPFFailClosed := sm.pfFailClosedActive
	pfEnabled := sm.pfFailClosedEnabled
	if sm.reconnectPauseTimer != nil {
		sm.reconnectPauseTimer.Stop()
		sm.reconnectPauseTimer = nil
	}
	sm.reconnectPauseActive = false
	sm.reconnectPauseDeadline = time.Time{}
	sm.cancelTransitionTimerLocked()
	sm.transitionGraceActive = false
	// Keep vpnDegraded latched across same-tunnel Reconcile() calls so TunnelHealth never split-brains.
	clearDegraded := tunnelIdentityChanged
	if clearDegraded {
		sm.vpnDegraded = false
	}
	sm.failClosedCheckCount = 0
	transCB := sm.onTransitionChange
	sm.mu.Unlock()
	if prevSnap.HasPhysicalIPv6 && !snap.HasPhysicalIPv6 && pfEnabled && sm.pf != nil {
		_, _ = sm.pf.PurgeIPv6AndSync(ctx, sm.bypassTable)
	}
	if transCB != nil && (wasGrace || wasPause || (wasDegraded && clearDegraded)) {
		transCB(false, snap)
	}

	// Clear stale proto+port pins if physical interface or gateway changed.
	if (prevSnap.PhysicalIF != "" && snap.PhysicalIF != "" && prevSnap.PhysicalIF != snap.PhysicalIF) ||
		(prevSnap.PhysicalGateway.IsValid() && snap.PhysicalGateway.IsValid() && prevSnap.PhysicalGateway != snap.PhysicalGateway) {
		sm.mu.Lock()
		sm.pinnedEndpoints = nil
		sm.mu.Unlock()
	}

	// Q1 Fail-Closed -> Armed & cold-start Armed Step 1: pin active VPN outer peer IP(s) outside LRU cap.
	// On cold start (tables not yet created by ApplyPolicy), update in-memory only and let ApplyPolicy
	// create+populate the persistent tables to avoid `Table does not exist` errors.
	if pfEnabled && sm.pf != nil {
		if wasPFFailClosed || pfInstalled {
			sm.pinActiveVPNPeersLocked(ctx, snap)
		} else {
			sm.updatePinnedVPNPeers(snap)
		}
	}

	if err := sm.routes.EnsureIfScopeRoutesWithIP(ctx, snap.PhysicalIF, snap.PhysicalGateway, vpnIF, snap.VPNIP); err != nil {
		sm.enterRetryingLocked(ctx, err)
		return
	}

	// Proxy-Mode anti-loop: maintain dynamic /32 exemptions ONLY in pure Proxy-Mode (vpnIF == "").
	// In TUN mode (vpnIF != ""), clear any prior exemptions and never install /32 routes.
	if vpnIF == "" {
		sm.routes.ReconcileProxyPeerExemptions(ctx, snap.ProxyRemoteIPs, snap.PhysicalIF, snap.PhysicalGateway)
	} else {
		sm.routes.ReconcileProxyPeerExemptions(ctx, nil, snap.PhysicalIF, snap.PhysicalGateway)
	}

	if sm.onArm != nil {
		if err := sm.onArm(snap); err != nil {
			sm.routes.FlushCaptureRoutes(ctx)
			sm.enterRetryingLocked(ctx, err)
			return
		}
	}

	sm.mu.RLock()
	utun = sm.utunName
	enabledNow := sm.enabled
	quiescedNow := sm.quiesced
	pfConfPath := sm.pfConfPath
	armedSpec := sm.buildPolicySpecLocked(PolicyModeArmed, snap)
	sm.mu.RUnlock()
	if !enabledNow || quiescedNow || sm.transitionEpoch.Load() != myEpoch {
		return
	}

	// Step 2: InstallCaptureRoutes (/2 quadrants).
	if err := sm.routes.InstallCaptureRoutes(ctx, utun); err != nil {
		sm.enterRetryingLocked(ctx, err)
		return
	}

	// Step 3: ApplyPolicy(PolicyModeArmed), Step 4: KillStatesByLabel("dr_reconnect_pause").
	if pfEnabled && sm.pf != nil {
		if !wasPFFailClosed {
			if _, _, err := sm.pf.AcquireToken(ctx); err != nil && sm.logs != nil {
				sm.logs.Warn("pf", "AcquireToken failed arming: %v", err)
			}
			if _, err := sm.pf.EnsureRootAnchorInPFConf(ctx, pfConfPath); err != nil && sm.logs != nil {
				sm.logs.Warn("pf", "EnsureRootAnchorInPFConf failed: %v", err)
			}
			if _, err := sm.pf.EnsureLiveRootAnchor(ctx); err != nil && sm.logs != nil {
				sm.logs.Warn("pf", "EnsureLiveRootAnchor failed: %v", err)
			}
		}
		if err := sm.pf.ApplyPolicy(ctx, armedSpec, sm.bypassTable); err != nil {
			if sm.logs != nil {
				sm.logs.Warn("pf", "ApplyPolicy(armed) failed: %v", err)
			}
		} else {
			sm.clearPFDirty()
		}
		if wasPFFailClosed || wasPause || wasGrace {
			if err := sm.pf.KillStatesByLabel(ctx, LabelReconnectPause); err != nil && sm.logs != nil {
				sm.logs.Warn("pf", "KillStatesByLabel(%s) failed: %v", LabelReconnectPause, err)
			}
		}
		sm.mu.Lock()
		sm.pfFailClosedActive = false
		sm.mu.Unlock()
		sm.emitPolicyModeChange(PolicyModeArmed)
	}

	targetsChanged := snapshotTargetsChanged(prevSnap, snap)

	sm.mu.Lock()
	statusChanged := prevState != ipc.StateArmed || snapshotStatusChanged(prevSnap, snap) ||
		sm.pfActive != pfActive || sm.amnAnchor != amnAnchor || sm.pfInstalled != pfInstalled || wasGrace || wasPause
	sm.snap = snap
	sm.pfActive = pfActive
	sm.amnAnchor = amnAnchor
	sm.pfInstalled = pfInstalled
	sm.state = ipc.StateArmed
	sm.waitingSince = time.Time{}
	sm.failClosedSince = time.Time{}
	sm.graceDeadline = time.Time{}
	sm.lastError = ""
	sm.resetRetryBackoffLocked()
	sm.mu.Unlock()
	sm.ClearVPNBlockAlert()

	if sm.health != nil {
		sm.health.UpdateTunnel(vpnIF, snap.VPNIfIndex, snap.VPNDNS)
	}

	// Step 5: On Standby/Grace/Pause/recovered-Degraded -> Armed, flush system DNS cache so Chrome & Antigravity recover promptly.
	if (prevState != ipc.StateArmed || wasGrace || wasPause || (wasDegraded && clearDegraded)) && sm.flushDNSFn != nil {
		sm.flushDNSFn()
	}

	sm.updateWatchedPIDs(snap.VPNPIDs)

	if prevState != ipc.StateArmed || targetsChanged {
		sm.bumpPolicyEpoch("arm_or_target_change")
	}
	sm.signalModeChange()
	if statusChanged || targetsChanged {
		sm.notifyStatusChange()
	}

	if sm.logs != nil {
		if prevState != ipc.StateArmed || wasGrace || wasDegraded {
			sm.logs.Info("netcontrol", "armed (prev=%s wasGrace=%v wasDegraded=%v vpn=%s/%s idx=%d ip=%v vpndns=%v phy=%s/%d gw=%v phydns=%v epoch=%d)",
				prevState, wasGrace, wasDegraded, snap.ActiveVPN.Kind, vpnIF, snap.VPNIfIndex, snap.VPNIP, snap.VPNDNS, snap.PhysicalIF, snap.PhysicalIfIndex, snap.PhysicalGateway, snap.PhysicalDNS, myEpoch)
		} else if targetsChanged {
			sm.logs.Info("netcontrol", "refreshed VPN targets (vpn=%s/%s idx=%d ip=%v vpnpids=%v vpndns=%v phydns=%v)",
				snap.ActiveVPN.Kind, vpnIF, snap.VPNIfIndex, snap.VPNIP, snap.VPNPIDs, snap.VPNDNS, snap.PhysicalDNS)
		}
	}
}

func (sm *StateMachine) reconcileLightFailClosed(ctx context.Context) {
	sm.reconcileMu.Lock()
	defer sm.reconcileMu.Unlock()
	sm.mu.RLock()
	enabled := sm.enabled
	quiesced := sm.quiesced
	utun := sm.utunName
	pfActive, amnAnchor, pfInstalled := sm.pfActive, sm.amnAnchor, sm.pfInstalled
	prevState := sm.state
	prevSnap := sm.snap
	sm.mu.RUnlock()
	if !enabled || quiesced {
		return
	}
	snap := sm.discoverOpts(utun, pfActive, amnAnchor, DiscoverOptions{SkipProxyScan: false})
	if snap.ActiveVPN.Kind != ipc.VPNKindNone && snap.PhysicalIF != "" && snap.PhysicalGateway.IsValid() {
		pfActive, amnAnchor, pfInstalled = sm.pf.Refresh(ctx)
		snap.ActiveVPN.KillSwitchActive = pfActive && amnAnchor
		sm.applyReconcileLocked(ctx, pfActive, amnAnchor, pfInstalled, snap, prevState, prevSnap)
		return
	}
	// Never freeze physical plane or VPNPIDs while fail-closed / waiting for VPN.
	sm.refreshFailClosedPhysicalAndPIDsLocked(ctx, snap, prevSnap)
}

func (sm *StateMachine) runHealthProbeStep(ctx context.Context) {
	if sm.health == nil {
		return
	}
	stalled := sm.health.CheckStall(sm.now())
	sm.mu.Lock()
	stallChanged := sm.vpnStalled != stalled
	sm.vpnStalled = stalled
	sm.mu.Unlock()
	if stallChanged {
		if sm.logs != nil {
			if stalled {
				sm.logs.Warn("health", "VPN tunnel appears stalled (TX advancing, RX unchanged)")
			} else {
				sm.logs.Info("health", "VPN tunnel stall cleared (RX advancing)")
			}
		}
		sm.notifyStatusChange()
	}
	if sm.health.IsAdvisoryMode() {
		// Advisory-only mode: never call sm.Reconcile, never set vpnDegraded, never zero VPNIfIndex.
		return
	}
	ok, vpnIF, vpnIfIdx, vpnDNS := sm.health.ShouldProbe(sm.now())
	if !ok {
		return
	}
	alive := sm.health.probeFn(ctx, vpnIfIdx, vpnDNS)
	action := sm.health.RecordProbeResult(vpnIF, vpnIfIdx, alive)
	switch action {
	case HealthActionSelfHeal:
		if sm.logs != nil {
			sm.logs.Warn("health", "VPN tunnel %s (idx=%d) failed 3 probes; running self-heal", vpnIF, vpnIfIdx)
		}
		darwin.InvalidateUTUNOwnerCache(vpnIF)
		sm.Reconcile(ctx)
	case HealthActionMarkDegraded:
		sm.mu.Lock()
		sm.vpnDegraded = true
		cb := sm.onTransitionChange
		snap := sm.snap
		sm.mu.Unlock()
		if cb != nil {
			cb(true, snap)
		}
		if sm.logs != nil {
			sm.logs.Warn("health", "VPN tunnel %s (idx=%d) remains dead after self-heal -> degraded/fail-closed", vpnIF, vpnIfIdx)
		}
		sm.notifyStatusChange()
	case HealthActionRecovered:
		sm.clearDegradedAndNotify()
	}
}

func strPtrVal(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func (sm *StateMachine) Snapshot() (ipc.DaemonState, bool, Snapshot, string, string, string, bool, bool) {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	return sm.state, sm.enabled, sm.snap, sm.utunName, sm.fakeIPRange, sm.lastError, sm.pfActive, sm.pfInstalled
}

func stringsContainsFold(s, substr string) bool {
	if len(substr) == 0 {
		return true
	}
	if len(s) < len(substr) {
		return false
	}
	// ASCII case-insensitive substring check without allocating.
	for i := 0; i <= len(s)-len(substr); i++ {
		match := true
		for j := 0; j < len(substr); j++ {
			a, b := s[i+j], substr[j]
			if a >= 'A' && a <= 'Z' {
				a += 'a' - 'A'
			}
			if b >= 'A' && b <= 'Z' {
				b += 'a' - 'A'
			}
			if a != b {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

func equalStrPtr(a, b *string) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return *a == *b
}

func equalIntPtr(a, b *int) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return *a == *b
}

func equalAddrSlices(a, b []netip.Addr) bool {
	return slices.Equal(a, b)
}

func snapshotTargetsChanged(a, b Snapshot) bool {
	return a.PhysicalIF != b.PhysicalIF ||
		a.PhysicalIfIndex != b.PhysicalIfIndex ||
		a.PhysicalIP != b.PhysicalIP ||
		a.PhysicalGateway != b.PhysicalGateway ||
		a.VPNIfIndex != b.VPNIfIndex ||
		a.VPNIP != b.VPNIP ||
		a.VPNUTUNOwnerPID != b.VPNUTUNOwnerPID ||
		a.ProxyPID != b.ProxyPID ||
		!equalIntPtr(a.ActiveVPN.ProxyPort, b.ActiveVPN.ProxyPort) ||
		!slices.Equal(a.VPNPIDs, b.VPNPIDs) ||
		!equalAddrSlices(a.PhysicalDNS, b.PhysicalDNS) ||
		!equalAddrSlices(a.VPNDNS, b.VPNDNS) ||
		!equalAddrSlices(a.ProxyRemoteIPs, b.ProxyRemoteIPs)
}

func snapshotStatusChanged(a, b Snapshot) bool {
	return a.ActiveVPN.Kind != b.ActiveVPN.Kind ||
		a.ActiveVPN.Name != b.ActiveVPN.Name ||
		!equalStrPtr(a.ActiveVPN.Interface, b.ActiveVPN.Interface) ||
		!equalIntPtr(a.ActiveVPN.ProxyPort, b.ActiveVPN.ProxyPort) ||
		a.ActiveVPN.KillSwitchActive != b.ActiveVPN.KillSwitchActive ||
		a.ActiveVPN.HasIPv6 != b.ActiveVPN.HasIPv6 ||
		a.PhysicalIF != b.PhysicalIF ||
		a.PhysicalGateway != b.PhysicalGateway ||
		a.LittleSnitch != b.LittleSnitch
}
