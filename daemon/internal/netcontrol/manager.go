package netcontrol

import (
	"context"
	"net/netip"
	"slices"
	"sync"
	"syscall"
	"time"

	"co.directroute/daemon/internal/darwin"
	"co.directroute/daemon/internal/ipc"
	"co.directroute/daemon/internal/logbuf"
)

const (
	defaultSettleQuietWindow = 500 * time.Millisecond
	defaultSettleMaxWait     = 3 * time.Second
)

type StateMachine struct {
	reconcileMu   sync.Mutex // serializes all state transitions (Enable/Disable/Power/Reconcile)
	mu            sync.RWMutex
	state         ipc.DaemonState
	enabled       bool
	quiesced      bool
	lastError     string
	snap          Snapshot
	routes        *RouteManager
	pf            *PFCoordinator
	logs          *logbuf.Buffer
	utunName      string
	fakeIPRange   string
	pfActive      bool
	amnAnchor     bool
	pfInstalled   bool
	onArm         func(Snapshot) error
	onDisarm      func()
	discoverFn    func(ownUTUN string, pfActive bool, amnAnchor bool) Snapshot
	routeSockFD   int
	stopWatch     chan struct{}
	watchStopped  chan struct{}
	injectEventCh chan watchSignal
	settleQuiet   time.Duration
	settleMax     time.Duration
	lastSelfDNSAt time.Time
}

type watchSignal struct {
	fromSCDynamicStore bool
}

func NewStateMachine(routes *RouteManager, pf *PFCoordinator, logs *logbuf.Buffer, onArm func(Snapshot) error, onDisarm func()) *StateMachine {
	return &StateMachine{
		state:         ipc.StateStandby,
		routes:        routes,
		pf:            pf,
		logs:          logs,
		onArm:         onArm,
		onDisarm:      onDisarm,
		discoverFn:    Discover,
		routeSockFD:   -1,
		injectEventCh: make(chan watchSignal, 32),
		settleQuiet:   defaultSettleQuietWindow,
		settleMax:     defaultSettleMaxWait,
	}
}

func (sm *StateMachine) MarkSelfDNSMutation() {
	sm.mu.Lock()
	sm.lastSelfDNSAt = time.Now()
	sm.mu.Unlock()
}

func (sm *StateMachine) recentlySelfDNS(within time.Duration) bool {
	sm.mu.RLock()
	t := sm.lastSelfDNSAt
	sm.mu.RUnlock()
	return !t.IsZero() && time.Since(t) < within
}

func (sm *StateMachine) discover(ownUTUN string, pfActive bool, amnAnchor bool) Snapshot {
	if sm.discoverFn != nil {
		return sm.discoverFn(ownUTUN, pfActive, amnAnchor)
	}
	return Discover(ownUTUN, pfActive, amnAnchor)
}

func (sm *StateMachine) SetUTUNInfo(utunName, fakeIPRange string) {
	sm.mu.Lock()
	sm.utunName = utunName
	sm.fakeIPRange = fakeIPRange
	sm.mu.Unlock()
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
	sm.stopWatch = nil
	sm.watchStopped = nil
	sm.routeSockFD = -1
	sm.mu.Unlock()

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
				if n > 0 {
					select {
					case routeEvCh <- struct{}{}:
					default:
					}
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

	ticker := time.NewTicker(4 * time.Second)
	defer ticker.Stop()

	sm.mu.RLock()
	quietDur := sm.settleQuiet
	maxDur := sm.settleMax
	sm.mu.RUnlock()
	if quietDur <= 0 {
		quietDur = defaultSettleQuietWindow
	}
	if maxDur <= 0 {
		maxDur = defaultSettleMaxWait
	}

	var settleTimer *time.Timer
	var settleC <-chan time.Time
	var maxTimer *time.Timer
	var maxC <-chan time.Time

	clearSettle := func() {
		if settleTimer != nil {
			settleTimer.Stop()
			settleTimer = nil
			settleC = nil
		}
		if maxTimer != nil {
			maxTimer.Stop()
			maxTimer = nil
			maxC = nil
		}
	}
	defer clearSettle()

	scheduleSettle := func() {
		if settleTimer != nil {
			if !settleTimer.Stop() {
				select {
				case <-settleTimer.C:
				default:
				}
			}
			settleTimer.Reset(quietDur)
		} else {
			settleTimer = time.NewTimer(quietDur)
		}
		settleC = settleTimer.C
		if maxTimer == nil {
			maxTimer = time.NewTimer(maxDur)
			maxC = maxTimer.C
		}
	}

	processSignal := func(fromSC bool) {
		recentlySelf := false
		if fromSC {
			recentlySelf = sm.recentlySelfDNS(1500 * time.Millisecond)
		} else {
			recentlySelf = sm.routes.RecentlyMutated(500 * time.Millisecond)
		}

		needSettle, refreshNow := sm.handleTransitionEvent(ctx, fromSC, recentlySelf)
		if refreshNow {
			sm.Reconcile(ctx)
		}
		if needSettle {
			scheduleSettle()
		}
	}

	for {
		select {
		case <-stopCh:
			return
		case <-ctx.Done():
			return
		case <-routeEvCh:
			drainChan(routeEvCh)
			processSignal(false)
		case <-netEvCh:
			drainChan(netEvCh)
			processSignal(true)
		case sig := <-sm.injectEventCh:
			processSignal(sig.fromSCDynamicStore)
		case <-settleC:
			clearSettle()
			sm.Reconcile(ctx)
		case <-maxC:
			clearSettle()
			sm.Reconcile(ctx)
		case <-ticker.C:
			if settleTimer == nil {
				sm.Reconcile(ctx)
			}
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

// handleTransitionEvent runs immediately upon AF_ROUTE or SCDynamicStore events.
// If the VPN dropped or switched interfaces/kinds, it flushes capture routes immediately (<200ms).
// Returns (needSettle, refreshNow).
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
	sm.mu.RUnlock()

	if !enabled || quiesced {
		return false, false
	}

	pfActive, amnAnchor, pfInstalled := sm.pf.Refresh(ctx)
	snap := sm.discover(utun, pfActive, amnAnchor)

	vpnDropped := snap.ActiveVPN.Kind == ipc.VPNKindNone
	vpnSwitched := prevKind != ipc.VPNKindNone && (snap.ActiveVPN.Kind != prevKind || !equalStrPtr(prevVPN, snap.ActiveVPN.Interface))

	if vpnDropped || vpnSwitched {
		// Immediate flush (<200ms requirement) before 500ms quiet-window settle
		sm.routes.FlushCaptureRoutes(ctx)
		_ = darwin.ClearEphemeralDNS()
		if sm.onDisarm != nil {
			sm.onDisarm()
		}
		sm.mu.Lock()
		sm.state = ipc.StateReconciling
		sm.snap = snap
		sm.pfActive = pfActive
		sm.amnAnchor = amnAnchor
		sm.pfInstalled = pfInstalled
		sm.mu.Unlock()
		if sm.logs != nil {
			sm.logs.Info("netcontrol", "VPN transition detected (dropped=%v switched=%v), flushed capture routes", vpnDropped, vpnSwitched)
		}
		return !vpnDropped, false
	}

	if recentlySelf {
		return false, false
	}

	// Already armed with same VPN interface/kind: refresh ONLY when discovered targets changed
	// (avoids self-triggered SCDynamicStore DNS / route reconcile storms).
	if curState == ipc.StateArmed {
		if snapshotTargetsChanged(prevSnap, snap) {
			return false, true
		}
		return false, false
	}

	// In standby/reconciling with an emerging VPN (or physical link change): wait for quiet window before arming
	if snap.ActiveVPN.Kind != ipc.VPNKindNone {
		sm.mu.Lock()
		if sm.state == ipc.StateStandby {
			sm.state = ipc.StateReconciling
		}
		sm.mu.Unlock()
		return true, false
	}
	return false, false
}

func (sm *StateMachine) Enable(ctx context.Context) {
	sm.reconcileMu.Lock()
	defer sm.reconcileMu.Unlock()

	sm.mu.Lock()
	sm.enabled = true
	sm.lastError = ""
	sm.mu.Unlock()

	sm.reconcileLocked(ctx)
}

func (sm *StateMachine) Disable(ctx context.Context) {
	sm.reconcileMu.Lock()
	defer sm.reconcileMu.Unlock()

	sm.mu.Lock()
	sm.enabled = false
	sm.state = ipc.StateStandby
	sm.lastError = ""
	sm.mu.Unlock()

	sm.routes.FlushAll(ctx)
	sm.pf.Cleanup(ctx)
	_ = darwin.ClearEphemeralDNS()
	if sm.onDisarm != nil {
		sm.onDisarm()
	}
}

func (sm *StateMachine) OnPowerEvent(ctx context.Context, ev darwin.PowerEvent) {
	sm.reconcileMu.Lock()
	defer sm.reconcileMu.Unlock()

	switch ev {
	case darwin.PowerWillSleep:
		sm.mu.Lock()
		sm.quiesced = true
		if sm.enabled {
			sm.state = ipc.StateQuiesced
		}
		sm.mu.Unlock()
		sm.routes.FlushCaptureRoutes(ctx)
		_ = darwin.ClearEphemeralDNS()
		if sm.onDisarm != nil {
			sm.onDisarm()
		}
		if sm.logs != nil {
			sm.logs.Info("power", "system sleeping -> quiesced")
		}
	case darwin.PowerDidWake:
		sm.mu.Lock()
		sm.quiesced = false
		sm.mu.Unlock()
		if sm.logs != nil {
			sm.logs.Info("power", "system woke -> reconciling")
		}
		sm.reconcileLocked(ctx)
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

	pfActive, amnAnchor, pfInstalled := sm.pf.Refresh(ctx)
	snap := sm.discover(utun, pfActive, amnAnchor)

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
		return
	}

	if snap.ActiveVPN.Kind == ipc.VPNKindNone || snap.PhysicalIF == "" || !snap.PhysicalGateway.IsValid() {
		sm.routes.FlushCaptureRoutes(ctx)
		_ = darwin.ClearEphemeralDNS()
		if sm.onDisarm != nil {
			sm.onDisarm()
		}
		sm.mu.Lock()
		sm.snap = snap
		sm.pfActive = pfActive
		sm.amnAnchor = amnAnchor
		sm.pfInstalled = pfInstalled
		sm.state = ipc.StateStandby
		sm.mu.Unlock()
		return
	}

	vpnIF := ""
	if snap.ActiveVPN.Interface != nil {
		vpnIF = *snap.ActiveVPN.Interface
	}
	if err := sm.routes.EnsureIfScopeRoutes(ctx, snap.PhysicalIF, snap.PhysicalGateway, vpnIF); err != nil {
		sm.mu.Lock()
		sm.state = ipc.StateError
		sm.lastError = err.Error()
		sm.mu.Unlock()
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
			sm.mu.Lock()
			sm.state = ipc.StateError
			sm.lastError = err.Error()
			sm.mu.Unlock()
			return
		}
	}

	sm.mu.RLock()
	utun = sm.utunName
	enabledNow := sm.enabled
	quiescedNow := sm.quiesced
	sm.mu.RUnlock()
	if !enabledNow || quiescedNow {
		sm.routes.FlushCaptureRoutes(ctx)
		return
	}

	if err := sm.routes.InstallCaptureRoutes(ctx, utun); err != nil {
		sm.mu.Lock()
		sm.state = ipc.StateError
		sm.lastError = err.Error()
		sm.mu.Unlock()
		return
	}

	sm.mu.Lock()
	sm.snap = snap
	sm.pfActive = pfActive
	sm.amnAnchor = amnAnchor
	sm.pfInstalled = pfInstalled
	sm.state = ipc.StateArmed
	sm.lastError = ""
	sm.mu.Unlock()

	if prevState == ipc.StateArmed && snapshotTargetsChanged(prevSnap, snap) && sm.logs != nil {
		sm.logs.Info("netcontrol", "refreshed VPN targets (vpnpids=%v vpndns=%v phydns=%v)", snap.VPNPIDs, snap.VPNDNS, snap.PhysicalDNS)
	}
}

func (sm *StateMachine) Snapshot() (ipc.DaemonState, bool, Snapshot, string, string, string, bool, bool) {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	return sm.state, sm.enabled, sm.snap, sm.utunName, sm.fakeIPRange, sm.lastError, sm.pfActive, sm.pfInstalled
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
		a.ProxyPID != b.ProxyPID ||
		!equalIntPtr(a.ActiveVPN.ProxyPort, b.ActiveVPN.ProxyPort) ||
		!slices.Equal(a.VPNPIDs, b.VPNPIDs) ||
		!equalAddrSlices(a.PhysicalDNS, b.PhysicalDNS) ||
		!equalAddrSlices(a.VPNDNS, b.VPNDNS) ||
		!equalAddrSlices(a.ProxyRemoteIPs, b.ProxyRemoteIPs)
}
