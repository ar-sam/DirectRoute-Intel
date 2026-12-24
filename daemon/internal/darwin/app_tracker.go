package darwin

import (
	"context"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	maxExcludedApps    = 32
	maxTrackedPIDs     = 256
	deltaScanInterval  = 3 * time.Second
	maxMRUCandidates   = maxTrackedPIDs
)

var forbiddenPathPrefixes = []string{
	"/tmp",
	"/var/tmp",
	"/private/tmp",
	"/private/var/tmp",
}

var denylistPathSubstrings = []string{
	"safari.app",
	"webkit.networking",
	"mdnsresponder",
	"launchd",
	"nsurlsessiond",
	"cloudd",
	"trustd",
}

// ExcludedAppSpec describes a user-configured application to exclude from the tunnel.
type ExcludedAppSpec struct {
	ID                  string
	Enabled             bool
	DisplayName         string
	BundleID            string
	BundlePath          string
	MatchScope          string // "bundleTree"
	TeamID              string
	DNSMode             string // "auto", "localDHCP", "encrypted"
	IncludeSubprocesses bool
}

// ExcludedAppStatus reports the runtime tracking state and metrics of an excluded app.
type ExcludedAppStatus struct {
	AppID       string
	State       string // "running", "stopped", "missing", "rejected"
	ActivePIDs  []int
	DirectFlows int
	MRUHits     uint64
	MRUMisses   uint64
	LastError   string
}

// MatchedApp identifies the excluded app matched to a socket or PID.
type MatchedApp struct {
	AppID   string
	DNSMode string
	PID     int
}

type appMeta struct {
	id                  string
	dnsMode             string
	canonicalPath       string
	includeSubprocesses bool
	hits                *atomic.Uint64
	misses              *atomic.Uint64
}

type trackedApp struct {
	spec          ExcludedAppSpec
	canonicalPath string
	state         string // "running", "stopped", "missing", "rejected"
	lastError     string
	valid         bool
	hits          atomic.Uint64
	misses        atomic.Uint64
}

type trackedPID struct {
	pid    int
	sec    uint64
	usec   uint64
	appID  string
	path   string
}

type trackerSnapshot struct {
	cands []PIDCandidate
	apps  []appMeta
	byPID map[int]MatchedApp
}

// AppTracker monitors excluded macOS application bundles and matches outbound sockets
// against an MRU-ordered list of verified process identities.
type AppTracker struct {
	mu sync.Mutex

	// Order of specs preserved for Statuses()
	apps     []*trackedApp
	appByID  map[string]*trackedApp
	pids     map[int]*trackedPID
	mruOrder []int // MRU-ordered PIDs present in pids
	seenPIDs map[int]struct{}

	hasActive atomic.Bool
	snap      atomic.Pointer[trackerSnapshot]

	flowCounter func(appID string) int
	onChange    func()

	watcher  *ProcWatcher
	forkCh   chan struct{}
	stopCh   chan struct{}
	stopOnce sync.Once
	started  bool
	stopped  bool
	doneCh   chan struct{}
}

// NewAppTracker creates a new low-overhead AppTracker.
func NewAppTracker() *AppTracker {
	t := &AppTracker{
		appByID:  make(map[string]*trackedApp),
		pids:     make(map[int]*trackedPID),
		seenPIDs: make(map[int]struct{}),
		forkCh:   make(chan struct{}, 1),
		stopCh:   make(chan struct{}),
		doneCh:   make(chan struct{}),
	}
	return t
}

// SetFlowCounter registers an optional callback returning active direct flow count per appID.
func (t *AppTracker) SetFlowCounter(fn func(appID string) int) {
	t.mu.Lock()
	t.flowCounter = fn
	t.mu.Unlock()
}

// SetOnChange registers an optional callback invoked when app states or active PIDs change.
func (t *AppTracker) SetOnChange(fn func()) {
	t.mu.Lock()
	t.onChange = fn
	t.mu.Unlock()
}

// HasActivePIDs is a lock-free fast-path check returning true when at least one PID is tracked.
func (t *AppTracker) HasActivePIDs() bool {
	return t.hasActive.Load()
}

// Start begins EVFILT_PROC monitoring and the conditional 3-second delta scan loop.
func (t *AppTracker) Start(ctx context.Context) {
	t.mu.Lock()
	if t.started || t.stopped {
		t.mu.Unlock()
		return
	}
	t.started = true
	watcher, err := NewProcWatcher(t.onProcEvent)
	if err == nil {
		t.watcher = watcher
		pids := t.currentPIDSliceLocked()
		watcher.WatchPIDs(pids)
		watcher.Start()
	}
	t.mu.Unlock()

	go t.loop(ctx)
}

// Stop terminates background scanning and releases kqueue descriptors.
func (t *AppTracker) Stop() {
	t.stopOnce.Do(func() {
		t.mu.Lock()
		t.stopped = true
		started := t.started
		w := t.watcher
		t.watcher = nil
		t.mu.Unlock()

		close(t.stopCh)
		if w != nil {
			w.Stop()
		}
		if started {
			<-t.doneCh
		}
	})
}

func (t *AppTracker) loop(ctx context.Context) {
	defer close(t.doneCh)
	ticker := time.NewTicker(deltaScanInterval)
	defer ticker.Stop()

	for {
		select {
		case <-t.stopCh:
			return
		case <-ctx.Done():
			return
		case <-t.forkCh:
			t.deltaScan()
		case <-ticker.C:
			t.deltaScan()
		}
	}
}

// UpdateSpecs validates specs against security rails, caps, and the hardcoded denylist,
// then immediately seeds matching running processes and updates kqueue watches.
func (t *AppTracker) UpdateSpecs(specs []ExcludedAppSpec) {
	newApps := make([]*trackedApp, 0, len(specs))
	newByID := make(map[string]*trackedApp, len(specs))
	validEnabledCount := 0

	for _, spec := range specs {
		ta := &trackedApp{
			spec: spec,
		}
		if !spec.Enabled {
			ta.state = "stopped"
			ta.valid = false
		} else if validEnabledCount >= maxExcludedApps {
			ta.state = "rejected"
			ta.lastError = "max excluded apps limit (32) exceeded"
			ta.valid = false
		} else {
			canon, state, reason := validateAppSpec(spec)
			ta.canonicalPath = canon
			ta.state = state
			ta.lastError = reason
			ta.valid = (state == "stopped")
			if ta.valid {
				validEnabledCount++
			}
		}
		newApps = append(newApps, ta)
		if spec.ID != "" {
			newByID[spec.ID] = ta
		}
	}

	var validApps []*trackedApp
	for _, ta := range newApps {
		if ta.valid {
			validApps = append(validApps, ta)
		}
	}

	// Perform process listing outside lock to avoid holding mutex during syscalls.
	var procs []ProcessInfo
	if len(validApps) > 0 {
		procs, _ = ListProcesses()
	}

	t.mu.Lock()
	// Preserve hit/miss counters for apps that remain configured.
	for _, ta := range newApps {
		if prev, ok := t.appByID[ta.spec.ID]; ok {
			ta.hits.Store(prev.hits.Load())
			ta.misses.Store(prev.misses.Load())
		}
	}
	t.apps = newApps
	t.appByID = newByID

	newPIDs := make(map[int]*trackedPID)
	newSeen := make(map[int]struct{}, len(procs))
	for _, p := range procs {
		if p.PID <= 0 {
			continue
		}
		newSeen[p.PID] = struct{}{}
		if p.Path == "" {
			continue
		}
		app := matchProcessToApps(p.Path, validApps)
		if app == nil {
			continue
		}
		id, ok := GetProcessIdentity(p.PID)
		if !ok {
			continue
		}
		newPIDs[p.PID] = &trackedPID{
			pid:   p.PID,
			sec:   id.StartSec,
			usec:  id.StartUsec,
			appID: app.spec.ID,
			path:  id.Path,
		}
	}

	// Preserve existing MRU ordering for PIDs that stayed active.
	mru := make([]int, 0, len(newPIDs))
	inMRU := make(map[int]struct{}, len(newPIDs))
	for _, pid := range t.mruOrder {
		if _, ok := newPIDs[pid]; ok {
			mru = append(mru, pid)
			inMRU[pid] = struct{}{}
		}
	}
	for pid := range newPIDs {
		if _, ok := inMRU[pid]; !ok {
			mru = append(mru, pid)
		}
	}

	newPIDs, mru = enforcePIDCap(newPIDs, mru)
	t.pids = newPIDs
	t.mruOrder = mru
	t.seenPIDs = newSeen
	t.recomputeStatesLocked()
	t.rebuildSnapshotLocked()
	w := t.watcher
	watchList := t.currentPIDSliceLocked()
	cb := t.onChange
	t.mu.Unlock()

	if w != nil {
		w.WatchPIDs(watchList)
	}
	if cb != nil {
		cb()
	}
}

// MatchSocket checks MRU-ordered candidate PIDs against the C shim batch matcher.
func (t *AppTracker) MatchSocket(family uint8, proto uint8, lport uint16, dstIP netip.Addr, dstPort uint16) (MatchedApp, bool) {
	if !t.hasActive.Load() {
		return MatchedApp{}, false
	}
	snap := t.snap.Load()
	if snap == nil || len(snap.cands) == 0 {
		return MatchedApp{}, false
	}

	idx, ok := MatchSocketBatch(snap.cands, family, proto, lport, dstIP, dstPort)
	if !ok || idx < 0 || idx >= len(snap.cands) {
		for i := range snap.apps {
			if snap.apps[i].misses != nil {
				snap.apps[i].misses.Add(1)
			}
		}
		return MatchedApp{}, false
	}

	cand := snap.cands[idx]
	appIdx := int(cand.AppIdx)
	if appIdx < 0 || appIdx >= len(snap.apps) {
		return MatchedApp{}, false
	}
	meta := snap.apps[appIdx]
	if meta.hits != nil {
		meta.hits.Add(1)
	}
	if idx > 0 {
		t.promoteMRU(int(cand.PID))
	}
	return MatchedApp{
		AppID:   meta.id,
		DNSMode: meta.dnsMode,
		PID:     int(cand.PID),
	}, true
}

// IsPIDExcluded reports whether pid currently belongs to an excluded app.
func (t *AppTracker) IsPIDExcluded(pid int) (MatchedApp, bool) {
	if pid <= 0 || !t.hasActive.Load() {
		return MatchedApp{}, false
	}
	snap := t.snap.Load()
	if snap == nil {
		return MatchedApp{}, false
	}
	m, ok := snap.byPID[pid]
	return m, ok
}

// PIDsForApp returns a sorted slice of currently tracked PIDs for appID.
func (t *AppTracker) PIDsForApp(appID string) []int {
	t.mu.Lock()
	defer t.mu.Unlock()
	var out []int
	for pid, tp := range t.pids {
		if tp.appID == appID {
			out = append(out, pid)
		}
	}
	sort.Ints(out)
	return out
}

// Statuses returns a snapshot of all configured apps and their runtime metrics.
func (t *AppTracker) Statuses() []ExcludedAppStatus {
	t.mu.Lock()
	fc := t.flowCounter
	out := make([]ExcludedAppStatus, 0, len(t.apps))
	pidsByApp := make(map[string][]int, len(t.apps))
	for pid, tp := range t.pids {
		pidsByApp[tp.appID] = append(pidsByApp[tp.appID], pid)
	}
	for _, ta := range t.apps {
		ap := pidsByApp[ta.spec.ID]
		sort.Ints(ap)
		out = append(out, ExcludedAppStatus{
			AppID:      ta.spec.ID,
			State:      ta.state,
			ActivePIDs: ap,
			MRUHits:    ta.hits.Load(),
			MRUMisses:  ta.misses.Load(),
			LastError:  ta.lastError,
		})
	}
	t.mu.Unlock()

	if fc != nil {
		for i := range out {
			out[i].DirectFlows = fc(out[i].AppID)
		}
	}
	return out
}

// HandleLifecycleHint incorporates an immediate launch or exit hint (e.g. from NSWorkspace).
func (t *AppTracker) HandleLifecycleHint(pid int, bundlePath string, launched bool) {
	if pid <= 0 {
		return
	}
	if !launched {
		t.removePID(pid)
		return
	}

	t.mu.Lock()
	validApps := t.validAppsLocked()
	t.mu.Unlock()
	if len(validApps) == 0 {
		return
	}

	id, ok := GetProcessIdentity(pid)
	if !ok {
		return
	}
	matchPath := id.Path
	if matchPath == "" {
		matchPath = bundlePath
	}
	app := matchProcessToApps(matchPath, validApps)
	if app == nil && bundlePath != "" {
		app = matchProcessToApps(bundlePath, validApps)
	}
	if app == nil {
		return
	}

	t.addOrUpdatePID(&trackedPID{
		pid:   pid,
		sec:   id.StartSec,
		usec:  id.StartUsec,
		appID: app.spec.ID,
		path:  id.Path,
	})
}

func (t *AppTracker) onProcEvent(pid int, flags uint32) {
	if (flags & syscall.NOTE_EXIT) != 0 {
		t.removePID(pid)
		return
	}
	if (flags & syscall.NOTE_EXEC) != 0 {
		id, ok := GetProcessIdentity(pid)
		if !ok {
			t.removePID(pid)
			return
		}
		t.mu.Lock()
		validApps := t.validAppsLocked()
		t.mu.Unlock()
		app := matchProcessToApps(id.Path, validApps)
		if app == nil {
			t.removePID(pid)
			return
		}
		t.addOrUpdatePID(&trackedPID{
			pid:   pid,
			sec:   id.StartSec,
			usec:  id.StartUsec,
			appID: app.spec.ID,
			path:  id.Path,
		})
	}
	if (flags & syscall.NOTE_FORK) != 0 {
		select {
		case t.forkCh <- struct{}{}:
		default:
		}
	}
}

func (t *AppTracker) deltaScan() {
	t.mu.Lock()
	validApps := t.validAppsLocked()
	prevSeen := t.seenPIDs
	t.mu.Unlock()

	if len(validApps) == 0 {
		return
	}

	allPIDs, err := ListAllPIDs()
	if err != nil {
		return
	}
	newSeen := make(map[int]struct{}, len(allPIDs))
	var brandNew []int
	for _, pid := range allPIDs {
		if pid <= 0 {
			continue
		}
		newSeen[pid] = struct{}{}
		if _, seen := prevSeen[pid]; !seen {
			brandNew = append(brandNew, pid)
		}
	}

	var added []*trackedPID
	for _, pid := range brandNew {
		path, ok := GetPIDPath(pid)
		if !ok || path == "" {
			continue
		}
		app := matchProcessToApps(path, validApps)
		if app == nil {
			continue
		}
		id, ok := GetProcessIdentity(pid)
		if !ok {
			continue
		}
		added = append(added, &trackedPID{
			pid:   pid,
			sec:   id.StartSec,
			usec:  id.StartUsec,
			appID: app.spec.ID,
			path:  id.Path,
		})
	}

	t.mu.Lock()
	if t.stopped {
		t.mu.Unlock()
		return
	}
	t.seenPIDs = newSeen
	changed := false
	// Prune tracked PIDs that are no longer in the OS PID list.
	for pid := range t.pids {
		if _, alive := newSeen[pid]; !alive {
			delete(t.pids, pid)
			t.mruOrder = removeInt(t.mruOrder, pid)
			changed = true
		}
	}
	for _, tp := range added {
		if _, exists := t.pids[tp.pid]; !exists {
			t.mruOrder = append(t.mruOrder, tp.pid)
		}
		t.pids[tp.pid] = tp
		changed = true
	}
	if !changed {
		t.mu.Unlock()
		return
	}
	t.pids, t.mruOrder = enforcePIDCap(t.pids, t.mruOrder)
	t.recomputeStatesLocked()
	t.rebuildSnapshotLocked()
	w := t.watcher
	watchList := t.currentPIDSliceLocked()
	cb := t.onChange
	t.mu.Unlock()

	if w != nil {
		w.WatchPIDs(watchList)
	}
	if cb != nil {
		cb()
	}
}

func (t *AppTracker) addOrUpdatePID(tp *trackedPID) {
	t.mu.Lock()
	prev, exists := t.pids[tp.pid]
	if exists && prev.appID == tp.appID && prev.sec == tp.sec && prev.usec == tp.usec && prev.path == tp.path {
		t.mu.Unlock()
		return
	}
	if !exists {
		t.mruOrder = append(t.mruOrder, tp.pid)
	}
	t.pids[tp.pid] = tp
	t.seenPIDs[tp.pid] = struct{}{}
	t.pids, t.mruOrder = enforcePIDCap(t.pids, t.mruOrder)
	t.recomputeStatesLocked()
	t.rebuildSnapshotLocked()
	w := t.watcher
	watchList := t.currentPIDSliceLocked()
	cb := t.onChange
	t.mu.Unlock()

	if w != nil {
		w.WatchPIDs(watchList)
	}
	if cb != nil {
		cb()
	}
}

func (t *AppTracker) removePID(pid int) {
	t.mu.Lock()
	if _, exists := t.pids[pid]; !exists {
		t.mu.Unlock()
		return
	}
	delete(t.pids, pid)
	t.mruOrder = removeInt(t.mruOrder, pid)
	t.recomputeStatesLocked()
	t.rebuildSnapshotLocked()
	w := t.watcher
	watchList := t.currentPIDSliceLocked()
	cb := t.onChange
	t.mu.Unlock()

	if w != nil {
		w.WatchPIDs(watchList)
	}
	if cb != nil {
		cb()
	}
}

func (t *AppTracker) promoteMRU(pid int) {
	t.mu.Lock()
	if len(t.mruOrder) == 0 || t.mruOrder[0] == pid {
		t.mu.Unlock()
		return
	}
	if _, ok := t.pids[pid]; !ok {
		t.mu.Unlock()
		return
	}
	pos := -1
	for i, p := range t.mruOrder {
		if p == pid {
			pos = i
			break
		}
	}
	if pos <= 0 {
		t.mu.Unlock()
		return
	}
	copy(t.mruOrder[1:pos+1], t.mruOrder[0:pos])
	t.mruOrder[0] = pid
	t.rebuildSnapshotLocked()
	t.mu.Unlock()
}

func (t *AppTracker) validAppsLocked() []*trackedApp {
	var out []*trackedApp
	for _, ta := range t.apps {
		if ta.valid {
			out = append(out, ta)
		}
	}
	return out
}

func (t *AppTracker) currentPIDSliceLocked() []int {
	if len(t.mruOrder) == 0 {
		return nil
	}
	out := make([]int, len(t.mruOrder))
	copy(out, t.mruOrder)
	return out
}

func (t *AppTracker) recomputeStatesLocked() {
	counts := make(map[string]int, len(t.apps))
	for _, tp := range t.pids {
		counts[tp.appID]++
	}
	for _, ta := range t.apps {
		if !ta.valid {
			continue
		}
		if counts[ta.spec.ID] > 0 {
			ta.state = "running"
		} else {
			ta.state = "stopped"
		}
	}
}

func (t *AppTracker) rebuildSnapshotLocked() {
	if len(t.mruOrder) == 0 || len(t.pids) == 0 {
		t.snap.Store(&trackerSnapshot{})
		t.hasActive.Store(false)
		return
	}

	appIndex := make(map[string]int32, len(t.apps))
	apps := make([]appMeta, 0, len(t.apps))
	for _, ta := range t.apps {
		if !ta.valid {
			continue
		}
		idx := int32(len(apps))
		appIndex[ta.spec.ID] = idx
		dnsMode := ta.spec.DNSMode
		if dnsMode == "" {
			dnsMode = "auto"
		}
		apps = append(apps, appMeta{
			id:                  ta.spec.ID,
			dnsMode:             dnsMode,
			canonicalPath:       ta.canonicalPath,
			includeSubprocesses: ta.spec.IncludeSubprocesses,
			hits:                &ta.hits,
			misses:              &ta.misses,
		})
	}

	cands := make([]PIDCandidate, 0, len(t.mruOrder))
	byPID := make(map[int]MatchedApp, len(t.mruOrder))
	for _, pid := range t.mruOrder {
		tp, ok := t.pids[pid]
		if !ok {
			continue
		}
		aIdx, ok := appIndex[tp.appID]
		if !ok {
			continue
		}
		cands = append(cands, PIDCandidate{
			PID:       int32(tp.pid),
			StartSec:  tp.sec,
			StartUsec: tp.usec,
			AppIdx:    aIdx,
		})
		byPID[tp.pid] = MatchedApp{
			AppID:   apps[aIdx].id,
			DNSMode: apps[aIdx].dnsMode,
			PID:     tp.pid,
		}
	}

	t.snap.Store(&trackerSnapshot{
		cands: cands,
		apps:  apps,
		byPID: byPID,
	})
	t.hasActive.Store(len(cands) > 0)
}

func validateAppSpec(spec ExcludedAppSpec) (canonPath string, state string, lastError string) {
	raw := strings.TrimSpace(spec.BundlePath)
	if raw == "" {
		return "", "rejected", "empty bundle path"
	}
	if !filepath.IsAbs(raw) {
		return "", "rejected", "relative bundle path rejected"
	}
	cleaned := filepath.Clean(raw)

	if hasForbiddenTempPrefix(cleaned) {
		return "", "rejected", "temporary directory path rejected"
	}

	// Check denylist by BundleID before hitting the filesystem.
	lowerBundleID := strings.ToLower(strings.TrimSpace(spec.BundleID))
	if strings.HasPrefix(lowerBundleID, "co.directroute.") {
		return "", "rejected", "DirectRoute bundle is denylisted"
	}
	if lowerBundleID == "com.apple.safari" {
		return "", "rejected", "Safari bundle is denylisted"
	}

	resolved, rc := RealpathNoFollow(cleaned)
	if rc != PathOK {
		switch rc {
		case PathErrMissing:
			return "", "missing", "bundle path does not exist"
		case PathErrSymlink:
			return "", "rejected", "symlink path rejected"
		case PathErrWritable:
			return "", "rejected", "world-writable path rejected"
		default:
			return "", "rejected", "invalid or unresolvable bundle path"
		}
	}

	if hasForbiddenTempPrefix(resolved) {
		return "", "rejected", "temporary directory path rejected"
	}
	if resolved != cleaned {
		return "", "rejected", "non-canonical or symlinked path rejected"
	}

	st, err := os.Lstat(resolved)
	if err != nil {
		if os.IsNotExist(err) {
			return "", "missing", "bundle path does not exist"
		}
		return "", "rejected", "cannot stat bundle path"
	}
	if (st.Mode() & os.ModeSymlink) != 0 {
		return "", "rejected", "symlink path rejected"
	}
	if (st.Mode().Perm() & 0o002) != 0 {
		return "", "rejected", "world-writable path rejected"
	}

	// Check denylist on resolved path and display name.
	lowerPath := strings.ToLower(resolved)
	for _, sub := range denylistPathSubstrings {
		if strings.Contains(lowerPath, sub) {
			return "", "rejected", "denylisted system or protected path"
		}
	}
	if isKnownVPNDaemonProcess(ProcessInfo{
		PID:  math.MaxInt32,
		Name: filepath.Base(resolved),
		Path: resolved,
	}) {
		return "", "rejected", "VPN daemon path is denylisted"
	}
	if spec.DisplayName != "" && isKnownVPNDaemonProcess(ProcessInfo{
		PID:  math.MaxInt32,
		Name: spec.DisplayName,
		Path: resolved,
	}) {
		return "", "rejected", "VPN daemon is denylisted"
	}

	return resolved, "stopped", ""
}

func hasForbiddenTempPrefix(p string) bool {
	lp := strings.ToLower(filepath.Clean(p))
	for _, prefix := range forbiddenPathPrefixes {
		if lp == prefix || strings.HasPrefix(lp, prefix+"/") {
			return true
		}
	}
	return false
}

func matchProcessToApps(procPath string, apps []*trackedApp) *trackedApp {
	if procPath == "" || len(apps) == 0 {
		return nil
	}
	for _, ta := range apps {
		bp := ta.canonicalPath
		if bp == "" {
			continue
		}
		if procPath == bp {
			return ta
		}
		// bundleTree always matches the entire internal .app bundle tree
		// (Contents/MacOS, Contents/Frameworks/.../Helpers, Contents/XPCServices,
		// Contents/PlugIns, etc.) so Chromium/Brave/Electron NetworkService helpers
		// are tracked even when IncludeSubprocesses is false.
		if strings.HasPrefix(procPath, bp+"/") {
			return ta
		}
	}
	return nil
}

func enforcePIDCap(pids map[int]*trackedPID, mru []int) (map[int]*trackedPID, []int) {
	if len(pids) <= maxTrackedPIDs {
		return pids, mru
	}
	// Prioritize PIDs that own at least one PROX_FDTYPE_SOCKET descriptor.
	withSock := make([]int, 0, len(mru))
	noSock := make([]int, 0, len(mru))
	for _, pid := range mru {
		if _, ok := pids[pid]; !ok {
			continue
		}
		if HasSocketFD(pid) {
			withSock = append(withSock, pid)
		} else {
			noSock = append(noSock, pid)
		}
	}
	kept := make([]int, 0, maxTrackedPIDs)
	keptSet := make(map[int]struct{}, maxTrackedPIDs)
	for _, pid := range withSock {
		if len(kept) >= maxTrackedPIDs {
			break
		}
		kept = append(kept, pid)
		keptSet[pid] = struct{}{}
	}
	for _, pid := range noSock {
		if len(kept) >= maxTrackedPIDs {
			break
		}
		kept = append(kept, pid)
		keptSet[pid] = struct{}{}
	}
	newMap := make(map[int]*trackedPID, len(kept))
	for _, pid := range kept {
		newMap[pid] = pids[pid]
	}
	return newMap, kept
}

func removeInt(s []int, target int) []int {
	for i, v := range s {
		if v == target {
			return append(s[:i], s[i+1:]...)
		}
	}
	return s
}
