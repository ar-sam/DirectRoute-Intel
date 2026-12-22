package netcontrol

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
	"sync"
	"time"
)

const DirectBypassAnchor = "dr_bypass"

type PFRunner interface {
	QueryInfo(ctx context.Context) (enabled bool, anchors []string, err error)
	InstallBypassAnchor(ctx context.Context, phyIF string, directUser string) error
	RemoveBypassAnchor(ctx context.Context) error
}

type SystemPFRunner struct{}

func (SystemPFRunner) QueryInfo(ctx context.Context) (bool, []string, error) {
	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, "/sbin/pfctl", "-s", "info").CombinedOutput()
	if err != nil {
		return false, nil, fmt.Errorf("pfctl -s info: %w", err)
	}
	enabled := strings.Contains(string(out), "Status: Enabled")
	// Gate -s Anchors behind Status: Enabled to avoid a wasted fork when PF is disabled.
	if !enabled {
		return false, nil, nil
	}

	cctx2, cancel2 := context.WithTimeout(ctx, 2*time.Second)
	defer cancel2()
	aOut, _ := exec.CommandContext(cctx2, "/sbin/pfctl", "-s", "Anchors").CombinedOutput()
	var anchors []string
	for _, line := range strings.Split(string(aOut), "\n") {
		l := strings.TrimSpace(line)
		if l != "" {
			anchors = append(anchors, l)
		}
	}
	return enabled, anchors, nil
}

func (SystemPFRunner) InstallBypassAnchor(ctx context.Context, phyIF string, directUser string) error {
	if phyIF == "" {
		return fmt.Errorf("empty physical interface")
	}
	rule := fmt.Sprintf("pass out quick on %s user %s all keep state\n", phyIF, directUser)
	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, "/sbin/pfctl", "-a", DirectBypassAnchor, "-f", "-")
	cmd.Stdin = bytes.NewBufferString(rule)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("pfctl load %s: %w (%s)", DirectBypassAnchor, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (SystemPFRunner) RemoveBypassAnchor(ctx context.Context) error {
	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	_ = exec.CommandContext(cctx, "/sbin/pfctl", "-a", DirectBypassAnchor, "-F", "all").Run()
	return nil
}

var epermBackoffSchedule = []time.Duration{
	5 * time.Second,
	15 * time.Second,
	60 * time.Second,
}

type epermFlight struct {
	done      chan struct{}
	installed bool
	pfEnabled bool
	err       error
}

type PFCoordinator struct {
	runner          PFRunner
	mu              sync.Mutex
	active          bool
	amnAnchor       bool
	anchorInstalled bool
	installedPhyIF  string
	onStatusChange  func(pfActive bool, amnPresent bool, anchorInstalled bool)

	// Serialization & exponential backoff for HandleDirectEPERM (5s -> 15s -> 60s)
	epermMu          sync.Mutex
	epermFlight      *epermFlight
	epermBackoffIdx  int
	epermNextAllowed time.Time
	nowFn            func() time.Time
}

func NewPFCoordinator(runner PFRunner) *PFCoordinator {
	if runner == nil {
		runner = SystemPFRunner{}
	}
	return &PFCoordinator{
		runner: runner,
		nowFn:  time.Now,
	}
}

func (p *PFCoordinator) now() time.Time {
	if p.nowFn != nil {
		return p.nowFn()
	}
	return time.Now()
}

// SetOnStatusChange registers a callback invoked outside internal locks whenever
// PF active, amn anchor, or dr_bypass installation state changes.
func (p *PFCoordinator) SetOnStatusChange(fn func(pfActive bool, amnPresent bool, anchorInstalled bool)) {
	p.mu.Lock()
	p.onStatusChange = fn
	p.mu.Unlock()
}

// Snapshot returns cached PF status without invoking pfctl.
func (p *PFCoordinator) Snapshot() (pfActive bool, amnPresent bool, anchorInstalled bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.active, p.amnAnchor, p.anchorInstalled
}

func hasAmnAnchor(anchors []string) bool {
	for _, a := range anchors {
		if strings.Contains(a, "amn") {
			return true
		}
	}
	return false
}

func hasBypassAnchor(anchors []string) bool {
	for _, a := range anchors {
		if a == DirectBypassAnchor || strings.HasSuffix(a, "/"+DirectBypassAnchor) {
			return true
		}
	}
	return false
}

func (p *PFCoordinator) notifyStatusChange(cb func(bool, bool, bool), active, amn, installed bool) {
	if cb != nil {
		cb(active, amn, installed)
	}
}

func (p *PFCoordinator) advanceEPERMBackoffLocked() {
	idx := p.epermBackoffIdx
	if idx < 0 {
		idx = 0
	}
	if idx >= len(epermBackoffSchedule) {
		idx = len(epermBackoffSchedule) - 1
	}
	dur := epermBackoffSchedule[idx]
	if p.epermBackoffIdx < len(epermBackoffSchedule)-1 {
		p.epermBackoffIdx++
	}
	p.epermNextAllowed = p.now().Add(dur)
}

// ResetEPERMBackoff clears HandleDirectEPERM exponential backoff (call on AF_ROUTE, Wake, or VPN change).
func (p *PFCoordinator) ResetEPERMBackoff() {
	p.mu.Lock()
	p.epermBackoffIdx = 0
	p.epermNextAllowed = time.Time{}
	p.mu.Unlock()
}

func (p *PFCoordinator) Refresh(ctx context.Context) (pfActive bool, amnPresent bool, anchorInstalled bool) {
	enabled, anchors, err := p.runner.QueryInfo(ctx)
	var (
		changed bool
		cb      func(bool, bool, bool)
	)
	p.mu.Lock()
	if err == nil {
		prevActive, prevAmn, prevInstalled := p.active, p.amnAnchor, p.anchorInstalled
		p.active = enabled
		if !enabled {
			p.amnAnchor = false
			p.anchorInstalled = false
			p.installedPhyIF = ""
		} else {
			p.amnAnchor = hasAmnAnchor(anchors)
			if p.anchorInstalled && !hasBypassAnchor(anchors) {
				// External PF reload (e.g. AmneziaVPN) removed dr_bypass.
				p.anchorInstalled = false
				p.installedPhyIF = ""
			}
		}
		changed = p.active != prevActive || p.amnAnchor != prevAmn || p.anchorInstalled != prevInstalled
		cb = p.onStatusChange
	}
	pfActive, amnPresent, anchorInstalled = p.active, p.amnAnchor, p.anchorInstalled
	p.mu.Unlock()

	if changed {
		p.notifyStatusChange(cb, pfActive, amnPresent, anchorInstalled)
	}
	return pfActive, amnPresent, anchorInstalled
}

// HandleDirectEPERM serializes PF checks/installs via singleflight + mutex, invalidates
// cached anchorInstalled on real syscall.EPERM, applies exponential backoff (5s -> 15s -> 60s)
// when PF is disabled or dr_bypass is already verified present, and refreshes amnAnchor after install.
func (p *PFCoordinator) HandleDirectEPERM(ctx context.Context, phyIF string) (installed bool, pfEnabled bool, err error) {
	p.epermMu.Lock()
	if p.epermFlight != nil {
		f := p.epermFlight
		p.epermMu.Unlock()
		<-f.done
		return f.installed, f.pfEnabled, f.err
	}

	// Check exponential backoff before launching a new pfctl probe.
	p.mu.Lock()
	now := p.now()
	if !p.epermNextAllowed.IsZero() && now.Before(p.epermNextAllowed) {
		active := p.active
		p.mu.Unlock()
		p.epermMu.Unlock()
		return false, active, nil
	}
	// Real EPERM invalidates any cached anchorInstalled assumption.
	prevActive, prevAmn, prevInstalled := p.active, p.amnAnchor, p.anchorInstalled
	prevPhyIF := p.installedPhyIF
	p.anchorInstalled = false
	p.installedPhyIF = ""
	p.mu.Unlock()

	f := &epermFlight{done: make(chan struct{})}
	p.epermFlight = f
	p.epermMu.Unlock()

	var (
		cb       func(bool, bool, bool)
		changed  bool
		newAct   bool
		newAmn   bool
		newInst  bool
	)

	defer func() {
		p.epermMu.Lock()
		p.epermFlight = nil
		p.epermMu.Unlock()
		close(f.done)
		if changed {
			p.notifyStatusChange(cb, newAct, newAmn, newInst)
		}
	}()

	enabled, anchors, qerr := p.runner.QueryInfo(ctx)
	if qerr != nil {
		p.mu.Lock()
		p.advanceEPERMBackoffLocked()
		p.mu.Unlock()
		f.err = qerr
		return false, false, qerr
	}

	if !enabled {
		p.mu.Lock()
		p.active = false
		p.amnAnchor = false
		p.anchorInstalled = false
		p.installedPhyIF = ""
		p.advanceEPERMBackoffLocked()
		newAct, newAmn, newInst = p.active, p.amnAnchor, p.anchorInstalled
		changed = newAct != prevActive || newAmn != prevAmn || newInst != prevInstalled
		cb = p.onStatusChange
		p.mu.Unlock()
		f.installed, f.pfEnabled, f.err = false, false, nil
		return false, false, nil
	}

	amnNow := hasAmnAnchor(anchors)
	phyChanged := phyIF != "" && prevPhyIF != "" && prevPhyIF != phyIF
	if hasBypassAnchor(anchors) && !phyChanged {
		// dr_bypass is already verified present in kernel PF: EPERM is likely non-PF
		// (TCC / Local Network Privacy / Little Snitch). Back off to avoid fork storms.
		p.mu.Lock()
		p.active = true
		p.amnAnchor = amnNow
		p.anchorInstalled = true
		if phyIF != "" {
			p.installedPhyIF = phyIF
		}
		p.advanceEPERMBackoffLocked()
		newAct, newAmn, newInst = p.active, p.amnAnchor, p.anchorInstalled
		changed = newAct != prevActive || newAmn != prevAmn || newInst != prevInstalled
		cb = p.onStatusChange
		p.mu.Unlock()
		f.installed, f.pfEnabled, f.err = false, true, nil
		return false, true, nil
	}

	if err := p.runner.InstallBypassAnchor(ctx, phyIF, "_directroute_direct"); err != nil {
		p.mu.Lock()
		p.active = true
		p.amnAnchor = amnNow
		p.anchorInstalled = false
		p.installedPhyIF = ""
		p.advanceEPERMBackoffLocked()
		newAct, newAmn, newInst = p.active, p.amnAnchor, p.anchorInstalled
		changed = newAct != prevActive || newAmn != prevAmn || newInst != prevInstalled
		cb = p.onStatusChange
		p.mu.Unlock()
		f.installed, f.pfEnabled, f.err = false, true, err
		return false, true, err
	}

	// Immediately refresh amnAnchor after install so UI KillSwitchActive stays accurate.
	if en2, anc2, err2 := p.runner.QueryInfo(ctx); err2 == nil {
		enabled = en2
		if en2 {
			amnNow = hasAmnAnchor(anc2)
		} else {
			amnNow = false
		}
	}

	p.mu.Lock()
	p.active = enabled
	p.amnAnchor = amnNow
	p.anchorInstalled = enabled
	if enabled {
		p.installedPhyIF = phyIF
		p.epermBackoffIdx = 0
		p.epermNextAllowed = time.Time{}
	} else {
		p.installedPhyIF = ""
	}
	newAct, newAmn, newInst = p.active, p.amnAnchor, p.anchorInstalled
	changed = newAct != prevActive || newAmn != prevAmn || newInst != prevInstalled
	cb = p.onStatusChange
	p.mu.Unlock()

	f.installed, f.pfEnabled, f.err = enabled, enabled, nil
	return enabled, enabled, nil
}

// SyncBypassAnchorIfInstalled proactively re-syncs dr_bypass when PhyIFName changes
// while dr_bypass is installed (never calls pfctl -E or -d).
func (p *PFCoordinator) SyncBypassAnchorIfInstalled(ctx context.Context, phyIF string) (synced bool, err error) {
	if phyIF == "" {
		return false, nil
	}
	p.mu.Lock()
	if !p.anchorInstalled || !p.active || p.installedPhyIF == phyIF {
		p.mu.Unlock()
		return false, nil
	}
	prevActive, prevAmn, prevInstalled := p.active, p.amnAnchor, p.anchorInstalled
	p.mu.Unlock()

	p.epermMu.Lock()
	defer p.epermMu.Unlock()

	// Re-check after acquiring serialization lock.
	p.mu.Lock()
	if !p.anchorInstalled || !p.active || p.installedPhyIF == phyIF {
		p.mu.Unlock()
		return false, nil
	}
	p.mu.Unlock()

	enabled, anchors, qerr := p.runner.QueryInfo(ctx)
	if qerr != nil {
		return false, qerr
	}
	if !enabled {
		p.mu.Lock()
		p.active = false
		p.amnAnchor = false
		p.anchorInstalled = false
		p.installedPhyIF = ""
		cb := p.onStatusChange
		changed := prevActive != false || prevAmn != false || prevInstalled != false
		p.mu.Unlock()
		if changed {
			p.notifyStatusChange(cb, false, false, false)
		}
		return false, nil
	}

	if err := p.runner.InstallBypassAnchor(ctx, phyIF, "_directroute_direct"); err != nil {
		return false, err
	}

	amnNow := hasAmnAnchor(anchors)
	p.mu.Lock()
	p.active = true
	p.amnAnchor = amnNow
	p.anchorInstalled = true
	p.installedPhyIF = phyIF
	cb := p.onStatusChange
	changed := prevActive != true || prevAmn != amnNow || prevInstalled != true
	p.mu.Unlock()
	if changed {
		p.notifyStatusChange(cb, true, amnNow, true)
	}
	return true, nil
}

func (p *PFCoordinator) Cleanup(ctx context.Context) {
	_ = p.runner.RemoveBypassAnchor(ctx)
	p.mu.Lock()
	changed := p.anchorInstalled
	p.anchorInstalled = false
	p.installedPhyIF = ""
	p.epermBackoffIdx = 0
	p.epermNextAllowed = time.Time{}
	active, amn := p.active, p.amnAnchor
	cb := p.onStatusChange
	p.mu.Unlock()
	if changed {
		p.notifyStatusChange(cb, active, amn, false)
	}
}
