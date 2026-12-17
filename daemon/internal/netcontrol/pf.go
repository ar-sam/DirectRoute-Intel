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

type PFCoordinator struct {
	runner          PFRunner
	mu              sync.Mutex
	active          bool
	amnAnchor       bool
	anchorInstalled bool
}

func NewPFCoordinator(runner PFRunner) *PFCoordinator {
	if runner == nil {
		runner = SystemPFRunner{}
	}
	return &PFCoordinator{runner: runner}
}

func (p *PFCoordinator) Refresh(ctx context.Context) (pfActive bool, amnPresent bool, anchorInstalled bool) {
	enabled, anchors, err := p.runner.QueryInfo(ctx)
	p.mu.Lock()
	defer p.mu.Unlock()
	if err == nil {
		p.active = enabled
		p.amnAnchor = false
		for _, a := range anchors {
			if strings.Contains(a, "amn") {
				p.amnAnchor = true
			}
		}
	}
	return p.active, p.amnAnchor, p.anchorInstalled
}

// HandleDirectEPERM checks pfctl -s info (bounded <=2s) before installing dr_bypass,
// ensuring EPERM from Little Snitch or Local Network Privacy doesn't trigger spurious pf edits.
func (p *PFCoordinator) HandleDirectEPERM(ctx context.Context, phyIF string) (installed bool, pfEnabled bool, err error) {
	enabled, _, qerr := p.runner.QueryInfo(ctx)
	if qerr != nil {
		return false, false, qerr
	}
	p.mu.Lock()
	p.active = enabled
	p.mu.Unlock()

	if !enabled {
		return false, false, nil
	}
	if err := p.runner.InstallBypassAnchor(ctx, phyIF, "_directroute_direct"); err != nil {
		return false, true, err
	}
	p.mu.Lock()
	p.anchorInstalled = true
	p.mu.Unlock()
	return true, true, nil
}

func (p *PFCoordinator) Cleanup(ctx context.Context) {
	_ = p.runner.RemoveBypassAnchor(ctx)
	p.mu.Lock()
	p.anchorInstalled = false
	p.mu.Unlock()
}
