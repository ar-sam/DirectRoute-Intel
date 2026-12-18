package netcontrol

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

const DefaultManagedExemptsPath = "/var/run/co.directroute/managed_exempts.json"

var (
	CaptureV4Quadrants = []string{"0.0.0.0/2", "64.0.0.0/2", "128.0.0.0/2", "192.0.0.0/2"}
	CaptureV6Quadrants = []string{"::/2", "4000::/2", "8000::/2", "c000::/2"}
)

type RouteRunner interface {
	RunRoute(ctx context.Context, args ...string) error
	RunIfconfig(ctx context.Context, args ...string) error
}

type SystemRouteRunner struct{}

func (SystemRouteRunner) RunRoute(ctx context.Context, args ...string) error {
	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, "/sbin/route", args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("route %v: %w (%s)", args, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (SystemRouteRunner) RunIfconfig(ctx context.Context, args ...string) error {
	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, "/sbin/ifconfig", args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("ifconfig %v: %w (%s)", args, err, strings.TrimSpace(string(out)))
	}
	return nil
}

type RouteManager struct {
	runner RouteRunner
	mu     sync.Mutex

	utunName          string
	utunGW            netip.Addr
	utunPeer          netip.Addr
	fakePrefix        netip.Prefix
	captureInstalled  bool
	phyIfScope            string
	phyIfScopeGW          netip.Addr
	phyIfScopeCreatedByUs bool
	vpnIfScope            string
	vpnIfScopeCreatedByUs bool
	managedProxyPeers     map[netip.Addr]netip.Addr // peerIP -> phyGW
	managedExemptsPath    string
	lastMutAt             time.Time
	listV4Routes          func() []routeEntry
	ifaceIndexByName      func(string) int
}

func NewRouteManager(runner RouteRunner) *RouteManager {
	if runner == nil {
		runner = SystemRouteRunner{}
	}
	return &RouteManager{
		runner:             runner,
		managedProxyPeers:  make(map[netip.Addr]netip.Addr),
		managedExemptsPath: DefaultManagedExemptsPath,
		listV4Routes:       fetchIPv4Routes,
		ifaceIndexByName:   systemIfaceIndexByName,
	}
}

func systemIfaceIndexByName(name string) int {
	if name == "" {
		return 0
	}
	if ifc, err := net.InterfaceByName(name); err == nil {
		return ifc.Index
	}
	return 0
}

func (rm *RouteManager) getV4Routes() []routeEntry {
	if rm.listV4Routes != nil {
		return rm.listV4Routes()
	}
	return fetchIPv4Routes()
}

func (rm *RouteManager) getIfaceIndex(name string) int {
	if name == "" {
		return 0
	}
	if rm.ifaceIndexByName != nil {
		return rm.ifaceIndexByName(name)
	}
	return systemIfaceIndexByName(name)
}

// SetManagedExemptsPath overrides the persistence file path for DirectRoute-managed /32 exemptions (for tests).
func (rm *RouteManager) SetManagedExemptsPath(path string) {
	rm.mu.Lock()
	rm.managedExemptsPath = path
	rm.mu.Unlock()
}

// ConfigureUTUN configures the utun interface address, MTU, and Fake-IP /16 route idempotently.
// Returns true if kernel route/interface state was mutated.
func (rm *RouteManager) ConfigureUTUN(ctx context.Context, utunName string, gwIP, peerIP netip.Addr, fakePrefix netip.Prefix, mtu int) (bool, error) {
	rm.mu.Lock()
	defer rm.mu.Unlock()
	if rm.utunName == utunName && rm.utunGW == gwIP && rm.utunPeer == peerIP && rm.fakePrefix == fakePrefix {
		return false, nil
	}
	if err := rm.runner.RunIfconfig(ctx, utunName, "inet", gwIP.String(), peerIP.String(), "netmask", "255.255.0.0", "mtu", fmt.Sprintf("%d", mtu), "up"); err != nil {
		return false, err
	}
	if rm.fakePrefix.IsValid() && rm.fakePrefix != fakePrefix {
		_ = rm.runner.RunRoute(ctx, "-n", "delete", "-net", rm.fakePrefix.String())
	}
	// Remove any leftover candidate Fake-IP /16 routes still pointing to utunName
	ownIdx := rm.getIfaceIndex(utunName)
	if ownIdx > 0 {
		for _, r := range rm.getV4Routes() {
			if r.ifIndex == ownIdx && isCandidateFakePrefix(r.dst) && r.dst != fakePrefix {
				_ = rm.runner.RunRoute(ctx, "-n", "delete", "-net", r.dst.String())
			}
		}
	}
	_ = rm.runner.RunRoute(ctx, "-n", "delete", "-net", fakePrefix.String())
	if err := rm.runner.RunRoute(ctx, "-n", "add", "-net", fakePrefix.String(), "-interface", utunName); err != nil {
		return false, err
	}
	rm.utunName = utunName
	rm.utunGW = gwIP
	rm.utunPeer = peerIP
	rm.fakePrefix = fakePrefix
	rm.lastMutAt = time.Now()
	return true, nil
}

func hasPhyIfScopeRoute(v4Routes []routeEntry, ifIdx int, gw netip.Addr) bool {
	if ifIdx <= 0 || !gw.IsValid() {
		return false
	}
	for _, r := range v4Routes {
		if r.dst.Bits() == 0 && (r.flags&syscall.RTF_IFSCOPE) != 0 && r.ifIndex == ifIdx && r.gateway == gw {
			return true
		}
	}
	return false
}

func hasVPNIfScopeRoute(v4Routes []routeEntry, ifIdx int) bool {
	if ifIdx <= 0 {
		return false
	}
	for _, r := range v4Routes {
		if r.dst.Bits() == 0 && (r.flags&syscall.RTF_IFSCOPE) != 0 && r.ifIndex == ifIdx {
			return true
		}
	}
	return false
}

func (rm *RouteManager) EnsureIfScopeRoutes(ctx context.Context, phyIF string, phyGW netip.Addr, vpnIF string) error {
	rm.mu.Lock()
	defer rm.mu.Unlock()

	v4Routes := rm.getV4Routes()

	if rm.phyIfScope != "" && (rm.phyIfScope != phyIF || rm.phyIfScopeGW != phyGW) {
		if rm.phyIfScopeCreatedByUs {
			_ = rm.runner.RunRoute(ctx, "-n", "delete", "-net", "default", "-ifscope", rm.phyIfScope)
			rm.lastMutAt = time.Now()
		}
		rm.phyIfScope = ""
		rm.phyIfScopeGW = netip.Addr{}
		rm.phyIfScopeCreatedByUs = false
	}

	if phyIF != "" && phyGW.IsValid() && !phyGW.IsUnspecified() {
		if !(rm.phyIfScope == phyIF && rm.phyIfScopeGW == phyGW && rm.phyIfScopeCreatedByUs) {
			phyIdx := rm.getIfaceIndex(phyIF)
			if hasPhyIfScopeRoute(v4Routes, phyIdx, phyGW) {
				// Leave macOS's own configd -ifscope route completely untouched
				rm.phyIfScope = phyIF
				rm.phyIfScopeGW = phyGW
				rm.phyIfScopeCreatedByUs = false
			} else {
				if err := rm.runner.RunRoute(ctx, "-n", "add", "-net", "default", phyGW.String(), "-ifscope", phyIF); err != nil {
					return err
				}
				rm.phyIfScope = phyIF
				rm.phyIfScopeGW = phyGW
				rm.phyIfScopeCreatedByUs = true
				rm.lastMutAt = time.Now()
			}
		}
	}

	if rm.vpnIfScope != "" && rm.vpnIfScope != vpnIF {
		if rm.vpnIfScopeCreatedByUs {
			_ = rm.runner.RunRoute(ctx, "-n", "delete", "-net", "default", "-ifscope", rm.vpnIfScope)
			rm.lastMutAt = time.Now()
		}
		rm.vpnIfScope = ""
		rm.vpnIfScopeCreatedByUs = false
	}

	if vpnIF != "" {
		if !(rm.vpnIfScope == vpnIF && rm.vpnIfScopeCreatedByUs) {
			vpnIdx := rm.getIfaceIndex(vpnIF)
			if hasVPNIfScopeRoute(v4Routes, vpnIdx) {
				rm.vpnIfScope = vpnIF
				rm.vpnIfScopeCreatedByUs = false
			} else {
				if err := rm.runner.RunRoute(ctx, "-n", "add", "-net", "default", "-interface", vpnIF, "-ifscope", vpnIF); err != nil {
					return err
				}
				rm.vpnIfScope = vpnIF
				rm.vpnIfScopeCreatedByUs = true
				rm.lastMutAt = time.Now()
			}
		}
	}
	return nil
}

// ReconcileProxyPeerExemptions maintains dynamic /32 physical exemptions
// for Proxy-Mode VPN remote endpoints so proxy traffic never loops into utun_dr.
func (rm *RouteManager) ReconcileProxyPeerExemptions(ctx context.Context, peers []netip.Addr, phyIF string, phyGW netip.Addr) {
	rm.mu.Lock()
	defer rm.mu.Unlock()

	desired := make(map[netip.Addr]struct{}, len(peers))
	if phyIF != "" && phyGW.IsValid() && !phyGW.IsUnspecified() {
		for _, ip := range peers {
			ip = ip.Unmap()
			if ip.Is4() && !ip.IsLoopback() && !ip.IsPrivate() && !ip.IsUnspecified() {
				desired[ip] = struct{}{}
			}
		}
	}

	changed := false

	// Remove stale exemptions
	for ip := range rm.managedProxyPeers {
		if _, keep := desired[ip]; !keep || rm.managedProxyPeers[ip] != phyGW {
			_ = rm.runner.RunRoute(ctx, "-n", "delete", "-host", ip.String())
			delete(rm.managedProxyPeers, ip)
			rm.lastMutAt = time.Now()
			changed = true
		}
	}

	// Add missing exemptions
	for ip := range desired {
		if _, exists := rm.managedProxyPeers[ip]; !exists {
			_ = rm.runner.RunRoute(ctx, "-n", "delete", "-host", ip.String())
			if err := rm.runner.RunRoute(ctx, "-n", "add", "-host", ip.String(), phyGW.String()); err == nil {
				rm.managedProxyPeers[ip] = phyGW
				rm.lastMutAt = time.Now()
				changed = true
			}
		}
	}

	if changed {
		rm.saveManagedExemptsLocked()
	}
}

// AddProxyPeerExemption immediately installs a /32 physical exemption for a newly discovered proxy peer.
func (rm *RouteManager) AddProxyPeerExemption(ctx context.Context, peerIP netip.Addr, phyIF string, phyGW netip.Addr) {
	peerIP = peerIP.Unmap()
	if phyIF == "" || !phyGW.IsValid() || phyGW.IsUnspecified() || !peerIP.Is4() || peerIP.IsLoopback() || peerIP.IsPrivate() || peerIP.IsUnspecified() {
		return
	}
	rm.mu.Lock()
	defer rm.mu.Unlock()
	if rm.managedProxyPeers[peerIP] == phyGW {
		return
	}
	_ = rm.runner.RunRoute(ctx, "-n", "delete", "-host", peerIP.String())
	if err := rm.runner.RunRoute(ctx, "-n", "add", "-host", peerIP.String(), phyGW.String()); err == nil {
		rm.managedProxyPeers[peerIP] = phyGW
		rm.lastMutAt = time.Now()
		rm.saveManagedExemptsLocked()
	}
}

type managedExemptsFile struct {
	Peers []string `json:"peers"`
}

func (rm *RouteManager) saveManagedExemptsLocked() {
	path := rm.managedExemptsPath
	if path == "" {
		return
	}
	if len(rm.managedProxyPeers) == 0 {
		_ = os.Remove(path)
		return
	}
	peers := make([]string, 0, len(rm.managedProxyPeers))
	for ip := range rm.managedProxyPeers {
		peers = append(peers, ip.String())
	}
	sort.Strings(peers)
	raw, err := json.Marshal(managedExemptsFile{Peers: peers})
	if err != nil {
		return
	}
	_ = os.MkdirAll(filepath.Dir(path), 0o755)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o644); err == nil {
		_ = os.Rename(tmp, path)
	}
}

func (rm *RouteManager) RecentlyMutated(within time.Duration) bool {
	rm.mu.Lock()
	defer rm.mu.Unlock()
	return !rm.lastMutAt.IsZero() && time.Since(rm.lastMutAt) < within
}

func (rm *RouteManager) InstallCaptureRoutes(ctx context.Context, utunName string) error {
	rm.mu.Lock()
	defer rm.mu.Unlock()
	if utunName == "" {
		return fmt.Errorf("utunName empty")
	}
	if rm.captureInstalled && rm.utunName == utunName {
		return nil
	}
	for _, q := range CaptureV4Quadrants {
		_ = rm.runner.RunRoute(ctx, "-n", "delete", "-net", q, "-interface", utunName)
		if err := rm.runner.RunRoute(ctx, "-n", "add", "-net", q, "-interface", utunName); err != nil {
			rm.flushCaptureLocked(ctx)
			return err
		}
	}
	for _, q := range CaptureV6Quadrants {
		_ = rm.runner.RunRoute(ctx, "-n", "delete", "-inet6", "-net", q, "-interface", utunName)
		if err := rm.runner.RunRoute(ctx, "-n", "add", "-inet6", "-net", q, "-interface", utunName); err != nil {
			_ = err
		}
	}
	rm.utunName = utunName
	rm.captureInstalled = true
	rm.lastMutAt = time.Now()
	return nil
}

func (rm *RouteManager) FlushCaptureRoutes(ctx context.Context) {
	rm.mu.Lock()
	defer rm.mu.Unlock()
	rm.flushCaptureLocked(ctx)
}

func (rm *RouteManager) flushCaptureLocked(ctx context.Context) {
	if !rm.captureInstalled {
		return
	}
	utun := rm.utunName
	for _, q := range CaptureV4Quadrants {
		if utun != "" {
			_ = rm.runner.RunRoute(ctx, "-n", "delete", "-net", q, "-interface", utun)
		} else {
			_ = rm.runner.RunRoute(ctx, "-n", "delete", "-net", q)
		}
	}
	for _, q := range CaptureV6Quadrants {
		if utun != "" {
			_ = rm.runner.RunRoute(ctx, "-n", "delete", "-inet6", "-net", q, "-interface", utun)
		} else {
			_ = rm.runner.RunRoute(ctx, "-n", "delete", "-inet6", "-net", q)
		}
	}
	rm.captureInstalled = false
	rm.lastMutAt = time.Now()
}

func (rm *RouteManager) FlushAll(ctx context.Context) {
	rm.mu.Lock()
	defer rm.mu.Unlock()
	rm.flushCaptureLocked(ctx)
	if rm.fakePrefix.IsValid() {
		_ = rm.runner.RunRoute(ctx, "-n", "delete", "-net", rm.fakePrefix.String())
		rm.fakePrefix = netip.Prefix{}
		rm.utunGW = netip.Addr{}
		rm.utunPeer = netip.Addr{}
		rm.lastMutAt = time.Now()
	}
	for ip := range rm.managedProxyPeers {
		_ = rm.runner.RunRoute(ctx, "-n", "delete", "-host", ip.String())
		delete(rm.managedProxyPeers, ip)
	}
	rm.saveManagedExemptsLocked()
	if rm.vpnIfScope != "" {
		if rm.vpnIfScopeCreatedByUs {
			_ = rm.runner.RunRoute(ctx, "-n", "delete", "-net", "default", "-ifscope", rm.vpnIfScope)
		}
		rm.vpnIfScope = ""
		rm.vpnIfScopeCreatedByUs = false
	}
	if rm.phyIfScope != "" {
		if rm.phyIfScopeCreatedByUs {
			_ = rm.runner.RunRoute(ctx, "-n", "delete", "-net", "default", "-ifscope", rm.phyIfScope)
		}
		rm.phyIfScope = ""
		rm.phyIfScopeGW = netip.Addr{}
		rm.phyIfScopeCreatedByUs = false
	}
}

// StartupOrphanSweep removes leftover DirectRoute capture quadrant routes,
// orphaned Fake-IP /16 routes, and ONLY DirectRoute-managed /32 exemptions persisted
// in managed_exempts.json (never touching VPN /32 routes).
func (rm *RouteManager) StartupOrphanSweep(ctx context.Context, ownUTUN string) {
	rm.mu.Lock()
	exemptsPath := rm.managedExemptsPath
	rm.mu.Unlock()
	if exemptsPath != "" {
		if raw, err := os.ReadFile(exemptsPath); err == nil {
			var f managedExemptsFile
			if json.Unmarshal(raw, &f) == nil {
				for _, ps := range f.Peers {
					if ip, perr := netip.ParseAddr(strings.TrimSpace(ps)); perr == nil && ip.Is4() {
						_ = rm.runner.RunRoute(ctx, "-n", "delete", "-host", ip.String())
					}
				}
			}
			_ = os.Remove(exemptsPath)
		}
	}

	ifaces, _ := net.Interfaces()
	ifNameByIdx := make(map[int]string, len(ifaces))
	for _, ifc := range ifaces {
		ifNameByIdx[ifc.Index] = ifc.Name
	}

	v4 := fetchIPv4Routes()
	for _, r := range v4 {
		dstStr := r.dst.String()
		if isCaptureV4(dstStr) {
			ifName := ifNameByIdx[r.ifIndex]
			if ifName == "" || ifName == ownUTUN || strings.HasPrefix(ifName, "utun") {
				_ = rm.runner.RunRoute(ctx, "-n", "delete", "-net", dstStr)
			}
		}
		if r.dst.Bits() == 16 && isCandidateFakePrefix(r.dst) {
			ifName := ifNameByIdx[r.ifIndex]
			if ifName == "" || ifName == ownUTUN || strings.HasPrefix(ifName, "utun") {
				_ = rm.runner.RunRoute(ctx, "-n", "delete", "-net", dstStr)
			}
		}
	}

	v6 := fetchIPv6Routes()
	for _, r := range v6 {
		dstStr := r.dst.String()
		if isCaptureV6(dstStr) {
			ifName := ifNameByIdx[r.ifIndex]
			if ifName == "" || ifName == ownUTUN || strings.HasPrefix(ifName, "utun") {
				_ = rm.runner.RunRoute(ctx, "-n", "delete", "-inet6", "-net", dstStr)
			}
		}
	}
}

func isCaptureV4(cidr string) bool {
	for _, q := range CaptureV4Quadrants {
		if cidr == q {
			return true
		}
	}
	return false
}

func isCaptureV6(cidr string) bool {
	for _, q := range CaptureV6Quadrants {
		if cidr == q {
			return true
		}
	}
	return false
}

func isCandidateFakePrefix(p netip.Prefix) bool {
	if !p.IsValid() || !p.Addr().Is4() || p.Bits() != 16 {
		return false
	}
	b := p.Addr().As4()
	if b[0] == 198 && b[1] == 19 {
		return true
	}
	if b[0] == 100 && b[1] >= 65 && b[1] <= 126 {
		return true
	}
	return false
}
