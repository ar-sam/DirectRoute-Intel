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

	"golang.org/x/net/route"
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

	utunName              string
	utunGW                netip.Addr
	utunPeer              netip.Addr
	fakePrefix            netip.Prefix
	captureInstalled      bool
	phyIfScope            string
	phyIfScopeIdx         int
	phyIfScopeGW          netip.Addr
	phyIfScopeCreatedByUs bool
	vpnIfScope            string
	vpnIfScopeIdx         int
	vpnIfScopeCreatedByUs bool
	managedProxyPeers     map[netip.Addr]netip.Addr // peerIP -> phyGW
	managedExemptsPath    string
	lastMutAt             time.Time
	listV4Routes          func() []routeEntry
	listV6Routes          func() []routeEntry
	listIfaces            func() []net.Interface
	ifaceIndexByName      func(string) int
	logFn                 func(level, component, format string, args ...any)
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
		listV6Routes:       fetchIPv6Routes,
		listIfaces:         func() []net.Interface { ifs, _ := net.Interfaces(); return ifs },
		ifaceIndexByName:   systemIfaceIndexByName,
	}
}

// SetLogger attaches an optional structured log callback for route errors.
func (rm *RouteManager) SetLogger(fn func(level, component, format string, args ...any)) {
	rm.mu.Lock()
	rm.logFn = fn
	rm.mu.Unlock()
}

func (rm *RouteManager) logWarnLocked(format string, args ...any) {
	fn := rm.logFn
	if fn != nil {
		fn("WARN", "routes", format, args...)
	}
}

func (rm *RouteManager) logWarn(format string, args ...any) {
	rm.mu.Lock()
	fn := rm.logFn
	rm.mu.Unlock()
	if fn != nil {
		fn("WARN", "routes", format, args...)
	}
}

func (rm *RouteManager) getV6Routes() []routeEntry {
	if rm.listV6Routes != nil {
		return rm.listV6Routes()
	}
	return fetchIPv6Routes()
}

func (rm *RouteManager) getIfaces() []net.Interface {
	if rm.listIfaces != nil {
		return rm.listIfaces()
	}
	ifs, _ := net.Interfaces()
	return ifs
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

func isRouteExistsErr(err error) bool {
	if err == nil {
		return false
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "file exists")
}

// EnsureIfScopeRoutes verifies the LIVE kernel RIB (never trusting cached interface names alone)
// and installs default -ifscope routes for both physical and VPN interfaces when missing.
// Uses `-interface <vpnIF> -ifscope <vpnIF>` (never a gateway IP) so OpenVPN topology subnet,
// WireGuard, Amnezia, and Happ behave uniformly without capture-route collisions.
func (rm *RouteManager) EnsureIfScopeRoutes(ctx context.Context, phyIF string, phyGW netip.Addr, vpnIF string) error {
	return rm.ensureIfScopeRoutes(ctx, phyIF, phyGW, vpnIF, netip.Addr{}, false)
}

func (rm *RouteManager) EnsureIfScopeRoutesWithIP(ctx context.Context, phyIF string, phyGW netip.Addr, vpnIF string, vpnIP netip.Addr) error {
	return rm.ensureIfScopeRoutes(ctx, phyIF, phyGW, vpnIF, vpnIP, true)
}

func (rm *RouteManager) ensureIfScopeRoutes(ctx context.Context, phyIF string, phyGW netip.Addr, vpnIF string, vpnIP netip.Addr, requireVPNIPv4 bool) error {
	rm.mu.Lock()
	defer rm.mu.Unlock()

	v4Routes := rm.getV4Routes()
	phyIdx := rm.getIfaceIndex(phyIF)
	vpnIdx := rm.getIfaceIndex(vpnIF)

	if rm.phyIfScope != "" && (rm.phyIfScope != phyIF || rm.phyIfScopeGW != phyGW || (rm.phyIfScopeIdx > 0 && phyIdx > 0 && rm.phyIfScopeIdx != phyIdx)) {
		if rm.phyIfScopeCreatedByUs && rm.getIfaceIndex(rm.phyIfScope) > 0 {
			_ = rm.runner.RunRoute(ctx, "-n", "delete", "-net", "default", "-ifscope", rm.phyIfScope)
			rm.lastMutAt = time.Now()
		}
		rm.phyIfScope = ""
		rm.phyIfScopeIdx = 0
		rm.phyIfScopeGW = netip.Addr{}
		rm.phyIfScopeCreatedByUs = false
	}

	if phyIF != "" && phyGW.IsValid() && !phyGW.IsUnspecified() && phyIdx > 0 {
		if hasPhyIfScopeRoute(v4Routes, phyIdx, phyGW) {
			// Preserve existing -ifscope route (macOS configd or already installed by us).
			if rm.phyIfScope != phyIF || rm.phyIfScopeGW != phyGW || rm.phyIfScopeIdx != phyIdx {
				rm.phyIfScope = phyIF
				rm.phyIfScopeIdx = phyIdx
				rm.phyIfScopeGW = phyGW
				rm.phyIfScopeCreatedByUs = false
			}
		} else {
			err := rm.runner.RunRoute(ctx, "-n", "add", "-net", "default", phyGW.String(), "-ifscope", phyIF)
			if err != nil && !isRouteExistsErr(err) {
				return err
			}
			rm.phyIfScope = phyIF
			rm.phyIfScopeIdx = phyIdx
			rm.phyIfScopeGW = phyGW
			// Never claim ownership on EEXIST (configd or another agent created it).
			rm.phyIfScopeCreatedByUs = (err == nil)
			if err == nil {
				rm.lastMutAt = time.Now()
			}
		}
	}

	if rm.vpnIfScope != "" && (rm.vpnIfScope != vpnIF || (rm.vpnIfScopeIdx > 0 && vpnIdx > 0 && rm.vpnIfScopeIdx != vpnIdx)) {
		if rm.vpnIfScopeCreatedByUs && rm.getIfaceIndex(rm.vpnIfScope) > 0 {
			_ = rm.runner.RunRoute(ctx, "-n", "delete", "-net", "default", "-ifscope", rm.vpnIfScope)
			rm.lastMutAt = time.Now()
		}
		rm.vpnIfScope = ""
		rm.vpnIfScopeIdx = 0
		rm.vpnIfScopeCreatedByUs = false
	}

	// Only install VPN -ifscope route when vpnIdx is valid and (when required) IPv4 is assigned.
	vpnReady := vpnIF != "" && vpnIdx > 0 && (!requireVPNIPv4 || vpnIP.Unmap().Is4())
	if vpnReady {
		if hasVPNIfScopeRoute(v4Routes, vpnIdx) {
			if rm.vpnIfScope != vpnIF || rm.vpnIfScopeIdx != vpnIdx {
				rm.vpnIfScope = vpnIF
				rm.vpnIfScopeIdx = vpnIdx
				rm.vpnIfScopeCreatedByUs = false
			}
		} else {
			err := rm.runner.RunRoute(ctx, "-n", "add", "-net", "default", "-interface", vpnIF, "-ifscope", vpnIF)
			if err != nil && !isRouteExistsErr(err) {
				return err
			}
			rm.vpnIfScope = vpnIF
			rm.vpnIfScopeIdx = vpnIdx
			// Never claim ownership on EEXIST (VPN client or configd created it).
			rm.vpnIfScopeCreatedByUs = (err == nil)
			if err == nil {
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

func (rm *RouteManager) HasCaptureInstalled() bool {
	rm.mu.Lock()
	defer rm.mu.Unlock()
	return rm.captureInstalled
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
	var firstV6Err error
	for _, q := range CaptureV6Quadrants {
		_ = rm.runner.RunRoute(ctx, "-n", "delete", "-inet6", "-net", q)
		if err := rm.runner.RunRoute(ctx, "-n", "add", "-inet6", "-net", q, "-interface", utunName); err != nil {
			rm.logWarnLocked("install ipv6 quadrant %s on %s failed: %v", q, utunName, err)
			if firstV6Err == nil {
				firstV6Err = fmt.Errorf("ipv6 quadrant %s: %w", q, err)
			}
		}
	}
	if firstV6Err != nil {
		rm.flushCaptureLocked(ctx)
		return firstV6Err
	}
	rm.utunName = utunName
	rm.captureInstalled = true
	rm.lastMutAt = time.Now()
	return nil
}

// ReapplyUTUNRoute verifies/re-applies the utun point-to-point IP and Fake-IP /16 route
// (used on Standby -> Armed transitions even if cached metadata matches).
func (rm *RouteManager) ReapplyUTUNRoute(ctx context.Context, utunName string, gwIP, peerIP netip.Addr, fakePrefix netip.Prefix, mtu int) error {
	rm.mu.Lock()
	rm.utunName = ""
	rm.mu.Unlock()
	_, err := rm.ConfigureUTUN(ctx, utunName, gwIP, peerIP, fakePrefix, mtu)
	return err
}

func (rm *RouteManager) bringUTUNDownLocked(ctx context.Context) {
	if rm.fakePrefix.IsValid() {
		_ = rm.runner.RunRoute(ctx, "-n", "delete", "-net", rm.fakePrefix.String())
		rm.fakePrefix = netip.Prefix{}
	}
	if rm.utunName != "" {
		_ = rm.runner.RunIfconfig(ctx, rm.utunName, "down")
	}
	rm.utunGW = netip.Addr{}
	rm.utunPeer = netip.Addr{}
	rm.lastMutAt = time.Now()
}

// BringUTUNDown removes the Fake-IP /16 route and brings DirectRoute's utun interface down.
// Intentionally does NOT clear vpnIfScope metadata because the VPN's utun may still be alive.
func (rm *RouteManager) BringUTUNDown(ctx context.Context) {
	rm.mu.Lock()
	defer rm.mu.Unlock()
	rm.bringUTUNDownLocked(ctx)
}

func (rm *RouteManager) FlushCaptureRoutes(ctx context.Context) {
	rm.mu.Lock()
	defer rm.mu.Unlock()
	rm.flushCaptureLocked(ctx)
}

func (rm *RouteManager) flushCaptureLocked(ctx context.Context) {
	// Always delete /2 quadrants unconditionally (without -interface restriction)
	// so routes left on an older/removed utun are guaranteed cleaned up.
	wasInstalled := rm.captureInstalled
	for _, q := range CaptureV4Quadrants {
		_ = rm.runner.RunRoute(ctx, "-n", "delete", "-net", q)
	}
	for _, q := range CaptureV6Quadrants {
		_ = rm.runner.RunRoute(ctx, "-n", "delete", "-inet6", "-net", q)
	}
	rm.captureInstalled = false
	if wasInstalled {
		rm.lastMutAt = time.Now()
	}
}

func (rm *RouteManager) FlushAll(ctx context.Context) {
	rm.mu.Lock()
	defer rm.mu.Unlock()
	rm.flushCaptureLocked(ctx)
	rm.bringUTUNDownLocked(ctx)
	for ip := range rm.managedProxyPeers {
		_ = rm.runner.RunRoute(ctx, "-n", "delete", "-host", ip.String())
		delete(rm.managedProxyPeers, ip)
	}
	rm.saveManagedExemptsLocked()
	if rm.vpnIfScope != "" {
		if rm.vpnIfScopeCreatedByUs && rm.getIfaceIndex(rm.vpnIfScope) > 0 {
			_ = rm.runner.RunRoute(ctx, "-n", "delete", "-net", "default", "-ifscope", rm.vpnIfScope)
		}
		rm.vpnIfScope = ""
		rm.vpnIfScopeIdx = 0
		rm.vpnIfScopeCreatedByUs = false
	}
	if rm.phyIfScope != "" {
		if rm.phyIfScopeCreatedByUs && rm.getIfaceIndex(rm.phyIfScope) > 0 {
			_ = rm.runner.RunRoute(ctx, "-n", "delete", "-net", "default", "-ifscope", rm.phyIfScope)
		}
		rm.phyIfScope = ""
		rm.phyIfScopeIdx = 0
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

	ifaces := rm.getIfaces()
	ifNameByIdx := make(map[int]string, len(ifaces))
	for _, ifc := range ifaces {
		ifNameByIdx[ifc.Index] = ifc.Name
	}

	v4 := rm.getV4Routes()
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

	v6 := rm.getV6Routes()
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

// DeleteHostRoute deletes a single bogus /32 host route (used by Hook B1).
func (rm *RouteManager) DeleteHostRoute(ctx context.Context, ip netip.Addr) error {
	ip = ip.Unmap()
	if !ip.IsValid() || !ip.Is4() {
		return nil
	}
	return rm.runner.RunRoute(ctx, "-n", "delete", "-host", ip.String())
}

// ParseAFRouteHostAdd parses a raw AF_ROUTE message and returns the destination IPv4
// address if it is an RTM_ADD for a /32 host route inside fakePrefix (excluding .0.1 and .0.2).
func ParseAFRouteHostAdd(msg []byte, fakePrefix netip.Prefix) (netip.Addr, bool) {
	if len(msg) == 0 || !fakePrefix.IsValid() || !fakePrefix.Addr().Is4() {
		return netip.Addr{}, false
	}
	parsed, err := route.ParseRIB(route.RIBTypeRoute, msg)
	if err != nil {
		return netip.Addr{}, false
	}
	base := fakePrefix.Masked().Addr().As4()
	gw := netip.AddrFrom4([4]byte{base[0], base[1], base[2], 1})
	peer := netip.AddrFrom4([4]byte{base[0], base[1], base[2], 2})
	for _, m := range parsed {
		rm, ok := m.(*route.RouteMessage)
		if !ok || rm.Type != syscall.RTM_ADD || len(rm.Addrs) <= syscall.RTAX_DST {
			continue
		}
		dst4, ok := rm.Addrs[syscall.RTAX_DST].(*route.Inet4Addr)
		if !ok {
			continue
		}
		bits := 32
		if len(rm.Addrs) > syscall.RTAX_NETMASK {
			if mask, ok := rm.Addrs[syscall.RTAX_NETMASK].(*route.Inet4Addr); ok {
				bits = ipv4MaskBits(mask.IP)
			}
		}
		if bits != 32 {
			continue
		}
		ip := netip.AddrFrom4(dst4.IP)
		if !fakePrefix.Contains(ip) || ip == gw || ip == peer {
			continue
		}
		return ip, true
	}
	return netip.Addr{}, false
}

// IsAFRouteHostOnlyMessage returns true if every parsed route message in msg is a /32 host route.
// Used by watchLoop to prevent /32 add/del storms from re-triggering the VPN transition FSM.
func IsAFRouteHostOnlyMessage(msg []byte) bool {
	if len(msg) == 0 {
		return false
	}
	parsed, err := route.ParseRIB(route.RIBTypeRoute, msg)
	if err != nil || len(parsed) == 0 {
		return false
	}
	sawRoute := false
	for _, m := range parsed {
		rm, ok := m.(*route.RouteMessage)
		if !ok {
			continue
		}
		sawRoute = true
		if len(rm.Addrs) <= syscall.RTAX_DST {
			return false
		}
		dst4, ok := rm.Addrs[syscall.RTAX_DST].(*route.Inet4Addr)
		if !ok {
			return false
		}
		bits := 32
		if len(rm.Addrs) > syscall.RTAX_NETMASK && rm.Addrs[syscall.RTAX_NETMASK] != nil {
			if mask, ok := rm.Addrs[syscall.RTAX_NETMASK].(*route.Inet4Addr); ok {
				bits = ipv4MaskBits(mask.IP)
			}
		}
		_ = dst4
		if bits != 32 {
			return false
		}
	}
	return sawRoute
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
