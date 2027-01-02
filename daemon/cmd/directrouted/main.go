package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"co.directroute/daemon/internal/capture"
	"co.directroute/daemon/internal/darwin"
	"co.directroute/daemon/internal/dns"
	"co.directroute/daemon/internal/egress"
	"co.directroute/daemon/internal/ipc"
	"co.directroute/daemon/internal/logbuf"
	"co.directroute/daemon/internal/netcontrol"
	"co.directroute/daemon/internal/policy"
	"co.directroute/daemon/internal/router"
	"golang.org/x/net/dns/dnsmessage"
)

const (
	defaultEgressPath      = "/Library/PrivilegedHelperTools/direct-egress"
	defaultPIDFile         = "/var/run/co.directroute/directrouted.pid"
	defaultErrLogPath      = "/var/log/co.directroute/daemon.err.log"
	defaultBypassCachePath = "/Library/Application Support/DirectRoute3/discovered_bypass.json"
	daemonVersion          = "1.5.0"
	maxPoisonDomains       = 16
)

// Set at link time via -ldflags "-X main.pinnedAppCDHash=<40hex>"
var pinnedAppCDHash = ""

type UninstallPaths struct {
	LaunchDaemonPlist string
	DaemonBinary      string
	EgressBinary      string
	NewsyslogConf     string
	SocketDir         string
	AppBundle         string
	SystemSupportDir  string
}

func defaultUninstallPaths() UninstallPaths {
	return UninstallPaths{
		LaunchDaemonPlist: "/Library/LaunchDaemons/co.directroute.daemon.plist",
		DaemonBinary:      "/Library/PrivilegedHelperTools/co.directroute.daemon",
		EgressBinary:      defaultEgressPath,
		NewsyslogConf:     "/etc/newsyslog.d/co.directroute.conf",
		SocketDir:         "/var/run/co.directroute",
		AppBundle:         "/Applications/DirectRoute.app",
		SystemSupportDir:  "/Library/Application Support/DirectRoute3",
	}
}

type DaemonApp struct {
	startedAt time.Time
	logs      *logbuf.Buffer
	policy    *policy.Engine
	routes    *netcontrol.RouteManager
	pf        *netcontrol.PFCoordinator
	sm        *netcontrol.StateMachine

	egressCli  *egress.Client
	prober     *egress.Prober
	captureMgr *capture.Manager
	utunFile   *os.File
	utunName   string
	appTracker *darwin.AppTracker

	// rpcMu serializes mutating RPC handoffs (ApplyRuntimeOptions, Enable, ApplyRules)
	// so pending excluded-app snapshots are never dropped or applied out of order.
	rpcMu sync.Mutex

	mu                  sync.Mutex
	blockDoH            bool
	lastRules           []policy.Rule
	excludedApps        []ipc.ExcludedAppDTO
	pendingExcludedApps []ipc.ExcludedAppDTO
	pendingExcludedSeq  uint64
	appliedExcludedSeq  uint64
	fakeCfg             dns.FakeIPConfig
	fakePool            *dns.FakeIPPool
	dohRes              *dns.PhysicalDoHResolver
	dnsSrv              *dns.Server
	rtr                 *router.Router
	phyIfIdx            uint32
	lastPhyIF           string
	lastPhyGW           netip.Addr
	ephemeralDNSIP      string
	ipcSrv              *ipc.Server

	appBroadcastMu    sync.Mutex
	appBroadcastTimer *time.Timer

	customDoHURL          string
	customDoTHost         string
	customDoHBootstrapIP  string
	vpnDNSMode            string
	vpnBypassDomains      []string
	autonomousBypass      dns.DiscoveredVPNEndpoints
	bypassCachePath       string
	bypassCacheSeededByUI bool
	policyMode            netcontrol.PolicyMode
	vpnTransitioning      bool
	lastProxyFallbackLog  time.Time

	poisonMu        sync.Mutex
	lastPoisonLogID uint64
	dnsPoisonNotice string
	poisonedDomains []string

	uninstallPaths UninstallPaths
	shutdownOnce   sync.Once
	shutdownCh     chan struct{}
}

type directDialAdapter struct {
	app *DaemonApp
}

func (a directDialAdapter) DialTCPDirect(ctx context.Context, dst netip.AddrPort, timeout time.Duration) (net.Conn, error) {
	a.app.mu.Lock()
	idx := a.app.phyIfIdx
	eg := a.app.egressCli
	a.app.mu.Unlock()
	if eg == nil {
		return nil, fmt.Errorf("physical egress unavailable")
	}
	if idx == 0 {
		idx = a.app.discoverStandbyPhyIfIndex()
	}
	if idx == 0 {
		return nil, fmt.Errorf("physical egress unavailable")
	}
	return eg.DialTCP(ctx, idx, dst, timeout)
}

func (a directDialAdapter) DialUDPDirect(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
	a.app.mu.Lock()
	idx := a.app.phyIfIdx
	eg := a.app.egressCli
	a.app.mu.Unlock()
	if eg == nil {
		return nil, fmt.Errorf("physical egress unavailable")
	}
	if idx == 0 {
		idx = a.app.discoverStandbyPhyIfIndex()
	}
	if idx == 0 {
		return nil, fmt.Errorf("physical egress unavailable")
	}
	return eg.DialUDP(ctx, idx, dst)
}

func (a *DaemonApp) discoverStandbyPhyIfIndex() uint32 {
	if a.sm != nil {
		_, _, snap, _, _, _, _, _ := a.sm.Snapshot()
		if snap.PhysicalIfIndex > 0 {
			return snap.PhysicalIfIndex
		}
	}
	return netcontrol.Discover("", false, false).PhysicalIfIndex
}

func (a *DaemonApp) resolveStandbyDirectA(ctx context.Context, host string) ([]netip.Addr, error) {
	dom := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if dom == "" {
		return nil, errors.New("empty host")
	}

	var phyDNS []netip.Addr
	if a.sm != nil {
		_, _, snap, _, _, _, _, _ := a.sm.Snapshot()
		phyDNS = snap.PhysicalDNS
	}
	if len(phyDNS) == 0 {
		phyDNS = netcontrol.Discover("", false, false).PhysicalDNS
	}

	a.mu.Lock()
	doh := a.dohRes
	if doh == nil {
		doh = dns.NewPhysicalDoHResolver(directDialAdapter{app: a}, phyDNS)
		if a.customDoHURL != "" || a.customDoTHost != "" || a.customDoHBootstrapIP != "" {
			if cerr := doh.SetCustomEncryptedUpstreams(a.customDoHURL, a.customDoTHost, a.customDoHBootstrapIP); cerr != nil {
				a.logs.Warn("dns", "custom encrypted upstream config rejected: %v", cerr)
			}
		}
		doh.SetPolicy(a.policy)
		a.dohRes = doh
	} else if len(phyDNS) > 0 {
		doh.SetPhysicalDNS(phyDNS)
	}
	a.mu.Unlock()

	name, err := dnsmessage.NewName(dom + ".")
	if err != nil {
		return nil, err
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 0x4242, RecursionDesired: true})
	if err := b.StartQuestions(); err != nil {
		return nil, err
	}
	if err := b.Question(dnsmessage.Question{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}); err != nil {
		return nil, err
	}
	q, err := b.Finish()
	if err != nil {
		return nil, err
	}
	resp, err := doh.ResolveDirect(ctx, q)
	if err != nil {
		return nil, err
	}
	domestic := dns.IsDomesticDomain(dom)
	if a.policy != nil {
		switch a.policy.LookupDNSMode(dom) {
		case policy.DNSModeLocalDHCP:
			domestic = true
		case policy.DNSModeEncrypted:
			domestic = false
		}
	}
	var ips []netip.Addr
	if domestic {
		ips, _, err = dns.ExtractValidDomesticARecords(resp, dom)
	} else {
		ips, _, err = dns.ExtractValidARecords(resp, dom)
	}
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, errors.New("no A record found")
	}
	return ips, nil
}

// tempApexGateState separates the user's strictKillSwitch preference from an actively
// engaged kill-switch (VPN down / transitioning / degraded). When VPN is healthy,
// strictKillSwitch preference alone does NOT suppress tempApexDirect or passive capture.
func (a *DaemonApp) tempApexGateState(enabled, transitioning bool, snap netcontrol.Snapshot) (vpnUp bool, killSwitchEngaged bool) {
	proxyPort := 0
	if snap.ActiveVPN.ProxyPort != nil {
		proxyPort = *snap.ActiveVPN.ProxyPort
	}
	vpnUp = enabled && !transitioning && (snap.VPNIfIndex > 0 || proxyPort > 0)
	degraded := a.sm != nil && a.sm.VPNDegraded()
	ksPref := a.sm != nil && a.sm.StrictKillSwitch()
	killSwitchEngaged = ksPref && (!vpnUp || transitioning || degraded)
	return vpnUp, killSwitchEngaged
}

func NewDaemonApp(egressPath string, uPaths UninstallPaths) (*DaemonApp, error) {
	pol, err := policy.NewEngine(nil, false)
	if err != nil {
		return nil, err
	}
	logs := logbuf.New(1000)
	routes := netcontrol.NewRouteManager(nil)
	pf := netcontrol.NewPFCoordinator(nil)
	pfLogFn := func(args []string, exitCode int, stderr string, dur time.Duration, err error) {
		if err != nil {
			logs.Warn("pf", "pfctl %v exit=%d dur=%dms err=%v stderr=%s", args, exitCode, dur.Milliseconds(), err, stderr)
		} else {
			logs.Info("pf", "pfctl %v exit=%d dur=%dms", args, exitCode, dur.Milliseconds())
		}
	}
	netcontrol.SetPFLogger(pfLogFn)
	pf.SetLogger(pfLogFn)

	app := &DaemonApp{
		startedAt:       time.Now(),
		logs:            logs,
		policy:          pol,
		routes:          routes,
		pf:              pf,
		blockDoH:        true,
		vpnDNSMode:      dns.VPNDNSModeRealIP,
		bypassCachePath: defaultBypassCachePath,
		policyMode:      netcontrol.PolicyModeArmed,
		uninstallPaths:  uPaths,
		shutdownCh:      make(chan struct{}),
		appTracker:      darwin.NewAppTracker(),
	}

	app.appTracker.SetOnChange(func() {
		app.scheduleAppStatusBroadcast()
	})

	if egressPath != "" {
		if cli, err := egress.NewClient(egressPath); err == nil {
			app.egressCli = cli
		} else {
			logs.Warn("egress", "failed to start direct-egress (%s): %v", egressPath, err)
		}
	}

	app.prober = egress.NewProber(
		func(ctx context.Context, dst netip.AddrPort, timeout time.Duration) (net.Conn, error) {
			return directDialAdapter{app: app}.DialTCPDirect(ctx, dst, timeout)
		},
		func(ctx context.Context, host string) ([]netip.Addr, error) {
			app.mu.Lock()
			dnsSrv := app.dnsSrv
			app.mu.Unlock()
			if dnsSrv == nil {
				return app.resolveStandbyDirectA(ctx, host)
			}
			return dnsSrv.ResolveDirectA(ctx, host)
		},
	)
	app.captureMgr = capture.NewManager(app.policy, func() (bool, bool) {
		if app.sm == nil {
			return false, true
		}
		_, enabled, snap, _, _, _, _, _ := app.sm.Snapshot()
		app.mu.Lock()
		transitioning := app.vpnTransitioning
		app.mu.Unlock()
		vpnUp, ksEngaged := app.tempApexGateState(enabled, transitioning, snap)
		app.policy.SetTempApexGate(vpnUp, ksEngaged)
		return vpnUp, ksEngaged
	})

	routes.SetLogger(func(level, component, format string, args ...any) {
		switch level {
		case "ERROR":
			logs.Error(component, format, args...)
		case "WARN":
			logs.Warn(component, format, args...)
		default:
			logs.Info(component, format, args...)
		}
	})

	app.sm = netcontrol.NewStateMachine(routes, pf, logs, app.onArm, app.onDisarm)
	app.sm.SetAdvisoryHealth(true)
	app.sm.SetHealthTXBytesFn(darwin.GetInterfaceTXBytes)
	app.sm.SetPFFailClosedEnabled(os.Geteuid() == 0)
	app.syncDoHPinnedIPs("")
	app.sm.SetOnPolicyModeChange(func(mode netcontrol.PolicyMode) {
		app.mu.Lock()
		app.policyMode = mode
		dnsSrv := app.dnsSrv
		app.mu.Unlock()
		if dnsSrv != nil {
			dnsSrv.SetGatekeeperMode(policyModeToGatekeeper(mode))
		}
	})
	app.sm.SetOnPhysicalChange(func(snap netcontrol.Snapshot) {
		var (
			rtr          *router.Router
			target       router.RouteTarget
			updateTarget bool
		)
		app.mu.Lock()
		app.phyIfIdx = snap.PhysicalIfIndex
		app.lastPhyIF = snap.PhysicalIF
		app.lastPhyGW = snap.PhysicalGateway
		doh := app.dohRes
		dnsSrv := app.dnsSrv
		rtr = app.rtr
		if rtr != nil {
			tSnap := snap
			if app.vpnTransitioning {
				tSnap.VPNIfIndex = 0
				tSnap.VPNIP = netip.Addr{}
				tSnap.ActiveVPN.ProxyPort = nil
			}
			target = app.buildRouteTargetLocked(tSnap, app.blockDoH)
			updateTarget = true
		}
		app.mu.Unlock()
		if doh != nil {
			doh.SetPhysicalDNS(snap.PhysicalDNS)
		}
		if dnsSrv != nil {
			dnsSrv.SetHasPhysicalIPv6(snap.HasPhysicalIPv6)
		}
		if updateTarget && rtr != nil {
			rtr.UpdateTarget(target)
		}
	})
	app.sm.SetOnResetBypassDoHBreaker(func() {
		app.mu.Lock()
		doh := app.dohRes
		app.mu.Unlock()
		if doh != nil {
			doh.BypassDoHBreaker().Reset()
		}
	})
	app.sm.SetOnTransitionChange(func(transitioning bool, snap netcontrol.Snapshot) {
		_, enabled, _, _, _, _, _, _ := app.sm.Snapshot()
		vpnUp, ksEngaged := app.tempApexGateState(enabled, transitioning, snap)
		app.policy.SetTempApexGate(vpnUp, ksEngaged)

		var (
			rtr          *router.Router
			target       router.RouteTarget
			updateTarget bool
		)
		app.mu.Lock()
		app.vpnTransitioning = transitioning
		dnsSrv := app.dnsSrv
		rtr = app.rtr
		if dnsSrv != nil {
			dnsSrv.SetRestrictedState(transitioning)
		}
		if rtr != nil {
			deadVPNIP := snap.VPNIP
			if transitioning {
				// Zero VPN egress identity immediately while failing closed so new SYNs fail fast,
				// while preserving DeadVPNIP so stale mid-stream VPN flows receive immediate RST.
				snap.VPNIfIndex = 0
				snap.VPNIP = netip.Addr{}
				snap.ActiveVPN.ProxyPort = nil
			}
			target = app.buildRouteTargetLocked(snap, app.blockDoH)
			target.VPNTransitioning = transitioning
			if transitioning {
				target.DeadVPNIP = deadVPNIP
			}
			updateTarget = true
		}
		app.mu.Unlock()

		// Invoke UpdateTarget outside a.mu so any pfctl SyncBypassAnchorIfInstalled call
		// never runs while holding the daemon mutex.
		if updateTarget && rtr != nil {
			rtr.UpdateTarget(target)
		}
	})
	app.sm.SetOnFailClosedEntry(func() {
		app.seedOrRefreshAutonomousBypass()
	})
	app.sm.SetOnHookB1Trap(func(fakeIP netip.Addr) string {
		app.mu.Lock()
		dnsSrv := app.dnsSrv
		app.mu.Unlock()
		if dnsSrv == nil {
			return ""
		}
		domain, ok := dnsSrv.LookupFakeIP(fakeIP)
		if !ok || domain == "" {
			return ""
		}
		if dnsSrv.LearnVPNBypassDomain(domain) {
			app.logs.Info("hook_b1", "promoted VPN bypass domain %s from bogus /32 %s", domain, fakeIP)
		}
		dnsSrv.FlushDNSRateLimited()
		return domain
	})
	app.sm.SetOnStatusChange(func() {
		app.broadcastStatusAsync(context.Background())
	})
	app.sm.SetOnPolicyEpochBump(func(reason string) {
		// Only bump legacy policyEpoch for cache/tombstone invalidation; orthogonal
		// VPN/Direct flow eviction is handled surgically inside rtr.UpdateTarget().
		if reason == "vpn_transition_grace" || reason == "grace_expired_standby" || reason == "disable" {
			return
		}
		app.mu.Lock()
		rtr := app.rtr
		app.mu.Unlock()
		if rtr != nil {
			rtr.BumpPolicyEpoch()
		}
	})
	app.pf.SetOnStatusChange(func(_, _, _ bool) {
		app.broadcastStatusAsync(context.Background())
	})
	return app, nil
}

func (a *DaemonApp) StartupSweep(ctx context.Context) {
	a.routes.StartupOrphanSweep(ctx, "")
	a.pf.Cleanup(ctx)
	_ = darwin.ClearEphemeralDNS()
	a.logs.Info("daemon", "startup orphan sweep completed")
}

func prefixCollides(p netip.Prefix, busy []netip.Prefix) bool {
	if !p.IsValid() {
		return true
	}
	for _, b := range busy {
		if p.Overlaps(b) {
			return true
		}
	}
	return false
}

func (a *DaemonApp) buildRouteTargetLocked(snap netcontrol.Snapshot, blockDoH bool) router.RouteTarget {
	proxyPort := 0
	if snap.ActiveVPN.ProxyPort != nil {
		proxyPort = *snap.ActiveVPN.ProxyPort
	}
	phyIF := snap.PhysicalIF
	phyGW := snap.PhysicalGateway
	return router.RouteTarget{
		PhyIFName:       phyIF,
		PhyIfIndex:      snap.PhysicalIfIndex,
		PhyIP:           snap.PhysicalIP,
		HasPhysicalIPv6: snap.HasPhysicalIPv6,
		VPNIfIndex:      snap.VPNIfIndex,
		VPNIP:           snap.VPNIP,
		VPNHasIPv6:      snap.ActiveVPN.HasIPv6,
		VPNDNSServers:   append([]netip.Addr(nil), snap.VPNDNS...),
		VPNPIDs:              append([]int(nil), snap.VPNPIDs...),
		VPNTransitioning:     a.vpnTransitioning,
		FailClosedDropNonDNS: a.vpnTransitioning && a.sm != nil && a.sm.PFFailClosedEnabled(),
		ProxyPort:            proxyPort,
		ProxyPID:        snap.ProxyPID,
		BlockDoH:        blockDoH,
		FakeDNSIP:       a.fakeCfg.GatewayIP,
		OnProxyPeerDiscovered: func(peerIP netip.Addr) {
			a.routes.AddProxyPeerExemption(context.Background(), peerIP, phyIF, phyGW)
		},
		OnVPNBypassDrop: func(ev router.VPNBypassDropEvent) {
			procPath := ""
			if id, ok := darwin.GetProcessIdentity(ev.PID); ok {
				procPath = id.Path
				if procPath == "" {
					procPath = id.Name
				}
			}
			a.sm.RecordVPNDrop(ev.PID, procPath, ev.Domain, ev.DstIP.String())
		},
		OnVPNDataplaneError: func(err error) {
			a.sm.RecordVPNDialError(err)
		},
		OnVPNDataplaneSuccess: func() {
			a.sm.RecordVPNRXSuccess()
		},
		OnFlowObserved: func(obs router.FlowObservation) {
			if a.captureMgr != nil {
				a.captureMgr.Record(capture.FlowEvent{
					Domain:       obs.Domain,
					Source:       obs.Source,
					Action:       obs.Action,
					FailureKind:  obs.FailureKind,
					HasECH:       obs.HasECH,
					DoHSuspected: obs.DoHSuspected,
				})
			}
		},
	}
}

type bypassCacheFile struct {
	Domains   []string `json:"domains"`
	UpdatedAt string   `json:"updatedAt"`
}

func policyModeToGatekeeper(mode netcontrol.PolicyMode) dns.GatekeeperMode {
	switch mode {
	case netcontrol.PolicyModeFailClosed:
		return dns.GatekeeperModeFailClosed
	case netcontrol.PolicyModeReconnectPause:
		return dns.GatekeeperModeReconnectPause
	default:
		return dns.GatekeeperModeOff
	}
}

func validateDiscoveredBypassDomains(raw []string) (valid []string, rejected int) {
	seen := make(map[string]struct{}, len(raw))
	for _, item := range raw {
		fqdn, ok := dns.ValidateBypassFQDN(item)
		if !ok || dns.IsMultiTenantCDNDomain(fqdn) {
			rejected++
			continue
		}
		if _, dup := seen[fqdn]; dup {
			continue
		}
		if len(valid) >= netcontrol.BypassGlobalCap {
			rejected++
			continue
		}
		seen[fqdn] = struct{}{}
		valid = append(valid, fqdn)
	}
	return valid, rejected
}

func writeBypassCacheAtomic(path string, domains []string) error {
	if path == "" {
		return errors.New("empty bypass cache path")
	}
	dir := filepath.Dir(path)
	if info, err := os.Lstat(dir); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing symlinked bypass cache directory %s", dir)
		}
	} else if os.IsNotExist(err) {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("mkdir bypass cache dir %s: %w", dir, err)
		}
	} else {
		return err
	}
	_ = os.Chmod(dir, 0o700)

	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing symlinked bypass cache file %s", path)
	}

	payload, err := json.Marshal(bypassCacheFile{
		Domains:   append([]string(nil), domains...),
		UpdatedAt: time.Now().UTC().Format(time.RFC3339),
	})
	if err != nil {
		return err
	}
	payload = append(payload, '\n')

	tmpPath := filepath.Join(dir, fmt.Sprintf(".discovered_bypass.%d.%d.tmp", os.Getpid(), time.Now().UnixNano()))
	fd, err := syscall.Open(tmpPath, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return fmt.Errorf("open temp bypass cache %s: %w", tmpPath, err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	f := os.NewFile(uintptr(fd), tmpPath)
	if _, err := f.Write(payload); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

func loadBypassCache(path string) (domains []string, exists bool, err error) {
	if path == "" {
		return nil, false, nil
	}
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, true, fmt.Errorf("refusing symlinked bypass cache file %s", path)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, true, err
	}
	var parsed bypassCacheFile
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, true, err
	}
	valid, _ := validateDiscoveredBypassDomains(parsed.Domains)
	return valid, true, nil
}

func (a *DaemonApp) seedOrRefreshAutonomousBypass() {
	a.mu.Lock()
	cachePath := a.bypassCachePath
	seededByUI := a.bypassCacheSeededByUI
	a.mu.Unlock()
	if seededByUI {
		return
	}
	if domains, exists, err := loadBypassCache(cachePath); exists {
		if err != nil {
			a.logs.Warn("dns", "failed to load bypass cache %s: %v", cachePath, err)
			return
		}
		a.mu.Lock()
		a.autonomousBypass.Domains = domains
		eps := a.autonomousBypass
		dnsSrv := a.dnsSrv
		a.mu.Unlock()
		if dnsSrv != nil {
			dnsSrv.SetAutonomousVPNBypassEndpoints(eps)
		}
		if len(domains) == 0 {
			a.logs.Warn("dns", "bypass cache %s contains 0 domains", cachePath)
		} else {
			a.logs.Info("dns", "loaded %d validated bypass domains from %s", len(domains), cachePath)
		}
		return
	}
	// One-shot cold-start migration bridge: cache file does not exist yet.
	a.refreshAutonomousVPNBypass()
	a.mu.Lock()
	valid, rejected := validateDiscoveredBypassDomains(a.autonomousBypass.Domains)
	a.autonomousBypass.Domains = valid
	eps := a.autonomousBypass
	dnsSrv := a.dnsSrv
	a.mu.Unlock()
	if dnsSrv != nil {
		dnsSrv.SetAutonomousVPNBypassEndpoints(eps)
	}
	if cachePath != "" {
		if werr := writeBypassCacheAtomic(cachePath, valid); werr != nil {
			a.logs.Warn("dns", "failed to seed bypass cache %s: %v", cachePath, werr)
		}
	}
	if len(valid) == 0 {
		a.logs.Warn("dns", "cold-start VPN bypass discovery found 0 domains (rejected=%d ips=%d)", rejected, len(eps.IPs))
	} else {
		a.logs.Info("dns", "cold-start VPN bypass cache seeded: %d domains (rejected=%d ips=%d)", len(valid), rejected, len(eps.IPs))
	}
}

func (a *DaemonApp) syncDoHPinnedIPs(customBootstrap string) {
	if a.sm == nil {
		return
	}
	ips := netcontrol.DefaultDoHPinnedIPs()
	if raw := strings.TrimSpace(customBootstrap); raw != "" {
		if addr, err := netip.ParseAddr(raw); err == nil {
			addr = addr.Unmap()
			dup := false
			for _, existing := range ips {
				if existing.Unmap() == addr {
					dup = true
					break
				}
			}
			if !dup {
				ips = append(ips, addr)
			}
		}
	}
	a.sm.SetDoHPinnedIPs(ips)
}

func (a *DaemonApp) refreshAutonomousVPNBypass() {
	eps := dns.DiscoverVPNEndpointsForConsoleUser()
	a.mu.Lock()
	a.autonomousBypass = eps
	dnsSrv := a.dnsSrv
	a.mu.Unlock()
	if dnsSrv != nil {
		dnsSrv.SetAutonomousVPNBypassEndpoints(eps)
	}
	if len(eps.Domains) > 0 || len(eps.IPs) > 0 {
		a.logs.Info("dns", "autonomous VPN bypass discovered: %d domains, %d IPs", len(eps.Domains), len(eps.IPs))
	}
}

func computeEffectiveUTUNMTU(phyIFName, vpnIFName string) int {
	const (
		minMTU = 1280
		maxMTU = 1500
	)
	best := 0
	for _, name := range []string{phyIFName, vpnIFName} {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		ifi, err := net.InterfaceByName(name)
		if err != nil || ifi.MTU <= 0 {
			continue
		}
		if best == 0 || ifi.MTU < best {
			best = ifi.MTU
		}
	}
	if best == 0 {
		return router.UTUNMTU
	}
	if best < minMTU {
		return minMTU
	}
	if best > maxMTU {
		return maxMTU
	}
	return best
}

// classifyVPNRealIP checks whether an ActionVPN Real-IP answer is safe to return.
// When rejected, directRuleRejected is true iff the sole reason was matching an explicit
// ActionDirect IP/CIDR rule (e.g. a shared CDN), allowing clean Fake-IP fallback.
func classifyVPNRealIP(ip netip.Addr, fakePrefix netip.Prefix, pol *policy.Engine) (ok bool, directRuleRejected bool) {
	if !ip.IsValid() {
		return false, false
	}
	ip = ip.Unmap()
	if !ip.Is4() {
		return false, false
	}
	if fakePrefix.IsValid() && fakePrefix.Contains(ip) {
		return false, false
	}
	if ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
		return false, false
	}
	if policy.IsProtectedLocalIP(ip) {
		return false, false
	}
	if pol != nil {
		if act, explicit := pol.EvaluateExplicit("", ip); explicit && act == policy.ActionDirect {
			return false, true
		}
	}
	return true, false
}

// isValidVPNRealIP guards ActionVPN Real-IP answers against Fake-IP collisions,
// DNS-rebinding/loopback/link-local addresses, protected RFC1918 LANs, and
// explicit ActionDirect IP/CIDR rules so an ActionVPN lookup never leaks out en0.
func isValidVPNRealIP(ip netip.Addr, fakePrefix netip.Prefix, pol *policy.Engine) bool {
	ok, _ := classifyVPNRealIP(ip, fakePrefix, pol)
	return ok
}

func (a *DaemonApp) wireDNSCallbacksLocked(dnsSrv *dns.Server) {
	if dnsSrv == nil {
		return
	}
	dnsSrv.SetFakeDNSIP(a.fakeCfg.GatewayIP)
	dnsSrv.SetOnBypassIPsResolved(func(domain string, ips []netip.Addr, isCDN bool, ttl uint32) error {
		bt := a.sm.BypassTable()
		if bt == nil {
			return nil
		}
		var dedIPs, cdnIPs []netip.Addr
		for _, ip := range ips {
			if isCDN || dns.IsSharedCDNIP(ip) {
				cdnIPs = append(cdnIPs, ip)
			} else {
				dedIPs = append(dedIPs, ip)
			}
		}
		dur := time.Duration(ttl) * time.Second
		if len(dedIPs) > 0 {
			bt.Add(domain, dedIPs, false, dur)
		}
		if len(cdnIPs) > 0 {
			bt.Add(domain, cdnIPs, true, dur)
		}
		if a.sm.PFFailClosedEnabled() && a.pf != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			if err := a.pf.SyncBypassTables(ctx, bt); err != nil {
				a.logs.Warn("pf", "synchronous bypass table sync failed for %s: %v", domain, err)
				return err
			}
		}
		return nil
	})
	dnsSrv.SetOnQuery(func(qname string, action policy.Action, dohSuspected bool) {
		if a.captureMgr != nil {
			a.captureMgr.Record(capture.FlowEvent{
				Domain:       qname,
				Source:       capture.SourceDNS,
				Action:       string(action),
				DoHSuspected: dohSuspected,
			})
		}
	})
	dnsSrv.SetVPNRealIPFunc(func(ctx context.Context, qname string, _ []byte) ([]netip.Addr, uint32, error) {
		_, _, snap, _, _, _, _, _ := a.sm.Snapshot()
		a.mu.Lock()
		transitioning := a.vpnTransitioning
		rtr := a.rtr
		fakePrefix := a.fakeCfg.Prefix
		lastLog := a.lastProxyFallbackLog
		a.mu.Unlock()

		proxyPort := 0
		if snap.ActiveVPN.ProxyPort != nil {
			proxyPort = *snap.ActiveVPN.ProxyPort
		}
		if transitioning || (snap.VPNIfIndex == 0 && proxyPort == 0) {
			return nil, 0, errors.New("vpn unavailable")
		}
		if snap.VPNIfIndex == 0 && proxyPort > 0 {
			now := time.Now()
			if now.Sub(lastLog) >= 30*time.Second {
				a.mu.Lock()
				a.lastProxyFallbackLog = now
				a.mu.Unlock()
				a.logs.Info("dns", "proxy-mode VPN active (port=%d); degrading ActionVPN DNS to safe Fake-IP fallback", proxyPort)
			}
			return nil, 0, dns.ErrUseFakeIPFallback
		}
		if rtr == nil {
			return nil, 0, errors.New("router unavailable")
		}

		ips, ttl, err := rtr.ResolveVPNARecordsWithTTL(ctx, qname, snap.VPNIfIndex, snap.VPNDNS)
		if err != nil {
			return nil, 0, err
		}
		filtered := make([]netip.Addr, 0, len(ips))
		var sawDirectRuleReject bool
		var sawOtherReject bool
		for _, ip := range ips {
			valid, directReject := classifyVPNRealIP(ip, fakePrefix, a.policy)
			if valid {
				ip = ip.Unmap()
				filtered = append(filtered, ip)
				rtr.RecordVPNRealIPDomain(ip, qname)
			} else if directReject {
				sawDirectRuleReject = true
			} else {
				sawOtherReject = true
			}
		}
		if len(filtered) == 0 {
			if sawDirectRuleReject && !sawOtherReject {
				return nil, 0, dns.ErrUseFakeIPFallback
			}
			return nil, 0, errors.New("vpn real-ip answer rejected by safety filter")
		}
		return filtered, ttl, nil
	})

	dnsSrv.SetForwardFunc(func(ctx context.Context, action policy.Action, _ string, wireQuery []byte) ([]byte, error) {
		switch action {
		case policy.ActionDirect:
			a.mu.Lock()
			doh := a.dohRes
			a.mu.Unlock()
			if doh == nil {
				return nil, errors.New("direct dns resolver unavailable")
			}
			return doh.ResolveDirect(ctx, wireQuery)
		case policy.ActionVPN:
			_, _, snap, _, _, _, _, _ := a.sm.Snapshot()
			a.mu.Lock()
			transitioning := a.vpnTransitioning
			rtr := a.rtr
			a.mu.Unlock()
			if transitioning || snap.VPNIfIndex == 0 || rtr == nil {
				return nil, errors.New("vpn dns forwarding unavailable")
			}
			return rtr.ForwardVPNWireQuery(ctx, snap.VPNIfIndex, snap.VPNDNS, wireQuery)
		default:
			return nil, errors.New("unsupported dns forward action")
		}
	})
}

func (a *DaemonApp) onArm(snap netcontrol.Snapshot) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.utunFile == nil {
		f, name, err := darwin.OpenUTUN()
		if err != nil {
			return fmt.Errorf("open utun: %w", err)
		}
		a.utunFile = f
		a.utunName = name
	}
	vpnIFName := ""
	if snap.ActiveVPN.Interface != nil {
		vpnIFName = *snap.ActiveVPN.Interface
	}
	effMTU := computeEffectiveUTUNMTU(snap.PhysicalIF, vpnIFName)
	_ = darwin.SetInterfaceMTU(a.utunName, effMTU)

	phyChanged := snap.PhysicalIF != a.lastPhyIF || snap.PhysicalGateway != a.lastPhyGW
	if phyChanged {
		a.lastPhyIF = snap.PhysicalIF
		a.lastPhyGW = snap.PhysicalGateway
		if snap.PhysicalIF != "" {
			if _, err := a.pf.SyncBypassAnchorIfInstalled(context.Background(), snap.PhysicalIF); err != nil {
				a.logs.Warn("pf", "sync dr_bypass on %s failed: %v", snap.PhysicalIF, err)
			}
		}
	}

	dnsChanged := false
	if !a.fakeCfg.Prefix.IsValid() || prefixCollides(a.fakeCfg.Prefix, snap.BusyPrefixes) {
		newCfg := dns.SelectNonCollidingSubnetIgnoring(snap.BusyPrefixes, a.utunName)
		pool, err := dns.NewFakeIPPool(newCfg.Prefix, 65000)
		if err != nil {
			return err
		}
		if a.dnsSrv != nil {
			a.dnsSrv.Stop()
			a.dnsSrv = nil
		}
		if a.fakeCfg.Prefix.IsValid() && a.fakeCfg.Prefix != newCfg.Prefix {
			a.logs.Info("netcontrol", "Fake-IP subnet changed %s -> %s to avoid collision", a.fakeCfg.Prefix, newCfg.Prefix)
		}
		a.fakeCfg = newCfg
		a.fakePool = pool
		darwin.SetExcludedDNSIP(newCfg.GatewayIP)
		if a.dohRes == nil {
			a.dohRes = dns.NewPhysicalDoHResolver(directDialAdapter{app: a}, snap.PhysicalDNS)
		}
		if a.customDoHURL != "" || a.customDoTHost != "" || a.customDoHBootstrapIP != "" {
			if cerr := a.dohRes.SetCustomEncryptedUpstreams(a.customDoHURL, a.customDoTHost, a.customDoHBootstrapIP); cerr != nil {
				a.logs.Warn("dns", "custom encrypted upstream config rejected: %v", cerr)
			}
		}
		a.dnsSrv = dns.NewServer(a.policy, a.fakePool, a.dohRes, a.logs)
		a.dnsSrv.SetFlushDNSFunc(darwin.FlushSystemDNSCache)
		a.dnsSrv.SetFakeDNSIP(a.fakeCfg.GatewayIP)
		a.dnsSrv.SetGatekeeperMode(policyModeToGatekeeper(a.policyMode))
		a.dnsSrv.SetVPNBypassDomains(a.vpnBypassDomains)
		a.dnsSrv.SetAutonomousVPNBypassEndpoints(a.autonomousBypass)
		a.dnsSrv.SetRestrictedState(a.vpnTransitioning)
		a.sm.SetFakeDNSIP(a.fakeCfg.GatewayIP)
		dnsChanged = true
	}

	if a.dohRes != nil {
		a.dohRes.SetPhysicalDNS(snap.PhysicalDNS)
		if phyChanged {
			a.dohRes.ResetBreakers()
			a.dohRes.ClearCache()
		}
	}

	wasArmed := a.ephemeralDNSIP != ""
	if !wasArmed {
		if err := a.routes.ReapplyUTUNRoute(context.Background(), a.utunName, a.fakeCfg.GatewayIP, a.fakeCfg.PeerIP, a.fakeCfg.Prefix, effMTU); err != nil {
			return fmt.Errorf("configure utun %s: %w", a.utunName, err)
		}
	} else if _, err := a.routes.ConfigureUTUN(context.Background(), a.utunName, a.fakeCfg.GatewayIP, a.fakeCfg.PeerIP, a.fakeCfg.Prefix, effMTU); err != nil {
		return fmt.Errorf("configure utun %s: %w", a.utunName, err)
	}

	a.phyIfIdx = snap.PhysicalIfIndex
	a.dnsSrv.SetHasPhysicalIPv6(snap.HasPhysicalIPv6)
	a.dnsSrv.SetVPNDNSMode(a.vpnDNSMode)
	a.dnsSrv.SetHasVPNIPv6(snap.ActiveVPN.HasIPv6)
	a.wireDNSCallbacksLocked(a.dnsSrv)

	newRouter := false
	if a.rtr == nil {
		rtr, err := router.NewRouter(a.utunFile, a.policy, a.fakePool, a.dnsSrv, a.egressCli, a.pf, a.logs)
		if err != nil {
			return err
		}
		if a.appTracker != nil {
			rtr.SetAppTracker(a.appTracker)
		}
		a.rtr = rtr
		a.rtr.Start()
		newRouter = true
	} else if dnsChanged {
		a.rtr.UpdateFakePool(a.fakePool, a.dnsSrv)
	}
	a.rtr.SetEffectiveUTUNMTU(effMTU)

	if newRouter || dnsChanged {
		if err := a.dnsSrv.Start(net.JoinHostPort(a.fakeCfg.GatewayIP.String(), "53")); err != nil {
			a.logs.Warn("dns", "host socket listener on %s:53 failed (utun fallback active): %v", a.fakeCfg.GatewayIP, err)
		}
	}

	a.rtr.UpdateTarget(a.buildRouteTargetLocked(snap, a.blockDoH))
	if (newRouter || !wasArmed) && len(a.lastRules) > 0 {
		a.rtr.PopulateResetTargets(a.lastRules)
	}

	a.sm.SetUTUNInfo(a.utunName, a.fakeCfg.Prefix.String())
	gwStr := a.fakeCfg.GatewayIP.String()
	if a.ephemeralDNSIP != gwStr {
		a.sm.MarkSelfDNSMutation()
		if err := darwin.SetEphemeralDNS(gwStr); err != nil {
			return fmt.Errorf("SCDynamicStore ephemeral DNS: %w", err)
		}
		a.ephemeralDNSIP = gwStr
		if !a.sm.TransitionGraceActive() {
			darwin.FlushSystemDNSCache()
		}
		a.sm.MarkSelfDNSMutation()
	}
	return nil
}

func (a *DaemonApp) SetIPCServer(srv *ipc.Server) {
	a.mu.Lock()
	a.ipcSrv = srv
	a.mu.Unlock()
}

func (a *DaemonApp) scheduleAppStatusBroadcast() {
	a.appBroadcastMu.Lock()
	if a.appBroadcastTimer != nil {
		a.appBroadcastMu.Unlock()
		return
	}
	a.appBroadcastTimer = time.AfterFunc(200*time.Millisecond, func() {
		a.appBroadcastMu.Lock()
		a.appBroadcastTimer = nil
		a.appBroadcastMu.Unlock()
		a.broadcastStatusAsync(context.Background())
	})
	a.appBroadcastMu.Unlock()
}

func toExcludedAppSpecs(dtos []ipc.ExcludedAppDTO) []darwin.ExcludedAppSpec {
	specs := make([]darwin.ExcludedAppSpec, 0, len(dtos))
	for _, d := range dtos {
		specs = append(specs, darwin.ExcludedAppSpec{
			ID:                  d.ID,
			Enabled:             d.Enabled,
			DisplayName:         d.DisplayName,
			BundleID:            d.BundleID,
			BundlePath:          d.BundlePath,
			MatchScope:          d.MatchScope,
			TeamID:              d.TeamID,
			DNSMode:             d.DNSMode,
			IncludeSubprocesses: d.IncludeSubprocesses,
		})
	}
	return specs
}

func (a *DaemonApp) syncExcludedApps(next []ipc.ExcludedAppDTO) {
	a.mu.Lock()
	prev := a.excludedApps
	a.excludedApps = append([]ipc.ExcludedAppDTO(nil), next...)
	rtr := a.rtr
	tracker := a.appTracker
	a.mu.Unlock()

	if tracker == nil {
		return
	}

	prevEnabled := make(map[string]struct{}, len(prev))
	for _, d := range prev {
		if d.Enabled && d.ID != "" {
			prevEnabled[d.ID] = struct{}{}
		}
	}
	nextEnabled := make(map[string]struct{}, len(next))
	for _, d := range next {
		if d.Enabled && d.ID != "" {
			nextEnabled[d.ID] = struct{}{}
		}
	}

	tracker.UpdateSpecs(toExcludedAppSpecs(next))

	if rtr == nil {
		return
	}
	// Removed or disabled excluded apps: close their existing Direct TCP/UDP flows.
	for id := range prevEnabled {
		if _, stillOn := nextEnabled[id]; !stillOn {
			rtr.CloseFlowsByExcludedApp(id)
		}
	}
	// Newly added or enabled excluded apps: close existing VPN TCP/UDP flows for their PIDs.
	for id := range nextEnabled {
		if _, wasOn := prevEnabled[id]; !wasOn {
			rtr.CloseVPNFlowsForPIDs(tracker.PIDsForApp(id))
		}
	}
}

func (a *DaemonApp) HandleAppLifecycleHint(pid int, bundlePath string, launched bool) {
	if a.appTracker == nil {
		return
	}
	a.appTracker.HandleLifecycleHint(pid, bundlePath, launched)
}

func (a *DaemonApp) broadcastStatusAsync(ctx context.Context) {
	a.mu.Lock()
	srv := a.ipcSrv
	a.mu.Unlock()
	if srv == nil || srv.SubscriberCount() == 0 {
		return
	}
	srv.BroadcastStatus(a.GetStatus(ctx))
}

func isDNSPoisonMessage(msg string) bool {
	lower := strings.ToLower(msg)
	if strings.Contains(lower, "sinkhole") ||
		strings.Contains(lower, "poison") ||
		strings.Contains(lower, "errdnssinkholed") ||
		strings.Contains(lower, "blocked by isp") ||
		strings.Contains(lower, "10.10.34.") {
		return true
	}
	return strings.Contains(lower, "dns") &&
		(strings.Contains(lower, "hijack") || strings.Contains(lower, "spoof") || strings.Contains(lower, "filtered"))
}

func extractPoisonedDomain(msg string) string {
	fields := strings.Fields(msg)
	for i := 0; i+1 < len(fields); i++ {
		if strings.EqualFold(fields[i], "domain") {
			cand := strings.Trim(fields[i+1], ".,:;\"'()[]")
			if strings.Contains(cand, ".") {
				return strings.ToLower(cand)
			}
		}
	}
	return ""
}

func (a *DaemonApp) scanDNSPoisonLogs() (*string, []string) {
	entries := a.logs.Tail(80)
	a.poisonMu.Lock()
	defer a.poisonMu.Unlock()

	for _, e := range entries {
		id, err := strconv.ParseUint(e.ID, 10, 64)
		if err != nil || id <= a.lastPoisonLogID {
			continue
		}
		a.lastPoisonLogID = id
		isCandidate := strings.EqualFold(e.Component, "dns") ||
			strings.EqualFold(e.Level, "WARN") ||
			strings.EqualFold(e.Level, "ERROR")
		if !isCandidate || !isDNSPoisonMessage(e.Message) {
			continue
		}
		a.dnsPoisonNotice = e.Message
		if dom := extractPoisonedDomain(e.Message); dom != "" {
			found := false
			for i, existing := range a.poisonedDomains {
				if existing == dom {
					// Move to tail as most recently seen
					a.poisonedDomains = append(append(a.poisonedDomains[:i], a.poisonedDomains[i+1:]...), dom)
					found = true
					break
				}
			}
			if !found {
				if len(a.poisonedDomains) >= maxPoisonDomains {
					a.poisonedDomains = a.poisonedDomains[1:]
				}
				a.poisonedDomains = append(a.poisonedDomains, dom)
			}
		}
	}

	if a.dnsPoisonNotice == "" {
		return nil, nil
	}
	notice := a.dnsPoisonNotice
	var doms []string
	if len(a.poisonedDomains) > 0 {
		doms = append([]string(nil), a.poisonedDomains...)
	}
	return &notice, doms
}

func (a *DaemonApp) clearDNSPoisonNotice() {
	entries := a.logs.Tail(1)
	var latestID uint64
	if len(entries) > 0 {
		if id, err := strconv.ParseUint(entries[0].ID, 10, 64); err == nil {
			latestID = id
		}
	}
	a.poisonMu.Lock()
	if latestID > a.lastPoisonLogID {
		a.lastPoisonLogID = latestID
	}
	a.dnsPoisonNotice = ""
	a.poisonedDomains = nil
	a.poisonMu.Unlock()
}

func (a *DaemonApp) onDisarm() {
	a.mu.Lock()
	hadDNS := a.ephemeralDNSIP != ""
	a.ephemeralDNSIP = ""
	a.vpnTransitioning = false
	a.lastPhyIF = ""
	a.lastPhyGW = netip.Addr{}
	a.phyIfIdx = 0
	rtr := a.rtr
	dnsSrv := a.dnsSrv
	a.rtr = nil
	a.dnsSrv = nil
	a.utunFile = nil
	a.utunName = ""
	a.fakeCfg = dns.FakeIPConfig{}
	a.fakePool = nil
	a.mu.Unlock()
	if hadDNS {
		a.sm.MarkSelfDNSMutation()
	}
	// ClearEphemeralDNS + FlushSystemDNSCache already ran in StateMachine.Disable BEFORE onDisarm.
	// Tear down router/utunFile completely (kernel destroys utun8), then stop dnsSrv.
	if a.appTracker != nil {
		a.appTracker.SetFlowCounter(nil)
	}
	if rtr != nil {
		rtr.UpdateTarget(router.RouteTarget{})
		rtr.BumpVPNEpoch()
		rtr.BumpDirectEpoch()
		rtr.Close()
	}
	if dnsSrv != nil {
		dnsSrv.Stop()
	}
}

func (a *DaemonApp) GetStatus(_ context.Context) ipc.DaemonStatus {
	st, en, snap, utunName, fakeRange, lastErr, pfActive, pfInstalled := a.sm.Snapshot()
	a.mu.Lock()
	blockDoH := a.blockDoH
	a.mu.Unlock()

	ver := daemonVersion
	up := int(time.Since(a.startedAt).Seconds())
	pauseActive, pauseRem := a.sm.ReconnectPauseStatus()
	res := ipc.DaemonStatus{
		State:                      st,
		Enabled:                    en,
		ActiveVPN:                  snap.ActiveVPN,
		RuleCount:                  a.policy.EnabledRuleCount(),
		BlockDoH:                   blockDoH,
		StrictUnlisted:             a.policy.StrictUnlisted(),
		PFActive:                   pfActive,
		PFAnchorInstalled:          pfInstalled,
		LittleSnitchDetected:       snap.LittleSnitch,
		DaemonVersion:              &ver,
		UptimeSeconds:              &up,
		StrictKillSwitch:           a.sm.StrictKillSwitch(),
		TransitionGraceActive:      a.sm.TransitionGraceActive(),
		VPNDegraded:                a.sm.VPNDegraded(),
		VPNStalled:                 a.sm.VPNStalled(),
		ReconnectPauseActive:       pauseActive,
		ReconnectPauseRemainingSec: pauseRem,
		VPNBlockAlert:              a.sm.VPNBlockAlert(),
	}
	a.mu.Lock()
	dohRes := a.dohRes
	a.mu.Unlock()
	if dohRes != nil && dohRes.IsEncryptedDegraded() {
		res.EncryptedDNSDegraded = true
		w := "Encrypted DNS (DoH/DoT) resolvers are unreachable; foreign direct lookups are failing closed."
		res.DNSWarning = &w
	}
	if snap.PhysicalIF != "" {
		pif := snap.PhysicalIF
		res.PhysicalInterface = &pif
	}
	if snap.PhysicalGateway.IsValid() {
		pgw := snap.PhysicalGateway.String()
		res.PhysicalGateway = &pgw
	}
	if utunName != "" {
		u := utunName
		res.UtunName = &u
	}
	if fakeRange != "" {
		fr := fakeRange
		res.FakeIPRange = &fr
	}
	if lastErr != "" {
		le := lastErr
		res.LastError = &le
	}
	if en {
		notice, doms := a.scanDNSPoisonLogs()
		res.DNSPoisonNotice = notice
		res.PoisonedDomains = doms
	}
	if a.appTracker != nil {
		rawStatuses := a.appTracker.Statuses()
		if len(rawStatuses) > 0 {
			out := make([]ipc.ExcludedAppRuntimeStatus, 0, len(rawStatuses))
			for _, s := range rawStatuses {
				out = append(out, ipc.ExcludedAppRuntimeStatus{
					AppID:       s.AppID,
					State:       s.State,
					ActivePIDs:  s.ActivePIDs,
					DirectFlows: s.DirectFlows,
					MRUHits:     s.MRUHits,
					MRUMisses:   s.MRUMisses,
					LastError:   s.LastError,
				})
			}
			res.ExcludedAppStatuses = out
		}
	}
	return res
}

func (a *DaemonApp) takePendingExcludedAppsLocked() ([]ipc.ExcludedAppDTO, uint64, bool) {
	if a.pendingExcludedSeq <= a.appliedExcludedSeq {
		return nil, 0, false
	}
	next := append([]ipc.ExcludedAppDTO(nil), a.pendingExcludedApps...)
	seq := a.pendingExcludedSeq
	a.pendingExcludedApps = nil
	return next, seq, true
}

func (a *DaemonApp) ApplyRuntimeOptions(_ context.Context, opts ipc.RuntimeOptions) error {
	a.rpcMu.Lock()
	defer a.rpcMu.Unlock()

	a.mu.Lock()
	dohURL := a.customDoHURL
	dotHost := a.customDoTHost
	bootstrapIP := a.customDoHBootstrapIP
	if opts.CustomDoHURL != nil {
		dohURL = strings.TrimSpace(*opts.CustomDoHURL)
	}
	if opts.CustomDoTHost != nil {
		dotHost = strings.TrimSpace(*opts.CustomDoTHost)
	}
	if opts.CustomDoHBootstrapIP != nil {
		if ip, perr := netip.ParseAddr(strings.TrimSpace(bootstrapIP)); perr == nil {
			a.sm.SetCustomDoHBootstrapIP(ip)
		} else {
			a.sm.SetCustomDoHBootstrapIP(netip.Addr{})
		}
		bootstrapIP = strings.TrimSpace(*opts.CustomDoHBootstrapIP)
	}
	dohRes := a.dohRes
	dnsSrv := a.dnsSrv
	a.mu.Unlock()

	if dohRes != nil {
		if err := dohRes.SetCustomEncryptedUpstreams(dohURL, dotHost, bootstrapIP); err != nil {
			return err
		}
	}

	if opts.StrictKillSwitch != nil {
		a.sm.SetStrictKillSwitch(*opts.StrictKillSwitch)
	}
	if opts.CustomProxyPort != nil {
		a.sm.SetCustomProxyPort(*opts.CustomProxyPort)
	}

	a.mu.Lock()
	if opts.CustomDoHURL != nil {
		a.customDoHURL = dohURL
	}
	if opts.CustomDoTHost != nil {
		a.customDoTHost = dotHost
	}
	if opts.CustomDoHBootstrapIP != nil {
		if ip, perr := netip.ParseAddr(strings.TrimSpace(bootstrapIP)); perr == nil {
			a.sm.SetCustomDoHBootstrapIP(ip)
		} else {
			a.sm.SetCustomDoHBootstrapIP(netip.Addr{})
		}
		a.customDoHBootstrapIP = bootstrapIP
	}
	if opts.VPNBypassDomains != nil {
		a.vpnBypassDomains = append([]string(nil), opts.VPNBypassDomains...)
	}
	if opts.ExcludedApps != nil {
		a.pendingExcludedApps = append([]ipc.ExcludedAppDTO(nil), opts.ExcludedApps...)
		a.pendingExcludedSeq++
	}
	vpnDNSModeChanged := false
	nextVPNDNSMode := a.vpnDNSMode
	if opts.VPNDNSMode != nil {
		raw := strings.TrimSpace(*opts.VPNDNSMode)
		if raw != "" && raw != a.vpnDNSMode {
			a.vpnDNSMode = raw
			nextVPNDNSMode = raw
			vpnDNSModeChanged = true
		}
	}
	bypassDoms := append([]string(nil), a.vpnBypassDomains...)
	cachePath := a.bypassCachePath
	cachedDiscoveredCount := len(a.autonomousBypass.Domains)
	a.mu.Unlock()

	if opts.CustomDoHBootstrapIP != nil {
		if ip, perr := netip.ParseAddr(strings.TrimSpace(bootstrapIP)); perr == nil {
			a.sm.SetCustomDoHBootstrapIP(ip)
		} else {
			a.sm.SetCustomDoHBootstrapIP(netip.Addr{})
		}
		a.syncDoHPinnedIPs(bootstrapIP)
	}
	if opts.DiscoveredVPNBypassDomains != nil {
		scanOK := true
		if opts.VPNBypassScanOK != nil {
			scanOK = *opts.VPNBypassScanOK
		}
		cacheKept := false
		if !scanOK {
			// Preserve last-known-good 0600 cache when UI scan reports permission/read failure.
			cacheKept = true
			a.logs.Warn("dns", "discovered VPN bypass scanOK=false; preserving cached %d domains (userBypass=%d discoveredBypass=%d scanOK=false cacheKept=true)",
				cachedDiscoveredCount, len(bypassDoms), len(opts.DiscoveredVPNBypassDomains))
		} else {
			valid, rejected := validateDiscoveredBypassDomains(opts.DiscoveredVPNBypassDomains)
			if cachePath != "" {
				if err := writeBypassCacheAtomic(cachePath, valid); err != nil {
					a.logs.Warn("dns", "failed to write validated bypass cache %s: %v", cachePath, err)
				}
			}
			a.mu.Lock()
			a.autonomousBypass.Domains = valid
			a.bypassCacheSeededByUI = true
			eps := a.autonomousBypass
			dnsSrv = a.dnsSrv
			a.mu.Unlock()
			if dnsSrv != nil {
				dnsSrv.SetAutonomousVPNBypassEndpoints(eps)
			}
			a.logs.Info("dns", "updated VPN bypass cache: userBypass=%d discoveredBypass=%d rejected=%d scanOK=%v cacheKept=%v",
				len(bypassDoms), len(valid), rejected, scanOK, cacheKept)
		}
	} else if opts.VPNBypassDomains != nil || opts.VPNBypassScanOK != nil {
		scanOK := true
		if opts.VPNBypassScanOK != nil {
			scanOK = *opts.VPNBypassScanOK
		}
		a.logs.Info("dns", "runtime bypass options: userBypass=%d discoveredBypass=%d scanOK=%v cacheKept=%v",
			len(bypassDoms), cachedDiscoveredCount, scanOK, !scanOK)
	}

	if dnsSrv != nil && opts.VPNBypassDomains != nil {
		dnsSrv.SetVPNBypassDomains(bypassDoms)
	}
	if vpnDNSModeChanged {
		if dnsSrv != nil {
			dnsSrv.SetVPNDNSMode(nextVPNDNSMode)
			darwin.FlushSystemDNSCache()
		}
		a.logs.Info("dns", "vpnDNSMode updated to %s", nextVPNDNSMode)
	}
	return nil
}

func (a *DaemonApp) Enable(ctx context.Context, rules []policy.Rule, blockDoH, strictUnlisted bool) (ipc.DaemonStatus, error) {
	a.rpcMu.Lock()
	defer a.rpcMu.Unlock()

	if err := a.policy.Update(rules, strictUnlisted); err != nil {
		return a.GetStatus(ctx), err
	}
	a.mu.Lock()
	a.blockDoH = blockDoH
	a.lastRules = append([]policy.Rule(nil), rules...)
	rtr := a.rtr
	nextApps, appSeq, syncApps := a.takePendingExcludedAppsLocked()
	a.mu.Unlock()
	a.seedOrRefreshAutonomousBypass()
	if syncApps {
		a.syncExcludedApps(nextApps)
		a.mu.Lock()
		if appSeq > a.appliedExcludedSeq {
			a.appliedExcludedSeq = appSeq
		}
		a.mu.Unlock()
	}
	if strictUnlisted && len(rules) > 0 {
		hasVPNRule := false
		for _, r := range rules {
			if r.Enabled && r.Action == policy.ActionVPN {
				hasVPNRule = true
				break
			}
		}
		if !hasVPNRule {
			a.logs.Warn("policy", "[WARN] strictUnlisted enabled with %d rules and zero ActionVPN rules — unlisted domains will be blocked (allowlist-only blackout)", len(rules))
		}
	}
	st, _, _, _, _, _, _, _ := a.sm.Snapshot()
	a.logs.Info("ipc", "enable: rules=%d blockDoH=%v strictUnlisted=%v strictKillSwitch=%v state=%s epoch=%d", len(rules), blockDoH, strictUnlisted, a.sm.StrictKillSwitch(), st, a.sm.PolicyEpoch())
	a.sm.Enable(ctx)
	if rtr != nil {
		rtr.PopulateResetTargets(rules)
	}
	return a.GetStatus(ctx), nil
}

func (a *DaemonApp) Disable(ctx context.Context) (ipc.DaemonStatus, error) {
	a.logs.Info("ipc", "disable requested")
	a.clearDNSPoisonNotice()
	err := a.sm.DisableWithError(ctx)
	return a.GetStatus(ctx), err
}

func (a *DaemonApp) PauseKillSwitch(ctx context.Context, durationSeconds int) (ipc.DaemonStatus, error) {
	a.logs.Info("ipc", "pause_kill_switch requested (%ds)", durationSeconds)
	a.sm.PauseKillSwitch(ctx, time.Duration(durationSeconds)*time.Second)
	return a.GetStatus(ctx), nil
}

func (a *DaemonApp) ApplyRules(ctx context.Context, rules []policy.Rule, blockDoH bool) (ipc.DaemonStatus, error) {
	a.rpcMu.Lock()
	defer a.rpcMu.Unlock()

	// Hot-reload policy snapshot & blockDoH without tearing down unrelated connections or utun_dr
	if err := a.policy.Update(rules, a.policy.StrictUnlisted()); err != nil {
		return a.GetStatus(ctx), err
	}
	a.mu.Lock()
	a.blockDoH = blockDoH
	a.lastRules = append([]policy.Rule(nil), rules...)
	nextApps, appSeq, syncApps := a.takePendingExcludedAppsLocked()
	var (
		bumpDNSIP    string
		target       router.RouteTarget
		updateTarget bool
	)
	rtr := a.rtr
	if rtr != nil {
		_, enabled, snap, _, _, _, _, _ := a.sm.Snapshot()
		target = a.buildRouteTargetLocked(snap, blockDoH)
		updateTarget = true
		if enabled && a.fakeCfg.GatewayIP.IsValid() {
			bumpDNSIP = a.fakeCfg.GatewayIP.String()
			a.ephemeralDNSIP = bumpDNSIP
		}
	}
	a.mu.Unlock()
	if updateTarget && rtr != nil {
		rtr.UpdateTarget(target)
	}
	if syncApps {
		a.syncExcludedApps(nextApps)
		a.mu.Lock()
		if appSeq > a.appliedExcludedSeq {
			a.appliedExcludedSeq = appSeq
		}
		a.mu.Unlock()
	}
	if rtr != nil {
		rtr.PopulateResetTargets(rules)
		rtr.EvictChangedFlows(a.policy)
	}
	if bumpDNSIP != "" {
		a.sm.MarkSelfDNSMutation()
		_ = darwin.SetEphemeralDNS(bumpDNSIP)
		darwin.FlushSystemDNSCache()
	}
	a.logs.Info("ipc", "hot-reloaded rules=%d blockDoH=%v", len(rules), blockDoH)
	return a.GetStatus(ctx), nil
}

func (a *DaemonApp) GetLogs(_ context.Context, limit int) ipc.DaemonLogsResult {
	return ipc.DaemonLogsResult{Entries: a.logs.Tail(limit)}
}

func (a *DaemonApp) SetUIActive(ctx context.Context, active bool) {
	a.sm.SetUIActive(active)
	if active {
		a.sm.RefreshOnDemand(ctx)
	}
}

func (a *DaemonApp) SelfUninstall(ctx context.Context, removeUserData bool) (ipc.DaemonUninstallResult, error) {
	a.logs.Info("uninstall", "self_uninstall requested (removeUserData=%v)", removeUserData)
	a.sm.Disable(ctx)

	p := a.uninstallPaths
	removeIfNonEmpty := func(path string) {
		if path != "" {
			_ = os.Remove(path)
		}
	}
	removeAllIfNonEmpty := func(path string) {
		if path != "" {
			_ = os.RemoveAll(path)
		}
	}

	removeIfNonEmpty(p.LaunchDaemonPlist)
	removeIfNonEmpty(p.DaemonBinary)
	removeIfNonEmpty(p.EgressBinary)
	removeIfNonEmpty(p.NewsyslogConf)
	removeAllIfNonEmpty(p.AppBundle)
	if removeUserData {
		removeAllIfNonEmpty(p.SystemSupportDir)
	}

	msg := "DirectRoute daemon, helper tools, and network state removed"
	a.shutdownOnce.Do(func() {
		go func() {
			time.Sleep(150 * time.Millisecond)
			removeAllIfNonEmpty(p.SocketDir)
			if os.Geteuid() == 0 {
				uctx, ucancel := context.WithTimeout(context.Background(), 15*time.Second)
				_ = exec.CommandContext(uctx, "/bin/launchctl", "bootout", "system/co.directroute.daemon").Run()
				ucancel()
			}
			close(a.shutdownCh)
		}()
	})
	return ipc.DaemonUninstallResult{Uninstalled: true, Message: &msg}, nil
}

func (a *DaemonApp) ProbeDirectURL(ctx context.Context, rawURL string) (egress.ProbeResult, error) {
	if a.prober == nil {
		return egress.ProbeResult{}, errors.New("direct prober unavailable")
	}
	return a.prober.ProbeHTML(ctx, rawURL)
}

func (a *DaemonApp) ProbeDirectSameHostCSS(ctx context.Context, host string, urls []string) (egress.ProbeCSSResult, error) {
	if a.prober == nil {
		return egress.ProbeCSSResult{}, errors.New("direct prober unavailable")
	}
	return a.prober.ProbeSameHostCSS(ctx, host, urls)
}

func (a *DaemonApp) StartCapture(_ context.Context, cfg capture.StartConfig) (capture.StartResult, error) {
	if a.captureMgr == nil {
		return capture.StartResult{}, errors.New("capture manager unavailable")
	}
	_, enabled, snap, _, _, _, _, _ := a.sm.Snapshot()
	a.mu.Lock()
	transitioning := a.vpnTransitioning
	a.mu.Unlock()
	vpnUp, ksEngaged := a.tempApexGateState(enabled, transitioning, snap)
	a.policy.SetTempApexGate(vpnUp, ksEngaged)
	return a.captureMgr.Start(cfg)
}

func (a *DaemonApp) PollCapture(_ context.Context) capture.PollResult {
	if a.captureMgr == nil {
		return capture.PollResult{Phase: capture.PhaseIdle, Observations: []capture.Observation{}}
	}
	return a.captureMgr.Poll()
}

func (a *DaemonApp) PollCaptureSession(_ context.Context, sessionID string) (capture.PollResult, error) {
	if a.captureMgr == nil {
		return capture.PollResult{Phase: capture.PhaseIdle, Observations: []capture.Observation{}}, nil
	}
	return a.captureMgr.PollSession(sessionID)
}

func (a *DaemonApp) StopCapture(_ context.Context) capture.PollResult {
	if a.captureMgr == nil {
		return capture.PollResult{Phase: capture.PhaseIdle, Observations: []capture.Observation{}}
	}
	return a.captureMgr.Stop("stopped_by_user")
}

func (a *DaemonApp) StopCaptureSession(_ context.Context, sessionID string) (capture.PollResult, error) {
	if a.captureMgr == nil {
		return capture.PollResult{Phase: capture.PhaseIdle, Observations: []capture.Observation{}}, nil
	}
	return a.captureMgr.StopSession(sessionID, "stopped_by_user")
}

func (a *DaemonApp) Close(ctx context.Context) {
	if a.captureMgr != nil {
		a.captureMgr.Close()
	}
	if a.prober != nil {
		a.prober.Close()
	}
	a.policy.ClearTempApexDirect()
	a.appBroadcastMu.Lock()
	if a.appBroadcastTimer != nil {
		a.appBroadcastTimer.Stop()
		a.appBroadcastTimer = nil
	}
	a.appBroadcastMu.Unlock()
	if a.appTracker != nil {
		a.appTracker.Stop()
	}
	a.sm.StopWatcher()
	// Normal SIGTERM / restart must NOT release pf.token (only explicit Disable/SelfUninstall calls ReleaseToken).
	a.sm.Shutdown(ctx)

	a.mu.Lock()
	rtr := a.rtr
	dnsSrv := a.dnsSrv
	a.rtr = nil
	a.dnsSrv = nil
	a.utunFile = nil
	a.mu.Unlock()

	if dnsSrv != nil {
		dnsSrv.Stop()
	}
	if rtr != nil {
		rtr.Close()
	}
	if a.egressCli != nil {
		_ = a.egressCli.Close()
	}
}

func resolveEgressPath(flagPath string) string {
	if flagPath != "" {
		return flagPath
	}
	if _, err := os.Stat(defaultEgressPath); err == nil {
		return defaultEgressPath
	}
	if exe, err := os.Executable(); err == nil {
		beside := filepath.Join(filepath.Dir(exe), "direct-egress")
		if _, err := os.Stat(beside); err == nil {
			return beside
		}
	}
	return defaultEgressPath
}

func writePIDFile(path string, pid int) error {
	if path == "" {
		return nil
	}
	dir := filepath.Dir(path)
	if info, err := os.Lstat(dir); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing symlinked pid directory %s", dir)
		}
	} else if os.IsNotExist(err) {
		if mkErr := os.MkdirAll(dir, 0o755); mkErr != nil {
			return mkErr
		}
	} else {
		return err
	}

	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing symlinked pid file %s", path)
	}

	tmp, err := os.CreateTemp(dir, ".directrouted.pid.*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := fmt.Fprintf(tmp, "%d\n", pid); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func removePIDFile(path string, pid int) {
	if path == "" {
		return
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	if strings.TrimSpace(string(data)) == strconv.Itoa(pid) {
		_ = os.Remove(path)
	}
}

func reopenStderrLog(logPath string) error {
	if logPath == "" {
		return fmt.Errorf("empty log path")
	}
	dir := filepath.Dir(logPath)
	if info, err := os.Lstat(dir); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing symlinked log directory %s", dir)
		}
	} else {
		return err
	}
	fd, err := syscall.Open(logPath, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_APPEND|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o644)
	if err != nil {
		return err
	}
	dupErr := syscall.Dup2(fd, 2)
	if fd != 2 {
		_ = syscall.Close(fd)
	}
	return dupErr
}

func runCleanup(ctx context.Context) error {
	app, err := NewDaemonApp("", defaultUninstallPaths())
	if err != nil {
		return err
	}
	app.StartupSweep(ctx)
	app.Close(ctx)
	return nil
}

func main() {
	debug.SetMemoryLimit(160 << 20) // 160 MiB cap for Haswell 2-core hosts
	debug.SetGCPercent(100)

	sockFlag := flag.String("socket", ipc.DefaultSocketPath, "Unix control socket path")
	egressFlag := flag.String("egress", "", "Path to direct-egress helper")
	cleanupFlag := flag.Bool("cleanup", false, "Clean orphaned DirectRoute network state and exit")
	flag.Parse()

	// Fail closed in production if app CDHash is not pinned at build time
	authCfg, err := darwin.ParsePinnedCDHash(pinnedAppCDHash, false)
	if err != nil {
		fmt.Fprintf(os.Stderr, "directrouted: fatal security config: %v\n", err)
		os.Exit(1)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if *cleanupFlag {
		if err := runCleanup(ctx); err != nil {
			fmt.Fprintf(os.Stderr, "directrouted: cleanup failed: %v\n", err)
			os.Exit(1)
		}
		os.Exit(0)
	}

	app, err := NewDaemonApp(resolveEgressPath(*egressFlag), defaultUninstallPaths())
	if err != nil {
		fmt.Fprintf(os.Stderr, "directrouted: init failed: %v\n", err)
		os.Exit(1)
	}
	app.StartupSweep(ctx)
	app.seedOrRefreshAutonomousBypass()

	pm := darwin.NewPowerMonitor(func(ev darwin.PowerEvent) {
		app.sm.OnPowerEvent(ctx, ev)
	})
	if err := pm.Start(); err != nil {
		app.logs.Warn("power", "IORegisterForSystemPower unavailable: %v", err)
	}
	defer pm.Stop()

	app.sm.StartWatcher(ctx)
	if app.appTracker != nil {
		app.appTracker.Start(ctx)
	}

	srv := ipc.NewServer(*sockFlag, authCfg, app, app.logs)
	app.SetIPCServer(srv)
	if err := srv.Start(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "directrouted: ipc listen failed: %v\n", err)
		os.Exit(1)
	}

	isSystemDaemon := os.Geteuid() == 0 && *sockFlag == ipc.DefaultSocketPath
	if isSystemDaemon {
		pid := os.Getpid()
		if err := writePIDFile(defaultPIDFile, pid); err != nil {
			app.logs.Warn("daemon", "failed to write pid file %s: %v", defaultPIDFile, err)
		} else {
			defer removePIDFile(defaultPIDFile, pid)
		}
	}

	sigCh := make(chan os.Signal, 4)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(sigCh)

signalLoop:
	for {
		select {
		case sig := <-sigCh:
			if sig == syscall.SIGHUP {
				if isSystemDaemon {
					if err := reopenStderrLog(defaultErrLogPath); err != nil {
						app.logs.Warn("daemon", "SIGHUP stderr log reopen failed: %v", err)
					} else {
						app.logs.Info("daemon", "reopened stderr log %s after SIGHUP", defaultErrLogPath)
					}
				}
				continue
			}
			break signalLoop
		case <-app.shutdownCh:
			break signalLoop
		}
	}

	srv.Stop()
	app.Close(context.Background())
}
