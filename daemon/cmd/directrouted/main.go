package main

import (
	"context"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"sync"
	"syscall"
	"time"

	"co.directroute/daemon/internal/darwin"
	"co.directroute/daemon/internal/dns"
	"co.directroute/daemon/internal/egress"
	"co.directroute/daemon/internal/ipc"
	"co.directroute/daemon/internal/logbuf"
	"co.directroute/daemon/internal/netcontrol"
	"co.directroute/daemon/internal/policy"
	"co.directroute/daemon/internal/router"
)

const (
	defaultEgressPath = "/Library/PrivilegedHelperTools/direct-egress"
	daemonVersion     = "1.0.1"
)

// Set at link time via -ldflags "-X main.pinnedAppCDHash=<40hex>"
var pinnedAppCDHash = ""

type UninstallPaths struct {
	LaunchDaemonPlist string
	DaemonBinary      string
	EgressBinary      string
	SocketDir         string
	AppBundle         string
	SystemSupportDir  string
}

func defaultUninstallPaths() UninstallPaths {
	return UninstallPaths{
		LaunchDaemonPlist: "/Library/LaunchDaemons/co.directroute.daemon.plist",
		DaemonBinary:      "/Library/PrivilegedHelperTools/co.directroute.daemon",
		EgressBinary:      defaultEgressPath,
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

	egressCli *egress.Client
	utunFile  *os.File
	utunName  string

	mu             sync.Mutex
	blockDoH       bool
	lastRules      []policy.Rule
	fakeCfg        dns.FakeIPConfig
	fakePool       *dns.FakeIPPool
	dohRes         *dns.PhysicalDoHResolver
	dnsSrv         *dns.Server
	rtr            *router.Router
	phyIfIdx       uint32
	lastPhyIF      string
	lastPhyGW      netip.Addr
	ephemeralDNSIP string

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
	if eg == nil || idx == 0 {
		return nil, fmt.Errorf("physical egress unavailable")
	}
	return eg.DialTCP(ctx, idx, dst, timeout)
}

func (a directDialAdapter) DialUDPDirect(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
	a.app.mu.Lock()
	idx := a.app.phyIfIdx
	eg := a.app.egressCli
	a.app.mu.Unlock()
	if eg == nil || idx == 0 {
		return nil, fmt.Errorf("physical egress unavailable")
	}
	return eg.DialUDP(ctx, idx, dst)
}

func NewDaemonApp(egressPath string, uPaths UninstallPaths) (*DaemonApp, error) {
	pol, err := policy.NewEngine(nil, false)
	if err != nil {
		return nil, err
	}
	logs := logbuf.New(1000)
	routes := netcontrol.NewRouteManager(nil)
	pf := netcontrol.NewPFCoordinator(nil)

	app := &DaemonApp{
		startedAt:      time.Now(),
		logs:           logs,
		policy:         pol,
		routes:         routes,
		pf:             pf,
		blockDoH:       true,
		uninstallPaths: uPaths,
		shutdownCh:     make(chan struct{}),
	}

	if egressPath != "" {
		if cli, err := egress.NewClient(egressPath); err == nil {
			app.egressCli = cli
		} else {
			logs.Warn("egress", "failed to start direct-egress (%s): %v", egressPath, err)
		}
	}

	app.sm = netcontrol.NewStateMachine(routes, pf, logs, app.onArm, app.onDisarm)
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
		VPNPIDs:         append([]int(nil), snap.VPNPIDs...),
		ProxyPort:       proxyPort,
		ProxyPID:        snap.ProxyPID,
		BlockDoH:        blockDoH,
		FakeDNSIP:       a.fakeCfg.GatewayIP,
		OnProxyPeerDiscovered: func(peerIP netip.Addr) {
			a.routes.AddProxyPeerExemption(context.Background(), peerIP, phyIF, phyGW)
		},
	}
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
	_ = darwin.SetInterfaceMTU(a.utunName, router.UTUNMTU)

	phyChanged := snap.PhysicalIF != a.lastPhyIF || snap.PhysicalGateway != a.lastPhyGW
	if phyChanged {
		a.lastPhyIF = snap.PhysicalIF
		a.lastPhyGW = snap.PhysicalGateway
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
		if a.dohRes == nil {
			a.dohRes = dns.NewPhysicalDoHResolver(directDialAdapter{app: a}, snap.PhysicalDNS)
		}
		a.dnsSrv = dns.NewServer(a.policy, a.fakePool, a.dohRes, a.logs)
		dnsChanged = true
	}

	if a.dohRes != nil {
		a.dohRes.SetPhysicalDNS(snap.PhysicalDNS)
		if phyChanged {
			a.dohRes.ResetBreakers()
			a.dohRes.ClearCache()
		}
	}

	if _, err := a.routes.ConfigureUTUN(context.Background(), a.utunName, a.fakeCfg.GatewayIP, a.fakeCfg.PeerIP, a.fakeCfg.Prefix, router.UTUNMTU); err != nil {
		return fmt.Errorf("configure utun %s: %w", a.utunName, err)
	}

	a.phyIfIdx = snap.PhysicalIfIndex
	a.dnsSrv.SetHasPhysicalIPv6(snap.HasPhysicalIPv6)

	newRouter := false
	if a.rtr == nil {
		rtr, err := router.NewRouter(a.utunFile, a.policy, a.fakePool, a.dnsSrv, a.egressCli, a.pf, a.logs)
		if err != nil {
			return err
		}
		a.rtr = rtr
		a.rtr.Start()
		newRouter = true
	} else if dnsChanged {
		a.rtr.UpdateFakePool(a.fakePool, a.dnsSrv)
	}

	if newRouter || dnsChanged {
		if err := a.dnsSrv.Start(net.JoinHostPort(a.fakeCfg.GatewayIP.String(), "53")); err != nil {
			a.logs.Warn("dns", "host socket listener on %s:53 failed (utun fallback active): %v", a.fakeCfg.GatewayIP, err)
		}
	}

	a.rtr.UpdateTarget(a.buildRouteTargetLocked(snap, a.blockDoH))
	wasArmed := a.ephemeralDNSIP != ""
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
		darwin.FlushSystemDNSCache()
		a.sm.MarkSelfDNSMutation()
	}
	return nil
}

func (a *DaemonApp) onDisarm() {
	a.mu.Lock()
	hadDNS := a.ephemeralDNSIP != ""
	a.ephemeralDNSIP = ""
	a.mu.Unlock()
	if hadDNS {
		a.sm.MarkSelfDNSMutation()
	}
	_ = darwin.ClearEphemeralDNS()
}

func (a *DaemonApp) GetStatus(_ context.Context) ipc.DaemonStatus {
	st, en, snap, utunName, fakeRange, lastErr, pfActive, pfInstalled := a.sm.Snapshot()
	a.mu.Lock()
	blockDoH := a.blockDoH
	a.mu.Unlock()

	ver := daemonVersion
	up := int(time.Since(a.startedAt).Seconds())
	res := ipc.DaemonStatus{
		State:                st,
		Enabled:              en,
		ActiveVPN:            snap.ActiveVPN,
		RuleCount:            a.policy.EnabledRuleCount(),
		BlockDoH:             blockDoH,
		StrictUnlisted:       a.policy.StrictUnlisted(),
		PFActive:             pfActive,
		PFAnchorInstalled:    pfInstalled,
		LittleSnitchDetected: snap.LittleSnitch,
		DaemonVersion:        &ver,
		UptimeSeconds:        &up,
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
	return res
}

func (a *DaemonApp) Enable(ctx context.Context, rules []policy.Rule, blockDoH, strictUnlisted bool) (ipc.DaemonStatus, error) {
	if err := a.policy.Update(rules, strictUnlisted); err != nil {
		return a.GetStatus(ctx), err
	}
	a.mu.Lock()
	a.blockDoH = blockDoH
	a.lastRules = append([]policy.Rule(nil), rules...)
	a.ephemeralDNSIP = ""
	rtr := a.rtr
	a.mu.Unlock()
	a.logs.Info("ipc", "enable: rules=%d blockDoH=%v strict=%v", len(rules), blockDoH, strictUnlisted)
	a.sm.Enable(ctx)
	if rtr != nil {
		rtr.PopulateResetTargets(rules)
	}
	return a.GetStatus(ctx), nil
}

func (a *DaemonApp) Disable(ctx context.Context) (ipc.DaemonStatus, error) {
	a.logs.Info("ipc", "disable requested")
	a.sm.Disable(ctx)
	return a.GetStatus(ctx), nil
}

func (a *DaemonApp) ApplyRules(ctx context.Context, rules []policy.Rule, blockDoH bool) (ipc.DaemonStatus, error) {
	// Hot-reload policy snapshot & blockDoH without tearing down unrelated connections or utun_dr
	if err := a.policy.Update(rules, a.policy.StrictUnlisted()); err != nil {
		return a.GetStatus(ctx), err
	}
	a.mu.Lock()
	a.blockDoH = blockDoH
	a.lastRules = append([]policy.Rule(nil), rules...)
	var bumpDNSIP string
	rtr := a.rtr
	if rtr != nil {
		_, enabled, snap, _, _, _, _, _ := a.sm.Snapshot()
		rtr.UpdateTarget(a.buildRouteTargetLocked(snap, blockDoH))
		if enabled && a.fakeCfg.GatewayIP.IsValid() {
			bumpDNSIP = a.fakeCfg.GatewayIP.String()
			a.ephemeralDNSIP = bumpDNSIP
		}
	}
	a.mu.Unlock()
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
				uctx, ucancel := context.WithTimeout(context.Background(), 2*time.Second)
				_ = exec.CommandContext(uctx, "/bin/launchctl", "bootout", "system/co.directroute.daemon").Run()
				ucancel()
			}
			close(a.shutdownCh)
		}()
	})
	return ipc.DaemonUninstallResult{Uninstalled: true, Message: &msg}, nil
}

func (a *DaemonApp) Close(ctx context.Context) {
	a.sm.StopWatcher()
	a.sm.Disable(ctx)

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
	debug.SetGCPercent(50)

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

	pm := darwin.NewPowerMonitor(func(ev darwin.PowerEvent) {
		app.sm.OnPowerEvent(ctx, ev)
	})
	if err := pm.Start(); err != nil {
		app.logs.Warn("power", "IORegisterForSystemPower unavailable: %v", err)
	}
	defer pm.Stop()

	app.sm.StartWatcher(ctx)

	srv := ipc.NewServer(*sockFlag, authCfg, app, app.logs)
	if err := srv.Start(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "directrouted: ipc listen failed: %v\n", err)
		os.Exit(1)
	}

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case <-sigCh:
	case <-app.shutdownCh:
	}

	srv.Stop()
	app.Close(context.Background())
}
