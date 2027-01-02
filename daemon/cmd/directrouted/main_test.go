package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"

	"co.directroute/daemon/internal/darwin"
	"co.directroute/daemon/internal/dns"
	"co.directroute/daemon/internal/ipc"
	"co.directroute/daemon/internal/netcontrol"
	"co.directroute/daemon/internal/policy"
)

func TestProductionCDHashPinFailClosed(t *testing.T) {
	// pinnedAppCDHash default is empty -> must fail closed when allowDevInTests=false
	if _, err := darwin.ParsePinnedCDHash(pinnedAppCDHash, false); err == nil {
		t.Fatal("expected empty pinnedAppCDHash to fail closed in production mode")
	}
	if _, err := darwin.ParsePinnedCDHash("DEV_UNPINNED", false); err == nil {
		t.Fatal("expected DEV_UNPINNED to fail closed in production mode")
	}
}

func TestDaemonAppHotReloadAndSelfUninstall(t *testing.T) {
	tmp := t.TempDir()
	plist := filepath.Join(tmp, "co.directroute.daemon.plist")
	bin := filepath.Join(tmp, "co.directroute.daemon")
	eg := filepath.Join(tmp, "direct-egress")
	nsConf := filepath.Join(tmp, "co.directroute.conf")
	appDir := filepath.Join(tmp, "DirectRoute.app")
	supDir := filepath.Join(tmp, "DirectRoute3")

	_ = os.WriteFile(plist, []byte("plist"), 0o644)
	_ = os.WriteFile(bin, []byte("bin"), 0o755)
	_ = os.WriteFile(eg, []byte("eg"), 0o755)
	_ = os.WriteFile(nsConf, []byte("newsyslog"), 0o644)
	_ = os.MkdirAll(appDir, 0o755)
	_ = os.MkdirAll(supDir, 0o755)

	app, err := NewDaemonApp("", UninstallPaths{
		LaunchDaemonPlist: plist,
		DaemonBinary:      bin,
		EgressBinary:      eg,
		NewsyslogConf:     nsConf,
		AppBundle:         appDir,
		SystemSupportDir:  supDir,
	})
	if err != nil {
		t.Fatalf("NewDaemonApp: %v", err)
	}
	defer app.Close(context.Background())

	ctx := context.Background()
	st0 := app.GetStatus(ctx)
	if st0.State != "standby" || st0.Enabled {
		t.Fatalf("expected initial standby disabled state, got %+v", st0)
	}

	rules := []policy.Rule{
		{ID: "1", Target: "shaparak.ir", Action: policy.ActionDirect, Kind: policy.KindExact, Enabled: true, Group: "Bank"},
	}
	st1, err := app.ApplyRules(ctx, rules, false)
	if err != nil || st1.RuleCount != 1 || st1.BlockDoH {
		t.Fatalf("ApplyRules hot-reload failed: st=%+v err=%v", st1, err)
	}

	res, err := app.SelfUninstall(ctx, true)
	if err != nil || !res.Uninstalled {
		t.Fatalf("SelfUninstall failed: res=%+v err=%v", res, err)
	}
	for _, p := range []string{plist, bin, eg, nsConf, appDir, supDir} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("expected %s to be removed by SelfUninstall", p)
		}
	}
}

func TestRunCleanupMode(t *testing.T) {
	if err := runCleanup(context.Background()); err != nil {
		t.Fatalf("runCleanup failed: %v", err)
	}
}

func TestVersionAndDNSPoisonStatusNotice(t *testing.T) {
	if daemonVersion != "1.5.2" {
		t.Fatalf("expected daemonVersion 1.5.2, got %s", daemonVersion)
	}
	app, err := NewDaemonApp("", UninstallPaths{})
	if err != nil {
		t.Fatalf("NewDaemonApp: %v", err)
	}
	defer app.Close(context.Background())

	ctx := context.Background()
	app.logs.Warn("dns", "dns: domain youtube.com poisoned/blocked by ISP DNS — failing closed without VPN fallback")
	// Even when disabled, scanDNSPoisonLogs only surfaces while enabled.
	stOff := app.GetStatus(ctx)
	if stOff.DNSPoisonNotice != nil {
		t.Fatalf("expected nil DNSPoisonNotice when disabled, got %q", *stOff.DNSPoisonNotice)
	}
	// Calling clearDNSPoisonNotice advances cursor past old warnings.
	app.clearDNSPoisonNotice()
	app.logs.Warn("dns", "dns: domain Example.IR poisoned/blocked by ISP DNS — failing closed without VPN fallback")
	notice, doms := app.scanDNSPoisonLogs()
	if notice == nil || len(doms) != 1 || doms[0] != "example.ir" {
		t.Fatalf("expected notice with domain example.ir, got notice=%v doms=%v", notice, doms)
	}
	app.clearDNSPoisonNotice()
	notice2, doms2 := app.scanDNSPoisonLogs()
	if notice2 != nil || len(doms2) != 0 {
		t.Fatalf("expected cleared poison state, got notice=%v doms=%v", notice2, doms2)
	}

	app.SetUIActive(ctx, true)
	app.SetUIActive(ctx, false)
}

func TestPIDFileAndStderrReopenSafety(t *testing.T) {
	tmp := t.TempDir()
	pidPath := filepath.Join(tmp, "directrouted.pid")
	if err := writePIDFile(pidPath, 4242); err != nil {
		t.Fatalf("writePIDFile: %v", err)
	}
	data, err := os.ReadFile(pidPath)
	if err != nil {
		t.Fatalf("ReadFile pid: %v", err)
	}
	if string(data) != "4242\n" {
		t.Fatalf("unexpected pid content: %q", string(data))
	}
	// Wrong PID must not delete someone else's PID file.
	removePIDFile(pidPath, 9999)
	if _, err := os.Stat(pidPath); err != nil {
		t.Fatalf("expected pid file to remain when PID mismatches: %v", err)
	}
	removePIDFile(pidPath, 4242)
	if _, err := os.Stat(pidPath); !os.IsNotExist(err) {
		t.Fatalf("expected pid file to be removed when PID matches")
	}

	// Refuse symlinked PID file.
	symTarget := filepath.Join(tmp, "target")
	symPID := filepath.Join(tmp, "sym.pid")
	if err := os.Symlink(symTarget, symPID); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	if err := writePIDFile(symPID, 1234); err == nil {
		t.Fatal("expected writePIDFile to reject symlink")
	}

	// Test reopenStderrLog writes to rotated file and refuses symlinks.
	savedFD, err := syscall.Dup(2)
	if err != nil {
		t.Fatalf("Dup(2): %v", err)
	}
	defer func() {
		_ = syscall.Dup2(savedFD, 2)
		_ = syscall.Close(savedFD)
	}()

	logFile := filepath.Join(tmp, "daemon.err.log")
	if err := reopenStderrLog(logFile); err != nil {
		t.Fatalf("reopenStderrLog: %v", err)
	}
	_, _ = os.Stderr.WriteString("hello-stderr\n")
	got, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatalf("ReadFile logFile: %v", err)
	}
	if string(got) != "hello-stderr\n" {
		t.Fatalf("expected reopened stderr content, got %q", string(got))
	}

	symLog := filepath.Join(tmp, "sym.err.log")
	if err := os.Symlink(filepath.Join(tmp, "real-log"), symLog); err != nil {
		t.Fatalf("Symlink log: %v", err)
	}
	if err := reopenStderrLog(symLog); err == nil {
		t.Fatal("expected reopenStderrLog to reject symlink via O_NOFOLLOW")
	}
}

func TestConcurrentExcludedAppsRPCHandoff(t *testing.T) {
	app, err := NewDaemonApp("", UninstallPaths{})
	if err != nil {
		t.Fatalf("NewDaemonApp: %v", err)
	}
	defer app.Close(context.Background())

	ctx := context.Background()
	rules := []policy.Rule{
		{ID: "1", Target: "shaparak.ir", Action: policy.ActionDirect, Kind: policy.KindExact, Enabled: true, Group: "Bank"},
	}

	const workers = 12
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		i := i
		go func() {
			defer wg.Done()
			opts := ipc.RuntimeOptions{
				ExcludedApps: []ipc.ExcludedAppDTO{
					{
						ID:         fmt.Sprintf("app-%d", i),
						Enabled:    true,
						BundlePath: "/Applications/TextEdit.app",
					},
				},
			}
			if err := app.ApplyRuntimeOptions(ctx, opts); err != nil {
				t.Errorf("ApplyRuntimeOptions %d: %v", i, err)
				return
			}
			if _, err := app.ApplyRules(ctx, rules, true); err != nil {
				t.Errorf("ApplyRules %d: %v", i, err)
			}
		}()
	}
	wg.Wait()

	app.mu.Lock()
	pendingSeq := app.pendingExcludedSeq
	appliedSeq := app.appliedExcludedSeq
	excludedCount := len(app.excludedApps)
	app.mu.Unlock()

	if pendingSeq != workers {
		t.Fatalf("expected pendingExcludedSeq=%d, got %d", workers, pendingSeq)
	}
	if appliedSeq != pendingSeq {
		t.Fatalf("expected appliedExcludedSeq=%d, got %d (handoff dropped!)", pendingSeq, appliedSeq)
	}
	if excludedCount != 1 {
		t.Fatalf("expected final excludedApps len=1, got %d", excludedCount)
	}
}

func TestVPNDNSModeIPCValidationAndApply(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "dr-ipc-mode-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "c.sock")

	app, err := NewDaemonApp("", UninstallPaths{})
	if err != nil {
		t.Fatalf("NewDaemonApp: %v", err)
	}
	defer app.Close(context.Background())

	srv := ipc.NewServer(sock, darwin.PeerAuthConfig{AllowDevUnpinnedInTest: true}, app, nil)
	if err := srv.Start(context.Background()); err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	defer srv.Stop()

	send := func(payload string) ipc.Response {
		conn, derr := net.Dial("unix", sock)
		if derr != nil {
			t.Fatalf("dial %s: %v", sock, derr)
		}
		defer conn.Close()
		if _, werr := conn.Write([]byte(payload + "\n")); werr != nil {
			t.Fatalf("write: %v", werr)
		}
		line, rerr := bufio.NewReader(conn).ReadBytes('\n')
		if rerr != nil {
			t.Fatalf("read: %v", rerr)
		}
		var resp ipc.Response
		if uerr := json.Unmarshal(line, &resp); uerr != nil {
			t.Fatalf("unmarshal: %v", uerr)
		}
		return resp
	}

	r1 := send(`{"id":"1","method":"apply_rules","params":{"rules":[],"blockDoH":true,"vpnDNSMode":"fakeIP"}}`)
	if !r1.OK {
		t.Fatalf("expected fakeIP accepted, got %+v", r1)
	}
	app.mu.Lock()
	mode := app.vpnDNSMode
	app.mu.Unlock()
	if mode != dns.VPNDNSModeFakeIP {
		t.Fatalf("expected vpnDNSMode=%q, got %q", dns.VPNDNSModeFakeIP, mode)
	}

	r2 := send(`{"id":"2","method":"apply_rules","params":{"rules":[],"blockDoH":true,"vpnDNSMode":"realIP"}}`)
	if !r2.OK {
		t.Fatalf("expected realIP accepted, got %+v", r2)
	}
	app.mu.Lock()
	mode = app.vpnDNSMode
	app.mu.Unlock()
	if mode != dns.VPNDNSModeRealIP {
		t.Fatalf("expected vpnDNSMode=%q, got %q", dns.VPNDNSModeRealIP, mode)
	}

	r3 := send(`{"id":"3","method":"apply_rules","params":{"rules":[],"blockDoH":true,"vpnDNSMode":"invalid"}}`)
	if r3.OK || r3.Error == nil || r3.Error.Code != "invalid_params" {
		t.Fatalf("expected invalid vpnDNSMode rejected with invalid_params, got %+v", r3)
	}
}

func TestIsValidVPNRealIPFilter(t *testing.T) {
	pol, err := policy.NewEngine([]policy.Rule{
		{ID: "d1", Target: "203.0.113.10", Action: policy.ActionDirect, Kind: policy.KindIP, Enabled: true},
	}, false)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	fakePrefix := netip.MustParsePrefix("100.126.0.0/16")

	cases := []struct {
		ip   string
		want bool
	}{
		{"142.250.74.46", true},
		{"198.18.1.42", true}, // Happ Fake-IP allowed
		{"100.126.0.42", false}, // collides with our Fake-IP prefix
		{"127.0.0.1", false},
		{"0.0.0.0", false},
		{"169.254.1.1", false},
		{"10.0.0.5", false},
		{"172.16.1.2", false},
		{"192.168.1.1", false},
		{"203.0.113.10", false}, // explicit ActionDirect IP rule
	}
	for _, tc := range cases {
		if got := isValidVPNRealIP(netip.MustParseAddr(tc.ip), fakePrefix, pol); got != tc.want {
			t.Errorf("isValidVPNRealIP(%s) = %v, want %v", tc.ip, got, tc.want)
		}
	}

	ok, directRej := classifyVPNRealIP(netip.MustParseAddr("203.0.113.10"), fakePrefix, pol)
	if ok || !directRej {
		t.Fatalf("expected explicit ActionDirect IP -> (false, true), got (%v, %v)", ok, directRej)
	}
	ok, directRej = classifyVPNRealIP(netip.MustParseAddr("127.0.0.1"), fakePrefix, pol)
	if ok || directRej {
		t.Fatalf("expected loopback -> (false, false), got (%v, %v)", ok, directRej)
	}
}

func TestEnableStrictUnlistedAllowlistWarning(t *testing.T) {
	app, err := NewDaemonApp("", UninstallPaths{})
	if err != nil {
		t.Fatalf("NewDaemonApp: %v", err)
	}
	defer app.Close(context.Background())

	rules := []policy.Rule{
		{ID: "d1", Target: "digikala.com", Action: policy.ActionDirect, Kind: policy.KindDomain, Enabled: true},
	}
	_, _ = app.Enable(context.Background(), rules, true, true)
	defer app.Disable(context.Background())

	found := false
	for _, e := range app.logs.Tail(50) {
		if e.Level == "WARN" && e.Component == "policy" {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("expected [WARN] log when strictUnlisted=true with rules and zero ActionVPN rules")
	}
}

func TestTempApexGateStateSeparatesPrefFromEngaged(t *testing.T) {
	app, err := NewDaemonApp("", UninstallPaths{})
	if err != nil {
		t.Fatalf("NewDaemonApp: %v", err)
	}
	defer app.Close(context.Background())

	app.sm.SetStrictKillSwitch(true)
	healthySnap := netcontrol.Snapshot{VPNIfIndex: 5}

	// Healthy VPN + strictKillSwitch pref = true -> kill-switch is NOT actively engaged.
	vpnUp, ksEngaged := app.tempApexGateState(true, false, healthySnap)
	if !vpnUp || ksEngaged {
		t.Fatalf("expected healthy VPN with strictKillSwitch pref -> (true, false), got (%v, %v)", vpnUp, ksEngaged)
	}

	// Transitioning -> kill-switch IS engaged.
	vpnUp, ksEngaged = app.tempApexGateState(true, true, healthySnap)
	if vpnUp || !ksEngaged {
		t.Fatalf("expected transitioning -> (false, true), got (%v, %v)", vpnUp, ksEngaged)
	}

	// VPN down -> kill-switch IS engaged.
	vpnUp, ksEngaged = app.tempApexGateState(true, false, netcontrol.Snapshot{})
	if vpnUp || !ksEngaged {
		t.Fatalf("expected vpn down -> (false, true), got (%v, %v)", vpnUp, ksEngaged)
	}

	// Standby (enabled=false) -> kill-switch IS engaged when pref is true.
	vpnUp, ksEngaged = app.tempApexGateState(false, false, healthySnap)
	if vpnUp || !ksEngaged {
		t.Fatalf("expected disabled -> (false, true), got (%v, %v)", vpnUp, ksEngaged)
	}
}
