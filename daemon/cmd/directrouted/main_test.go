package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"co.directroute/daemon/internal/darwin"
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
	appDir := filepath.Join(tmp, "DirectRoute.app")
	supDir := filepath.Join(tmp, "DirectRoute3")

	_ = os.WriteFile(plist, []byte("plist"), 0o644)
	_ = os.WriteFile(bin, []byte("bin"), 0o755)
	_ = os.WriteFile(eg, []byte("eg"), 0o755)
	_ = os.MkdirAll(appDir, 0o755)
	_ = os.MkdirAll(supDir, 0o755)

	app, err := NewDaemonApp("", UninstallPaths{
		LaunchDaemonPlist: plist,
		DaemonBinary:      bin,
		EgressBinary:      eg,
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
	for _, p := range []string{plist, bin, eg, appDir, supDir} {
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
	if daemonVersion != "1.2.0" {
		t.Fatalf("expected daemonVersion 1.2.0, got %s", daemonVersion)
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
