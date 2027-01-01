package main

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"co.directroute/daemon/internal/ipc"
	"co.directroute/daemon/internal/netcontrol"
)

func boolPtr(v bool) *bool { return &v }

func TestValidateDiscoveredBypassDomains(t *testing.T) {
	raw := []string{
		"vpn.example.org",
		"*.wild.example.org",
		"1.2.3.4",
		"router.local",
		"localhost",
		"api.cloudflare.com",
		"google.com",
		"edge.fastly.net",
		"vpn.example.org.", // duplicate
		"good-two.net",
	}
	valid, rejected := validateDiscoveredBypassDomains(raw)
	want := []string{"vpn.example.org", "good-two.net"}
	if !slices.Equal(valid, want) {
		t.Fatalf("expected valid=%v, got %v (rejected=%d)", want, valid, rejected)
	}
	if rejected != 7 {
		t.Fatalf("expected 7 rejected entries, got %d", rejected)
	}

	// Enforce 32-entry global cap.
	var many []string
	for i := 0; i < 40; i++ {
		many = append(many, "node"+string(rune('a'+(i%26)))+string(rune('0'+(i/26)))+".vpn.test")
	}
	capped, _ := validateDiscoveredBypassDomains(many)
	if len(capped) != netcontrol.BypassGlobalCap {
		t.Fatalf("expected cap %d, got %d", netcontrol.BypassGlobalCap, len(capped))
	}
}

func TestBypassCacheScanOKFalsePreservesCacheAndPermissions(t *testing.T) {
	ctx := context.Background()
	app, err := NewDaemonApp("", UninstallPaths{})
	if err != nil {
		t.Fatalf("NewDaemonApp: %v", err)
	}
	cacheDir := filepath.Join(t.TempDir(), "support")
	cachePath := filepath.Join(cacheDir, "discovered_bypass.json")
	app.bypassCachePath = cachePath

	// 1. scanOK=true seeds validated 0600 cache inside 0700 dir.
	if err := app.ApplyRuntimeOptions(ctx, ipc.RuntimeOptions{
		VPNBypassScanOK:            boolPtr(true),
		DiscoveredVPNBypassDomains: []string{"gw1.myvpn.org", "*.bad.org", "10.0.0.1", "apple.com"},
	}); err != nil {
		t.Fatalf("ApplyRuntimeOptions scanOK=true: %v", err)
	}

	dirInfo, err := os.Stat(cacheDir)
	if err != nil {
		t.Fatalf("stat cacheDir: %v", err)
	}
	if perm := dirInfo.Mode().Perm(); perm != 0o700 {
		t.Fatalf("expected cache dir mode 0700, got %o", perm)
	}
	fileInfo, err := os.Stat(cachePath)
	if err != nil {
		t.Fatalf("stat cachePath: %v", err)
	}
	if perm := fileInfo.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected cache file mode 0600, got %o", perm)
	}
	loaded, exists, err := loadBypassCache(cachePath)
	if err != nil || !exists || !slices.Equal(loaded, []string{"gw1.myvpn.org"}) {
		t.Fatalf("unexpected cached domains: %v exists=%v err=%v", loaded, exists, err)
	}

	// 2. scanOK=false MUST preserve last-known-good 0600 cache and in-memory domains.
	if err := app.ApplyRuntimeOptions(ctx, ipc.RuntimeOptions{
		VPNBypassScanOK:            boolPtr(false),
		DiscoveredVPNBypassDomains: []string{},
	}); err != nil {
		t.Fatalf("ApplyRuntimeOptions scanOK=false: %v", err)
	}
	loadedAfter, _, err := loadBypassCache(cachePath)
	if err != nil || !slices.Equal(loadedAfter, []string{"gw1.myvpn.org"}) {
		t.Fatalf("scanOK=false overwrote cache! got %v err=%v", loadedAfter, err)
	}
	app.mu.Lock()
	memDoms := append([]string(nil), app.autonomousBypass.Domains...)
	app.mu.Unlock()
	if !slices.Equal(memDoms, []string{"gw1.myvpn.org"}) {
		t.Fatalf("scanOK=false overwrote in-memory bypass domains! got %v", memDoms)
	}

	// Check log emits cacheKept=true.
	foundWarn := false
	for _, e := range app.logs.Tail(20) {
		if e.Level == "WARN" && strings.Contains(e.Message, "scanOK=false") && strings.Contains(e.Message, "cacheKept=true") {
			foundWarn = true
			break
		}
	}
	if !foundWarn {
		t.Fatalf("expected WARN log mentioning scanOK=false and cacheKept=true, got %+v", app.logs.Tail(20))
	}
}

func TestIPCContractJSONFieldNames(t *testing.T) {
	rem := 42
	st := ipc.DaemonStatus{
		State:                      ipc.StateReconciling,
		VPNStalled:                 true,
		ReconnectPauseActive:       true,
		ReconnectPauseRemainingSec: &rem,
	}
	b, err := json.Marshal(st)
	if err != nil {
		t.Fatalf("marshal DaemonStatus: %v", err)
	}
	s := string(b)
	for _, key := range []string{`"vpnStalled":true`, `"reconnectPauseActive":true`, `"reconnectPauseRemainingSec":42`} {
		if !strings.Contains(s, key) {
			t.Fatalf("missing JSON key %s in %s", key, s)
		}
	}

	var ep ipc.EnableParams
	raw := `{"rules":[],"blockDoH":true,"strictUnlisted":false,"vpnBypassScanOK":false,"discoveredVPNBypassDomains":["a.vpn.org"]}`
	if err := json.Unmarshal([]byte(raw), &ep); err != nil {
		t.Fatalf("unmarshal EnableParams: %v", err)
	}
	if ep.VPNBypassScanOK == nil || *ep.VPNBypassScanOK != false || !slices.Equal(ep.DiscoveredVPNBypassDomains, []string{"a.vpn.org"}) {
		t.Fatalf("unexpected EnableParams decode: %+v", ep)
	}
}

func TestCustomDoHBootstrapIPSyncedToPFPinnedIPs(t *testing.T) {
	ctx := context.Background()
	app, err := NewDaemonApp("", UninstallPaths{})
	if err != nil {
		t.Fatalf("NewDaemonApp: %v", err)
	}
	customIP := "94.140.14.14"
	if err := app.ApplyRuntimeOptions(ctx, ipc.RuntimeOptions{
		CustomDoHBootstrapIP: &customIP,
	}); err != nil {
		t.Fatalf("ApplyRuntimeOptions CustomDoHBootstrapIP: %v", err)
	}
	want := netip.MustParseAddr(customIP)
	if !slices.Contains(app.sm.DoHPinnedIPs(), want) {
		t.Fatalf("expected custom DoH bootstrap IP %s synced into sm.DoHPinnedIPs(), got %v", customIP, app.sm.DoHPinnedIPs())
	}

	// Clearing CustomDoHBootstrapIP restores only default pinned IPs.
	empty := ""
	if err := app.ApplyRuntimeOptions(ctx, ipc.RuntimeOptions{
		CustomDoHBootstrapIP: &empty,
	}); err != nil {
		t.Fatalf("ApplyRuntimeOptions clear CustomDoHBootstrapIP: %v", err)
	}
	if slices.Contains(app.sm.DoHPinnedIPs(), want) {
		t.Fatalf("expected cleared custom DoH bootstrap IP %s removed from sm.DoHPinnedIPs(), got %v", customIP, app.sm.DoHPinnedIPs())
	}
}
