package darwin

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"testing"
)

func testRealTempDir(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	real, err := filepath.EvalSymlinks(d)
	if err != nil {
		t.Fatalf("EvalSymlinks(%q): %v", d, err)
	}
	return real
}

func makeMockBundle(t *testing.T, parent, name string) string {
	t.Helper()
	bundle := filepath.Join(parent, name)
	if err := os.MkdirAll(filepath.Join(bundle, "Contents", "MacOS"), 0o755); err != nil {
		t.Fatalf("mkdir mock bundle: %v", err)
	}
	if err := os.Chmod(bundle, 0o755); err != nil {
		t.Fatalf("chmod mock bundle: %v", err)
	}
	return bundle
}

func statusByID(t *testing.T, statuses []ExcludedAppStatus, id string) ExcludedAppStatus {
	t.Helper()
	for _, st := range statuses {
		if st.AppID == id {
			return st
		}
	}
	t.Fatalf("status for app %q not found in %+v", id, statuses)
	return ExcludedAppStatus{}
}

func TestAppTrackerEmptyFastPathAndStop(t *testing.T) {
	tr := NewAppTracker()
	if tr.HasActivePIDs() {
		t.Fatal("expected HasActivePIDs() == false when empty")
	}
	if _, ok := tr.MatchSocket(syscall.AF_INET, syscall.IPPROTO_TCP, 12345, netip.MustParseAddr("127.0.0.1"), 443); ok {
		t.Fatal("expected MatchSocket == false when empty")
	}
	if _, ok := tr.IsPIDExcluded(os.Getpid()); ok {
		t.Fatal("expected IsPIDExcluded == false when empty")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	tr.Start(ctx)
	tr.Stop()
	// Idempotent Stop
	tr.Stop()
}

func TestAppTrackerPathValidationAndDenylist(t *testing.T) {
	root := testRealTempDir(t)
	validBundle := makeMockBundle(t, root, "ValidApp.app")
	worldWritable := makeMockBundle(t, root, "WorldWritable.app")
	if err := os.Chmod(worldWritable, 0o777); err != nil {
		t.Fatalf("chmod 0777: %v", err)
	}
	symlinkBundle := filepath.Join(root, "Symlink.app")
	if err := os.Symlink(validBundle, symlinkBundle); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	safariBundle := makeMockBundle(t, root, "Safari.app")
	vpnBundle := makeMockBundle(t, root, "WireGuard.app")
	tmpBundle := filepath.Join("/tmp", fmt.Sprintf("dr-test-app-%d.app", os.Getpid()))
	_ = os.MkdirAll(tmpBundle, 0o755)
	defer os.RemoveAll(tmpBundle)

	specs := []ExcludedAppSpec{
		{ID: "rel", Enabled: true, BundlePath: "relative/App.app"},
		{ID: "missing", Enabled: true, BundlePath: filepath.Join(root, "Missing.app")},
		{ID: "symlink", Enabled: true, BundlePath: symlinkBundle},
		{ID: "writable", Enabled: true, BundlePath: worldWritable},
		{ID: "tmp", Enabled: true, BundlePath: tmpBundle},
		{ID: "safari-id", Enabled: true, BundleID: "com.apple.Safari", BundlePath: validBundle},
		{ID: "safari-path", Enabled: true, BundlePath: safariBundle},
		{ID: "self", Enabled: true, BundleID: "co.directroute.app", BundlePath: validBundle},
		{ID: "vpn", Enabled: true, BundlePath: vpnBundle},
		{ID: "valid", Enabled: true, DisplayName: "ValidApp", BundlePath: validBundle, MatchScope: "bundleTree", DNSMode: "localDHCP", IncludeSubprocesses: true},
		{ID: "disabled", Enabled: false, BundlePath: validBundle},
	}

	tr := NewAppTracker()
	tr.UpdateSpecs(specs)
	statuses := tr.Statuses()

	for _, id := range []string{"rel", "symlink", "writable", "tmp", "safari-id", "safari-path", "self", "vpn"} {
		st := statusByID(t, statuses, id)
		if st.State != "rejected" {
			t.Errorf("app %q: expected state=rejected, got %q (err=%q)", id, st.State, st.LastError)
		}
	}
	if st := statusByID(t, statuses, "missing"); st.State != "missing" {
		t.Errorf("missing app: expected state=missing, got %q", st.State)
	}
	if st := statusByID(t, statuses, "valid"); st.State != "stopped" {
		t.Errorf("valid app: expected state=stopped, got %q (err=%q)", st.State, st.LastError)
	}
	if st := statusByID(t, statuses, "disabled"); st.State != "stopped" {
		t.Errorf("disabled app: expected state=stopped, got %q", st.State)
	}
}

func TestAppTrackerMax32AppsCap(t *testing.T) {
	root := testRealTempDir(t)
	specs := make([]ExcludedAppSpec, 0, 35)
	for i := 0; i < 35; i++ {
		b := makeMockBundle(t, root, fmt.Sprintf("App%02d.app", i))
		specs = append(specs, ExcludedAppSpec{
			ID:         fmt.Sprintf("app-%02d", i),
			Enabled:    true,
			BundlePath: b,
		})
	}
	tr := NewAppTracker()
	tr.UpdateSpecs(specs)
	statuses := tr.Statuses()

	accepted := 0
	rejected := 0
	for _, st := range statuses {
		switch st.State {
		case "stopped", "running":
			accepted++
		case "rejected":
			rejected++
		}
	}
	if accepted != 32 || rejected != 3 {
		t.Fatalf("expected 32 accepted and 3 rejected, got accepted=%d rejected=%d", accepted, rejected)
	}
}

func TestAppTrackerMRUReordering(t *testing.T) {
	tr := NewAppTracker()
	tr.mu.Lock()
	tr.apps = []*trackedApp{
		{spec: ExcludedAppSpec{ID: "a", Enabled: true, DNSMode: "auto"}, valid: true, state: "running"},
	}
	tr.appByID["a"] = tr.apps[0]
	tr.pids = map[int]*trackedPID{
		101: {pid: 101, sec: 1, usec: 1, appID: "a"},
		202: {pid: 202, sec: 1, usec: 1, appID: "a"},
		303: {pid: 303, sec: 1, usec: 1, appID: "a"},
	}
	tr.mruOrder = []int{101, 202, 303}
	tr.rebuildSnapshotLocked()
	tr.mu.Unlock()

	tr.promoteMRU(303)
	snap := tr.snap.Load()
	if snap == nil || len(snap.cands) != 3 {
		t.Fatalf("expected 3 candidates, got %+v", snap)
	}
	if snap.cands[0].PID != 303 || snap.cands[1].PID != 101 || snap.cands[2].PID != 202 {
		t.Fatalf("unexpected MRU order: %v, %v, %v", snap.cands[0].PID, snap.cands[1].PID, snap.cands[2].PID)
	}
}

func TestAppTrackerMatchSocketLoopbackTCPAndUDP(t *testing.T) {
	selfPID := os.Getpid()
	selfID, ok := GetProcessIdentity(selfPID)
	if !ok || selfID.Path == "" {
		t.Fatalf("GetProcessIdentity(self) failed")
	}
	// Resolve real path of current test binary for strict canonical validation.
	selfReal, err := filepath.EvalSymlinks(selfID.Path)
	if err != nil {
		t.Fatalf("EvalSymlinks(self): %v", err)
	}

	var changes atomic.Int32
	tr := NewAppTracker()
	tr.SetOnChange(func() { changes.Add(1) })
	tr.SetFlowCounter(func(appID string) int {
		if appID == "self-test" {
			return 7
		}
		return 0
	})
	tr.UpdateSpecs([]ExcludedAppSpec{
		{
			ID:                  "self-test",
			Enabled:             true,
			DisplayName:         "SelfTest",
			BundlePath:          selfReal,
			MatchScope:          "bundleTree",
			DNSMode:             "localDHCP",
			IncludeSubprocesses: true,
		},
	})

	if !tr.HasActivePIDs() {
		t.Fatalf("expected self PID %d to be tracked; statuses=%+v", selfPID, tr.Statuses())
	}
	if m, ok := tr.IsPIDExcluded(selfPID); !ok || m.AppID != "self-test" || m.DNSMode != "localDHCP" {
		t.Fatalf("IsPIDExcluded mismatch: ok=%v matched=%+v", ok, m)
	}
	if pids := tr.PIDsForApp("self-test"); len(pids) != 1 || pids[0] != selfPID {
		t.Fatalf("unexpected PIDsForApp: %v", pids)
	}

	// TCP loopback socket owned by current process.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("tcp listen: %v", err)
	}
	defer ln.Close()
	srvAddr := ln.Addr().(*net.TCPAddr)

	accepted := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		accepted <- c
	}()
	cli, err := net.DialTCP("tcp4", nil, srvAddr)
	if err != nil {
		t.Fatalf("tcp dial: %v", err)
	}
	defer cli.Close()
	srv := <-accepted
	if srv != nil {
		defer srv.Close()
	}

	lport := uint16(cli.LocalAddr().(*net.TCPAddr).Port)
	rport := uint16(srvAddr.Port)
	raddr := netip.MustParseAddr("127.0.0.1")

	matched, ok := tr.MatchSocket(syscall.AF_INET, syscall.IPPROTO_TCP, lport, raddr, rport)
	if !ok || matched.AppID != "self-test" || matched.PID != selfPID || matched.DNSMode != "localDHCP" {
		t.Fatalf("MatchSocket TCP failed: ok=%v matched=%+v", ok, matched)
	}

	// Listening socket must NOT match TCP.
	if _, ok := tr.MatchSocket(syscall.AF_INET, syscall.IPPROTO_TCP, rport, netip.MustParseAddr("10.0.0.1"), 9999); ok {
		t.Fatal("expected listening TCP socket not to match unrelated remote")
	}

	// Connected UDP loopback socket.
	udpSrv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("udp listen: %v", err)
	}
	defer udpSrv.Close()
	udpCli, err := net.DialUDP("udp4", nil, udpSrv.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatalf("udp dial: %v", err)
	}
	defer udpCli.Close()

	ulport := uint16(udpCli.LocalAddr().(*net.UDPAddr).Port)
	urport := uint16(udpSrv.LocalAddr().(*net.UDPAddr).Port)
	matched, ok = tr.MatchSocket(syscall.AF_INET, syscall.IPPROTO_UDP, ulport, raddr, urport)
	if !ok || matched.AppID != "self-test" || matched.PID != selfPID {
		t.Fatalf("MatchSocket connected UDP failed: ok=%v matched=%+v", ok, matched)
	}

	// Verify FlowCounter and MRUHits.
	st := statusByID(t, tr.Statuses(), "self-test")
	if st.DirectFlows != 7 {
		t.Fatalf("expected DirectFlows=7, got %d", st.DirectFlows)
	}
	if st.MRUHits < 2 {
		t.Fatalf("expected MRUHits >= 2, got %d", st.MRUHits)
	}
	if changes.Load() == 0 {
		t.Fatal("expected onChange callback to be called")
	}

	// Lifecycle hint exit removes PID immediately.
	tr.HandleLifecycleHint(selfPID, selfReal, false)
	if tr.HasActivePIDs() {
		t.Fatal("expected HasActivePIDs() == false after exit hint")
	}

	// Lifecycle hint launch adds PID back.
	tr.HandleLifecycleHint(selfPID, selfReal, true)
	if !tr.HasActivePIDs() {
		t.Fatal("expected HasActivePIDs() == true after launch hint")
	}

	// Clean Start/Stop under -race.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	tr.Start(ctx)
	tr.Stop()
}

func TestMatchSocketBatchMulticastExclusionAndTwoPhaseUDP(t *testing.T) {
	selfPID := os.Getpid()
	selfID, ok := GetProcessIdentity(selfPID)
	if !ok {
		t.Fatal("GetProcessIdentity(self) failed")
	}

	// Bind an unconnected UDP socket on an ephemeral port.
	unconn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(0, 0, 0, 0), Port: 0})
	if err != nil {
		t.Fatalf("listen unconn udp: %v", err)
	}
	defer unconn.Close()
	unconnPort := uint16(unconn.LocalAddr().(*net.UDPAddr).Port)

	cands := []PIDCandidate{
		{PID: int32(selfPID), StartSec: selfID.StartSec, StartUsec: selfID.StartUsec, AppIdx: 0},
	}

	// Unconnected non-multicast UDP socket should match via phase-2 fallback.
	if idx, ok := MatchSocketBatch(cands, syscall.AF_INET, syscall.IPPROTO_UDP, unconnPort, netip.MustParseAddr("1.1.1.1"), 53); !ok || idx != 0 {
		t.Fatalf("expected unconnected UDP fallback match, got idx=%d ok=%v", idx, ok)
	}

	// Shared multicast ports (5353, 1900) must be excluded from unconnected fallback.
	if _, ok := MatchSocketBatch(cands, syscall.AF_INET, syscall.IPPROTO_UDP, 5353, netip.MustParseAddr("224.0.0.251"), 5353); ok {
		t.Fatal("expected port 5353 to be excluded from unconnected UDP fallback")
	}
	if _, ok := MatchSocketBatch(cands, syscall.AF_INET, syscall.IPPROTO_UDP, 1900, netip.MustParseAddr("239.255.255.250"), 1900); ok {
		t.Fatal("expected port 1900 to be excluded from unconnected UDP fallback")
	}
}

func TestMatchProcessToAppsBundleTreeHelpers(t *testing.T) {
	brave := &trackedApp{
		spec:          ExcludedAppSpec{ID: "brave", Enabled: true, MatchScope: "bundleTree", IncludeSubprocesses: false},
		canonicalPath: "/Applications/Brave Browser.app",
		valid:         true,
	}
	slack := &trackedApp{
		spec:          ExcludedAppSpec{ID: "slack", Enabled: true, MatchScope: "bundleTree", IncludeSubprocesses: false},
		canonicalPath: "/Applications/Slack.app",
		valid:         true,
	}
	apps := []*trackedApp{brave, slack}

	wantMatches := []struct {
		path string
		id   string
	}{
		{"/Applications/Brave Browser.app/Contents/MacOS/Brave Browser", "brave"},
		{"/Applications/Brave Browser.app/Contents/Frameworks/Brave Browser Framework.framework/Versions/159.1.101.67/Helpers/Brave Browser Helper (Aperitif).app/Contents/MacOS/Brave Browser Helper (Aperitif)", "brave"},
		{"/Applications/Brave Browser.app/Contents/Frameworks/Brave Browser Framework.framework/Versions/159.1.101.67/Helpers/chrome_crashpad_handler", "brave"},
		{"/Applications/Slack.app/Contents/Frameworks/Slack Helper.app/Contents/MacOS/Slack Helper", "slack"},
		{"/Applications/Slack.app/Contents/XPCServices/com.tinyspeck.helper.xpc/Contents/MacOS/helper", "slack"},
	}
	for _, tc := range wantMatches {
		got := matchProcessToApps(tc.path, apps)
		if got == nil || got.spec.ID != tc.id {
			t.Errorf("matchProcessToApps(%q): want %q, got %+v", tc.path, tc.id, got)
		}
	}

	wantMisses := []string{
		"/Applications/Brave Browser.app.evil/Contents/MacOS/Evil",
		"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
		"/usr/bin/curl",
		"",
	}
	for _, p := range wantMisses {
		if got := matchProcessToApps(p, apps); got != nil {
			t.Errorf("matchProcessToApps(%q): expected nil, got %q", p, got.spec.ID)
		}
	}
}
