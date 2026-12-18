package darwin

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestParsePinnedCDHashFailClosed(t *testing.T) {
	if _, err := ParsePinnedCDHash("", false); err == nil {
		t.Fatal("expected empty pinned CDHash to fail closed")
	}
	if _, err := ParsePinnedCDHash("DEV_UNPINNED", false); err == nil {
		t.Fatal("expected DEV_UNPINNED to fail closed when allowDevInTests=false")
	}
	if _, err := ParsePinnedCDHash("not-hex", true); err == nil {
		t.Fatal("expected invalid hex to fail")
	}
	cfg, err := ParsePinnedCDHash("DEV_UNPINNED", true)
	if err != nil || !cfg.AllowDevUnpinnedInTest {
		t.Fatalf("expected DEV_UNPINNED allowed in test mode, got err=%v", err)
	}
	validHex := "0123456789abcdef0123456789abcdef01234567"
	cfg2, err := ParsePinnedCDHash(validHex, false)
	if err != nil || !cfg2.HasPinnedCDHash {
		t.Fatalf("expected valid 40-hex cdhash to succeed, got err=%v", err)
	}
}

func TestPowerMonitorLifecycle(t *testing.T) {
	pm := NewPowerMonitor(func(ev PowerEvent) {})
	if err := pm.Start(); err != nil {
		t.Fatalf("PowerMonitor.Start failed: %v", err)
	}
	pm.Stop()
}

func TestScanSocketsFindsListener(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	port := uint16(ln.Addr().(*net.TCPAddr).Port)

	foundPort, pid, _, _, err := DiscoverProxyListenersAndPeers([]uint16{port})
	if err != nil {
		t.Fatalf("DiscoverProxyListenersAndPeers: %v", err)
	}
	if foundPort != port || pid != os.Getpid() {
		t.Fatalf("expected port=%d pid=%d, got port=%d pid=%d", port, os.Getpid(), foundPort, pid)
	}
}

func TestVerifyPeerConnRejectsUnpinned(t *testing.T) {
	dir, err := os.MkdirTemp("", "drd")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sockPath := filepath.Join(dir, "t.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("unix listen: %v", err)
	}
	defer ln.Close()

	done := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		done <- c
	}()

	cli, err := net.Dial("unix", sockPath)
	if err != nil {
		t.Fatalf("unix dial: %v", err)
	}
	defer cli.Close()
	srv := <-done
	if srv == nil {
		t.Fatal("accept returned nil")
	}
	defer srv.Close()

	// Empty PeerAuthConfig must fail closed even in tests
	if _, err := VerifyPeerConn(srv, PeerAuthConfig{}); err == nil {
		t.Fatal("expected empty PeerAuthConfig to fail closed")
	}

	// Unpinned test mode should verify LOCAL_PEERTOKEN + csops_audittoken without crashing.
	// Note: go test binary may be ad-hoc signed without CS_RUNTIME; DEV_UNPINNED in test skips CS_RUNTIME/CDHash check
	// while still verifying LOCAL_PEERTOKEN, csops_audittoken, and EUID!
	devCfg, err := ParsePinnedCDHash("DEV_UNPINNED", true)
	if err != nil {
		t.Fatalf("ParsePinnedCDHash: %v", err)
	}
	id, err := VerifyPeerConn(srv, devCfg)
	if err != nil {
		t.Fatalf("VerifyPeerConn(devCfg) failed: %v", err)
	}
	if id.PID != os.Getpid() {
		t.Fatalf("expected peer PID=%d, got %d", os.Getpid(), id.PID)
	}

	// With a pinned CDHash, an unsigned/non-CS_RUNTIME go test binary MUST be rejected!
	pinCfg, err := ParsePinnedCDHash("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", false)
	if err != nil {
		t.Fatalf("ParsePinnedCDHash: %v", err)
	}
	if _, err := VerifyPeerConn(srv, pinCfg); err == nil {
		t.Fatal("expected pinned VerifyPeerConn to reject test binary")
	}
}

func TestFilterVPNPIDsAndNetConfigMonitor(t *testing.T) {
	procs := []ProcessInfo{
		{PID: 10, Name: "Tunnel", Path: "/Applications/Happ.app/Contents/PlugIns/Tunnel.appex/Contents/MacOS/Tunnel"},
		{PID: 11, Name: "amneziawg-go", Path: "/Applications/AmneziaVPN.app/Contents/MacOS/amneziawg-go"},
		{PID: 12, Name: "nesessionmanager", Path: "/usr/libexec/nesessionmanager"},
		{PID: 13, Name: "xray", Path: "/usr/local/bin/xray"},
		{PID: 18, Name: "OpenVPN Connect", Path: "/Applications/OpenVPN Connect/OpenVPN Connect.app/Contents/MacOS/OpenVPN Connect"},
		{PID: 19, Name: "ovpnhelper", Path: "/Library/Frameworks/OVPNHelper.framework/Versions/Current/usr/sbin/ovpnhelper"},
		{PID: 14, Name: "Google Chrome Helper", Path: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"},
		{PID: 15, Name: "language_server_macos_arm64", Path: "/Applications/Antigravity.app/Contents/Resources/app/extensions/antigravity/bin/language_server"},
		{PID: 16, Name: "DirectRoute", Path: "/Applications/DirectRoute.app/Contents/MacOS/DirectRoute"},
		{PID: 17, Name: "direct-egress", Path: "/Library/PrivilegedHelperTools/direct-egress"},
	}
	eps := []SocketEndpoint{
		{PID: 20, Proto: 6, LocalPort: 10808, IsListen: true, ProcName: "mihomo"},
		{PID: 21, Proto: 6, LocalPort: 443, IsListen: false, ProcName: "ssh"},
	}
	got := filterVPNPIDs(procs, eps, []uint16{10808, 10820}, 999)
	want := []int{10, 11, 12, 13, 18, 19, 20}
	if len(got) != len(want) {
		t.Fatalf("filterVPNPIDs got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("filterVPNPIDs[%d] = %d, want %d (full=%v)", i, got[i], want[i], got)
		}
	}

	nm := NewNetConfigMonitor(func() {})
	if err := nm.Start(); err != nil {
		t.Fatalf("NetConfigMonitor.Start failed: %v", err)
	}
	nm.Stop()
}
