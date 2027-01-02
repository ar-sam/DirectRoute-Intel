package darwin

import (
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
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
	want := []int{10, 11, 13, 18, 19, 20}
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

func TestFilterOpenVPNAndVPNPIDsSinglePass(t *testing.T) {
	procs := []ProcessInfo{
		{PID: 10, Name: "Tunnel", Path: "/Applications/Happ.app/Contents/PlugIns/Tunnel.appex/Contents/MacOS/Tunnel"},
		{PID: 18, Name: "OpenVPN Connect", Path: "/Applications/OpenVPN Connect/OpenVPN Connect.app/Contents/MacOS/OpenVPN Connect"},
		{PID: 14, Name: "Google Chrome", Path: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"},
		{PID: 18, Name: "OpenVPN Connect", Path: "/Applications/OpenVPN Connect/OpenVPN Connect.app/Contents/MacOS/OpenVPN Connect"}, // duplicate
	}
	hasOVPN, pids := FilterOpenVPNAndVPNPIDs(procs, []uint16{10808, 10820})
	if !hasOVPN {
		t.Fatal("expected hasOpenVPN=true")
	}
	if len(pids) != 2 || pids[0] != 10 || pids[1] != 18 {
		t.Fatalf("unexpected vpnPIDs: %v (want [10 18])", pids)
	}

	hasOVPN2, pids2 := FilterOpenVPNAndVPNPIDs([]ProcessInfo{
		{PID: 10, Name: "Tunnel", Path: "/Applications/Happ.app/Contents/PlugIns/Tunnel.appex/Contents/MacOS/Tunnel"},
	}, nil)
	if hasOVPN2 || len(pids2) != 1 || pids2[0] != 10 {
		t.Fatalf("expected hasOpenVPN=false, pids=[10], got %v %v", hasOVPN2, pids2)
	}
}

func TestProcessIdentityAndPidOwnsSocket(t *testing.T) {
	selfPID := os.Getpid()
	id, ok := GetProcessIdentity(selfPID)
	if !ok || id.PID != selfPID || (id.StartSec == 0 && id.StartUsec == 0) {
		t.Fatalf("GetProcessIdentity(self) failed: ok=%v id=%+v", ok, id)
	}
	ids := GetProcessIdentities([]int{selfPID, selfPID, -1, 0})
	if len(ids) != 1 || ids[0].PID != selfPID {
		t.Fatalf("expected deduplicated [self], got %+v", ids)
	}

	// TCP connected loopback socket
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	srvPort := uint16(ln.Addr().(*net.TCPAddr).Port)
	cli, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer cli.Close()
	srvConn, err := ln.Accept()
	if err != nil {
		t.Fatalf("accept: %v", err)
	}
	defer srvConn.Close()
	cliPort := uint16(cli.LocalAddr().(*net.TCPAddr).Port)

	if !PidOwnsSocket(id, syscall.IPPROTO_TCP, cliPort, netip.MustParseAddr("127.0.0.1"), srvPort) {
		t.Fatalf("expected PidOwnsSocket to match TCP %d -> 127.0.0.1:%d", cliPort, srvPort)
	}
	// IPv4-mapped IPv6 address must also match
	mapped := netip.MustParseAddr("::ffff:127.0.0.1")
	if !PidOwnsSocket(id, syscall.IPPROTO_TCP, cliPort, mapped, srvPort) {
		t.Fatalf("expected PidOwnsSocket to match IPv4-mapped %s", mapped)
	}
	// Wrong remote port must NOT match
	if PidOwnsSocket(id, syscall.IPPROTO_TCP, cliPort, netip.MustParseAddr("127.0.0.1"), srvPort+1) {
		t.Fatal("expected mismatch on wrong remote port")
	}
	// PID-reuse protection: altered start timestamp MUST be rejected
	reused := id
	reused.StartUsec++
	if PidOwnsSocket(reused, syscall.IPPROTO_TCP, cliPort, netip.MustParseAddr("127.0.0.1"), srvPort) {
		t.Fatal("expected PID-reuse timestamp mismatch to return false")
	}
	zeroTS := id
	zeroTS.StartSec = 0
	zeroTS.StartUsec = 0
	if PidOwnsSocket(zeroTS, syscall.IPPROTO_TCP, cliPort, netip.MustParseAddr("127.0.0.1"), srvPort) {
		t.Fatal("expected zero start timestamp to return false")
	}

	// Unconnected wildcard UDP socket bound to 0.0.0.0:<port>
	pc, err := net.ListenPacket("udp4", "0.0.0.0:0")
	if err != nil {
		t.Fatalf("udp listen: %v", err)
	}
	defer pc.Close()
	udpPort := uint16(pc.LocalAddr().(*net.UDPAddr).Port)
	if !PidOwnsSocket(id, syscall.IPPROTO_UDP, udpPort, netip.MustParseAddr("8.8.8.8"), 53) {
		t.Fatalf("expected wildcard UDP socket port %d to match", udpPort)
	}
	if PidOwnsSocket(reused, syscall.IPPROTO_UDP, udpPort, netip.MustParseAddr("8.8.8.8"), 53) {
		t.Fatal("expected PID-reuse rejection on UDP socket")
	}
}

func TestProcWatcherNoteExit(t *testing.T) {
	exited := make(chan int, 4)
	w, err := NewProcWatcher(func(pid int, flags uint32) {
		if (flags & syscall.NOTE_EXIT) != 0 {
			exited <- pid
		}
	})
	if err != nil {
		t.Fatalf("NewProcWatcher: %v", err)
	}
	w.Start()
	defer w.Stop()

	cmd := exec.Command("/bin/sleep", "0.15")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start child: %v", err)
	}
	childPID := cmd.Process.Pid
	w.WatchPIDs([]int{childPID})
	_ = cmd.Wait()

	select {
	case got := <-exited:
		if got != childPID {
			t.Fatalf("expected NOTE_EXIT for pid %d, got %d", childPID, got)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for NOTE_EXIT on pid %d", childPID)
	}
}

func TestSetExcludedDNSIPDynamic(t *testing.T) {
	SetExcludedDNSIP(netip.MustParseAddr("100.126.0.1"))
	defer SetExcludedDNSIP(netip.Addr{})

	got := parseDNSAddressList("100.126.0.1\n198.19.0.1\n1.1.1.1\n")
	if len(got) != 2 || got[0] != netip.MustParseAddr("198.19.0.1") || got[1] != netip.MustParseAddr("1.1.1.1") {
		t.Fatalf("expected only active excluded IP 100.126.0.1 dropped (not legacy 198.19.0.1), got %v", got)
	}
}

func TestAmneziaVPNServiceInKnownDaemons(t *testing.T) {
	procs := []ProcessInfo{
		{PID: 99999, Name: "AmneziaVPN-service", Path: "/Applications/AmneziaVPN.app/Contents/MacOS/AmneziaVPN-service"},
	}
	_, pids := FilterOpenVPNAndVPNPIDs(procs, nil)
	if len(pids) != 1 || pids[0] != 99999 {
		t.Fatalf("expected AmneziaVPN-service to be recognized in VPN PIDs, got %v", pids)
	}
}

func TestV121ThreeTierVPNProcessClassifierAndCache(t *testing.T) {
	ClearVPNProcCache()
	defer SetCustomVPNBinaryPaths(nil)

	cases := []ProcessInfo{
		{PID: 90002, Name: "OpenVPN Connect ", Path: "/Applications/OpenVPN Connect/OpenVPN Connect.app/Contents/MacOS/OpenVPN Connect Helper"},
		{PID: 90004, Name: "amneziavpn", Path: "/Applications/AmneziaVPN.app/Contents/MacOS/AmneziaVPN"},
		{PID: 90005, Name: "charon", Path: "/usr/local/libexec/ipsec/charon"},
		{PID: 90006, Name: "wireguard", Path: "/usr/local/bin/wireguard"},
		{PID: 90007, Name: "tailscaled", Path: "/usr/local/bin/tailscaled"},
		{PID: 90008, Name: "mullvad-daemon", Path: "/Applications/Mullvad VPN.app/Contents/Resources/mullvad-daemon"},
		{PID: 90009, Name: "hiddify", Path: "/Applications/Hiddify.app/Contents/MacOS/hiddify"},
	}
	// Verify generic neagent and unverified .appex are NOT blindly matched.
	if IsVPNProcessCached(ProcessInfo{PID: 90001, Name: "neagent", Path: "/usr/libexec/neagent"}) {
		t.Fatal("neagent must NOT be blindly classified as a VPN process")
	}
	if IsVPNProcessCached(ProcessInfo{PID: 90003, Name: "custom-appex", Path: "/Applications/MyVPN.app/Contents/PlugIns/TunnelExt.appex/Contents/MacOS/TunnelExt"}) {
		t.Fatal("unverified .appex without packet-tunnel Info.plist must NOT be blindly classified as a VPN process")
	}
	for _, p := range cases {
		if !IsVPNProcessCached(p) {
			t.Fatalf("expected %s (%s) to be classified as VPN process", p.Name, p.Path)
		}
		// Second call hits positive cache.
		if !IsVPNProcessCached(p) {
			t.Fatalf("expected cached positive result for %s", p.Name)
		}
	}

	// Tier-3 custom VPN binary path.
	customProc := ProcessInfo{PID: 90010, Name: "mycustomvpn", Path: "/opt/corp/bin/mycustomvpn"}
	if IsVPNProcessCached(customProc) {
		t.Fatal("expected unknown process to be non-VPN before SetCustomVPNBinaryPaths")
	}
	SetCustomVPNBinaryPaths([]string{"mycustomvpn"})
	if !IsVPNProcessCached(customProc) {
		t.Fatal("expected custom process to match after SetCustomVPNBinaryPaths")
	}
}

func TestGetInterfaceTrafficBytes(t *testing.T) {
	rx, tx, ok := GetInterfaceTrafficBytes("lo0")
	if !ok {
		t.Fatal("expected GetInterfaceTrafficBytes(\"lo0\") to return ok=true")
	}
	rxOnly, okRX := GetInterfaceRXBytes("lo0")
	txOnly, okTX := GetInterfaceTXBytes("lo0")
	if !okRX || !okTX {
		t.Fatalf("expected RX/TX wrappers ok=true for lo0, got rx=%v tx=%v", okRX, okTX)
	}
	// Counters are monotonic uint64; verify valid return without assuming zero traffic delta.
	_ = rx
	_ = tx
	_ = rxOnly
	_ = txOnly

	if _, _, ok := GetInterfaceTrafficBytes(""); ok {
		t.Fatal("expected empty interface name to return ok=false")
	}
	if _, _, ok := GetInterfaceTrafficBytes("dr_no_such_if99"); ok {
		t.Fatal("expected invalid interface name to return ok=false")
	}
	if _, ok := GetInterfaceTXBytes("dr_no_such_if99"); ok {
		t.Fatal("expected invalid interface name on TX wrapper to return ok=false")
	}
}

func TestFilterPeerEndpointsStrictFilteringAndCap(t *testing.T) {
	in := []PeerEndpoint{
		// Live Happ endpoint + duplicate / IPv4-mapped duplicate
		{Proto: "TCP", IP: netip.MustParseAddr("94.184.10.211"), Port: 2086},
		{Proto: "tcp", IP: netip.MustParseAddr("::ffff:94.184.10.211"), Port: 2086},
		// Rejected ports
		{Proto: "tcp", IP: netip.MustParseAddr("203.0.113.10"), Port: 0},
		{Proto: "udp", IP: netip.MustParseAddr("203.0.113.11"), Port: 53},
		{Proto: "tcp", IP: netip.MustParseAddr("203.0.113.12"), Port: 853},
		{Proto: "tcp", IP: netip.MustParseAddr("203.0.113.13"), Port: 80},
		// Rejected protos
		{Proto: "icmp", IP: netip.MustParseAddr("203.0.113.14"), Port: 443},
		{Proto: "", IP: netip.MustParseAddr("203.0.113.15"), Port: 443},
		// Rejected special prefixes: 100.64.0.0/10, 198.18.0.0/15, 10.10.34.0/24
		{Proto: "tcp", IP: netip.MustParseAddr("100.64.0.1"), Port: 443},
		{Proto: "udp", IP: netip.MustParseAddr("100.127.255.254"), Port: 51820},
		{Proto: "tcp", IP: netip.MustParseAddr("198.18.0.1"), Port: 443},
		{Proto: "tcp", IP: netip.MustParseAddr("198.19.0.1"), Port: 443},
		{Proto: "tcp", IP: netip.MustParseAddr("10.10.34.2"), Port: 443},
		// Rejected private / loopback / link-local / unspecified / multicast / invalid
		{Proto: "tcp", IP: netip.MustParseAddr("192.168.1.1"), Port: 443},
		{Proto: "tcp", IP: netip.MustParseAddr("10.0.0.1"), Port: 443},
		{Proto: "tcp", IP: netip.MustParseAddr("172.16.0.1"), Port: 443},
		{Proto: "tcp", IP: netip.MustParseAddr("127.0.0.1"), Port: 2086},
		{Proto: "tcp", IP: netip.MustParseAddr("::1"), Port: 2086},
		{Proto: "tcp", IP: netip.MustParseAddr("169.254.1.1"), Port: 443},
		{Proto: "tcp", IP: netip.MustParseAddr("0.0.0.0"), Port: 443},
		{Proto: "udp", IP: netip.MustParseAddr("224.0.0.1"), Port: 443},
		{Proto: "tcp", IP: netip.Addr{}, Port: 443},
		// Rejected excluded DoH IPs
		{Proto: "tcp", IP: netip.MustParseAddr("1.1.1.1"), Port: 443},
		{Proto: "tcp", IP: netip.MustParseAddr("8.8.8.8"), Port: 443},
		// Extra valid peers to verify sorting + cap at 4
		{Proto: "udp", IP: netip.MustParseAddr("198.51.100.5"), Port: 51820},
		{Proto: "tcp", IP: netip.MustParseAddr("198.51.100.3"), Port: 8443},
		{Proto: "tcp", IP: netip.MustParseAddr("198.51.100.2"), Port: 443},
		{Proto: "tcp", IP: netip.MustParseAddr("198.51.100.1"), Port: 443},
	}

	got := filterPeerEndpoints(in, netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("8.8.8.8"))
	want := []PeerEndpoint{
		{Proto: "tcp", IP: netip.MustParseAddr("94.184.10.211"), Port: 2086},
		{Proto: "tcp", IP: netip.MustParseAddr("198.51.100.1"), Port: 443},
		{Proto: "tcp", IP: netip.MustParseAddr("198.51.100.2"), Port: 443},
		{Proto: "tcp", IP: netip.MustParseAddr("198.51.100.3"), Port: 8443},
	}
	if len(got) != len(want) {
		t.Fatalf("filterPeerEndpoints len=%d (%v), want %d (%v)", len(got), got, len(want), want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("filterPeerEndpoints[%d] = %+v, want %+v (full=%+v)", i, got[i], want[i], got)
		}
	}

	// Single Happ endpoint preserved cleanly.
	single := filterPeerEndpoints([]PeerEndpoint{
		{Proto: "tcp", IP: netip.MustParseAddr("94.184.10.211"), Port: 2086},
	})
	if len(single) != 1 || single[0] != (PeerEndpoint{Proto: "tcp", IP: netip.MustParseAddr("94.184.10.211"), Port: 2086}) {
		t.Fatalf("expected Happ endpoint preserved, got %+v", single)
	}
}
