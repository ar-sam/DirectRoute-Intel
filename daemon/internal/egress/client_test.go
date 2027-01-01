package egress

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func findHelperBinary(t *testing.T) string {
	t.Helper()
	p := filepath.Join("..", "..", "bin", "direct-egress")
	if _, err := os.Stat(p); err != nil {
		t.Skipf("direct-egress binary not built at %s: %v", p, err)
	}
	return p
}

func TestEgressPingAndLoopbackBoundIF(t *testing.T) {
	helper := findHelperBinary(t)
	cli, err := NewClient(helper)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer cli.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := cli.Ping(ctx); err != nil {
		t.Fatalf("Ping: %v", err)
	}

	lo, err := net.InterfaceByName("lo0")
	if err != nil {
		t.Fatalf("lo0: %v", err)
	}

	// Start local TCP echo server on 127.0.0.1
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.Copy(c, c)
	}()

	dst := netip.MustParseAddrPort(ln.Addr().String())
	conn, err := cli.DialTCP(ctx, uint32(lo.Index), dst, 2*time.Second)
	if err != nil {
		t.Fatalf("DialTCP via SCM_RIGHTS: %v", err)
	}
	defer conn.Close()

	msg := []byte("hello-egress")
	if _, err := conn.Write(msg); err != nil {
		t.Fatalf("Write: %v", err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	if string(buf) != string(msg) {
		t.Fatalf("echo mismatch: %q != %q", buf, msg)
	}

	// Test UDP bind over SCM_RIGHTS
	pc, lport, err := cli.BindUDP(ctx, uint32(lo.Index), false)
	if err != nil {
		t.Fatalf("BindUDP: %v", err)
	}
	defer pc.Close()
	if lport == 0 {
		t.Fatal("expected nonzero ephemeral UDP port")
	}

	// Test unprivileged ICMP DGRAM socket over SCM_RIGHTS
	icmpFile, err := cli.OpenICMP(ctx, uint32(lo.Index), false)
	if err != nil {
		t.Fatalf("OpenICMP: %v", err)
	}
	_ = icmpFile.Close()

	// Test canceled ctx cleans pending map entry so late SCM_RIGHTS FD is closed in readLoop
	cctx, ccancel := context.WithCancel(context.Background())
	ccancel()
	if _, err := cli.DialTCP(cctx, uint32(lo.Index), dst, time.Second); err == nil {
		t.Fatal("expected canceled DialTCP to fail")
	}
	cli.pendingMu.Lock()
	pendingLen := len(cli.pending)
	cli.pendingMu.Unlock()
	if pendingLen != 0 {
		t.Fatalf("expected 0 pending entries after canceled ctx, got %d", pendingLen)
	}
}

func countOpenFDs(t *testing.T) int {
	t.Helper()
	f, err := os.Open("/dev/fd")
	if err != nil {
		t.Fatalf("Open /dev/fd: %v", err)
	}
	defer f.Close()
	names, err := f.Readdirnames(-1)
	if err != nil {
		t.Fatalf("Readdirnames /dev/fd: %v", err)
	}
	return len(names)
}

func buildFreshHelper(t *testing.T) string {
	t.Helper()
	out := filepath.Join(t.TempDir(), "direct-egress")
	src := filepath.Join("..", "..", "egress", "direct_egress.c")
	cmd := exec.Command("cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-fstack-protector-strong", "-D_FORTIFY_SOURCE=2", src, "-o", out)
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("compile direct-egress failed: %v\n%s", err, string(b))
	}
	return out
}

func TestEgressConcurrentCancelNoFDLeak(t *testing.T) {
	helper := buildFreshHelper(t)
	cli, err := NewClient(helper)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer cli.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := cli.Ping(ctx); err != nil {
		t.Fatalf("Ping: %v", err)
	}
	if !cli.proc.supportsCancel.Load() {
		t.Fatal("expected helper to advertise DR_EGRESS_CAP_CANCEL via ping")
	}

	lo, err := net.InterfaceByName("lo0")
	if err != nil {
		t.Fatalf("lo0: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	dst := netip.MustParseAddrPort(ln.Addr().String())

	// Warm up before measuring baseline open FDs.
	for i := 0; i < 4; i++ {
		c, err := cli.DialTCP(ctx, uint32(lo.Index), dst, time.Second)
		if err == nil {
			_ = c.Close()
		}
	}
	time.Sleep(50 * time.Millisecond)
	baseFDs := countOpenFDs(t)

	// Fire 400 concurrent TCP dials with rapid 1-5ms context cancellations across 4 waves.
	const waves = 4
	const perWave = 100
	for w := 0; w < waves; w++ {
		var wg sync.WaitGroup
		wg.Add(perWave)
		for i := 0; i < perWave; i++ {
			go func(idx int) {
				defer wg.Done()
				d := time.Duration(1+(idx%5)) * time.Millisecond
				dctx, dcancel := context.WithTimeout(context.Background(), d)
				defer dcancel()
				conn, err := cli.DialTCP(dctx, uint32(lo.Index), dst, 2*time.Second)
				if err == nil && conn != nil {
					_ = conn.Close()
				}
			}(i)
		}
		wg.Wait()
	}

	// Give readLoop a moment to drain any late SCM_RIGHTS packets and close canceled FDs.
	time.Sleep(150 * time.Millisecond)

	cli.pendingMu.Lock()
	pendingLen := len(cli.pending)
	cli.pendingMu.Unlock()
	if pendingLen != 0 {
		t.Fatalf("expected 0 pending entries after stress test, got %d", pendingLen)
	}

	afterFDs := countOpenFDs(t)
	if afterFDs > baseFDs+4 {
		t.Fatalf("FD leak detected: baseline=%d after=%d (delta=%d)", baseFDs, afterFDs, afterFDs-baseFDs)
	}
}

func TestResolveDirectCredentialFailClosed(t *testing.T) {
	failCases := []struct {
		name   string
		lookup func(string) (*user.User, error)
	}{
		{
			name: "lookup error",
			lookup: func(string) (*user.User, error) {
				return nil, errors.New("no such user")
			},
		},
		{
			name: "nil user",
			lookup: func(string) (*user.User, error) {
				return nil, nil
			},
		},
		{
			name: "invalid uid",
			lookup: func(string) (*user.User, error) {
				return &user.User{Uid: "abc", Gid: "200"}, nil
			},
		},
		{
			name: "invalid gid",
			lookup: func(string) (*user.User, error) {
				return &user.User{Uid: "200", Gid: "xyz"}, nil
			},
		},
		{
			name: "root uid rejected",
			lookup: func(string) (*user.User, error) {
				return &user.User{Uid: "0", Gid: "200"}, nil
			},
		},
		{
			name: "root gid rejected",
			lookup: func(string) (*user.User, error) {
				return &user.User{Uid: "200", Gid: "0"}, nil
			},
		},
	}

	for _, tc := range failCases {
		t.Run(tc.name, func(t *testing.T) {
			cred, err := resolveDirectCredential(tc.lookup, directUser)
			if err == nil {
				t.Fatalf("expected error for %s, got cred=%+v", tc.name, cred)
			}
			if !errors.Is(err, ErrDirectEgressUserMissing) {
				t.Fatalf("expected ErrDirectEgressUserMissing for %s, got %v", tc.name, err)
			}
		})
	}

	cred, err := resolveDirectCredential(func(name string) (*user.User, error) {
		if name != directUser {
			t.Fatalf("unexpected username %q", name)
		}
		return &user.User{Uid: "505", Gid: "506"}, nil
	}, directUser)
	if err != nil {
		t.Fatalf("expected valid credential, got error: %v", err)
	}
	if cred.Uid != 505 || cred.Gid != 506 {
		t.Fatalf("unexpected uid/gid: %+v", cred)
	}
	if cred.NoSetGroups {
		t.Fatal("expected NoSetGroups=false to drop supplementary groups")
	}
	if len(cred.Groups) != 1 || cred.Groups[0] != 506 {
		t.Fatalf("expected Groups=[506], got %v", cred.Groups)
	}
}
