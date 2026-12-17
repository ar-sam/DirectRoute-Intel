package egress

import (
	"context"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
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
