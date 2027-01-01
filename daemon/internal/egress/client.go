package egress

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	magicReq  uint32 = 0x44524547
	magicResp uint32 = 0x44524552
	protoVer  uint16 = 1

	opPing   uint16 = 0
	opTCP    uint16 = 1
	opUDP    uint16 = 2
	opICMP   uint16 = 3
	opCancel uint16 = 4

	capCancel uint32 = 1 << 0

	reqSize  = 48
	respSize = 24

	directUser = "_directroute_direct"
)

// ErrDirectEgressUserMissing is returned when running as root and the unprivileged
// direct-egress user cannot be resolved or maps to a privileged UID/GID (0).
var ErrDirectEgressUserMissing = errors.New("direct-egress unprivileged user missing or invalid")

type responseMsg struct {
	errNo     int32
	localPort uint16
	fd        int
}

type helperProc struct {
	cmd            *exec.Cmd
	parentFD       int
	done           chan struct{}
	supportsCancel atomic.Bool
}

type Client struct {
	helperPath   string
	lookupUserFn func(string) (*user.User, error)
	mu           sync.Mutex
	proc         *helperProc
	closed       bool
	nextID       atomic.Uint64

	pendingMu sync.Mutex
	pending   map[uint64]chan responseMsg
}

func resolveDirectCredential(lookup func(string) (*user.User, error), username string) (*syscall.Credential, error) {
	if lookup == nil {
		lookup = user.Lookup
	}
	u, err := lookup(username)
	if err != nil {
		return nil, fmt.Errorf("%w: lookup %q: %v", ErrDirectEgressUserMissing, username, err)
	}
	if u == nil {
		return nil, fmt.Errorf("%w: lookup %q returned nil user", ErrDirectEgressUserMissing, username)
	}
	uid, err := strconv.ParseUint(u.Uid, 10, 32)
	if err != nil {
		return nil, fmt.Errorf("%w: parse uid %q for %q: %v", ErrDirectEgressUserMissing, u.Uid, username, err)
	}
	gid, err := strconv.ParseUint(u.Gid, 10, 32)
	if err != nil {
		return nil, fmt.Errorf("%w: parse gid %q for %q: %v", ErrDirectEgressUserMissing, u.Gid, username, err)
	}
	if uid == 0 || gid == 0 {
		return nil, fmt.Errorf("%w: %q resolved to privileged uid=%d gid=%d", ErrDirectEgressUserMissing, username, uid, gid)
	}
	return &syscall.Credential{
		Uid:         uint32(uid),
		Gid:         uint32(gid),
		Groups:      []uint32{uint32(gid)},
		NoSetGroups: false,
	}, nil
}

func NewClient(helperPath string) (*Client, error) {
	if helperPath == "" {
		return nil, errors.New("helperPath must not be empty")
	}
	c := &Client{
		helperPath:   helperPath,
		lookupUserFn: user.Lookup,
		pending:      make(map[uint64]chan responseMsg),
	}
	if err := c.startLocked(); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *Client) startLocked() error {
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_DGRAM, 0)
	if err != nil {
		return fmt.Errorf("socketpair: %w", err)
	}
	parentFD := fds[0]
	childFD := fds[1]

	_ = syscall.SetsockoptInt(parentFD, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 256*1024)
	_ = syscall.SetsockoptInt(parentFD, syscall.SOL_SOCKET, syscall.SO_SNDBUF, 256*1024)
	_ = syscall.SetsockoptInt(childFD, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 256*1024)
	_ = syscall.SetsockoptInt(childFD, syscall.SOL_SOCKET, syscall.SO_SNDBUF, 256*1024)

	childFile := os.NewFile(uintptr(childFD), "egress-sock")
	cmd := exec.Command(c.helperPath, "--fd", "3")
	cmd.ExtraFiles = []*os.File{childFile}

	if os.Geteuid() == 0 {
		cred, err := resolveDirectCredential(c.lookupUserFn, directUser)
		if err != nil {
			_ = childFile.Close()
			_ = syscall.Close(parentFD)
			return err
		}
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Credential: cred,
		}
	}

	if err := cmd.Start(); err != nil {
		_ = childFile.Close()
		_ = syscall.Close(parentFD)
		return fmt.Errorf("start direct-egress: %w", err)
	}
	_ = childFile.Close()

	hp := &helperProc{
		cmd:      cmd,
		parentFD: parentFD,
		done:     make(chan struct{}),
	}
	c.proc = hp
	go c.readLoop(hp)

	// Send fire-and-forget capability probe ping (reqID=0) to negotiate v2 advisory OP_CANCEL
	// without breaking backwards compatibility with v1 helpers.
	var pingReq [reqSize]byte
	binary.LittleEndian.PutUint32(pingReq[0:4], magicReq)
	binary.LittleEndian.PutUint16(pingReq[4:6], protoVer)
	binary.LittleEndian.PutUint16(pingReq[6:8], opPing)
	_ = syscall.Sendto(parentFD, pingReq[:], 0, nil)
	return nil
}

func (c *Client) readLoop(hp *helperProc) {
	defer close(hp.done)

	buf := make([]byte, respSize+64)
	oob := make([]byte, syscall.CmsgSpace(4*4))
	for {
		n, oobn, _, _, err := syscall.Recvmsg(hp.parentFD, buf, oob, 0)
		if err != nil {
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			break
		}
		if n == 0 {
			break
		}
		recvFD := -1
		if oobn > 0 {
			scms, perr := syscall.ParseSocketControlMessage(oob[:oobn])
			if perr == nil {
				for _, scm := range scms {
					fds, ferr := syscall.ParseUnixRights(&scm)
					if ferr != nil {
						continue
					}
					for _, passedFD := range fds {
						if recvFD < 0 {
							recvFD = passedFD
						} else {
							_ = syscall.Close(passedFD)
						}
					}
				}
			}
		}
		if n != respSize {
			if recvFD >= 0 {
				_ = syscall.Close(recvFD)
			}
			continue
		}
		magic := binary.LittleEndian.Uint32(buf[0:4])
		ver := binary.LittleEndian.Uint16(buf[4:6])
		localPort := binary.LittleEndian.Uint16(buf[6:8])
		reqID := binary.LittleEndian.Uint64(buf[8:16])
		errNo := int32(binary.LittleEndian.Uint32(buf[16:20]))
		reserved := binary.LittleEndian.Uint32(buf[20:24])

		if magic != magicResp || ver != protoVer {
			if recvFD >= 0 {
				_ = syscall.Close(recvFD)
			}
			continue
		}
		if reserved&capCancel != 0 {
			hp.supportsCancel.Store(true)
		}

		c.pendingMu.Lock()
		ch, ok := c.pending[reqID]
		if ok {
			delete(c.pending, reqID)
		}
		c.pendingMu.Unlock()

		if ok {
			ch <- responseMsg{errNo: errNo, localPort: localPort, fd: recvFD}
			close(ch)
		} else if recvFD >= 0 {
			_ = syscall.Close(recvFD)
		}
	}

	_ = hp.cmd.Wait()

	c.pendingMu.Lock()
	for id, ch := range c.pending {
		delete(c.pending, id)
		ch <- responseMsg{errNo: int32(syscall.ECONNRESET), fd: -1}
		close(ch)
	}
	c.pendingMu.Unlock()
}

func (c *Client) ensureRunning() (*helperProc, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, errors.New("egress client closed")
	}
	if c.proc != nil {
		select {
		case <-c.proc.done:
			_ = syscall.Close(c.proc.parentFD)
			c.proc = nil
		default:
		}
	}
	if c.proc == nil {
		if err := c.startLocked(); err != nil {
			return nil, err
		}
	}
	return c.proc, nil
}

func (c *Client) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	hp := c.proc
	c.proc = nil
	c.mu.Unlock()

	if hp != nil {
		_ = syscall.Close(hp.parentFD)
		select {
		case <-hp.done:
		case <-time.After(1 * time.Second):
			if hp.cmd.Process != nil {
				_ = hp.cmd.Process.Kill()
			}
			<-hp.done
		}
	}
	return nil
}

func (c *Client) sendCancel(hp *helperProc, reqID uint64) {
	if hp == nil || reqID == 0 || !hp.supportsCancel.Load() {
		return
	}
	var cancelReq [reqSize]byte
	binary.LittleEndian.PutUint32(cancelReq[0:4], magicReq)
	binary.LittleEndian.PutUint16(cancelReq[4:6], protoVer)
	binary.LittleEndian.PutUint16(cancelReq[6:8], opCancel)
	binary.LittleEndian.PutUint64(cancelReq[8:16], reqID)
	_ = syscall.Sendto(hp.parentFD, cancelReq[:], 0, nil)
}

func (c *Client) request(ctx context.Context, op uint16, addr netip.Addr, port uint16, ifIndex uint32, connected bool, timeout time.Duration) (int, uint16, error) {
	hp, err := c.ensureRunning()
	if err != nil {
		return -1, 0, err
	}
	fd := hp.parentFD

	reqID := c.nextID.Add(1)
	var req [reqSize]byte
	binary.LittleEndian.PutUint32(req[0:4], magicReq)
	binary.LittleEndian.PutUint16(req[4:6], protoVer)
	binary.LittleEndian.PutUint16(req[6:8], op)
	binary.LittleEndian.PutUint64(req[8:16], reqID)

	var family uint8 = syscall.AF_INET
	if op != opPing {
		if addr.Is6() && !addr.Is4In6() {
			family = syscall.AF_INET6
			a16 := addr.As16()
			copy(req[32:48], a16[:])
		} else if addr.IsValid() {
			a4 := addr.Unmap().As4()
			copy(req[32:36], a4[:])
		}
	}
	req[16] = family
	if connected {
		req[17] = 1
	}
	binary.LittleEndian.PutUint16(req[18:20], port)
	binary.LittleEndian.PutUint32(req[20:24], ifIndex)
	ms := uint32(timeout.Milliseconds())
	if ms == 0 {
		ms = 5000
	}
	binary.LittleEndian.PutUint32(req[24:28], ms)

	ch := make(chan responseMsg, 1)
	c.pendingMu.Lock()
	c.pending[reqID] = ch
	c.pendingMu.Unlock()

	if err := syscall.Sendto(fd, req[:], 0, nil); err != nil {
		c.pendingMu.Lock()
		delete(c.pending, reqID)
		c.pendingMu.Unlock()
		return -1, 0, fmt.Errorf("send egress request: %w", err)
	}

	select {
	case resp := <-ch:
		if resp.errNo != 0 {
			if resp.fd >= 0 {
				_ = syscall.Close(resp.fd)
			}
			return -1, 0, syscall.Errno(resp.errNo)
		}
		return resp.fd, resp.localPort, nil
	case <-ctx.Done():
		c.pendingMu.Lock()
		_, stillPending := c.pending[reqID]
		if stillPending {
			delete(c.pending, reqID)
		}
		c.pendingMu.Unlock()
		if !stillPending {
			// A response arrived concurrently; drain and close any passed FD to guarantee 0 leaks.
			if resp, ok := <-ch; ok && resp.fd >= 0 {
				_ = syscall.Close(resp.fd)
			}
		} else if op == opTCP {
			c.sendCancel(hp, reqID)
		}
		return -1, 0, ctx.Err()
	}
}

func (c *Client) Ping(ctx context.Context) error {
	fd, _, err := c.request(ctx, opPing, netip.Addr{}, 0, 0, false, time.Second)
	if fd >= 0 {
		_ = syscall.Close(fd)
	}
	return err
}

func (c *Client) DialTCP(ctx context.Context, ifIndex uint32, dst netip.AddrPort, timeout time.Duration) (net.Conn, error) {
	fd, _, err := c.request(ctx, opTCP, dst.Addr(), dst.Port(), ifIndex, true, timeout)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "direct-tcp")
	conn, err := net.FileConn(f)
	_ = f.Close()
	if err != nil {
		return nil, err
	}
	return conn, nil
}

func (c *Client) BindUDP(ctx context.Context, ifIndex uint32, v6 bool) (net.PacketConn, uint16, error) {
	addr := netip.IPv4Unspecified()
	if v6 {
		addr = netip.IPv6Unspecified()
	}
	fd, lport, err := c.request(ctx, opUDP, addr, 0, ifIndex, false, 2*time.Second)
	if err != nil {
		return nil, 0, err
	}
	f := os.NewFile(uintptr(fd), "direct-udp")
	pc, err := net.FilePacketConn(f)
	_ = f.Close()
	if err != nil {
		return nil, 0, err
	}
	return pc, lport, nil
}

func (c *Client) DialUDP(ctx context.Context, ifIndex uint32, dst netip.AddrPort) (net.Conn, error) {
	fd, _, err := c.request(ctx, opUDP, dst.Addr(), dst.Port(), ifIndex, true, 2*time.Second)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "direct-udp-conn")
	conn, err := net.FileConn(f)
	_ = f.Close()
	if err != nil {
		return nil, err
	}
	return conn, nil
}

func (c *Client) OpenICMP(ctx context.Context, ifIndex uint32, v6 bool) (*os.File, error) {
	addr := netip.IPv4Unspecified()
	if v6 {
		addr = netip.IPv6Unspecified()
	}
	fd, _, err := c.request(ctx, opICMP, addr, 0, ifIndex, false, 2*time.Second)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), "direct-icmp"), nil
}
