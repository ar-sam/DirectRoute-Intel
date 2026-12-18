package router

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"co.directroute/daemon/internal/darwin"
	"co.directroute/daemon/internal/dns"
	"co.directroute/daemon/internal/egress"
	"co.directroute/daemon/internal/logbuf"
	"co.directroute/daemon/internal/netcontrol"
	"co.directroute/daemon/internal/policy"
	"co.directroute/daemon/internal/sni"
	"golang.org/x/net/dns/dnsmessage"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const (
	UTUNMTU        = 1400
	nicID          = tcpip.NICID(1)
	maxPacketBuf   = 2048
	resetTargetTTL = 15 * time.Second
)

type RouteTarget struct {
	PhyIFName             string
	PhyIfIndex            uint32
	PhyIP                 netip.Addr
	HasPhysicalIPv6       bool
	VPNIfIndex            uint32
	VPNIP                 netip.Addr
	VPNHasIPv6            bool
	VPNDNSServers         []netip.Addr
	VPNPIDs               []int
	ProxyPort             int
	ProxyPID              int
	BlockDoH              bool
	FakeDNSIP             netip.Addr
	OnProxyPeerDiscovered func(netip.Addr)
}

type tcpFlowKey struct {
	SrcIP   netip.Addr
	SrcPort uint16
	DstIP   netip.Addr
	DstPort uint16
}

type tcpFlowState struct {
	adopted       bool
	seenAt        time.Time
	effectiveHost string
	evalIP        netip.Addr
	action        policy.Action
	vpnOwned      bool
	ep            tcpip.Endpoint
	clientConn    net.Conn
	upConn        net.Conn
}

type Router struct {
	utunFile *os.File
	policy   *policy.Engine
	pool     *dns.FakeIPPool
	dnsSrv   *dns.Server
	egress   *egress.Client
	pf       *netcontrol.PFCoordinator
	logs     *logbuf.Buffer

	targetMu   sync.RWMutex
	target     RouteTarget
	gracePools []*dns.FakeIPPool

	tcpFlowsMu     sync.Mutex
	activeTCPFlows map[tcpFlowKey]*tcpFlowState

	resetTargetsMu sync.RWMutex
	resetTargetIPs map[netip.Addr]time.Time
	resetNowFn     func() time.Time

	rawSender     *rawSender
	rawSendFn     func(uint32, []byte) error
	scanSocketsFn func() ([]darwin.SocketEndpoint, error)
	bindDirectUDP func(context.Context, uint32) (net.PacketConn, error)

	stk     *stack.Stack
	linkEP  *channel.Endpoint
	nat     *NATTable
	bufPool sync.Pool

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
	closed atomic.Bool
}

func NewRouter(
	utunFile *os.File,
	pol *policy.Engine,
	pool *dns.FakeIPPool,
	dnsSrv *dns.Server,
	eg *egress.Client,
	pf *netcontrol.PFCoordinator,
	logs *logbuf.Buffer,
) (*Router, error) {
	ctx, cancel := context.WithCancel(context.Background())
	rs := newRawSender()
	r := &Router{
		utunFile:       utunFile,
		policy:         pol,
		pool:           pool,
		dnsSrv:         dnsSrv,
		egress:         eg,
		pf:             pf,
		logs:           logs,
		activeTCPFlows: make(map[tcpFlowKey]*tcpFlowState),
		resetTargetIPs: make(map[netip.Addr]time.Time),
		resetNowFn:     time.Now,
		rawSender:      rs,
		rawSendFn:      rs.SendBoundIF,
		scanSocketsFn:  darwin.ScanSockets,
		ctx:            ctx,
		cancel:         cancel,
		bufPool: sync.Pool{
			New: func() any {
				b := make([]byte, 4+maxPacketBuf)
				return &b
			},
		},
	}
	r.nat = NewNATTable(MaxUDPNATFlows, func(fip netip.Addr) {
		if p := r.getPool(); p != nil {
			p.Release(fip)
		}
	})

	if err := r.initGVisor(); err != nil {
		cancel()
		return nil, err
	}
	return r, nil
}

func (r *Router) initGVisor() error {
	s := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			ipv4.NewProtocol,
			ipv6.NewProtocol,
		},
		TransportProtocols: []stack.TransportProtocolFactory{
			tcp.NewProtocol,
			udp.NewProtocol,
			icmp.NewProtocol4,
			icmp.NewProtocol6,
		},
	})

	// Clamp gVisor TCP buffers for Haswell 2-core 160 MiB cap
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &tcpip.TCPReceiveBufferSizeRangeOption{
		Min:     4 << 10,
		Default: 128 << 10,
		Max:     512 << 10,
	})
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &tcpip.TCPSendBufferSizeRangeOption{
		Min:     4 << 10,
		Default: 128 << 10,
		Max:     512 << 10,
	})

	ep := channel.New(512, UTUNMTU, tcpip.LinkAddress("\x02\x44\x52\x00\x00\x01"))
	if err := s.CreateNIC(nicID, ep); err != nil {
		return fmt.Errorf("create gvisor nic: %v", err)
	}
	if err := s.SetPromiscuousMode(nicID, true); err != nil {
		return fmt.Errorf("promiscuous: %v", err)
	}
	if err := s.SetSpoofing(nicID, true); err != nil {
		return fmt.Errorf("spoofing: %v", err)
	}

	s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: nicID},
		{Destination: header.IPv6EmptySubnet, NIC: nicID},
	})

	tcpFwd := tcp.NewForwarder(s, 128<<10, 1024, r.handleTCPForward)
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)

	r.stk = s
	r.linkEP = ep
	return nil
}

func (r *Router) UpdateTarget(t RouteTarget) {
	r.targetMu.Lock()
	r.target = t
	r.targetMu.Unlock()
}

func (r *Router) getTarget() RouteTarget {
	r.targetMu.RLock()
	defer r.targetMu.RUnlock()
	return r.target
}

func (r *Router) getPool() *dns.FakeIPPool {
	r.targetMu.RLock()
	defer r.targetMu.RUnlock()
	return r.pool
}

func (r *Router) getDNS() *dns.Server {
	r.targetMu.RLock()
	defer r.targetMu.RUnlock()
	return r.dnsSrv
}

func (r *Router) Start() {
	if r.utunFile != nil {
		r.wg.Add(2)
		go r.utunReadLoop()
		go r.gvisorWriteLoop()
	}
	r.wg.Add(1)
	go r.natJanitorLoop()
}

func (r *Router) Close() {
	if !r.closed.CompareAndSwap(false, true) {
		return
	}
	r.cancel()
	if r.utunFile != nil {
		_ = r.utunFile.Close()
	}
	if r.linkEP != nil {
		r.linkEP.Close()
	}
	if r.stk != nil {
		r.stk.Close()
	}
	r.nat.CloseAll()
	if r.rawSender != nil {
		r.rawSender.Close()
	}
	r.wg.Wait()
}

func (r *Router) natJanitorLoop() {
	defer r.wg.Done()
	tk := time.NewTicker(10 * time.Second)
	defer tk.Stop()
	for {
		select {
		case <-r.ctx.Done():
			return
		case <-tk.C:
			r.nat.EvictExpired()
			r.pruneStalePendingTCPFlows()
			r.pruneExpiredResetTargets()
		}
	}
}

func (r *Router) resetNow() time.Time {
	if r.resetNowFn != nil {
		return r.resetNowFn()
	}
	return time.Now()
}

func (r *Router) addResetTargetIP(ip netip.Addr, ttl time.Duration) {
	if !ip.IsValid() {
		return
	}
	ip = ip.Unmap()
	if !ip.Is4() || policy.IsProtectedLocalIP(ip) {
		return
	}
	if ttl <= 0 {
		ttl = resetTargetTTL
	}
	exp := r.resetNow().Add(ttl)
	r.resetTargetsMu.Lock()
	if r.resetTargetIPs == nil {
		r.resetTargetIPs = make(map[netip.Addr]time.Time)
	}
	r.resetTargetIPs[ip] = exp
	r.resetTargetsMu.Unlock()
}

func (r *Router) hasResetTargetIP(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	now := r.resetNow()
	r.resetTargetsMu.RLock()
	exp, ok := r.resetTargetIPs[ip]
	r.resetTargetsMu.RUnlock()
	return ok && now.Before(exp)
}

func (r *Router) pruneExpiredResetTargets() {
	now := r.resetNow()
	r.resetTargetsMu.Lock()
	for ip, exp := range r.resetTargetIPs {
		if !now.Before(exp) {
			delete(r.resetTargetIPs, ip)
		}
	}
	r.resetTargetsMu.Unlock()
}

// PopulateResetTargets records explicit Direct/Block IP rules synchronously and pre-resolves
// enabled Direct/Block domain rules into the 15s ResetTargetIPs map for surgical browser reset.
func (r *Router) PopulateResetTargets(rules []policy.Rule) {
	if r.closed.Load() {
		return
	}
	domainSet := make(map[string]struct{})
	for _, raw := range rules {
		if !raw.Enabled || (raw.Action != policy.ActionDirect && raw.Action != policy.ActionBlock) {
			continue
		}
		nr, err := policy.ValidateAndNormalizeRule(raw)
		if err != nil {
			continue
		}
		switch nr.Kind {
		case policy.KindIP:
			if ip, perr := netip.ParseAddr(nr.Target); perr == nil {
				r.addResetTargetIP(ip, resetTargetTTL)
			}
		case policy.KindExact, policy.KindDomain:
			if !policy.IsProtectedLocalHost(nr.Target) {
				domainSet[nr.Target] = struct{}{}
			}
		}
	}

	if len(domainSet) == 0 || r.getDNS() == nil {
		return
	}
	domains := make([]string, 0, len(domainSet))
	for d := range domainSet {
		domains = append(domains, d)
	}

	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		ctx, cancel := context.WithTimeout(r.ctx, 3*time.Second)
		defer cancel()
		sem := make(chan struct{}, 4)
		var wg sync.WaitGroup
		for _, dom := range domains {
			select {
			case <-ctx.Done():
				wg.Wait()
				return
			case sem <- struct{}{}:
			}
			wg.Add(1)
			go func(host string) {
				defer wg.Done()
				defer func() { <-sem }()
				ips, err := r.resolveDirectAs(ctx, host)
				if err != nil {
					return
				}
				for _, ip := range ips {
					r.addResetTargetIP(ip, resetTargetTTL)
				}
			}(dom)
		}
		wg.Wait()
	}()
}

func (r *Router) hasTCPFlow(k tcpFlowKey) bool {
	r.tcpFlowsMu.Lock()
	_, ok := r.activeTCPFlows[k]
	r.tcpFlowsMu.Unlock()
	return ok
}

func (r *Router) addTCPFlowPending(k tcpFlowKey) {
	r.tcpFlowsMu.Lock()
	if _, exists := r.activeTCPFlows[k]; !exists {
		r.activeTCPFlows[k] = &tcpFlowState{adopted: false, seenAt: time.Now()}
	}
	r.tcpFlowsMu.Unlock()
}

func (r *Router) markTCPFlowAdopted(k tcpFlowKey, ep tcpip.Endpoint, clientConn net.Conn) {
	r.tcpFlowsMu.Lock()
	r.activeTCPFlows[k] = &tcpFlowState{
		adopted:    true,
		seenAt:     time.Now(),
		ep:         ep,
		clientConn: clientConn,
	}
	r.tcpFlowsMu.Unlock()
}

func (r *Router) setTCPFlowDecision(k tcpFlowKey, host string, evalIP netip.Addr, act policy.Action, vpnOwned bool) {
	if k == (tcpFlowKey{}) {
		return
	}
	r.tcpFlowsMu.Lock()
	if st, ok := r.activeTCPFlows[k]; ok {
		st.effectiveHost = host
		st.evalIP = evalIP
		st.action = act
		st.vpnOwned = vpnOwned
	}
	r.tcpFlowsMu.Unlock()
}

func (r *Router) setTCPFlowUpConn(k tcpFlowKey, upConn net.Conn) bool {
	if k == (tcpFlowKey{}) {
		return true
	}
	r.tcpFlowsMu.Lock()
	st, ok := r.activeTCPFlows[k]
	if ok {
		st.upConn = upConn
	}
	r.tcpFlowsMu.Unlock()
	return ok
}

func (r *Router) removeTCPFlow(k tcpFlowKey) {
	if k == (tcpFlowKey{}) {
		return
	}
	r.tcpFlowsMu.Lock()
	delete(r.activeTCPFlows, k)
	r.tcpFlowsMu.Unlock()
}

func (r *Router) removePendingTCPFlow(k tcpFlowKey) bool {
	r.tcpFlowsMu.Lock()
	st, ok := r.activeTCPFlows[k]
	if ok && !st.adopted {
		delete(r.activeTCPFlows, k)
	}
	r.tcpFlowsMu.Unlock()
	return ok
}

func (r *Router) pruneStalePendingTCPFlows() {
	cutoff := time.Now().Add(-30 * time.Second)
	r.tcpFlowsMu.Lock()
	for k, st := range r.activeTCPFlows {
		if !st.adopted && st.seenAt.Before(cutoff) {
			delete(r.activeTCPFlows, k)
		}
	}
	r.tcpFlowsMu.Unlock()
}

// EvictChangedFlows inspects active TCP and UDP/QUIC flows against pol and immediately
// closes/RSTs any connection whose effective routing decision flipped (e.g. VPN -> Direct).
func (r *Router) EvictChangedFlows(pol *policy.Engine) int {
	if pol == nil {
		return 0
	}

	var evictedTCP []*tcpFlowState
	r.tcpFlowsMu.Lock()
	for k, st := range r.activeTCPFlows {
		if !st.adopted || st.vpnOwned || st.action == "" {
			continue
		}
		if pol.Evaluate(st.effectiveHost, st.evalIP) != st.action {
			delete(r.activeTCPFlows, k)
			evictedTCP = append(evictedTCP, st)
		}
	}
	r.tcpFlowsMu.Unlock()

	for _, st := range evictedTCP {
		if st.ep != nil {
			st.ep.Abort()
		}
		if st.clientConn != nil {
			_ = st.clientConn.Close()
		}
		if st.upConn != nil {
			_ = st.upConn.Close()
		}
	}

	var evictedUDP []*NATEntry
	r.nat.mu.Lock()
	for k, ent := range r.nat.entries {
		ent.mu.Lock()
		decided := ent.Decided
		vpnOwned := ent.VPNOwned
		act := ent.Action
		host := ent.TargetHost
		var evalIP netip.Addr
		if !ent.FakeIP.IsValid() {
			evalIP = ent.TargetIP.Addr()
		}
		ent.mu.Unlock()
		if !decided || vpnOwned || act == "" {
			continue
		}
		if pol.Evaluate(host, evalIP) != act {
			delete(r.nat.entries, k)
			evictedUDP = append(evictedUDP, ent)
		}
	}
	r.nat.mu.Unlock()

	for _, ent := range evictedUDP {
		ent.mu.Lock()
		isQUIC := ent.IsQUIC
		orig := append([]byte(nil), ent.LastOrigIP...)
		ent.mu.Unlock()

		ent.Close(r.nat.onRelease)
		if isQUIC && len(orig) >= 28 {
			if unreach := BuildICMPv4PortUnreachable(orig); unreach != nil {
				r.writeRawUTUNPacket(syscall.AF_INET, unreach)
			}
		}
	}

	evicted := len(evictedTCP) + len(evictedUDP)
	if evicted > 0 && r.logs != nil {
		r.logs.Info("router", "policy change evicted %d TCP and %d UDP flows", len(evictedTCP), len(evictedUDP))
	}
	return evicted
}

func (r *Router) utunReadLoop() {
	defer r.wg.Done()
	for {
		bufPtr := r.bufPool.Get().(*[]byte)
		buf := *bufPtr
		n, err := r.utunFile.Read(buf)
		if err != nil {
			r.bufPool.Put(bufPtr)
			if r.closed.Load() || errors.Is(err, os.ErrClosed) {
				return
			}
			continue
		}
		if n <= 4 {
			r.bufPool.Put(bufPtr)
			continue
		}
		family := binary.BigEndian.Uint32(buf[:4])
		pktCopy := append([]byte(nil), buf[4:n]...)
		r.bufPool.Put(bufPtr)

		r.ingestUTUNPacket(family, pktCopy)
	}
}

func (r *Router) gvisorWriteLoop() {
	defer r.wg.Done()
	for {
		pkt := r.linkEP.ReadContext(r.ctx)
		if pkt == nil {
			return
		}
		view := pkt.ToView()
		data := view.AsSlice()
		var family uint32 = syscall.AF_INET
		if pkt.NetworkProtocolNumber == ipv6.ProtocolNumber {
			family = syscall.AF_INET6
		}
		r.writeRawUTUNPacket(family, data)
		view.Release()
		pkt.DecRef()
	}
}

func (r *Router) writeRawUTUNPacket(family uint32, ipBytes []byte) {
	if r.utunFile == nil || len(ipBytes) == 0 {
		return
	}
	frame := make([]byte, 4+len(ipBytes))
	binary.BigEndian.PutUint32(frame[:4], family)
	copy(frame[4:], ipBytes)
	_, _ = r.utunFile.Write(frame)
}

func (r *Router) ingestUTUNPacket(family uint32, ipPkt []byte) {
	switch family {
	case syscall.AF_INET:
		if len(ipPkt) < 20 || (ipPkt[0]>>4) != 4 {
			return
		}
		ihl := int(ipPkt[0]&0x0f) * 4
		if ihl < 20 || ihl > len(ipPkt) {
			return
		}
		proto := ipPkt[9]
		if proto == 1 {
			// ICMPv4 handled directly for fast ping / traceroute
			r.handleICMPv4(ipPkt, ihl)
			return
		}
		if proto == 17 && len(ipPkt) >= ihl+8 {
			// Handle UDP directly via Full-Cone NAT + QUIC v1/v2 Initial peeker
			r.handleUDPv4(ipPkt, ihl)
			return
		}
		if proto == 6 && len(ipPkt) >= ihl+20 {
			var s4, d4 [4]byte
			copy(s4[:], ipPkt[12:16])
			copy(d4[:], ipPkt[16:20])
			flowKey := tcpFlowKey{
				SrcIP:   netip.AddrFrom4(s4),
				SrcPort: binary.BigEndian.Uint16(ipPkt[ihl : ihl+2]),
				DstIP:   netip.AddrFrom4(d4),
				DstPort: binary.BigEndian.Uint16(ipPkt[ihl+2 : ihl+4]),
			}
			flags := ipPkt[ihl+13]
			if (flags&0x02) == 0 && (flags&0x04) == 0 {
			if !r.hasTCPFlow(flowKey) {
				t := r.getTarget()
				if (flowKey.DstPort == 80 || flowKey.DstPort == 443) && r.isBrowserResetCandidate(flowKey.SrcIP, flowKey.SrcPort, flowKey.DstIP, flowKey.DstPort, syscall.IPPROTO_TCP, t) {
					if rst := BuildIPv4TCPRST(ipPkt); rst != nil {
						r.writeRawUTUNPacket(syscall.AF_INET, rst)
					}
					return
				}
				// Zero-collateral passthrough for all other unknown mid-stream TCP flows
				// (e.g. AntiGravity language_server, Happ Tunnel, OpenVPN Connect, ssh, etc.)
				r.passthroughIPv4Packet(flowKey.SrcIP, t, ipPkt)
				return
			}
			} else if (flags&0x02) != 0 && (flags&0x04) == 0 {
				r.addTCPFlowPending(flowKey)
			} else if (flags&0x04) != 0 {
				if !r.removePendingTCPFlow(flowKey) && !r.hasTCPFlow(flowKey) {
					r.passthroughIPv4Packet(flowKey.SrcIP, r.getTarget(), ipPkt)
					return
				}
			}
		}
		pb := stack.NewPacketBuffer(stack.PacketBufferOptions{
			Payload: buffer.MakeWithData(ipPkt),
		})
		r.linkEP.InjectInbound(ipv4.ProtocolNumber, pb)
		pb.DecRef()

	case syscall.AF_INET6:
		if len(ipPkt) < 40 || (ipPkt[0]>>4) != 6 {
			return
		}
		var dst16 [16]byte
		copy(dst16[:], ipPkt[24:40])
		dstIP := netip.AddrFrom16(dst16)

		t := r.getTarget()
		act := r.policy.Evaluate("", dstIP)
		allowed := (act == policy.ActionDirect && t.HasPhysicalIPv6) || (act == policy.ActionVPN && t.VPNHasIPv6)
		if !allowed {
			// IPv6 fail-closed: drop & synthesize ICMPv6 Destination Unreachable
			if unreach := BuildICMPv6Unreachable(ipPkt); unreach != nil {
				r.writeRawUTUNPacket(syscall.AF_INET6, unreach)
			}
			return
		}
		pb := stack.NewPacketBuffer(stack.PacketBufferOptions{
			Payload: buffer.MakeWithData(ipPkt),
		})
		r.linkEP.InjectInbound(ipv6.ProtocolNumber, pb)
		pb.DecRef()
	}
}

func (r *Router) handleTCPForward(req *tcp.ForwarderRequest) {
	id := req.ID()
	srcIP, _ := netip.AddrFromSlice(id.RemoteAddress.AsSlice())
	srcIP = srcIP.Unmap()
	dstIP, _ := netip.AddrFromSlice(id.LocalAddress.AsSlice())
	dstIP = dstIP.Unmap()
	dstPort := id.LocalPort
	flowKey := tcpFlowKey{
		SrcIP:   srcIP,
		SrcPort: id.RemotePort,
		DstIP:   dstIP,
		DstPort: dstPort,
	}

	t := r.getTarget()

	// Optional DoH/DoT IP blocker (443/853 ONLY — never port 53, never VPNPIDs)
	if t.BlockDoH && (dstPort == 443 || dstPort == 853) && dns.IsKnownDoHBootstrapIP(dstIP) {
		if !r.isSocketOwnedByAnyPID(allVPNPIDs(t), syscall.IPPROTO_TCP, id.RemotePort, dstIP, dstPort) {
			r.removeTCPFlow(flowKey)
			req.Complete(true)
			return
		}
	}

	var wq waiter.Queue
	ep, tcperr := req.CreateEndpoint(&wq)
	if tcperr != nil {
		r.removeTCPFlow(flowKey)
		req.Complete(true)
		return
	}
	clientConn := gonet.NewTCPConn(&wq, ep)
	r.markTCPFlowAdopted(flowKey, ep, clientConn)
	req.Complete(false)

	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		defer r.removeTCPFlow(flowKey)
		defer clientConn.Close()
		r.relayTCPFlow(flowKey, clientConn, dstIP, dstPort, id.RemotePort)
	}()
}

func (r *Router) relayTCP(clientConn net.Conn, dstIP netip.Addr, dstPort uint16, clientSrcPort uint16) {
	r.relayTCPFlow(tcpFlowKey{}, clientConn, dstIP, dstPort, clientSrcPort)
}

func (r *Router) relayTCPFlow(flowKey tcpFlowKey, clientConn net.Conn, dstIP netip.Addr, dstPort uint16, clientSrcPort uint16) {
	t := r.getTarget()

	pool := r.getPool()
	var fakeDomain string
	isFakeIP := false
	if pool != nil && pool.Contains(dstIP) {
		isFakeIP = true
		fakeDomain, _ = pool.Acquire(dstIP)
		defer pool.Release(dstIP)
	} else if dom, ok := r.lookupGraceFakeDomain(dstIP); ok {
		isFakeIP = true
		fakeDomain = dom
	} else if dns.IsCandidateFakeIP(dstIP) && (!t.VPNIP.IsValid() || !r.isCandidateFakePoolVPNRange(t, dstIP)) {
		// Orphaned Fake-IP from an older/wiped pool: reject cleanly instead of dialing a synthetic IP.
		return
	}

	// VPN-daemon exemption in BOTH TUN and Proxy modes BEFORE transparent DNS interception & ActionVPN
	vpnPIDs := allVPNPIDs(t)
	if !isFakeIP && len(vpnPIDs) > 0 && !dstIP.IsLoopback() {
		if r.isSocketOwnedByAnyPID(vpnPIDs, syscall.IPPROTO_TCP, clientSrcPort, dstIP, dstPort) {
			if t.ProxyPID > 0 && t.VPNIfIndex == 0 && dstPort != 53 && t.OnProxyPeerDiscovered != nil && !dns.IsKnownDoHBootstrapIP(dstIP) {
				go t.OnProxyPeerDiscovered(dstIP)
			}
			r.setTCPFlowDecision(flowKey, "", dstIP, policy.ActionDirect, true)
			upConn, err := r.dialTCPDirectWithPF(t, netip.AddrPortFrom(dstIP, dstPort))
			if err != nil {
				return
			}
			defer upConn.Close()
			if !r.setTCPFlowUpConn(flowKey, upConn) {
				return
			}
			bidirectionalCopy(clientConn, upConn)
			return
		}
	}

	// Transparent TCP/53 DNS interception for all destinations (unless VPNPID exemption above matched)
	if dstPort == 53 {
		r.serveTCPDNSConn(clientConn)
		return
	}

	effectiveHost := fakeDomain
	var peeked []byte
	var hasECH bool

	// Peek TLS ClientHello (up to 8 KB / 150ms) ONLY when Fake-IP did not already pin the domain
	if effectiveHost == "" && (dstPort == 443 || dstPort == 8443) {
		info, p, _ := sni.PeekTLSClientHello(clientConn)
		peeked = p
		hasECH = info.HasECH
		if info.SNI != "" {
			effectiveHost = info.SNI
		}
	}

	// DoH hostname blocker (443/853 ONLY) when BlockDoH is enabled
	if t.BlockDoH && (dstPort == 443 || dstPort == 853) && dns.IsKnownDoHHostname(effectiveHost) {
		return
	}

	var evalIP netip.Addr
	if !isFakeIP {
		evalIP = dstIP
	}
	act := r.policy.Evaluate(effectiveHost, evalIP)
	if hasECH && fakeDomain == "" && act == policy.ActionDirect {
		// Fail closed to VPN if ECH obscures outer SNI unless DNS already pinned it
		act = policy.ActionVPN
	}

	if act == policy.ActionBlock {
		return
	}
	r.setTCPFlowDecision(flowKey, effectiveHost, evalIP, act, false)

	var upConn net.Conn
	var err error
	dialAP := netip.AddrPortFrom(dstIP, dstPort)

	if act == policy.ActionDirect {
		if isFakeIP {
			if effectiveHost == "" {
				return
			}
			ips, rerr := r.resolveDirectAs(r.ctx, effectiveHost)
			if rerr != nil {
				if errors.Is(rerr, dns.ErrDNSSinkholed) && r.logs != nil {
					r.logs.Warn("dns", "dns: domain %s poisoned/blocked by ISP DNS — failing closed without VPN fallback", effectiveHost)
				}
				return
			}
			upConn, err = r.dialTCPDirectCandidates(t, ips, dstPort)
			if err != nil {
				return
			}
		} else {
			if r.egress == nil || t.PhyIfIndex == 0 {
				return
			}
			upConn, err = r.dialTCPDirectWithPF(t, dialAP)
			if err != nil {
				return
			}
		}
	} else { // ActionVPN
		if t.VPNIfIndex > 0 {
			if isFakeIP {
				ips, rerr := r.resolveVPNAs(r.ctx, effectiveHost, t.VPNIfIndex, t.VPNDNSServers)
				if rerr != nil {
					if r.logs != nil {
						r.logs.Warn("vpn", "vpn dns resolve failed for %s: %v", effectiveHost, rerr)
					}
					return
				}
				upConn, err = r.dialTCPVPNCandidates(r.ctx, t.VPNIfIndex, ips, dstPort)
				if err != nil {
					if r.logs != nil {
						r.logs.Warn("vpn", "vpn tcp dial failed for %s (%v:%d): %v", effectiveHost, ips, dstPort, err)
					}
					return
				}
			} else {
				upConn, err = dialTCPBoundIF(r.ctx, t.VPNIfIndex, dialAP, 6*time.Second)
				if err != nil {
					if r.logs != nil {
						r.logs.Warn("vpn", "vpn tcp dial failed for %s: %v", dialAP, err)
					}
					return
				}
			}
		} else if t.ProxyPort > 0 {
			upConn, err = DialProxyTCP(r.ctx, t.ProxyPort, effectiveHost, dialAP, 6*time.Second)
			if err != nil {
				if r.logs != nil {
					r.logs.Warn("vpn", "proxy tcp dial failed for %s (%s): %v", effectiveHost, dialAP, err)
				}
				return
			}
		} else {
			return
		}
	}
	defer upConn.Close()

	if !r.setTCPFlowUpConn(flowKey, upConn) {
		return
	}

	if len(peeked) > 0 {
		if _, err := upConn.Write(peeked); err != nil {
			return
		}
	}

	bidirectionalCopy(clientConn, upConn)
}

func (r *Router) serveTCPDNSConn(conn net.Conn) {
	dnsSrv := r.getDNS()
	if dnsSrv == nil {
		return
	}
	for i := 0; i < 16; i++ {
		_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
		var lenBuf [2]byte
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return
		}
		n := int(binary.BigEndian.Uint16(lenBuf[:]))
		if n <= 0 || n > 4096 {
			return
		}
		q := make([]byte, n)
		if _, err := io.ReadFull(conn, q); err != nil {
			return
		}
		ctx, cancel := context.WithTimeout(r.ctx, 3*time.Second)
		resp, err := dnsSrv.HandleQuery(ctx, q)
		cancel()
		if err != nil || len(resp) == 0 {
			return
		}
		binary.BigEndian.PutUint16(lenBuf[:], uint16(len(resp)))
		if _, err := conn.Write(lenBuf[:]); err != nil {
			return
		}
		if _, err := conn.Write(resp); err != nil {
			return
		}
	}
}

func bidirectionalCopy(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	copyOne := func(dst, src net.Conn) {
		defer wg.Done()
		buf := make([]byte, 32*1024)
		_, _ = io.CopyBuffer(dst, src, buf)
		if tc, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = tc.CloseWrite()
		}
	}
	go copyOne(b, a)
	go copyOne(a, b)
	wg.Wait()
}

func (r *Router) handleUDPv4(ipPkt []byte, ihl int) {
	var s4, d4 [4]byte
	copy(s4[:], ipPkt[12:16])
	copy(d4[:], ipPkt[16:20])
	srcIP := netip.AddrFrom4(s4)
	dstIP := netip.AddrFrom4(d4)
	srcPort := binary.BigEndian.Uint16(ipPkt[ihl : ihl+2])
	dstPort := binary.BigEndian.Uint16(ipPkt[ihl+2 : ihl+4])
	payload := ipPkt[ihl+8:]

	srcAP := netip.AddrPortFrom(srcIP, srcPort)
	dstAP := netip.AddrPortFrom(dstIP, dstPort)
	t := r.getTarget()
	pool := r.getPool()
	isFake := pool != nil && pool.Contains(dstIP)
	var graceDomain string
	if !isFake {
		if dom, ok := r.lookupGraceFakeDomain(dstIP); ok {
			isFake = true
			graceDomain = dom
		}
	}

	// VPN-daemon exemption in BOTH TUN and Proxy modes BEFORE transparent DNS interception & BlockDoH
	vpnPIDs := allVPNPIDs(t)
	vpnOwned := false
	if !isFake && len(vpnPIDs) > 0 && !dstIP.IsLoopback() && (!t.FakeDNSIP.IsValid() || dstIP != t.FakeDNSIP) {
		vpnOwned = r.isSocketOwnedByAnyPID(vpnPIDs, syscall.IPPROTO_UDP, srcPort, dstIP, dstPort)
	}

	// Transparent UDP/53 DNS interception regardless of dstIP, preserving dstAP as reply source
	if dstPort == 53 && !vpnOwned {
		if dnsSrv := r.getDNS(); dnsSrv != nil {
			qCopy := append([]byte(nil), payload...)
			go func() {
				ctx, cancel := context.WithTimeout(r.ctx, 3*time.Second)
				defer cancel()
				resp, err := dnsSrv.HandleQuery(ctx, qCopy)
				if err == nil && len(resp) > 0 {
					if replyPkt := BuildIPv4UDPReply(dstAP, srcAP, resp); replyPkt != nil {
						r.writeRawUTUNPacket(syscall.AF_INET, replyPkt)
					}
				}
			}()
		}
		return
	}

	// Optional DoH/DoT block (443/853 ONLY — never port 53, never VPNPIDs)
	if !vpnOwned && t.BlockDoH && (dstPort == 443 || dstPort == 853) && dns.IsKnownDoHBootstrapIP(dstIP) {
		return
	}

	key := NATKey{Src: srcAP, Initial: dstAP}
	ent, ok := r.nat.Get(key)
	if !ok {
		// Unknown non-Initial QUIC short-header packets:
		// reset pre-existing browser QUIC sessions bound to VPNIP (User Q1) while passing through VPN/non-browser UDP.
		if dstPort == 443 && (len(payload) == 0 || (payload[0]&0x80) == 0) {
			if !isFake {
				if t.VPNIP.IsValid() && srcIP == t.VPNIP && r.isBrowserResetCandidate(srcIP, srcPort, dstIP, dstPort, syscall.IPPROTO_UDP, t) {
					if unreach := BuildICMPv4PortUnreachable(ipPkt); unreach != nil {
						r.writeRawUTUNPacket(syscall.AF_INET, unreach)
					}
					return
				}
				if (t.PhyIP.IsValid() && srcIP == t.PhyIP) || (t.VPNIP.IsValid() && srcIP == t.VPNIP) {
					r.passthroughIPv4Packet(srcIP, t, ipPkt)
				} else if vpnOwned && t.PhyIfIndex > 0 && r.rawSendFn != nil {
					_ = r.rawSendFn(t.PhyIfIndex, ipPkt)
				}
			}
			return
		}
		// Unknown non-443/non-53 UDP packet from VPNPID or PhyIP/VPNIP: passthrough if bound to real PhyIP/VPNIP
		if !isFake && dstPort != 53 && ((t.PhyIP.IsValid() && srcIP == t.PhyIP) || (t.VPNIP.IsValid() && srcIP == t.VPNIP)) {
			r.passthroughIPv4Packet(srcIP, t, ipPkt)
			return
		}
	}

	if !ok {
		if !isFake && dns.IsCandidateFakeIP(dstIP) && (!t.VPNIP.IsValid() || !r.isCandidateFakePoolVPNRange(t, dstIP)) {
			// Orphaned Fake-IP from an older/wiped pool: synthesize ICMP Port Unreachable for QUIC/443 and drop cleanly.
			if dstPort == 443 {
				if unreach := BuildICMPv4PortUnreachable(ipPkt); unreach != nil {
					r.writeRawUTUNPacket(syscall.AF_INET, unreach)
				}
			}
			return
		}
		var fip netip.Addr
		var fdom string
		if isFake {
			if graceDomain != "" {
				fip = dstIP
				fdom = graceDomain
			} else if dom, aok := pool.Acquire(dstIP); aok {
				fip = dstIP
				fdom = dom
			}
		}
		if !vpnOwned && t.BlockDoH && (dstPort == 443 || dstPort == 853) && dns.IsKnownDoHHostname(fdom) {
			if fip.IsValid() {
				pool.Release(fip)
			}
			return
		}
		quotedLen := ihl + 8
		if quotedLen > len(ipPkt) {
			quotedLen = len(ipPkt)
		}
		ent = &NATEntry{
			Key:        key,
			TargetHost: fdom,
			TargetIP:   dstAP,
			FakeIP:     fip,
			IsQUIC:     dstPort == 443,
			VPNOwned:   vpnOwned,
			LastOrigIP: append([]byte(nil), ipPkt[:quotedLen]...),
		}
		// VPN-daemon UDP guard: force direct immediately
		if vpnOwned {
			if t.ProxyPID > 0 && t.VPNIfIndex == 0 && dstPort != 53 && t.OnProxyPeerDiscovered != nil && !dns.IsKnownDoHBootstrapIP(dstIP) {
				go t.OnProxyPeerDiscovered(dstIP)
			}
			ent.Action = policy.ActionDirect
			ent.Decided = true
		}
		if !ent.Decided {
			if dstPort == 443 && fdom == "" {
				ent.QUICAcc = sni.NewQUICInitialAccumulator()
			} else {
				ent.Decided = true
			}
		}
		r.nat.Insert(ent)
	}

	ent.mu.Lock()
	if !ent.Decided && ent.QUICAcc != nil {
		ent.PendingPkts = append(ent.PendingPkts, append([]byte(nil), payload...))
		info, complete, _ := ent.QUICAcc.Feed(payload)
		if complete || len(ent.PendingPkts) >= sni.MaxQUICInitialDatagrams {
			if info.SNI != "" && !info.HasECH {
				ent.TargetHost = info.SNI
			}
			ent.Decided = true
			host := ent.TargetHost
			isVPNOwned := ent.VPNOwned
			pending := ent.PendingPkts
			ent.PendingPkts = nil
			ent.mu.Unlock()
			if !isVPNOwned && t.BlockDoH && (dstPort == 443 || dstPort == 853) && dns.IsKnownDoHHostname(host) {
				r.nat.Delete(key)
				return
			}
			if err := r.ensureUDPUpstream(ent, ipPkt); err != nil {
				r.nat.Delete(key)
				return
			}
			for _, p := range pending {
				r.sendUDPViaEntry(ent, p, dstAP)
			}
			return
		}
		ent.mu.Unlock()
		return
	}
	needDial := ent.Conn == nil && ent.SOCKS5UDP == nil
	ent.mu.Unlock()

	if needDial {
		if err := r.ensureUDPUpstream(ent, ipPkt); err != nil {
			r.nat.Delete(key)
			return
		}
	}
	r.sendUDPViaEntry(ent, payload, dstAP)
}

func (r *Router) ensureUDPUpstream(ent *NATEntry, origIP []byte) error {
	t := r.getTarget()
	isFake := ent.FakeIP.IsValid()

	ent.mu.Lock()
	presetAct := ent.Action
	ent.mu.Unlock()

	var act policy.Action
	if presetAct == policy.ActionDirect {
		act = policy.ActionDirect
	} else {
		var evalIP netip.Addr
		if !isFake {
			evalIP = ent.TargetIP.Addr()
		}
		act = r.policy.Evaluate(ent.TargetHost, evalIP)
		if act == policy.ActionBlock {
			return errors.New("blocked by policy")
		}
		ent.mu.Lock()
		ent.Action = act
		ent.mu.Unlock()
	}

	if act == policy.ActionDirect {
		if isFake && ent.TargetHost != "" {
			ip, err := r.resolveDirectA(r.ctx, ent.TargetHost)
			if err != nil {
				if errors.Is(err, dns.ErrDNSSinkholed) && r.logs != nil {
					r.logs.Warn("dns", "dns: domain %s poisoned/blocked by ISP DNS — failing closed without VPN fallback", ent.TargetHost)
				}
				return err
			}
			ent.mu.Lock()
			ent.TargetIP = netip.AddrPortFrom(ip, ent.TargetIP.Port())
			ent.mu.Unlock()
		}
		if r.bindDirectUDP != nil {
			pc, err := r.bindDirectUDP(r.ctx, t.PhyIfIndex)
			if err != nil {
				return err
			}
			ent.mu.Lock()
			ent.Conn = pc
			ent.mu.Unlock()
			go r.pumpUDPReplies(ent, pc)
			return nil
		}
		if r.egress == nil || t.PhyIfIndex == 0 {
			return errors.New("no physical egress")
		}
		pc, _, err := r.egress.BindUDP(r.ctx, t.PhyIfIndex, false)
		if err != nil && errors.Is(err, syscall.EPERM) && r.pf != nil && t.PhyIFName != "" {
			if installed, _, _ := r.pf.HandleDirectEPERM(r.ctx, t.PhyIFName); installed {
				pc, _, err = r.egress.BindUDP(r.ctx, t.PhyIfIndex, false)
			}
		}
		if err != nil {
			return err
		}
		ent.mu.Lock()
		ent.Conn = pc
		ent.mu.Unlock()
		go r.pumpUDPReplies(ent, pc)
		return nil
	}

	// ActionVPN
	if t.VPNIfIndex > 0 {
		if isFake && ent.TargetHost != "" {
			ips, err := r.resolveVPNAs(r.ctx, ent.TargetHost, t.VPNIfIndex, t.VPNDNSServers)
			if err != nil {
				if r.logs != nil {
					r.logs.Warn("vpn", "vpn udp dns resolve failed for %s: %v", ent.TargetHost, err)
				}
				return err
			}
			ent.mu.Lock()
			ent.TargetIP = netip.AddrPortFrom(ips[0], ent.TargetIP.Port())
			ent.mu.Unlock()
		}
		pc, err := bindUDPBoundIF(t.VPNIfIndex)
		if err != nil {
			if r.logs != nil {
				r.logs.Warn("vpn", "vpn udp bind failed on if=%d: %v", t.VPNIfIndex, err)
			}
			return err
		}
		ent.mu.Lock()
		ent.Conn = pc
		ent.mu.Unlock()
		go r.pumpUDPReplies(ent, pc)
		return nil
	}

	if t.ProxyPort > 0 {
		s5, err := DialSOCKS5UDPAssociate(r.ctx, t.ProxyPort, 2*time.Second)
		if err != nil {
			// TCP-only Proxy UDP Guard: synthesize ICMP Port Unreachable on UDP/443 (instant HTTP/2 fallback)
			if ent.Key.Initial.Port() == 443 {
				if unreach := BuildICMPv4PortUnreachable(origIP); unreach != nil {
					r.writeRawUTUNPacket(syscall.AF_INET, unreach)
				}
			}
			return err
		}
		ent.mu.Lock()
		ent.SOCKS5UDP = s5
		ent.mu.Unlock()
		go r.pumpSOCKS5UDPReplies(ent, s5)
		return nil
	}
	return errors.New("no vpn upstream")
}

func (r *Router) sendUDPViaEntry(ent *NATEntry, payload []byte, dstAP netip.AddrPort) {
	ent.mu.Lock()
	pc := ent.Conn
	s5 := ent.SOCKS5UDP
	realDst := ent.TargetIP
	host := ent.TargetHost
	ent.mu.Unlock()

	if !realDst.IsValid() {
		realDst = dstAP
	}
	if pc != nil {
		_, _ = pc.WriteTo(payload, net.UDPAddrFromAddrPort(realDst))
	} else if s5 != nil {
		_ = s5.SendTo(payload, host, realDst)
	}
}

func (r *Router) pumpUDPReplies(ent *NATEntry, pc net.PacketConn) {
	buf := make([]byte, 4096)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		ent.mu.Lock()
		ent.LastActive = time.Now()
		srcReturn := ent.Key.Initial
		if !ent.FakeIP.IsValid() {
			if ua, ok := addr.(*net.UDPAddr); ok {
				if ip, ok := netip.AddrFromSlice(ua.IP); ok {
					srcReturn = netip.AddrPortFrom(ip.Unmap(), uint16(ua.Port))
				}
			}
		}
		ent.mu.Unlock()

		if pkt := BuildIPv4UDPReply(srcReturn, ent.Key.Src, buf[:n]); pkt != nil {
			r.writeRawUTUNPacket(syscall.AF_INET, pkt)
		}
	}
}

func (r *Router) pumpSOCKS5UDPReplies(ent *NATEntry, s5 *SOCKS5UDPConn) {
	buf := make([]byte, 4096)
	for {
		data, _, err := s5.ReadFrom(buf)
		if err != nil {
			return
		}
		ent.mu.Lock()
		ent.LastActive = time.Now()
		srcReturn := ent.Key.Initial
		ent.mu.Unlock()

		if pkt := BuildIPv4UDPReply(srcReturn, ent.Key.Src, data); pkt != nil {
			r.writeRawUTUNPacket(syscall.AF_INET, pkt)
		}
	}
}

func (r *Router) handleICMPv4(ipPkt []byte, ihl int) {
	if len(ipPkt) < ihl+8 || ipPkt[ihl] != 8 {
		return
	}
	var s4, d4 [4]byte
	copy(s4[:], ipPkt[12:16])
	copy(d4[:], ipPkt[16:20])
	srcIP := netip.AddrFrom4(s4)
	dstIP := netip.AddrFrom4(d4)
	id := binary.BigEndian.Uint16(ipPkt[ihl+4 : ihl+6])
	seq := binary.BigEndian.Uint16(ipPkt[ihl+6 : ihl+8])
	payload := ipPkt[ihl+8:]

	var host string
	targetIP := dstIP
	pool := r.getPool()
	isFake := pool != nil && pool.Contains(dstIP)
	if isFake {
		host, _ = pool.Lookup(dstIP)
	} else if dom, ok := r.lookupGraceFakeDomain(dstIP); ok {
		isFake = true
		host = dom
	}
	var evalIP netip.Addr
	if !isFake {
		evalIP = dstIP
	}
	act := r.policy.Evaluate(host, evalIP)
	if act == policy.ActionBlock {
		return
	}
	t := r.getTarget()
	if act == policy.ActionVPN && t.VPNIfIndex == 0 {
		// Proxy-Mode VPN: drop ICMP fail-closed
		return
	}

	go func() {
		if isFake && host != "" {
			var resolved netip.Addr
			var err error
			if act == policy.ActionDirect {
				resolved, err = r.resolveDirectA(r.ctx, host)
			} else {
				resolved, err = r.resolveVPNA(r.ctx, host, t.VPNIfIndex, t.VPNDNSServers)
			}
			if err != nil {
				return
			}
			targetIP = resolved
		}

		var f *os.File
		var err error
		if act == policy.ActionDirect {
			if r.egress == nil || t.PhyIfIndex == 0 {
				return
			}
			f, err = r.egress.OpenICMP(r.ctx, t.PhyIfIndex, false)
			if err != nil && errors.Is(err, syscall.EPERM) && r.pf != nil && t.PhyIFName != "" {
				if installed, _, _ := r.pf.HandleDirectEPERM(r.ctx, t.PhyIFName); installed {
					f, err = r.egress.OpenICMP(r.ctx, t.PhyIfIndex, false)
				}
			}
		} else {
			f, err = openICMPBoundIF(t.VPNIfIndex)
		}
		if err != nil {
			return
		}
		defer f.Close()
		_ = f.SetDeadline(time.Now().Add(2 * time.Second))

		// Build ICMP Echo Request
		req := make([]byte, 8+len(payload))
		req[0] = 8
		binary.BigEndian.PutUint16(req[4:6], id)
		binary.BigEndian.PutUint16(req[6:8], seq)
		copy(req[8:], payload)
		binary.BigEndian.PutUint16(req[2:4], internetChecksum(req))

		sa := &syscall.SockaddrInet4{Addr: targetIP.As4()}
		if err := syscall.Sendto(int(f.Fd()), req, 0, sa); err != nil {
			return
		}
		respBuf := make([]byte, 1500)
		n, _, _, _, rerr := syscall.Recvmsg(int(f.Fd()), respBuf, nil, 0)
		if rerr != nil || n < 28 {
			return
		}
		// macOS IPPROTO_ICMP DGRAM recv returns IP header + ICMP payload
		rihl := int(respBuf[0]&0x0f) * 4
		if n < rihl+8 || respBuf[rihl] != 0 {
			return
		}
		rPayload := respBuf[rihl+8 : n]
		if reply := BuildIPv4ICMPEchoReply(dstIP, srcIP, id, seq, rPayload); reply != nil {
			r.writeRawUTUNPacket(syscall.AF_INET, reply)
		}
	}()
}

func (r *Router) resolveDirectAs(ctx context.Context, host string) ([]netip.Addr, error) {
	if host == "" {
		return nil, errors.New("empty host")
	}
	dnsSrv := r.getDNS()
	if dnsSrv == nil {
		return nil, errors.New("dns server unavailable")
	}
	return dnsSrv.ResolveDirectA(ctx, host)
}

func (r *Router) resolveDirectA(ctx context.Context, host string) (netip.Addr, error) {
	ips, err := r.resolveDirectAs(ctx, host)
	if err != nil {
		return netip.Addr{}, err
	}
	if len(ips) == 0 {
		return netip.Addr{}, errors.New("no A record found")
	}
	return ips[0], nil
}

func (r *Router) dialTCPDirectCandidates(t RouteTarget, ips []netip.Addr, dstPort uint16) (net.Conn, error) {
	if r.egress == nil || t.PhyIfIndex == 0 {
		return nil, errors.New("no physical egress")
	}
	timeout := 5 * time.Second
	if len(ips) > 1 {
		timeout = 2500 * time.Millisecond
	}
	maxTry := len(ips)
	if maxTry > 4 {
		maxTry = 4
	}
	var lastErr error
	for i := 0; i < maxTry; i++ {
		conn, err := r.dialTCPDirectWithPFTimeout(t, netip.AddrPortFrom(ips[i], dstPort), timeout)
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("no direct candidate IPs")
	}
	return nil, lastErr
}

func (r *Router) resolveVPNA(ctx context.Context, host string, vpnIfIdx uint32, dnsServers []netip.Addr) (netip.Addr, error) {
	ips, err := r.resolveVPNAs(ctx, host, vpnIfIdx, dnsServers)
	if err != nil {
		return netip.Addr{}, err
	}
	return ips[0], nil
}

func (r *Router) resolveVPNAs(ctx context.Context, host string, vpnIfIdx uint32, dnsServers []netip.Addr) ([]netip.Addr, error) {
	if host == "" || vpnIfIdx == 0 {
		return nil, errors.New("cannot resolve over vpn")
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 0x4343, RecursionDesired: true})
	_ = b.StartQuestions()
	_ = b.Question(dnsmessage.Question{
		Name:  dnsmessage.MustNewName(host + "."),
		Type:  dnsmessage.TypeA,
		Class: dnsmessage.ClassINET,
	})
	q, err := b.Finish()
	if err != nil {
		return nil, err
	}

	candidates := make([]netip.Addr, 0, len(dnsServers)+2)
	for _, s := range dnsServers {
		s = s.Unmap()
		if s.IsValid() && s.Is4() && !s.IsLoopback() && !s.IsUnspecified() {
			candidates = append(candidates, s)
		}
	}
	if len(candidates) == 0 {
		candidates = []netip.Addr{
			netip.MustParseAddr("1.1.1.1"),
			netip.MustParseAddr("8.8.8.8"),
		}
	}

	var lastErr error
	for _, srv := range candidates {
		conn, derr := dialUDPBoundIF(vpnIfIdx, netip.AddrPortFrom(srv, 53))
		if derr != nil {
			lastErr = derr
			continue
		}
		dl := time.Now().Add(2 * time.Second)
		if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(dl) {
			dl = ctxDL
		}
		_ = conn.SetDeadline(dl)
		if _, werr := conn.Write(q); werr != nil {
			_ = conn.Close()
			lastErr = werr
			continue
		}
		buf := make([]byte, 2048)
		n, rerr := conn.Read(buf)
		_ = conn.Close()
		if rerr != nil {
			lastErr = rerr
			continue
		}
		ips, perr := extractValidARecords(buf[:n])
		if perr == nil && len(ips) > 0 {
			return ips, nil
		}
		lastErr = perr
	}
	if lastErr == nil {
		lastErr = errors.New("vpn dns lookup failed")
	}
	return nil, lastErr
}

// extractValidARecords extracts all valid IPv4 A records from a VPN DNS response,
// intentionally permitting 198.18.0.0/15 Happ Fake-IPs without sinkhole rejection.
func extractValidARecords(raw []byte) ([]netip.Addr, error) {
	var p dnsmessage.Parser
	if _, err := p.Start(raw); err != nil {
		return nil, err
	}
	_, _ = p.AllQuestions()
	ans, err := p.AllAnswers()
	if err != nil {
		return nil, err
	}
	seen := make(map[netip.Addr]struct{}, len(ans))
	var ips []netip.Addr
	for _, a := range ans {
		ar, ok := a.Body.(*dnsmessage.AResource)
		if !ok {
			continue
		}
		ip := netip.AddrFrom4(ar.A)
		if !ip.IsValid() || ip.IsUnspecified() || ip.IsLoopback() || ip.IsMulticast() || ip.IsLinkLocalUnicast() {
			continue
		}
		if _, dup := seen[ip]; dup {
			continue
		}
		seen[ip] = struct{}{}
		ips = append(ips, ip)
	}
	if len(ips) == 0 {
		return nil, errors.New("no A record found")
	}
	return ips, nil
}

func (r *Router) dialTCPVPNCandidates(ctx context.Context, vpnIfIdx uint32, ips []netip.Addr, dstPort uint16) (net.Conn, error) {
	if vpnIfIdx == 0 {
		return nil, errors.New("no vpn interface")
	}
	timeout := 6 * time.Second
	if len(ips) > 1 {
		timeout = 2500 * time.Millisecond
	}
	var lastErr error
	for _, ip := range ips {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		conn, err := dialTCPBoundIF(ctx, vpnIfIdx, netip.AddrPortFrom(ip, dstPort), timeout)
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("no vpn candidate IPs")
	}
	return nil, lastErr
}

func dialTCPBoundIF(ctx context.Context, ifIdx uint32, dst netip.AddrPort, timeout time.Duration) (net.Conn, error) {
	d := net.Dialer{
		Timeout: timeout,
		Control: func(network, address string, c syscall.RawConn) error {
			var setErr error
			_ = c.Control(func(fd uintptr) {
				if dst.Addr().Is6() {
					setErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_BOUND_IF, int(ifIdx))
				} else {
					setErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_BOUND_IF, int(ifIdx))
				}
			})
			return setErr
		},
	}
	return d.DialContext(ctx, "tcp", dst.String())
}

func dialUDPBoundIF(ifIdx uint32, dst netip.AddrPort) (net.Conn, error) {
	d := net.Dialer{
		Timeout: 2 * time.Second,
		Control: func(network, address string, c syscall.RawConn) error {
			var setErr error
			_ = c.Control(func(fd uintptr) {
				setErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_BOUND_IF, int(ifIdx))
			})
			return setErr
		},
	}
	return d.Dial("udp4", dst.String())
}

func bindUDPBoundIF(ifIdx uint32) (net.PacketConn, error) {
	lc := net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			var setErr error
			_ = c.Control(func(fd uintptr) {
				setErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_BOUND_IF, int(ifIdx))
			})
			return setErr
		},
	}
	return lc.ListenPacket(context.Background(), "udp4", "0.0.0.0:0")
}

func openICMPBoundIF(ifIdx uint32) (*os.File, error) {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, syscall.IPPROTO_ICMP)
	if err != nil {
		return nil, err
	}
	if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_BOUND_IF, int(ifIdx)); err != nil {
		_ = syscall.Close(fd)
		return nil, err
	}
	return os.NewFile(uintptr(fd), "vpn-icmp"), nil
}

func (r *Router) UpdateFakePool(pool *dns.FakeIPPool, dnsSrv *dns.Server) {
	r.targetMu.Lock()
	oldPool := r.pool
	r.pool = pool
	r.dnsSrv = dnsSrv
	if oldPool != nil && oldPool != pool {
		r.gracePools = append([]*dns.FakeIPPool{oldPool}, r.gracePools...)
		if len(r.gracePools) > 2 {
			r.gracePools = r.gracePools[:2]
		}
	}
	r.targetMu.Unlock()
}

func (r *Router) lookupGraceFakeDomain(ip netip.Addr) (string, bool) {
	r.targetMu.RLock()
	gps := append([]*dns.FakeIPPool(nil), r.gracePools...)
	r.targetMu.RUnlock()
	for _, gp := range gps {
		if gp != nil && gp.Contains(ip) {
			if dom, ok := gp.Lookup(ip); ok {
				return dom, true
			}
		}
	}
	return "", false
}

// isCandidateFakePoolVPNRange distinguishes e.g. Happ's own 198.18.0.0/15 Fake-IP range from orphaned DirectRoute Fake-IPs.
func (r *Router) isCandidateFakePoolVPNRange(t RouteTarget, dstIP netip.Addr) bool {
	if !t.VPNIP.IsValid() {
		return false
	}
	if netip.MustParsePrefix("198.18.0.0/15").Contains(t.VPNIP.Unmap()) && netip.MustParsePrefix("198.18.0.0/15").Contains(dstIP.Unmap()) {
		return true
	}
	return false
}

func (r *Router) dialTCPDirectWithPF(t RouteTarget, dialAP netip.AddrPort) (net.Conn, error) {
	return r.dialTCPDirectWithPFTimeout(t, dialAP, 5*time.Second)
}

func (r *Router) dialTCPDirectWithPFTimeout(t RouteTarget, dialAP netip.AddrPort, timeout time.Duration) (net.Conn, error) {
	if r.egress == nil || t.PhyIfIndex == 0 {
		return nil, errors.New("no physical egress")
	}
	conn, err := r.egress.DialTCP(r.ctx, t.PhyIfIndex, dialAP, timeout)
	if err != nil && errors.Is(err, syscall.EPERM) && r.pf != nil && t.PhyIFName != "" {
		if installed, _, _ := r.pf.HandleDirectEPERM(r.ctx, t.PhyIFName); installed {
			conn, err = r.egress.DialTCP(r.ctx, t.PhyIfIndex, dialAP, timeout)
		}
	}
	return conn, err
}

func allVPNPIDs(t RouteTarget) []int {
	if t.ProxyPID <= 0 {
		return t.VPNPIDs
	}
	for _, p := range t.VPNPIDs {
		if p == t.ProxyPID {
			return t.VPNPIDs
		}
	}
	out := make([]int, len(t.VPNPIDs)+1)
	copy(out, t.VPNPIDs)
	out[len(t.VPNPIDs)] = t.ProxyPID
	return out
}

func (r *Router) scanSockets() ([]darwin.SocketEndpoint, error) {
	if r.scanSocketsFn != nil {
		return r.scanSocketsFn()
	}
	return darwin.ScanSockets()
}

func (r *Router) isSocketOwnedByAnyPID(pids []int, proto uint8, srcPort uint16, dstIP netip.Addr, dstPort uint16) bool {
	if len(pids) == 0 {
		return false
	}
	pidSet := make(map[int]struct{}, len(pids))
	for _, pid := range pids {
		if pid > 0 {
			pidSet[pid] = struct{}{}
		}
	}
	if len(pidSet) == 0 {
		return false
	}
	eps, err := r.scanSockets()
	if err != nil {
		return false
	}
	dstIP = dstIP.Unmap()
	for _, ep := range eps {
		if _, ok := pidSet[ep.PID]; !ok {
			continue
		}
		if ep.Proto == proto && ep.LocalPort == srcPort && ep.RemotePort == dstPort && ep.RemoteAddr.Unmap() == dstIP {
			return true
		}
	}
	return false
}

func isBrowserProcessName(procName string) bool {
	l := strings.ToLower(strings.TrimSpace(procName))
	if l == "" {
		return false
	}
	for _, tok := range []string{"google chrome", "chrome", "safari", "webkit", "com.apple.webki", "firefox", "brave", "opera"} {
		if strings.Contains(l, tok) {
			return true
		}
	}
	if l == "arc" || strings.HasPrefix(l, "arc ") || strings.Contains(l, "arc helper") {
		return true
	}
	if l == "edge" || strings.HasPrefix(l, "edge ") || strings.Contains(l, "microsoft edge") || strings.Contains(l, "msedge") {
		return true
	}
	return false
}

func (r *Router) isBrowserResetCandidate(srcIP netip.Addr, srcPort uint16, dstIP netip.Addr, dstPort uint16, proto uint8, t RouteTarget) bool {
	if dstPort != 80 && dstPort != 443 {
		return false
	}
	onVPNIP := t.VPNIP.IsValid() && srcIP.Unmap() == t.VPNIP.Unmap()
	inResetTargets := r.hasResetTargetIP(dstIP)
	explicitRule := r.policy != nil && r.policy.MatchesExplicitDirectOrBlockIP(dstIP)
	if !onVPNIP && !inResetTargets && !explicitRule {
		return false
	}

	eps, err := r.scanSockets()
	if err != nil {
		return false
	}
	vpnSet := make(map[int]struct{}, len(t.VPNPIDs)+1)
	for _, pid := range allVPNPIDs(t) {
		if pid > 0 {
			vpnSet[pid] = struct{}{}
		}
	}

	dIP := dstIP.Unmap()
	for _, ep := range eps {
		if ep.Proto != proto || ep.LocalPort != srcPort {
			continue
		}
		matchedRemote := (ep.RemotePort == dstPort && ep.RemoteAddr.Unmap() == dIP) ||
			(proto == syscall.IPPROTO_UDP && ep.RemotePort == 0)
		if !matchedRemote {
			continue
		}
		if _, isVPN := vpnSet[ep.PID]; isVPN {
			return false
		}
		if isBrowserProcessName(ep.ProcName) {
			return true
		}
	}
	return false
}

func (r *Router) isBrowserDirectResetCandidate(flowKey tcpFlowKey, t RouteTarget) bool {
	return r.isBrowserResetCandidate(flowKey.SrcIP, flowKey.SrcPort, flowKey.DstIP, flowKey.DstPort, syscall.IPPROTO_TCP, t)
}

func (r *Router) passthroughIPv4Packet(srcIP netip.Addr, t RouteTarget, ipPkt []byte) {
	if r.rawSendFn == nil {
		return
	}
	if t.PhyIP.IsValid() && srcIP == t.PhyIP {
		if t.PhyIfIndex > 0 {
			_ = r.rawSendFn(t.PhyIfIndex, ipPkt)
		}
		return
	}
	if t.VPNIP.IsValid() && srcIP == t.VPNIP {
		if t.VPNIfIndex > 0 {
			_ = r.rawSendFn(t.VPNIfIndex, ipPkt)
		} else if t.PhyIfIndex > 0 {
			_ = r.rawSendFn(t.PhyIfIndex, ipPkt)
		}
		return
	}
}
