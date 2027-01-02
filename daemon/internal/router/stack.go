package router

import (
	"container/list"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"sort"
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
	UTUNMTU            = 1280
	nicID              = tcpip.NICID(1)
	maxPacketBuf       = 2048
	resetTargetTTL     = 15 * time.Second
	minVPNDNSCacheTTL     = 15 * time.Second
	maxVPNDNSCacheTTL     = 120 * time.Second
	vpnDNSCacheStale      = 10 * time.Minute
	maxVPNDNSCacheEntries = 2048
	browserResetNegCap = 2048
	socketTombstoneCap = 4096
	socketTombstoneTTL = 20 * time.Second
	browserScanMinInt  = 500 * time.Millisecond
	browserScanCacheTTL = 3 * time.Second
	noARecordLogTTL           = 30 * time.Minute
	noARecordLogCap           = 2048
	epermRetryTimeout         = 3 * time.Second
	MaxUDPFlowsPerExcludedApp = 512
	MaxExcludedAppTCPInflight = 128
	maxConcurrentTCPDials     = 128
	maxConcurrentUDPDials     = 64
	maxPendingUDPPackets      = 16
	minEffectiveUTUNMTU       = 1280
	maxEffectiveUTUNMTU       = 1500
	rateLimitLogInterval      = 5 * time.Second
	rateLimitLogCap           = 256
	vpnRealIPDomainCap        = 1024
	vpnRealIPDomainTTL        = 10 * time.Minute
	vpnDNSQueryTimeout        = 2200 * time.Millisecond
	maxResetTargetDomains     = 64
)

var happFakeIPPrefix = netip.MustParsePrefix("198.18.0.0/15")

func isHappFakeIP(ip netip.Addr) bool {
	return ip.IsValid() && happFakeIPPrefix.Contains(ip.Unmap())
}

func anyHappFakeIP(ips []netip.Addr) bool {
	for _, ip := range ips {
		if isHappFakeIP(ip) {
			return true
		}
	}
	return false
}

// TelemetrySnapshot captures atomic drop/error counters and the live effective UTUN MTU.
type TelemetrySnapshot struct {
	UTUNWriteErrTotal  uint64
	UTUNWriteEMSGSIZE  uint64
	UTUNWriteENOBUFS   uint64
	UDPDialSemDrops    uint64
	UDPPendingPktDrops uint64
	UDPNATFullDrops    uint64
	EffectiveUTUNMTU   int
}

var relayBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 32*1024)
		return &b
	},
}

type RouteTarget struct {
	PhyIFName             string
	PhyIfIndex            uint32
	PhyIP                 netip.Addr
	HasPhysicalIPv6       bool
	VPNIfIndex            uint32
	VPNIP                 netip.Addr
	DeadVPNIP             netip.Addr
	VPNHasIPv6            bool
	VPNDNSServers         []netip.Addr
	VPNPIDs               []int
	VPNTransitioning      bool
	FailClosedDropNonDNS  bool
	ProxyPort             int
	ProxyPID              int
	BlockDoH              bool
	FakeDNSIP             netip.Addr
	OnProxyPeerDiscovered func(netip.Addr)
	OnVPNBypassDrop       func(VPNBypassDropEvent)
	OnVPNDataplaneError   func(error)
	OnVPNDataplaneSuccess func()
	OnFlowObserved        func(FlowObservation)
}

// FlowObservation is a non-blocking capture event emitted to Stage 2 live capture.
type FlowObservation struct {
	Domain       string
	Source       string // "dns" | "tls_sni" | "quic_sni"
	Action       string // "direct" | "vpn" | "block"
	FailureKind  string
	HasECH       bool
	DoHSuspected bool
}

func (r *Router) emitFlowObservation(obs FlowObservation) {
	t := r.getTarget()
	if t.OnFlowObserved != nil {
		t.OnFlowObserved(obs)
	}
}

// VPNBypassDropEvent is emitted to the Watchdog when Hook B2 traps a verified
// VPN process connecting to a Fake-IP (or when a VPN socket is reset/dropped).
type VPNBypassDropEvent struct {
	PID    int
	Domain string
	DstIP  netip.Addr
	Proto  string
	Reason string
}

type tcpFlowKey struct {
	SrcIP   netip.Addr
	SrcPort uint16
	DstIP   netip.Addr
	DstPort uint16
}

type tcpFlowState struct {
	adopted         bool
	seenAt          time.Time
	effectiveHost   string
	evalIP          netip.Addr
	action          policy.Action
	routeClass      RouteClass
	egressEpoch     uint64
	vpnOwned        bool
	excludedAppID   string
	excludedDNSMode string
	cancel          context.CancelFunc
	ep              tcpip.Endpoint
	clientConn      net.Conn
	upConn          net.Conn
}

type vpnDNSCacheKey struct {
	ifIdx uint32
	host  string
}

type vpnDNSCacheEntry struct {
	ips            []netip.Addr
	expiresAt      time.Time
	staleUntil     time.Time
	dnsFingerprint string
}

type vpnDNSInflight struct {
	done chan struct{}
	ips  []netip.Addr
	ttl  uint32
	err  error
}

type flowEpochKey struct {
	proto   uint8
	srcIP   netip.Addr
	srcPort uint16
	dstIP   netip.Addr
	dstPort uint16
	epoch   uint64
}

type negResetLRU struct {
	mu    sync.Mutex
	cap   int
	ll    *list.List
	items map[flowEpochKey]*list.Element
}

func newNegResetLRU(capacity int) *negResetLRU {
	if capacity <= 0 {
		capacity = browserResetNegCap
	}
	return &negResetLRU{
		cap:   capacity,
		ll:    list.New(),
		items: make(map[flowEpochKey]*list.Element, capacity),
	}
}

func (c *negResetLRU) Contains(k flowEpochKey) bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	el, ok := c.items[k]
	if ok {
		c.ll.MoveToFront(el)
	}
	c.mu.Unlock()
	return ok
}

func (c *negResetLRU) Add(k flowEpochKey) {
	if c == nil {
		return
	}
	c.mu.Lock()
	if el, ok := c.items[k]; ok {
		c.ll.MoveToFront(el)
		c.mu.Unlock()
		return
	}
	if c.ll.Len() >= c.cap {
		if back := c.ll.Back(); back != nil {
			c.ll.Remove(back)
			delete(c.items, back.Value.(flowEpochKey))
		}
	}
	el := c.ll.PushFront(k)
	c.items[k] = el
	c.mu.Unlock()
}

func (c *negResetLRU) Delete(k flowEpochKey) {
	if c == nil {
		return
	}
	c.mu.Lock()
	if el, ok := c.items[k]; ok {
		c.ll.Remove(el)
		delete(c.items, k)
	}
	c.mu.Unlock()
}

func (c *negResetLRU) Clear() {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.ll.Init()
	clear(c.items)
	c.mu.Unlock()
}

type tombstoneEntry struct {
	vpnOwned bool
	id       darwin.ProcessIdentity
	expires  time.Time
}

type socketTombstoneCache struct {
	mu    sync.Mutex
	cap   int
	ttl   time.Duration
	nowFn func() time.Time
	items map[flowEpochKey]tombstoneEntry
}

func newSocketTombstoneCache(capacity int, ttl time.Duration) *socketTombstoneCache {
	if capacity <= 0 {
		capacity = socketTombstoneCap
	}
	if ttl <= 0 {
		ttl = socketTombstoneTTL
	}
	return &socketTombstoneCache{
		cap:   capacity,
		ttl:   ttl,
		nowFn: time.Now,
		items: make(map[flowEpochKey]tombstoneEntry),
	}
}

func (c *socketTombstoneCache) Lookup(k flowEpochKey) (vpnOwned bool, id darwin.ProcessIdentity, ok bool) {
	if c == nil {
		return false, darwin.ProcessIdentity{}, false
	}
	now := c.nowFn()
	c.mu.Lock()
	ent, found := c.items[k]
	if found && !now.Before(ent.expires) {
		delete(c.items, k)
		found = false
	}
	c.mu.Unlock()
	if !found {
		return false, darwin.ProcessIdentity{}, false
	}
	return ent.vpnOwned, ent.id, true
}

func (c *socketTombstoneCache) Add(k flowEpochKey, vpnOwned bool, id darwin.ProcessIdentity) {
	if c == nil {
		return
	}
	now := c.nowFn()
	c.mu.Lock()
	if len(c.items) >= c.cap {
		for ek, ev := range c.items {
			if !now.Before(ev.expires) {
				delete(c.items, ek)
			}
		}
		if len(c.items) >= c.cap {
			// Evict one arbitrary entry to enforce hard cap.
			for ek := range c.items {
				delete(c.items, ek)
				break
			}
		}
	}
	c.items[k] = tombstoneEntry{
		vpnOwned: vpnOwned,
		id:       id,
		expires:  now.Add(c.ttl),
	}
	c.mu.Unlock()
}

func (c *socketTombstoneCache) Delete(k flowEpochKey) {
	if c == nil {
		return
	}
	c.mu.Lock()
	delete(c.items, k)
	c.mu.Unlock()
}

func (c *socketTombstoneCache) Prune() int {
	if c == nil {
		return 0
	}
	now := c.nowFn()
	c.mu.Lock()
	for k, ent := range c.items {
		if !now.Before(ent.expires) {
			delete(c.items, k)
		}
	}
	n := len(c.items)
	c.mu.Unlock()
	return n
}

func (c *socketTombstoneCache) Clear() {
	if c == nil {
		return
	}
	c.mu.Lock()
	clear(c.items)
	c.mu.Unlock()
}

func (c *socketTombstoneCache) Len() int {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	n := len(c.items)
	c.mu.Unlock()
	return n
}

type sfCall struct {
	done chan struct{}
	eps  []darwin.SocketEndpoint
	err  error
}

type scanSingleflight struct {
	mu   sync.Mutex
	call *sfCall
}

func (sf *scanSingleflight) Do(fn func() ([]darwin.SocketEndpoint, error)) ([]darwin.SocketEndpoint, error) {
	sf.mu.Lock()
	if sf.call != nil {
		c := sf.call
		sf.mu.Unlock()
		<-c.done
		return c.eps, c.err
	}
	c := &sfCall{done: make(chan struct{})}
	sf.call = c
	sf.mu.Unlock()

	eps, err := fn()
	c.eps = eps
	c.err = err

	sf.mu.Lock()
	sf.call = nil
	close(c.done)
	sf.mu.Unlock()
	return eps, err
}

type noARecordLogLimiter struct {
	mu    sync.Mutex
	ttl   time.Duration
	cap   int
	nowFn func() time.Time
	last  map[string]time.Time
}

func newNoARecordLogLimiter(ttl time.Duration, capacity int) *noARecordLogLimiter {
	if ttl <= 0 {
		ttl = noARecordLogTTL
	}
	if capacity <= 0 {
		capacity = noARecordLogCap
	}
	return &noARecordLogLimiter{
		ttl:   ttl,
		cap:   capacity,
		nowFn: time.Now,
		last:  make(map[string]time.Time),
	}
}

func (l *noARecordLogLimiter) Allow(host string) bool {
	if l == nil {
		return true
	}
	norm := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if norm == "" {
		norm = "<empty>"
	}
	now := l.nowFn()
	l.mu.Lock()
	if prev, ok := l.last[norm]; ok && now.Sub(prev) < l.ttl {
		l.mu.Unlock()
		return false
	}
	if len(l.last) >= l.cap {
		for k, ts := range l.last {
			if now.Sub(ts) >= l.ttl {
				delete(l.last, k)
			}
		}
		if len(l.last) >= l.cap {
			for k := range l.last {
				delete(l.last, k)
				break
			}
		}
	}
	l.last[norm] = now
	l.mu.Unlock()
	return true
}

type rateLimitedLogLimiter struct {
	mu          sync.Mutex
	minInterval time.Duration
	last        map[string]time.Time
	nowFn       func() time.Time
}

func newRateLimitedLogLimiter(minInterval time.Duration) *rateLimitedLogLimiter {
	if minInterval <= 0 {
		minInterval = rateLimitLogInterval
	}
	return &rateLimitedLogLimiter{
		minInterval: minInterval,
		last:        make(map[string]time.Time),
		nowFn:       time.Now,
	}
}

func (l *rateLimitedLogLimiter) Allow(key string) bool {
	if l == nil {
		return true
	}
	now := l.nowFn()
	l.mu.Lock()
	if prev, ok := l.last[key]; ok && now.Sub(prev) < l.minInterval {
		l.mu.Unlock()
		return false
	}
	if len(l.last) >= rateLimitLogCap {
		for k, ts := range l.last {
			if now.Sub(ts) >= l.minInterval {
				delete(l.last, k)
			}
		}
		if len(l.last) >= rateLimitLogCap {
			for k := range l.last {
				delete(l.last, k)
				break
			}
		}
	}
	l.last[key] = now
	l.mu.Unlock()
	return true
}

type vpnRealIPDomainEntry struct {
	ip      netip.Addr
	domain  string
	expires time.Time
}

type vpnRealIPDomainLRU struct {
	mu    sync.Mutex
	cap   int
	ttl   time.Duration
	nowFn func() time.Time
	ll    *list.List
	items map[netip.Addr]*list.Element
}

func newVPNRealIPDomainLRU(capacity int, ttl time.Duration) *vpnRealIPDomainLRU {
	if capacity <= 0 {
		capacity = vpnRealIPDomainCap
	}
	if ttl <= 0 {
		ttl = vpnRealIPDomainTTL
	}
	return &vpnRealIPDomainLRU{
		cap:   capacity,
		ttl:   ttl,
		nowFn: time.Now,
		ll:    list.New(),
		items: make(map[netip.Addr]*list.Element),
	}
}

func (c *vpnRealIPDomainLRU) Record(ip netip.Addr, domain string) {
	if c == nil || !ip.IsValid() {
		return
	}
	ip = ip.Unmap()
	norm := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if norm == "" {
		return
	}
	exp := c.nowFn().Add(c.ttl)
	c.mu.Lock()
	if el, ok := c.items[ip]; ok {
		ent := el.Value.(*vpnRealIPDomainEntry)
		ent.domain = norm
		ent.expires = exp
		c.ll.MoveToFront(el)
		c.mu.Unlock()
		return
	}
	if c.ll.Len() >= c.cap {
		if back := c.ll.Back(); back != nil {
			ent := back.Value.(*vpnRealIPDomainEntry)
			delete(c.items, ent.ip)
			c.ll.Remove(back)
		}
	}
	el := c.ll.PushFront(&vpnRealIPDomainEntry{
		ip:      ip,
		domain:  norm,
		expires: exp,
	})
	c.items[ip] = el
	c.mu.Unlock()
}

func (c *vpnRealIPDomainLRU) Lookup(ip netip.Addr) (string, bool) {
	if c == nil || !ip.IsValid() {
		return "", false
	}
	ip = ip.Unmap()
	now := c.nowFn()
	c.mu.Lock()
	el, ok := c.items[ip]
	if !ok {
		c.mu.Unlock()
		return "", false
	}
	ent := el.Value.(*vpnRealIPDomainEntry)
	if !now.Before(ent.expires) {
		delete(c.items, ip)
		c.ll.Remove(el)
		c.mu.Unlock()
		return "", false
	}
	dom := ent.domain
	c.ll.MoveToFront(el)
	c.mu.Unlock()
	return dom, true
}

type Router struct {
	utunFile *os.File
	policy     *policy.Engine
	pool       *dns.FakeIPPool
	dnsSrv     *dns.Server
	egress     *egress.Client
	pf         *netcontrol.PFCoordinator
	logs       *logbuf.Buffer
	appTracker *darwin.AppTracker

	egressAppSem chan struct{}
	tcpDialSem   chan struct{}
	udpDialSem   chan struct{}

	targetMu    sync.RWMutex
	target      RouteTarget
	gracePools  []*dns.FakeIPPool
	policyEpoch atomic.Uint64

	epochMu           sync.RWMutex
	vpnEpoch          atomic.Uint64
	vpnEpochCtx       context.Context
	vpnEpochCancel    context.CancelFunc
	directEpoch       atomic.Uint64
	directEpochCtx    context.Context
	directEpochCancel context.CancelFunc

	browserScanMu    sync.Mutex
	browserScanAt    time.Time
	browserScanItems []darwin.SocketEndpoint

	vpnIDMu       sync.RWMutex
	vpnIDPIDs     []int
	vpnIdentities []darwin.ProcessIdentity

	tcpFlowsMu     sync.Mutex
	activeTCPFlows map[tcpFlowKey]*tcpFlowState

	resetTargetsMu sync.RWMutex
	resetTargetIPs map[netip.Addr]time.Time
	resetNowFn     func() time.Time

	vpnDNSMu       sync.Mutex
	vpnDNSCache    map[vpnDNSCacheKey]vpnDNSCacheEntry
	vpnDNSInflight map[vpnDNSCacheKey]*vpnDNSInflight
	dnsTxSeq       atomic.Uint32

	rawSender          *rawSender
	rawSendFn          func(uint32, []byte) error
	scanSocketsFn      func() ([]darwin.SocketEndpoint, error)
	pidOwnsSocketFn    func(darwin.ProcessIdentity, uint8, uint16, netip.Addr, uint16) bool
	matchExcludedAppFn func(uint8, uint8, uint16, netip.Addr, uint16) (darwin.MatchedApp, bool)
	bindDirectUDP      func(context.Context, uint32) (net.PacketConn, error)
	dialDirectFn       func(ctx context.Context, phyIfIdx uint32, dst netip.AddrPort, timeout time.Duration) (net.Conn, error)
	scanSF           scanSingleflight
	browserResetNeg  *negResetLRU
	tombstones       *socketTombstoneCache
	noALogLimiter    *noARecordLogLimiter
	warnLogLimiter   *rateLimitedLogLimiter
	vpnRealIPDomains *vpnRealIPDomainLRU
	janitorWakeC     chan struct{}

	effectiveUTUNMTU   atomic.Int32
	utunWriteErrTotal  atomic.Uint64
	utunWriteEMSGSIZE  atomic.Uint64
	utunWriteENOBUFS   atomic.Uint64
	tcpDialSemDrops    atomic.Uint64
	udpDialSemDrops    atomic.Uint64
	udpPendingPktDrops atomic.Uint64
	udpNATFullDrops    atomic.Uint64

	stk     *stack.Stack
	linkEP  *channel.Endpoint
	nat     *NATTable
	bufPool sync.Pool

	ctx       context.Context
	cancel    context.CancelFunc
	wg        sync.WaitGroup
	closeOnce sync.Once
	closed    atomic.Bool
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
		utunFile:        utunFile,
		policy:          pol,
		pool:            pool,
		dnsSrv:          dnsSrv,
		egress:          eg,
		pf:              pf,
		logs:            logs,
		activeTCPFlows:  make(map[tcpFlowKey]*tcpFlowState),
		resetTargetIPs:  make(map[netip.Addr]time.Time),
		resetNowFn:      time.Now,
		vpnDNSCache:     make(map[vpnDNSCacheKey]vpnDNSCacheEntry),
		vpnDNSInflight:  make(map[vpnDNSCacheKey]*vpnDNSInflight),
		rawSender:       rs,
		rawSendFn:       rs.SendBoundIF,
		scanSocketsFn:   nil, // Production uses targeted PidOwnsSocket; tests may inject scanSocketsFn.
		pidOwnsSocketFn: darwin.PidOwnsSocket,
		browserResetNeg:  newNegResetLRU(browserResetNegCap),
		tombstones:       newSocketTombstoneCache(socketTombstoneCap, socketTombstoneTTL),
		noALogLimiter:    newNoARecordLogLimiter(noARecordLogTTL, noARecordLogCap),
		warnLogLimiter:   newRateLimitedLogLimiter(rateLimitLogInterval),
		vpnRealIPDomains: newVPNRealIPDomainLRU(vpnRealIPDomainCap, vpnRealIPDomainTTL),
		janitorWakeC:     make(chan struct{}, 1),
		egressAppSem:     make(chan struct{}, MaxExcludedAppTCPInflight),
		tcpDialSem:       make(chan struct{}, maxConcurrentTCPDials),
		udpDialSem:       make(chan struct{}, maxConcurrentUDPDials),
		ctx:              ctx,
		cancel:           cancel,
		bufPool: sync.Pool{
			New: func() any {
				b := make([]byte, 4+maxPacketBuf)
				return &b
			},
		},
	}
	r.effectiveUTUNMTU.Store(UTUNMTU)
	r.policyEpoch.Store(1)
	r.vpnEpoch.Store(1)
	r.directEpoch.Store(1)
	r.vpnEpochCtx, r.vpnEpochCancel = context.WithCancel(ctx)
	r.directEpochCtx, r.directEpochCancel = context.WithCancel(ctx)
	r.nat = NewNATTable(MaxUDPNATFlows, func(fip netip.Addr) {
		if p := r.getPool(); p != nil {
			p.Release(fip)
		}
	})
	r.nat.onFullDrop = func(evicted NATKey) {
		n := r.udpNATFullDrops.Add(1)
		r.warnRateLimited("udp_nat_full", "router", "UDP NAT table full (max=%d): evicted oldest flow %s->%s (total_drops=%d)", MaxUDPNATFlows, evicted.Src, evicted.Initial, n)
	}
	r.nat.onEvict = func(ent *NATEntry) {
		if r.closed.Load() || ent == nil {
			return
		}
		ent.mu.Lock()
		decided := ent.Decided
		vpnOwned := ent.VPNOwned
		ep := ent.PolicyEpoch
		pid := ent.OwnerPID
		ssec := ent.OwnerStartSec
		susec := ent.OwnerStartUsec
		ent.mu.Unlock()
		if !decided || ep != r.currentPolicyEpoch() {
			return
		}
		fk := flowEpochKey{
			proto:   syscall.IPPROTO_UDP,
			srcIP:   ent.Key.Src.Addr().Unmap(),
			srcPort: ent.Key.Src.Port(),
			dstIP:   ent.Key.Initial.Addr().Unmap(),
			dstPort: ent.Key.Initial.Port(),
			epoch:   ep,
		}
		r.tombstones.Add(fk, vpnOwned, darwin.ProcessIdentity{
			PID:       pid,
			StartSec:  ssec,
			StartUsec: susec,
		})
		r.janitorWake()
	}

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

	tcpFwd := tcp.NewForwarder(s, 128<<10, 2048, r.handleTCPForward)
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)

	r.stk = s
	r.linkEP = ep
	return nil
}

func equalIntSlices(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func (r *Router) warnRateLimited(key, component, format string, args ...any) {
	if r.logs == nil || !r.warnLogLimiter.Allow(key) {
		return
	}
	r.logs.Warn(component, format, args...)
}

// SetEffectiveUTUNMTU clamps mtu to [1280, 1500] and stores it for UDP reply fragmentation.
func (r *Router) SetEffectiveUTUNMTU(mtu int) {
	if mtu < minEffectiveUTUNMTU {
		mtu = minEffectiveUTUNMTU
	} else if mtu > maxEffectiveUTUNMTU {
		mtu = maxEffectiveUTUNMTU
	}
	r.effectiveUTUNMTU.Store(int32(mtu))
}

// EffectiveUTUNMTU returns the current effective UTUN MTU (defaults to UTUNMTU = 1280).
func (r *Router) EffectiveUTUNMTU() int {
	mtu := int(r.effectiveUTUNMTU.Load())
	if mtu <= 0 {
		return UTUNMTU
	}
	return mtu
}

// TelemetrySnapshot returns a snapshot of the router's atomic drop/error counters and MTU.
func (r *Router) TelemetrySnapshot() TelemetrySnapshot {
	return TelemetrySnapshot{
		UTUNWriteErrTotal:  r.utunWriteErrTotal.Load(),
		UTUNWriteEMSGSIZE:  r.utunWriteEMSGSIZE.Load(),
		UTUNWriteENOBUFS:   r.utunWriteENOBUFS.Load(),
		UDPDialSemDrops:    r.udpDialSemDrops.Load(),
		UDPPendingPktDrops: r.udpPendingPktDrops.Load(),
		UDPNATFullDrops:    r.udpNATFullDrops.Load(),
		EffectiveUTUNMTU:   r.EffectiveUTUNMTU(),
	}
}

// RecordVPNRealIPDomain stores a bounded LRU reverse mapping (realIP -> domain)
// so hot-reload EvictChangedFlows can match non-TLS flows resolved in Real-IP mode.
func (r *Router) RecordVPNRealIPDomain(ip netip.Addr, domain string) {
	if r.vpnRealIPDomains != nil {
		r.vpnRealIPDomains.Record(ip, domain)
	}
}

// LookupVPNRealIPDomain resolves a previously recorded realIP back to its domain.
func (r *Router) LookupVPNRealIPDomain(ip netip.Addr) (string, bool) {
	if r.vpnRealIPDomains == nil {
		return "", false
	}
	return r.vpnRealIPDomains.Lookup(ip)
}

func (r *Router) currentPolicyEpoch() uint64 {
	ep := r.policyEpoch.Load()
	if ep == 0 {
		return 1
	}
	return ep
}

func (r *Router) currentVPNEpoch() uint64 {
	ep := r.vpnEpoch.Load()
	if ep == 0 {
		return 1
	}
	return ep
}

func (r *Router) currentDirectEpoch() uint64 {
	ep := r.directEpoch.Load()
	if ep == 0 {
		return 1
	}
	return ep
}

func (r *Router) getVPNEpochCtx() context.Context {
	r.epochMu.RLock()
	c := r.vpnEpochCtx
	r.epochMu.RUnlock()
	if c == nil {
		return r.ctx
	}
	return c
}

func (r *Router) getDirectEpochCtx() context.Context {
	r.epochMu.RLock()
	c := r.directEpochCtx
	r.epochMu.RUnlock()
	if c == nil {
		return r.ctx
	}
	return c
}

func (r *Router) routeClassFor(act policy.Action, t RouteTarget, vpnOwned bool) RouteClass {
	if vpnOwned || act == policy.ActionDirect {
		return RouteDirect
	}
	if t.VPNIfIndex == 0 && t.ProxyPort > 0 {
		return RouteProxy
	}
	return RouteVPN
}

func (r *Router) epochContextForClass(rc RouteClass) (context.Context, uint64) {
	if rc == RouteDirect {
		return r.getDirectEpochCtx(), r.currentDirectEpoch()
	}
	return r.getVPNEpochCtx(), r.currentVPNEpoch()
}

func (r *Router) clearBrowserScanCache() {
	r.browserScanMu.Lock()
	r.browserScanAt = time.Time{}
	r.browserScanItems = nil
	r.browserScanMu.Unlock()
}

// abortTCPFlowsByClass cancels and RSTs (ep.Abort()) active TCP flows belonging to classes.
func (r *Router) abortTCPFlowsByClass(classes ...RouteClass) int {
	if len(classes) == 0 {
		return 0
	}
	match := func(rc RouteClass) bool {
		for _, want := range classes {
			if rc == want {
				return true
			}
		}
		return false
	}
	var toAbort []*tcpFlowState
	r.tcpFlowsMu.Lock()
	for k, st := range r.activeTCPFlows {
		if st.vpnOwned {
			continue
		}
		rc := st.routeClass
		if rc == RouteUnknown {
			if st.action == policy.ActionDirect {
				rc = RouteDirect
			} else if st.action == policy.ActionVPN {
				rc = RouteVPN
			}
		}
		if match(rc) {
			delete(r.activeTCPFlows, k)
			toAbort = append(toAbort, st)
		}
	}
	r.tcpFlowsMu.Unlock()
	for _, st := range toAbort {
		if st.cancel != nil {
			st.cancel()
		}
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
	return len(toAbort)
}

// BumpVPNEpoch cancels the old vpnEpochCtx, RSTs ONLY VPN/Proxy TCP flows, and evicts
// ONLY VPN/Proxy UDP NAT entries — leaving 100% of Direct TCP/UDP/QUIC flows alive!
func (r *Router) BumpVPNEpoch() uint64 {
	next := r.vpnEpoch.Add(1)
	r.epochMu.Lock()
	oldCancel := r.vpnEpochCancel
	r.vpnEpochCtx, r.vpnEpochCancel = context.WithCancel(r.ctx)
	r.epochMu.Unlock()
	if oldCancel != nil {
		oldCancel()
	}
	r.clearBrowserScanCache()
	r.browserResetNeg.Clear()
	r.abortTCPFlowsByClass(RouteVPN, RouteProxy)
	if r.nat != nil {
		r.nat.EvictByRouteClass(RouteVPN, RouteProxy)
	}
	return next
}

// BumpDirectEpoch cancels the old directEpochCtx, RSTs ONLY Direct TCP flows, and evicts
// ONLY Direct UDP NAT entries — leaving 100% of VPN/Proxy flows alive!
func (r *Router) BumpDirectEpoch() uint64 {
	next := r.directEpoch.Add(1)
	r.epochMu.Lock()
	oldCancel := r.directEpochCancel
	r.directEpochCtx, r.directEpochCancel = context.WithCancel(r.ctx)
	r.epochMu.Unlock()
	if oldCancel != nil {
		oldCancel()
	}
	r.abortTCPFlowsByClass(RouteDirect)
	if r.nat != nil {
		r.nat.EvictByRouteClass(RouteDirect)
	}
	return next
}

// BumpPolicyEpoch atomically advances the monotonic policy epoch, invalidating cached
// browser-reset negative entries, post-close tombstones, and stale NAT entries.
func (r *Router) BumpPolicyEpoch() uint64 {
	next := r.policyEpoch.Add(1)
	r.clearBrowserScanCache()
	r.browserResetNeg.Clear()
	r.tombstones.Clear()
	if r.nat != nil {
		r.nat.EvictOtherEpoch(next)
	}
	return next
}

func (r *Router) janitorWake() {
	if r.janitorWakeC == nil {
		return
	}
	select {
	case r.janitorWakeC <- struct{}{}:
	default:
	}
}

func (r *Router) UpdateTarget(t RouteTarget) {
	// Make a defensive copy of VPNPIDs so callers mutating slices cannot race.
	if len(t.VPNPIDs) > 0 {
		cp := make([]int, len(t.VPNPIDs))
		copy(cp, t.VPNPIDs)
		t.VPNPIDs = cp
	}
	r.targetMu.Lock()
	prev := r.target
	r.target = t
	r.targetMu.Unlock()

	pidChanged := prev.ProxyPID != t.ProxyPID || !equalIntSlices(prev.VPNPIDs, t.VPNPIDs)
	if pidChanged && r.scanSocketsFn == nil {
		pids := allVPNPIDs(t)
		var ids []darwin.ProcessIdentity
		if len(pids) > 0 {
			ids = darwin.GetProcessIdentities(pids)
		}
		r.vpnIDMu.Lock()
		r.vpnIDPIDs = append([]int(nil), pids...)
		r.vpnIdentities = ids
		r.vpnIDMu.Unlock()
	} else if pidChanged {
		r.vpnIDMu.Lock()
		r.vpnIDPIDs = nil
		r.vpnIdentities = nil
		r.vpnIDMu.Unlock()
	}

	// Surgical orthogonal invalidation matrix:
	// - VPNPIDs or PhysicalDNS change: zero flows killed.
	// - VPNDNSServers change on same VPNIfIndex/VPNIP: clear vpnDNSCache only.
	// - VPNIfIndex/VPNIP/ProxyPort change: BumpVPNEpoch() (Direct TCP/UDP/QUIC survive 100%).
	// - PhyIfIndex/PhyIP change: BumpDirectEpoch() + proactive dr_bypass reload + ResetEPERMBackoff().
	vpnEgressChanged := prev.VPNIfIndex != t.VPNIfIndex ||
		prev.VPNIP != t.VPNIP ||
		prev.ProxyPort != t.ProxyPort ||
		(!prev.VPNTransitioning && t.VPNTransitioning)
	directEgressChanged := prev.PhyIfIndex != t.PhyIfIndex ||
		prev.PhyIP != t.PhyIP

	if vpnEgressChanged {
		if !prev.VPNTransitioning && t.VPNTransitioning && !t.DeadVPNIP.IsValid() && prev.VPNIP.IsValid() {
			t.DeadVPNIP = prev.VPNIP
			r.targetMu.Lock()
			r.target.DeadVPNIP = prev.VPNIP
			r.targetMu.Unlock()
		}
		r.BumpVPNEpoch()
	}
	if directEgressChanged {
		r.BumpDirectEpoch()
		if r.pf != nil && t.PhyIFName != "" {
			r.pf.ResetEPERMBackoff()
			_, _ = r.pf.SyncBypassAnchorIfInstalled(r.ctx, t.PhyIFName)
		}
	}

	if prev.VPNIfIndex != t.VPNIfIndex || dnsListKey(prev.VPNDNSServers) != dnsListKey(t.VPNDNSServers) {
		r.clearVPNDNSCache()
	}
}

func (r *Router) SetAppTracker(at *darwin.AppTracker) {
	r.targetMu.Lock()
	r.appTracker = at
	r.targetMu.Unlock()
	if at != nil {
		at.SetFlowCounter(r.CountActiveFlowsByExcludedApp)
	}
}

func (r *Router) getAppTracker() *darwin.AppTracker {
	r.targetMu.RLock()
	at := r.appTracker
	r.targetMu.RUnlock()
	return at
}

// evaluateFlowAction applies the locked Decision 1 precedence matrix (after Hook B2):
//  1. Protected Local / RFC1918 LAN -> ActionDirect
//  2. ActionBlock (explicit domain/IP block rule)
//  3. Explicit ActionVPN rule (NOT the default/unlisted fallback)
//  4. ExcludedApp match -> ActionDirect (on directEpochCtx)
//  5. ActionDirect rule / default ActionVPN / strictUnlisted / FailClosed
func (r *Router) evaluateFlowAction(host string, evalIP netip.Addr, family, proto uint8, srcPort uint16, dstIP netip.Addr, dstPort uint16) (policy.Action, darwin.MatchedApp, bool) {
	if policy.IsProtectedLocalHost(host) || policy.IsProtectedLocalIP(evalIP) || policy.IsProtectedLocalIP(dstIP) {
		return policy.ActionDirect, darwin.MatchedApp{}, false
	}
	if r.policy != nil {
		if act, explicit := r.policy.EvaluateExplicit(host, evalIP); explicit {
			if act == policy.ActionBlock {
				return policy.ActionBlock, darwin.MatchedApp{}, false
			}
			if act == policy.ActionVPN {
				return policy.ActionVPN, darwin.MatchedApp{}, false
			}
		}
	}
	if at := r.getAppTracker(); at != nil && at.HasActivePIDs() {
		if app, ok := at.MatchSocket(family, proto, srcPort, dstIP, dstPort); ok {
			return policy.ActionDirect, app, true
		}
	}
	if r.policy == nil {
		return policy.ActionVPN, darwin.MatchedApp{}, false
	}
	return r.policy.Evaluate(host, evalIP), darwin.MatchedApp{}, false
}

func (r *Router) acquireAppEgressSlot(ctx context.Context) (func(), bool) {
	if r.egressAppSem == nil {
		return func() {}, true
	}
	select {
	case r.egressAppSem <- struct{}{}:
		return func() { <-r.egressAppSem }, true
	default:
	}
	timer := time.NewTimer(150 * time.Millisecond)
	defer timer.Stop()
	select {
	case r.egressAppSem <- struct{}{}:
		return func() { <-r.egressAppSem }, true
	case <-ctx.Done():
		return nil, false
	case <-timer.C:
		return nil, false
	}
}

// CountActiveFlowsByExcludedApp returns total active TCP + UDP flows tagged with appID.
func (r *Router) CountActiveFlowsByExcludedApp(appID string) int {
	if appID == "" {
		return 0
	}
	tcpCount := 0
	r.tcpFlowsMu.Lock()
	for _, st := range r.activeTCPFlows {
		if st.excludedAppID == appID {
			tcpCount++
		}
	}
	r.tcpFlowsMu.Unlock()
	udpCount := 0
	if r.nat != nil {
		udpCount = r.nat.CountByExcludedApp(appID)
	}
	return tcpCount + udpCount
}

// CloseFlowsByExcludedApp immediately aborts/RSTs all active TCP flows and closes
// all UDP NAT entries tagged with excludedAppID == appID.
func (r *Router) CloseFlowsByExcludedApp(appID string) int {
	if appID == "" {
		return 0
	}
	var toAbort []*tcpFlowState
	r.tcpFlowsMu.Lock()
	for k, st := range r.activeTCPFlows {
		if st.excludedAppID == appID {
			delete(r.activeTCPFlows, k)
			toAbort = append(toAbort, st)
		}
	}
	r.tcpFlowsMu.Unlock()
	for _, st := range toAbort {
		if st.cancel != nil {
			st.cancel()
		}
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
	udpClosed := 0
	if r.nat != nil {
		udpClosed = r.nat.EvictByExcludedApp(appID)
	}
	total := len(toAbort) + udpClosed
	if total > 0 && r.logs != nil {
		r.logs.Info("router", "excluded app %s removed/disabled: closed %d TCP and %d UDP flows", appID, len(toAbort), udpClosed)
	}
	return total
}

// CloseVPNFlowsForPIDs aborts/RSTs active VPN/Proxy TCP and UDP flows whose socket is
// owned by any PID in pids (called when an excluded app is newly added or enabled so
// existing VPN connections flip to Direct immediately without restarting the app).
// Uses targeted per-PID ProcessIdentity + PidOwnsSocket lookups (zero global scan)
// and also matches pre-tagged OwnerPID entries in NATTable.
func (r *Router) CloseVPNFlowsForPIDs(pids []int) int {
	if len(pids) == 0 {
		return 0
	}
	pidSet := make(map[int]struct{}, len(pids))
	uniqPIDs := make([]int, 0, len(pids))
	for _, p := range pids {
		if p > 0 {
			if _, dup := pidSet[p]; !dup {
				pidSet[p] = struct{}{}
				uniqPIDs = append(uniqPIDs, p)
			}
		}
	}
	if len(uniqPIDs) == 0 {
		return 0
	}

	pidOwnsFn := r.pidOwnsSocketFn
	if pidOwnsFn == nil {
		pidOwnsFn = darwin.PidOwnsSocket
	}
	ids := darwin.GetProcessIdentities(uniqPIDs)
	ownsSocket := func(proto uint8, srcPort uint16, dstIP netip.Addr, dstPort uint16) bool {
		if len(ids) > 0 {
			for _, id := range ids {
				if pidOwnsFn(id, proto, srcPort, dstIP, dstPort) {
					return true
				}
			}
			return false
		}
		if r.scanSocketsFn != nil {
			owned, _ := r.scanFallbackForPIDs(uniqPIDs, proto, srcPort, dstIP, dstPort)
			return owned
		}
		return false
	}

	type tcpCandidate struct {
		key tcpFlowKey
		st  *tcpFlowState
	}
	var cands []tcpCandidate
	r.tcpFlowsMu.Lock()
	for k, st := range r.activeTCPFlows {
		if st.vpnOwned {
			continue
		}
		rc := st.routeClass
		if rc == RouteVPN || rc == RouteProxy || (rc == RouteUnknown && st.action == policy.ActionVPN) {
			cands = append(cands, tcpCandidate{key: k, st: st})
		}
	}
	r.tcpFlowsMu.Unlock()

	var toAbort []*tcpFlowState
	for _, c := range cands {
		if !ownsSocket(syscall.IPPROTO_TCP, c.key.SrcPort, c.key.DstIP, c.key.DstPort) {
			continue
		}
		r.tcpFlowsMu.Lock()
		if cur, ok := r.activeTCPFlows[c.key]; ok && cur == c.st {
			delete(r.activeTCPFlows, c.key)
			toAbort = append(toAbort, cur)
		}
		r.tcpFlowsMu.Unlock()
	}
	for _, st := range toAbort {
		if st.cancel != nil {
			st.cancel()
		}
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

	udpClosed := 0
	if r.nat != nil {
		// 1. Evict any NAT entries already tagged with OwnerPID.
		udpClosed += r.nat.EvictVPNFlowsByPIDs(pidSet)
		// 2. Also probe untagged VPN/Proxy UDP NAT entries (OwnerPID == 0) via targeted PidOwnsSocket.
		var udpCands []NATKey
		r.nat.mu.Lock()
		for k, ent := range r.nat.entries {
			ent.mu.Lock()
			isVPN := ent.RouteClass == RouteVPN || ent.RouteClass == RouteProxy || (ent.RouteClass == RouteUnknown && ent.Action == policy.ActionVPN)
			untagged := ent.OwnerPID == 0
			ent.mu.Unlock()
			if isVPN && untagged {
				udpCands = append(udpCands, k)
			}
		}
		r.nat.mu.Unlock()
		for _, k := range udpCands {
			if ownsSocket(syscall.IPPROTO_UDP, k.Src.Port(), k.Initial.Addr(), k.Initial.Port()) {
				r.nat.Delete(k)
				udpClosed++
			}
		}
	}
	total := len(toAbort) + udpClosed
	if total > 0 && r.logs != nil {
		r.logs.Info("router", "excluded app added/enabled: closed %d existing VPN TCP and %d UDP flows", len(toAbort), udpClosed)
	}
	return total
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
	r.closeOnce.Do(func() {
		r.closed.Store(true)
		r.cancel()
		r.epochMu.RLock()
		vc := r.vpnEpochCancel
		dc := r.directEpochCancel
		r.epochMu.RUnlock()
		if vc != nil {
			vc()
		}
		if dc != nil {
			dc()
		}
		r.abortTCPFlowsByClass(RouteVPN, RouteProxy, RouteDirect)
		if r.utunFile != nil {
			// Unblock Darwin PF_SYSTEM utun Read() immediately before Close().
			_ = r.utunFile.SetReadDeadline(time.Now())
			_ = r.utunFile.Close()
		}
		if r.linkEP != nil {
			r.linkEP.Close()
		}
		if r.stk != nil {
			r.stk.Close()
		}
		if r.nat != nil {
			r.nat.CloseAll()
		}
		if r.rawSender != nil {
			r.rawSender.Close()
		}
		done := make(chan struct{})
		go func() {
			r.wg.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(1 * time.Second):
		}
	})
}

func (r *Router) hasJanitorWork() bool {
	if r.nat != nil && r.nat.Len() > 0 {
		return true
	}
	if r.tombstones != nil && r.tombstones.Len() > 0 {
		return true
	}
	r.tcpFlowsMu.Lock()
	hasPendingTCP := false
	for _, st := range r.activeTCPFlows {
		if !st.adopted {
			hasPendingTCP = true
			break
		}
	}
	r.tcpFlowsMu.Unlock()
	if hasPendingTCP {
		return true
	}
	r.resetTargetsMu.RLock()
	hasReset := len(r.resetTargetIPs) > 0
	r.resetTargetsMu.RUnlock()
	return hasReset
}

func (r *Router) natJanitorLoop() {
	defer r.wg.Done()
	var tk *time.Ticker
	var tickC <-chan time.Time
	stopTicker := func() {
		if tk != nil {
			tk.Stop()
			tk = nil
			tickC = nil
		}
	}
	ensureTicker := func() {
		if tk == nil {
			tk = time.NewTicker(10 * time.Second)
			tickC = tk.C
		}
	}
	defer stopTicker()

	if r.hasJanitorWork() {
		ensureTicker()
	}

	var natWakeC <-chan struct{}
	if r.nat != nil {
		natWakeC = r.nat.WakeC()
	}

	for {
		select {
		case <-r.ctx.Done():
			return
		case <-natWakeC:
			ensureTicker()
		case <-r.janitorWakeC:
			ensureTicker()
		case <-tickC:
			if r.nat != nil {
				r.nat.EvictExpired()
			}
			r.pruneStalePendingTCPFlows()
			r.pruneExpiredResetTargets()
			if r.tombstones != nil {
				r.tombstones.Prune()
			}
			if !r.hasJanitorWork() {
				stopTicker()
			}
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
	r.janitorWake()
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
	sort.Strings(domains)
	if len(domains) > maxResetTargetDomains {
		domains = domains[:maxResetTargetDomains]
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
	_, exists := r.activeTCPFlows[k]
	if !exists {
		r.activeTCPFlows[k] = &tcpFlowState{adopted: false, seenAt: time.Now()}
	}
	r.tcpFlowsMu.Unlock()
	if !exists {
		r.janitorWake()
	}
}

func (r *Router) markTCPFlowDialing(k tcpFlowKey, host string, evalIP netip.Addr, act policy.Action, cancel context.CancelFunc) {
	if k == (tcpFlowKey{}) {
		return
	}
	r.tcpFlowsMu.Lock()
	r.activeTCPFlows[k] = &tcpFlowState{
		adopted:       true,
		seenAt:        time.Now(),
		effectiveHost: host,
		evalIP:        evalIP,
		action:        act,
		cancel:        cancel,
	}
	r.tcpFlowsMu.Unlock()
}

func (r *Router) completeTCPFlowAdoption(k tcpFlowKey, ep tcpip.Endpoint, clientConn, upConn net.Conn) bool {
	if k == (tcpFlowKey{}) {
		return true
	}
	r.tcpFlowsMu.Lock()
	st, ok := r.activeTCPFlows[k]
	if ok {
		st.ep = ep
		st.clientConn = clientConn
		st.upConn = upConn
	}
	r.tcpFlowsMu.Unlock()
	return ok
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
	r.setTCPFlowDecisionWithApp(k, host, evalIP, act, vpnOwned, "", "")
}

func (r *Router) setTCPFlowDecisionWithApp(k tcpFlowKey, host string, evalIP netip.Addr, act policy.Action, vpnOwned bool, excludedAppID, excludedDNSMode string) {
	if k == (tcpFlowKey{}) {
		return
	}
	t := r.getTarget()
	rc := r.routeClassFor(act, t, vpnOwned)
	_, ep := r.epochContextForClass(rc)
	r.tcpFlowsMu.Lock()
	if st, ok := r.activeTCPFlows[k]; ok {
		st.effectiveHost = host
		st.evalIP = evalIP
		st.action = act
		st.routeClass = rc
		st.egressEpoch = ep
		st.vpnOwned = vpnOwned
		st.excludedAppID = excludedAppID
		st.excludedDNSMode = excludedDNSMode
	}
	r.tcpFlowsMu.Unlock()
}

func (r *Router) setTCPFlowCancel(k tcpFlowKey, cancel context.CancelFunc) {
	if k == (tcpFlowKey{}) {
		return
	}
	r.tcpFlowsMu.Lock()
	if st, ok := r.activeTCPFlows[k]; ok {
		st.cancel = cancel
	}
	r.tcpFlowsMu.Unlock()
}

func (r *Router) abortTCPFlowEndpoint(k tcpFlowKey) {
	if k == (tcpFlowKey{}) {
		return
	}
	r.tcpFlowsMu.Lock()
	st, ok := r.activeTCPFlows[k]
	var ep tcpip.Endpoint
	if ok {
		ep = st.ep
	}
	r.tcpFlowsMu.Unlock()
	if ep != nil {
		ep.Abort()
	}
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
	st, ok := r.activeTCPFlows[k]
	if ok {
		delete(r.activeTCPFlows, k)
	}
	r.tcpFlowsMu.Unlock()
	if ok && st.adopted && !r.closed.Load() && r.tombstones != nil {
		fk := flowEpochKey{
			proto:   syscall.IPPROTO_TCP,
			srcIP:   k.SrcIP.Unmap(),
			srcPort: k.SrcPort,
			dstIP:   k.DstIP.Unmap(),
			dstPort: k.DstPort,
			epoch:   r.currentPolicyEpoch(),
		}
		r.tombstones.Add(fk, st.vpnOwned, darwin.ProcessIdentity{})
		r.janitorWake()
	}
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
		host := st.effectiveHost
		if host == "" && st.evalIP.IsValid() {
			if dom, ok := r.LookupVPNRealIPDomain(st.evalIP); ok {
				host = dom
			}
		}
		if pol.Evaluate(host, st.evalIP) != st.action {
			delete(r.activeTCPFlows, k)
			evictedTCP = append(evictedTCP, st)
		}
	}
	r.tcpFlowsMu.Unlock()

	for _, st := range evictedTCP {
		if st.cancel != nil {
			st.cancel()
		}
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
		if host == "" && evalIP.IsValid() {
			if dom, ok := r.LookupVPNRealIPDomain(evalIP); ok {
				host = dom
			}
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
		// Every async consumer inside ingestUTUNPacket (gVisor buffer.MakeWithData,
		// DNS query goroutine, ICMP goroutine, NATEntry pending/orig buffers) makes its
		// own owned copy before returning, so bufPtr is safely recycled right afterward.
		r.ingestUTUNPacket(family, buf[4:n])
		r.bufPool.Put(bufPtr)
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

func (r *Router) recordUTUNWriteErr(err error, pktLen int) {
	if err == nil || r.closed.Load() || errors.Is(err, os.ErrClosed) {
		return
	}
	r.utunWriteErrTotal.Add(1)
	if errors.Is(err, syscall.EMSGSIZE) {
		r.utunWriteEMSGSIZE.Add(1)
	}
	if errors.Is(err, syscall.ENOBUFS) {
		r.utunWriteENOBUFS.Add(1)
	}
	r.warnRateLimited("utun_write_err", "router", "utun write failed: err=%v pktLen=%d effectiveUTUNMTU=%d", err, pktLen, r.EffectiveUTUNMTU())
}

func (r *Router) writeRawUTUNPacket(family uint32, ipBytes []byte) {
	if r.utunFile == nil || len(ipBytes) == 0 {
		return
	}
	need := 4 + len(ipBytes)
	if need <= 4+maxPacketBuf {
		bufPtr := r.bufPool.Get().(*[]byte)
		frame := (*bufPtr)[:need]
		binary.BigEndian.PutUint32(frame[:4], family)
		copy(frame[4:], ipBytes)
		_, err := r.utunFile.Write(frame)
		r.bufPool.Put(bufPtr)
		if err != nil {
			r.recordUTUNWriteErr(err, len(ipBytes))
		}
		return
	}
	frame := make([]byte, need)
	binary.BigEndian.PutUint32(frame[:4], family)
	copy(frame[4:], ipBytes)
	if _, err := r.utunFile.Write(frame); err != nil {
		r.recordUTUNWriteErr(err, len(ipBytes))
	}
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
		if t := r.getTarget(); t.VPNTransitioning && t.FailClosedDropNonDNS {
			// Trap 13 / Q1 Fail-Closed: drop non-initial IPv4 fragments immediately and
			// drop/RST ALL non-DNS packets entering utun8. When FakeDNSIP is set, allow ONLY
			// dstIP == FakeDNSIP && dstPort == 53 to reach the local DNS Gatekeeper.
			flagsFrag := binary.BigEndian.Uint16(ipPkt[6:8])
			if (flagsFrag & 0x1fff) != 0 {
				return
			}
			var d4 [4]byte
			copy(d4[:], ipPkt[16:20])
			dstIP := netip.AddrFrom4(d4)
			fakeIPOK := !t.FakeDNSIP.IsValid() || dstIP == t.FakeDNSIP
			if proto == 17 && len(ipPkt) >= ihl+8 {
				dstPort := binary.BigEndian.Uint16(ipPkt[ihl+2 : ihl+4])
				if dstPort != 53 || !fakeIPOK {
					if dstPort == 443 {
						if unreach := BuildICMPv4PortUnreachable(ipPkt); unreach != nil {
							r.writeRawUTUNPacket(syscall.AF_INET, unreach)
						}
					}
					return
				}
			} else if proto == 6 && len(ipPkt) >= ihl+20 {
				dstPort := binary.BigEndian.Uint16(ipPkt[ihl+2 : ihl+4])
				if dstPort != 53 || !fakeIPOK {
					if (ipPkt[ihl+13] & 0x04) == 0 {
						if rst := BuildIPv4TCPRST(ipPkt); rst != nil {
							r.writeRawUTUNPacket(syscall.AF_INET, rst)
						}
					}
					return
				}
			} else {
				return
			}
		}
		if proto == 50 {
			// IPsec ESP bypass (kernel/nesessionmanager/racoon): pass unconditionally via en0.
			t := r.getTarget()
			if t.PhyIfIndex > 0 && r.rawSendFn != nil {
				_ = r.rawSendFn(t.PhyIfIndex, ipPkt)
			}
			return
		}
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
			synSet := (flags & 0x02) != 0
			rstSet := (flags & 0x04) != 0
			ackSet := (flags & 0x10) != 0
			// Mandatory eviction on SYN and RST BEFORE adoption logic so reused
			// browser ephemeral ports are never suppressed by negative caches.
			if synSet || rstSet {
				ep := r.currentPolicyEpoch()
				fk := flowEpochKey{
					proto:   syscall.IPPROTO_TCP,
					srcIP:   flowKey.SrcIP,
					srcPort: flowKey.SrcPort,
					dstIP:   flowKey.DstIP,
					dstPort: flowKey.DstPort,
					epoch:   ep,
				}
				r.browserResetNeg.Delete(fk)
				r.tombstones.Delete(fk)
				r.clearBrowserScanCache()
			}
			if !synSet && !rstSet {
				if !r.hasTCPFlow(flowKey) {
					t := r.getTarget()
					if ackSet && (flowKey.DstPort == 80 || flowKey.DstPort == 443) && r.isBrowserResetCandidate(flowKey.SrcIP, flowKey.SrcPort, flowKey.DstIP, flowKey.DstPort, syscall.IPPROTO_TCP, t) {
						if rst := BuildIPv4TCPRST(ipPkt); rst != nil {
							r.writeRawUTUNPacket(syscall.AF_INET, rst)
						}
						return
					}
					// In fail-closed / degraded transition, RST stale flows bound to the dead VPN IP
					// so Chrome HTTP/2 and Antigravity gRPC streams fail fast instead of hanging 30-120s.
					deadIP := t.DeadVPNIP
					if !deadIP.IsValid() {
						deadIP = t.VPNIP
					}
					if t.VPNTransitioning && deadIP.IsValid() && flowKey.SrcIP == deadIP {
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
			} else if synSet && !rstSet {
				r.addTCPFlowPending(flowKey)
			} else if rstSet {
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
		var v6Proto uint8
		var v6SrcPort, v6DstPort uint16
		v6Proto = ipPkt[6]
		if (v6Proto == syscall.IPPROTO_TCP || v6Proto == syscall.IPPROTO_UDP) && len(ipPkt) >= 44 {
			v6SrcPort = binary.BigEndian.Uint16(ipPkt[40:42])
			v6DstPort = binary.BigEndian.Uint16(ipPkt[42:44])
		}
		if t.VPNTransitioning && t.FailClosedDropNonDNS {
			if (v6Proto != syscall.IPPROTO_UDP && v6Proto != syscall.IPPROTO_TCP) || v6DstPort != 53 || !t.FakeDNSIP.IsValid() || dstIP != t.FakeDNSIP {
				if unreach := BuildICMPv6Unreachable(ipPkt); unreach != nil {
					r.writeRawUTUNPacket(syscall.AF_INET6, unreach)
				}
				return
			}
		}
		act, _, _ := r.evaluateFlowAction("", dstIP, syscall.AF_INET6, v6Proto, v6SrcPort, dstIP, v6DstPort)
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

func (r *Router) lookupFakeDomainAndAcquire(dstIP netip.Addr) (isFakeIP bool, fakeDomain string, orphanFake bool, release func()) {
	t := r.getTarget()
	pool := r.getPool()
	if pool != nil && pool.Contains(dstIP) {
		dom, _ := pool.Acquire(dstIP)
		return true, dom, false, func() { pool.Release(dstIP) }
	}
	if dom, ok := r.lookupGraceFakeDomain(dstIP); ok {
		return true, dom, false, func() {}
	}
	if dns.IsCandidateFakeIP(dstIP) && (!t.VPNIP.IsValid() || !r.isCandidateFakePoolVPNRange(t, dstIP)) {
		return false, "", true, func() {}
	}
	return false, "", false, func() {}
}

func (r *Router) logVPNDNSResolveError(kind, host string, err error) {
	if r.logs == nil || err == nil {
		return
	}
	if errors.Is(err, errVPNNoARecord) {
		if !r.noALogLimiter.Allow(host) {
			return
		}
	}
	r.logs.Warn("vpn", "%s for %s: %v", kind, host, err)
}

func (r *Router) dialUpstreamTCP(flowCtx context.Context, t RouteTarget, act policy.Action, isFakeIP bool, effectiveHost string, dstIP netip.Addr, dstPort uint16) (net.Conn, error) {
	return r.dialUpstreamTCPWithMode(flowCtx, t, act, isFakeIP, effectiveHost, dstIP, dstPort, "", false)
}

func (r *Router) dialUpstreamTCPWithMode(flowCtx context.Context, t RouteTarget, act policy.Action, isFakeIP bool, effectiveHost string, dstIP netip.Addr, dstPort uint16, dnsMode string, isExcludedApp bool) (net.Conn, error) {
	dialAP := netip.AddrPortFrom(dstIP, dstPort)
	if act == policy.ActionDirect {
		if isExcludedApp {
			releaseSlot, ok := r.acquireAppEgressSlot(flowCtx)
			if !ok {
				return nil, errors.New("excluded app egress quota saturated")
			}
			defer releaseSlot()
		}
		if isFakeIP {
			if effectiveHost == "" {
				return nil, errors.New("empty fakeip domain")
			}
			ips, rerr := r.resolveDirectAsWithMode(flowCtx, effectiveHost, dnsMode)
			if rerr != nil {
				if errors.Is(rerr, dns.ErrDNSSinkholed) && r.logs != nil {
					r.logs.Warn("dns", "dns: domain %s poisoned/blocked by ISP DNS — failing closed without VPN fallback", effectiveHost)
				}
				return nil, rerr
			}
			return r.dialTCPDirectCandidates(t, ips, dstPort)
		}
		if (r.egress == nil && r.dialDirectFn == nil) || t.PhyIfIndex == 0 {
			return nil, errors.New("no physical egress")
		}
		return r.dialTCPDirectWithPFLogged(t, dialAP, 5*time.Second, "directRaw")
	}

	// ActionVPN
	if t.VPNTransitioning {
		return nil, errors.New("vpn transitioning/fail-closed")
	}
	if t.VPNIfIndex > 0 {
		if isFakeIP {
			if strings.TrimSpace(effectiveHost) == "" {
				return nil, errors.New("unmapped fake-ip (no domain/SNI)")
			}
			ips, rerr := r.resolveVPNAs(flowCtx, effectiveHost, t.VPNIfIndex, t.VPNDNSServers)
			if rerr != nil {
				r.logVPNDNSResolveError("vpn dns resolve failed", effectiveHost, rerr)
				if t.OnVPNDataplaneError != nil {
					t.OnVPNDataplaneError(rerr)
				}
				return nil, rerr
			}
			upConn, err := r.dialTCPVPNCandidates(flowCtx, t.VPNIfIndex, ips, dstPort)
			if err != nil {
				if r.logs != nil {
					r.logs.Warn("vpn", "vpn tcp dial failed for %s (%v:%d): %v", effectiveHost, ips, dstPort, err)
				}
				if t.OnVPNDataplaneError != nil {
					t.OnVPNDataplaneError(err)
				}
				return nil, err
			}
			if t.OnVPNDataplaneSuccess != nil {
				t.OnVPNDataplaneSuccess()
			}
			return upConn, nil
		}
		upConn, err := r.dialTCPVPNCandidates(flowCtx, t.VPNIfIndex, []netip.Addr{dstIP}, dstPort)
		if err != nil {
			if r.logs != nil {
				r.logs.Warn("vpn", "vpn tcp dial failed for %s: %v", dialAP, err)
			}
			if t.OnVPNDataplaneError != nil {
				t.OnVPNDataplaneError(err)
			}
			return nil, err
		}
		if t.OnVPNDataplaneSuccess != nil {
			t.OnVPNDataplaneSuccess()
		}
		return upConn, nil
	}
	if t.ProxyPort > 0 {
		upConn, err := DialProxyTCP(flowCtx, t.ProxyPort, effectiveHost, dialAP, 6*time.Second)
		if err != nil && r.logs != nil {
			r.logs.Warn("vpn", "proxy tcp dial failed for %s (%s): %v", effectiveHost, dialAP, err)
		}
		return upConn, err
	}
	return nil, errors.New("no vpn egress")
}

// triggerHookB2 handles a verified VPN process attempting to connect to a Fake-IP:
// reverse-lookup already yielded domain -> promote to LearnedVPNBypassSet (respecting
// CDN denylist) -> trigger rate-limited DNS flush -> notify Watchdog callback.
func (r *Router) triggerHookB2(t RouteTarget, pid int, domain string, dstIP netip.Addr, proto string) {
	dnsSrv := r.getDNS()
	if domain == "" && dnsSrv != nil {
		domain, _ = dnsSrv.LookupFakeIP(dstIP)
	}
	promoted := false
	if dnsSrv != nil {
		if domain != "" {
			promoted = dnsSrv.LearnVPNBypassDomain(domain)
		}
		if promoted {
			dnsSrv.FlushDNSRateLimited()
		}
	}
	if r.logs != nil {
		r.logs.Warn("vpn", "hook-b2 trapped vpn pid=%d proto=%s fakeip=%s domain=%q promoted=%v", pid, proto, dstIP, domain, promoted)
	}
	if t.OnVPNBypassDrop != nil {
		t.OnVPNBypassDrop(VPNBypassDropEvent{
			PID:    pid,
			Domain: domain,
			DstIP:  dstIP,
			Proto:  proto,
			Reason: "vpn_fakeip_hook_b2",
		})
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
	isFakeIP, fakeDomain, orphanFake, releaseFake := r.lookupFakeDomainAndAcquire(dstIP)
	vpnPIDs := allVPNPIDs(t)

	// Hook B2 (v1.2.1): Check VPN PID ownership BEFORE BlockDoH / ActionVPN / FailClosed
	// and WITHOUT the !isFakeIP skip.
	vpnOwnedChecked := false
	vpnOwnedRaw := false
	var vpnMatchedID darwin.ProcessIdentity
	if len(vpnPIDs) > 0 && !dstIP.IsLoopback() {
		vpnOwnedChecked = true
		vpnOwnedRaw, vpnMatchedID = r.isSocketOwnedByAnyPIDWithID(vpnPIDs, syscall.IPPROTO_TCP, srcIP, id.RemotePort, dstIP, dstPort)
	}
	if vpnOwnedRaw && isFakeIP {
		r.triggerHookB2(t, vpnMatchedID.PID, fakeDomain, dstIP, "tcp")
		releaseFake()
		r.removeTCPFlow(flowKey)
		req.Complete(true)
		return
	}

	// Autonomously discovered raw-IP VPN endpoints bypass kill-switch safely over en0
	// ONLY for non-DNS/non-DoH ports and during reconnect/fail-closed (never overriding ActionBlock/BlockDoH).
	if !isFakeIP && !vpnOwnedRaw && dstPort != 53 && dstPort != 853 && (t.VPNTransitioning || t.VPNIfIndex == 0) {
		if !dns.IsKnownDoHBootstrapIP(dstIP) {
			if ds := r.getDNS(); ds != nil && ds.IsVPNBypassIP(dstIP) {
				if r.policy == nil || r.policy.Evaluate("", dstIP) != policy.ActionBlock {
					vpnOwnedRaw = true
				}
			}
		}
	}

	// Optional DoH/DoT IP blocker (443/853 ONLY — never port 53, never VPNPIDs)
	if !vpnOwnedRaw && t.BlockDoH && (dstPort == 443 || dstPort == 853) && dns.IsKnownDoHBootstrapIP(dstIP) {
		releaseFake()
		r.removeTCPFlow(flowKey)
		req.Complete(true)
		return
	}

	if orphanFake {
		releaseFake()
		r.removeTCPFlow(flowKey)
		req.Complete(true)
		return
	}

	// Fast-accept path when local handling or TLS ClientHello SNI peek is required:
	// - Port 53 local DNS responder
	// - Non-Fake-IP TLS (443/8443) requiring SNI peek before policy evaluation (for non-vpnOwnedRaw flows)
	// vpnOwnedRaw flows now use the deferred-handshake path so upstream dial failures produce
	// a clean SYN-RST instead of a post-16B "Connection reset by peer".
	needsEarlyAccept := dstPort == 53 || (!vpnOwnedRaw && !isFakeIP && (dstPort == 443 || dstPort == 8443))

	if needsEarlyAccept {
		var wq waiter.Queue
		ep, tcperr := req.CreateEndpoint(&wq)
		if tcperr != nil {
			releaseFake()
			r.removeTCPFlow(flowKey)
			req.Complete(true)
			return
		}
		clientConn := gonet.NewTCPConn(&wq, ep)
		r.markTCPFlowAdopted(flowKey, ep, clientConn)
		req.Complete(false)

		r.wg.Add(1)
		go func(rel func()) {
			defer r.wg.Done()
			defer rel()
			defer r.removeTCPFlow(flowKey)
			defer clientConn.Close()
			r.relayTCPFlowWithOwnership(flowKey, clientConn, dstIP, dstPort, id.RemotePort, vpnOwnedChecked, vpnOwnedRaw)
		}(releaseFake)
		return
	}

	// Deferred-handshake path (vpnOwnedRaw flows, Fake-IP flows including TLS 443/8443, and non-TLS raw IPs):
	// Resolve & dial upstream BEFORE completing the gVisor 3-way TCP handshake so any upstream
	// DNS/dial failure returns a clean SYN-RST instead of a mid-TLS connection reset by peer.
	// Dispatch off utunReadLoop behind a bounded semaphore so a stalled flow cannot stall all traffic.
	defer func() { releaseFake() }()
	if !vpnOwnedRaw && t.BlockDoH && (dstPort == 443 || dstPort == 853) && dns.IsKnownDoHHostname(fakeDomain) {
		r.removeTCPFlow(flowKey)
		req.Complete(true)
		return
	}
	var evalIP netip.Addr
	if !isFakeIP {
		evalIP = dstIP
	}
	if r.closed.Load() {
		r.removeTCPFlow(flowKey)
		req.Complete(true)
		return
	}
	select {
	case r.tcpDialSem <- struct{}{}:
	default:
		n := r.tcpDialSemDrops.Add(1)
		r.warnRateLimited("tcp_dial_sem_drop", "router", "TCP dial semaphore full (cap=%d) for %s:%d->%s:%d (total_drops=%d)", maxConcurrentTCPDials, srcIP, id.RemotePort, dstIP, dstPort, n)
		r.removeTCPFlow(flowKey)
		req.Complete(true)
		return
	}

	// Ownership of releaseFake transfers to the worker goroutine below.
	rel := releaseFake
	releaseFake = func() {}

	r.wg.Add(1)
	go func(relFn func()) {
		defer r.wg.Done()
		defer relFn()
		semReleased := false
		releaseSem := func() {
			if !semReleased {
				semReleased = true
				<-r.tcpDialSem
			}
		}
		defer releaseSem()

		var (
			upConn     net.Conn
			err        error
			flowCtx    context.Context
			flowCancel context.CancelFunc
		)
		if vpnOwnedRaw {
			if t.ProxyPID > 0 && t.VPNIfIndex == 0 && dstPort != 53 && t.OnProxyPeerDiscovered != nil && !dns.IsKnownDoHBootstrapIP(dstIP) {
				go t.OnProxyPeerDiscovered(dstIP)
			}
			flowCtx, flowCancel = context.WithCancel(r.getDirectEpochCtx())
			r.markTCPFlowDialing(flowKey, "", dstIP, policy.ActionDirect, flowCancel)
			r.tcpFlowsMu.Lock()
			if st, ok := r.activeTCPFlows[flowKey]; ok {
				st.routeClass = RouteDirect
				st.egressEpoch = r.currentDirectEpoch()
				st.vpnOwned = true
			}
			r.tcpFlowsMu.Unlock()
			upConn, err = r.dialTCPDirectWithPFLogged(t, netip.AddrPortFrom(dstIP, dstPort), 5*time.Second, "vpnOwnedRaw")
		} else {
			act, matchedApp, isExcluded := r.evaluateFlowAction(fakeDomain, evalIP, syscall.AF_INET, syscall.IPPROTO_TCP, id.RemotePort, dstIP, dstPort)
			if act == policy.ActionBlock {
				r.removeTCPFlow(flowKey)
				req.Complete(true)
				return
			}

			rc := r.routeClassFor(act, t, false)
			classCtx, classEpoch := r.epochContextForClass(rc)
			flowCtx, flowCancel = context.WithCancel(classCtx)
			r.markTCPFlowDialing(flowKey, fakeDomain, evalIP, act, flowCancel)
			r.tcpFlowsMu.Lock()
			if st, ok := r.activeTCPFlows[flowKey]; ok {
				st.routeClass = rc
				st.egressEpoch = classEpoch
				if isExcluded {
					st.excludedAppID = matchedApp.AppID
					st.excludedDNSMode = matchedApp.DNSMode
				}
			}
			r.tcpFlowsMu.Unlock()

			upConn, err = r.dialUpstreamTCPWithMode(flowCtx, t, act, isFakeIP, fakeDomain, dstIP, dstPort, matchedApp.DNSMode, isExcluded)
		}
		if err != nil {
			flowCancel()
			r.removeTCPFlow(flowKey)
			req.Complete(true)
			return
		}

		var wq waiter.Queue
		ep, tcperr := req.CreateEndpoint(&wq)
		if tcperr != nil {
			flowCancel()
			_ = upConn.Close()
			r.removeTCPFlow(flowKey)
			req.Complete(true)
			return
		}
		clientConn := gonet.NewTCPConn(&wq, ep)
		req.Complete(false)

		if !r.completeTCPFlowAdoption(flowKey, ep, clientConn, upConn) {
			flowCancel()
			ep.Abort()
			_ = clientConn.Close()
			_ = upConn.Close()
			return
		}

		// Dial and adoption finished; release semaphore before entering long-lived relay loop.
		releaseSem()
		defer flowCancel()
		defer r.removeTCPFlow(flowKey)
		defer clientConn.Close()
		defer upConn.Close()
		bidirectionalCopy(clientConn, upConn)
	}(rel)
}

func (r *Router) relayTCP(clientConn net.Conn, dstIP netip.Addr, dstPort uint16, clientSrcPort uint16) {
	r.relayTCPFlow(tcpFlowKey{}, clientConn, dstIP, dstPort, clientSrcPort)
}

func (r *Router) relayTCPFlow(flowKey tcpFlowKey, clientConn net.Conn, dstIP netip.Addr, dstPort uint16, clientSrcPort uint16) {
	r.relayTCPFlowWithOwnership(flowKey, clientConn, dstIP, dstPort, clientSrcPort, false, false)
}

func (r *Router) relayTCPFlowWithOwnership(flowKey tcpFlowKey, clientConn net.Conn, dstIP netip.Addr, dstPort uint16, clientSrcPort uint16, vpnOwnedChecked bool, vpnOwnedPreset bool) {
	t := r.getTarget()

	isFakeIP, fakeDomain, orphanFake, releaseFake := r.lookupFakeDomainAndAcquire(dstIP)
	defer releaseFake()
	if orphanFake {
		// Orphaned Fake-IP from an older/wiped pool: reject cleanly instead of dialing a synthetic IP.
		return
	}

	// VPN-daemon exemption in BOTH TUN and Proxy modes BEFORE transparent DNS interception,
	// BlockDoH, ActionVPN, and FailClosed (Hook B2: no !isFakeIP skip).
	vpnPIDs := allVPNPIDs(t)
	if len(vpnPIDs) > 0 && !dstIP.IsLoopback() {
		isOwned := vpnOwnedPreset
		var matchedID darwin.ProcessIdentity
		if !vpnOwnedChecked {
			isOwned, matchedID = r.isSocketOwnedByAnyPIDWithID(vpnPIDs, syscall.IPPROTO_TCP, flowKey.SrcIP, clientSrcPort, dstIP, dstPort)
		}
		if isOwned {
			if isFakeIP {
				r.triggerHookB2(t, matchedID.PID, fakeDomain, dstIP, "tcp")
				r.abortTCPFlowEndpoint(flowKey)
				return
			}
			if t.ProxyPID > 0 && t.VPNIfIndex == 0 && dstPort != 53 && t.OnProxyPeerDiscovered != nil && !dns.IsKnownDoHBootstrapIP(dstIP) {
				go t.OnProxyPeerDiscovered(dstIP)
			}
			r.setTCPFlowDecision(flowKey, "", dstIP, policy.ActionDirect, true)
			upConn, err := r.dialTCPDirectWithPFLogged(t, netip.AddrPortFrom(dstIP, dstPort), 5*time.Second, "vpnOwnedRaw")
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

	// Autonomously discovered raw-IP VPN endpoints bypass kill-switch safely over en0 (non-DNS, reconnect only).
	if !isFakeIP && dstPort != 53 && dstPort != 853 && (t.VPNTransitioning || t.VPNIfIndex == 0) {
		if !dns.IsKnownDoHBootstrapIP(dstIP) {
			if ds := r.getDNS(); ds != nil && ds.IsVPNBypassIP(dstIP) {
				if r.policy == nil || r.policy.Evaluate("", dstIP) != policy.ActionBlock {
					r.setTCPFlowDecision(flowKey, "", dstIP, policy.ActionDirect, true)
					upConn, err := r.dialTCPDirectWithPFLogged(t, netip.AddrPortFrom(dstIP, dstPort), 5*time.Second, "vpnBypassIP")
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
		}
	}

	// Transparent TCP/53 DNS interception for all destinations (unless VPNPID exemption above matched)
	if dstPort == 53 {
		r.serveTCPDNSConnForFlow(clientConn, clientSrcPort, dstIP, dstPort)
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
	dohSuspected := (dstPort == 443 || dstPort == 853) && dns.IsKnownDoHHostname(effectiveHost)
	if t.BlockDoH && dohSuspected {
		r.emitFlowObservation(FlowObservation{
			Domain:       effectiveHost,
			Source:       "tls_sni",
			Action:       string(policy.ActionBlock),
			HasECH:       hasECH,
			DoHSuspected: true,
		})
		return
	}

	var evalIP netip.Addr
	if !isFakeIP {
		evalIP = dstIP
	}
	act, matchedApp, isExcluded := r.evaluateFlowAction(effectiveHost, evalIP, syscall.AF_INET, syscall.IPPROTO_TCP, clientSrcPort, dstIP, dstPort)
	if hasECH && fakeDomain == "" && act == policy.ActionDirect && !isExcluded {
		// Fail closed to VPN if ECH obscures outer SNI unless DNS already pinned it or app is excluded
		act = policy.ActionVPN
	}

	if effectiveHost != "" || hasECH || dohSuspected {
		r.emitFlowObservation(FlowObservation{
			Domain:       effectiveHost,
			Source:       "tls_sni",
			Action:       string(act),
			HasECH:       hasECH,
			DoHSuspected: dohSuspected,
		})
	}

	if act == policy.ActionBlock {
		return
	}
	r.setTCPFlowDecisionWithApp(flowKey, effectiveHost, evalIP, act, false, matchedApp.AppID, matchedApp.DNSMode)
	rc := r.routeClassFor(act, t, false)
	classCtx, _ := r.epochContextForClass(rc)
	flowCtx, flowCancel := context.WithCancel(classCtx)
	defer flowCancel()
	r.setTCPFlowCancel(flowKey, flowCancel)

	upConn, err := r.dialUpstreamTCPWithMode(flowCtx, t, act, isFakeIP, effectiveHost, dstIP, dstPort, matchedApp.DNSMode, isExcluded)
	if err != nil {
		if effectiveHost != "" {
			r.emitFlowObservation(FlowObservation{
				Domain:      effectiveHost,
				Source:      "tls_sni",
				Action:      string(act),
				FailureKind: "tcp_dial_error",
				HasECH:      hasECH,
			})
		}
		r.abortTCPFlowEndpoint(flowKey)
		return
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

func (r *Router) matchExcludedApp(family, proto uint8, srcPort uint16, dstIP netip.Addr, dstPort uint16) (darwin.MatchedApp, bool) {
	if r.matchExcludedAppFn != nil {
		return r.matchExcludedAppFn(family, proto, srcPort, dstIP, dstPort)
	}
	if at := r.getAppTracker(); at != nil && at.HasActivePIDs() {
		return at.MatchSocket(family, proto, srcPort, dstIP, dstPort)
	}
	return darwin.MatchedApp{}, false
}

func (r *Router) serveTCPDNSConn(conn net.Conn) {
	r.serveTCPDNSConnForFlow(conn, 0, netip.Addr{}, 0)
}

func (r *Router) serveTCPDNSConnForFlow(conn net.Conn, srcPort uint16, dstIP netip.Addr, dstPort uint16) {
	dnsSrv := r.getDNS()
	if dnsSrv == nil {
		return
	}
	directRealIP := false
	dnsMode := ""
	if srcPort > 0 && dstPort > 0 && dstIP.IsValid() {
		if app, matched := r.matchExcludedApp(syscall.AF_INET, syscall.IPPROTO_TCP, srcPort, dstIP, dstPort); matched {
			directRealIP = true
			dnsMode = app.DNSMode
		}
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
		resp, err := dnsSrv.HandleQueryWithMode(ctx, q, directRealIP, dnsMode)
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
		bp := relayBufPool.Get().(*[]byte)
		defer relayBufPool.Put(bp)
		_, _ = io.CopyBuffer(dst, src, *bp)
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
	epoch := r.currentPolicyEpoch()
	pool := r.getPool()
	isFake := pool != nil && pool.Contains(dstIP)
	var graceDomain string
	if !isFake {
		if dom, ok := r.lookupGraceFakeDomain(dstIP); ok {
			isFake = true
			graceDomain = dom
		}
	}

	// Look up NAT BEFORE any proc_pidfdinfo ownership query so established UDP flows
	// pay zero CGO/syscall overhead on the packet hot path.
	key := NATKey{Src: srcAP, Initial: dstAP}
	ent, ok := r.nat.GetForEpoch(key, epoch)
	if ok {
		ent, ok = r.nat.GetForRouteEpoch(key, r.currentDirectEpoch(), r.currentVPNEpoch())
	}

	vpnPIDs := allVPNPIDs(t)
	vpnOwned := false
	var matchedID darwin.ProcessIdentity
	if ok {
		ent.mu.Lock()
		vpnOwned = ent.VPNOwned
		ent.mu.Unlock()
	} else if len(vpnPIDs) > 0 && !dstIP.IsLoopback() && (!t.FakeDNSIP.IsValid() || dstIP != t.FakeDNSIP) {
		// Hook B2 (v1.2.1): check VPN PID ownership BEFORE BlockDoH / ActionVPN / FailClosed
		// and WITHOUT the !isFake skip.
		vpnOwned, matchedID = r.isSocketOwnedByAnyPIDWithID(vpnPIDs, syscall.IPPROTO_UDP, srcIP, srcPort, dstIP, dstPort)
	}

	// Hook B2: if a verified VPN PID targets a Fake-IP over UDP, promote domain,
	// send ICMPv4 Port Unreachable, trigger rate-limited flush, and notify Watchdog.
	if vpnOwned && isFake {
		dom := graceDomain
		if dom == "" && pool != nil {
			dom, _ = pool.Lookup(dstIP)
		}
		r.triggerHookB2(t, matchedID.PID, dom, dstIP, "udp")
		if unreach := BuildICMPv4PortUnreachable(ipPkt); unreach != nil {
			r.writeRawUTUNPacket(syscall.AF_INET, unreach)
		}
		return
	}

	// Autonomously discovered raw-IP VPN endpoints bypass kill-switch safely over en0 (UDP, non-DNS, reconnect only).
	if !ok && !isFake && !vpnOwned && dstPort != 53 && dstPort != 853 && (t.VPNTransitioning || t.VPNIfIndex == 0) {
		if !dns.IsKnownDoHBootstrapIP(dstIP) {
			if ds := r.getDNS(); ds != nil && ds.IsVPNBypassIP(dstIP) {
				if r.policy == nil || r.policy.Evaluate("", dstIP) != policy.ActionBlock {
					vpnOwned = true
				}
			}
		}
	}

	// IPsec IKEv2 bypass (UDP 500/4500 owned by VPN/kernel/nesessionmanager/racoon).
	if !ok && !isFake && (dstPort == 500 || dstPort == 4500) && vpnOwned {
		if t.PhyIfIndex > 0 && r.rawSendFn != nil {
			_ = r.rawSendFn(t.PhyIfIndex, ipPkt)
		}
		return
	}

	// Transparent UDP/53 DNS interception regardless of dstIP, preserving dstAP as reply source
	if dstPort == 53 && !vpnOwned {
		if dnsSrv := r.getDNS(); dnsSrv != nil {
			directRealIP := false
			dnsMode := ""
			if at := r.getAppTracker(); at != nil && at.HasActivePIDs() {
				if app, matched := at.MatchSocket(syscall.AF_INET, syscall.IPPROTO_UDP, srcPort, dstIP, dstPort); matched {
					directRealIP = true
					dnsMode = app.DNSMode
				}
			}
			qCopy := append([]byte(nil), payload...)
			go func() {
				ctx, cancel := context.WithTimeout(r.ctx, 3*time.Second)
				defer cancel()
				resp, err := dnsSrv.HandleQueryWithMode(ctx, qCopy, directRealIP, dnsMode)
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

	// Fail closed for ambiguous UDP during unresolved VPN transitions (excluded apps stay direct).
	if !ok && t.VPNTransitioning && !vpnOwned && !isFake && dstPort != 53 {
		allowExcluded := false
		if at := r.getAppTracker(); at != nil && at.HasActivePIDs() {
			if _, matched := at.MatchSocket(syscall.AF_INET, syscall.IPPROTO_UDP, srcPort, dstIP, dstPort); matched {
				allowExcluded = true
			}
		}
		if !allowExcluded {
			if dstPort == 443 {
				if unreach := BuildICMPv4PortUnreachable(ipPkt); unreach != nil {
					r.writeRawUTUNPacket(syscall.AF_INET, unreach)
				}
			}
			return
		}
	}

	if !ok {
		// Unknown non-Initial QUIC short-header packets:
		// reset pre-existing browser QUIC sessions bound to VPNIP (User Q1) while passing through VPN/non-browser UDP.
		if dstPort == 443 && (len(payload) == 0 || (payload[0]&0x80) == 0) {
			if !isFake {
				if !vpnOwned && t.VPNIP.IsValid() && srcIP == t.VPNIP && r.isBrowserResetCandidate(srcIP, srcPort, dstIP, dstPort, syscall.IPPROTO_UDP, t) {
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
		ownerClass := OwnerNonVPN
		if vpnOwned {
			ownerClass = OwnerVPN
		}
		ent = &NATEntry{
			Key:            key,
			TargetHost:     fdom,
			TargetIP:       dstAP,
			FakeIP:         fip,
			IsQUIC:         dstPort == 443,
			VPNOwned:       vpnOwned,
			OwnerClass:     ownerClass,
			OwnerPID:       matchedID.PID,
			OwnerStartSec:  matchedID.StartSec,
			OwnerStartUsec: matchedID.StartUsec,
			PolicyEpoch:    epoch,
			LastOrigIP:     append([]byte(nil), ipPkt[:quotedLen]...),
		}
		// VPN-daemon UDP guard: force direct immediately
		if vpnOwned {
			if t.ProxyPID > 0 && t.VPNIfIndex == 0 && dstPort != 53 && t.OnProxyPeerDiscovered != nil && !dns.IsKnownDoHBootstrapIP(dstIP) {
				go t.OnProxyPeerDiscovered(dstIP)
			}
			ent.Action = policy.ActionDirect
			ent.RouteClass = RouteDirect
			ent.EgressEpoch = r.currentDirectEpoch()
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
			dohSuspected := (dstPort == 443 || dstPort == 853) && dns.IsKnownDoHHostname(host)
			if host != "" || info.HasECH || dohSuspected {
				act := ent.Action
				if !isVPNOwned && t.BlockDoH && dohSuspected {
					act = policy.ActionBlock
				} else if isVPNOwned {
					act = policy.ActionDirect
				} else if act == "" {
					var evalIP netip.Addr
					if !ent.FakeIP.IsValid() {
						evalIP = dstAP.Addr()
					}
					if r.policy != nil {
						act = r.policy.Evaluate(host, evalIP)
					} else {
						act = policy.ActionVPN
					}
					if info.HasECH && !ent.FakeIP.IsValid() && act == policy.ActionDirect {
						act = policy.ActionVPN
					}
				}
				r.emitFlowObservation(FlowObservation{
					Domain:       host,
					Source:       "quic_sni",
					Action:       string(act),
					HasECH:       info.HasECH,
					DoHSuspected: dohSuspected,
				})
			}
			if !isVPNOwned && t.BlockDoH && dohSuspected {
				r.nat.Delete(key)
				return
			}
			r.dispatchUDPUpstreamBatchAsync(ent, ipPkt, pending, dstAP)
			return
		}
		ent.mu.Unlock()
		return
	}
	needDial := (ent.Conn == nil && ent.SOCKS5UDP == nil) || ent.Dialing
	ent.mu.Unlock()

	if needDial {
		r.dispatchUDPUpstreamAsync(ent, ipPkt, payload, dstAP)
		return
	}
	r.sendUDPViaEntry(ent, payload, dstAP)
}

// dispatchUDPUpstreamAsync moves UDP upstream DNS resolution and socket dialing OFF the
// single utunReadLoop goroutine (bounded semaphore + copied PendingPkts + epoch fence).
func (r *Router) dispatchUDPUpstreamAsync(ent *NATEntry, ipPkt []byte, payload []byte, dstAP netip.AddrPort) {
	r.dispatchUDPUpstreamBatchAsync(ent, ipPkt, [][]byte{append([]byte(nil), payload...)}, dstAP)
}

func (r *Router) dispatchUDPUpstreamBatchAsync(ent *NATEntry, ipPkt []byte, payloads [][]byte, dstAP netip.AddrPort) {
	origCopy := append([]byte(nil), ipPkt...)
	key := ent.Key

	ent.mu.Lock()
	if (ent.Conn != nil || ent.SOCKS5UDP != nil) && !ent.Dialing {
		ent.mu.Unlock()
		for _, p := range payloads {
			r.sendUDPViaEntry(ent, p, dstAP)
		}
		return
	}
	for _, p := range payloads {
		if len(ent.PendingPkts) < maxPendingUDPPackets {
			ent.PendingPkts = append(ent.PendingPkts, p)
		} else {
			n := r.udpPendingPktDrops.Add(1)
			r.warnRateLimited("udp_pending_drop", "router", "UDP pending packet queue full (cap=%d) for %s->%s (total_drops=%d)", maxPendingUDPPackets, ent.Key.Src, dstAP, n)
		}
	}
	if ent.Dialing {
		ent.mu.Unlock()
		return
	}
	ent.Dialing = true
	ent.mu.Unlock()

	select {
	case r.udpDialSem <- struct{}{}:
	default:
		n := r.udpDialSemDrops.Add(1)
		r.warnRateLimited("udp_dial_sem_drop", "router", "UDP dial semaphore full (cap=%d) for %s->%s (total_drops=%d)", maxConcurrentUDPDials, ent.Key.Src, dstAP, n)
		ent.mu.Lock()
		ent.Dialing = false
		ent.PendingPkts = nil
		ent.mu.Unlock()
		r.nat.Delete(key)
		return
	}

	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		defer func() { <-r.udpDialSem }()
		defer func() {
			ent.mu.Lock()
			ent.Dialing = false
			ent.mu.Unlock()
		}()

		err := r.ensureUDPUpstreamFromWorker(ent, origCopy)
		if err != nil {
			ent.mu.Lock()
			ent.PendingPkts = nil
			ent.mu.Unlock()
			r.nat.Delete(key)
			return
		}

		// Verify entry was not evicted or replaced while unlocked during dial.
		r.nat.mu.Lock()
		cur, exists := r.nat.entries[key]
		r.nat.mu.Unlock()
		if !exists || cur != ent || r.closed.Load() {
			ent.Close(r.nat.onRelease)
			return
		}

		ent.mu.Lock()
		pending := ent.PendingPkts
		ent.PendingPkts = nil
		ent.mu.Unlock()
		for _, p := range pending {
			r.sendUDPViaEntry(ent, p, dstAP)
		}
	}()
}

func (r *Router) handleDirectEPERM(ctx context.Context, phyIFName string) bool {
	if r.pf == nil || phyIFName == "" {
		return false
	}
	pctx, cancel := context.WithTimeout(ctx, epermRetryTimeout)
	defer cancel()
	installed, _, _ := r.pf.HandleDirectEPERM(pctx, phyIFName)
	return installed
}

func (r *Router) ensureUDPUpstream(ent *NATEntry, origIP []byte) error {
	_, err := r.ensureUDPUpstreamInternal(ent, origIP, nil, ent.Key.Initial, false, false)
	return err
}

func (r *Router) ensureUDPUpstreamFromWorker(ent *NATEntry, origIP []byte) error {
	_, err := r.ensureUDPUpstreamInternal(ent, origIP, nil, ent.Key.Initial, false, true)
	return err
}

func (r *Router) ensureUDPUpstreamAsyncEPERM(ent *NATEntry, origIP []byte, retryPayloads [][]byte, dstAP netip.AddrPort) (deferred bool, err error) {
	return r.ensureUDPUpstreamInternal(ent, origIP, retryPayloads, dstAP, true, false)
}

func (r *Router) ensureUDPUpstreamInternal(ent *NATEntry, origIP []byte, retryPayloads [][]byte, dstAP netip.AddrPort, allowAsyncEPERM bool, fromWorker bool) (deferred bool, err error) {
	t := r.getTarget()

	ent.mu.Lock()
	if ent.Dialing && !fromWorker {
		ent.mu.Unlock()
		return true, nil
	}
	isFake := ent.FakeIP.IsValid()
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
		var matchedApp darwin.MatchedApp
		var isExcluded bool
		act, matchedApp, isExcluded = r.evaluateFlowAction(
			ent.TargetHost,
			evalIP,
			syscall.AF_INET,
			syscall.IPPROTO_UDP,
			ent.Key.Src.Port(),
			ent.Key.Initial.Addr(),
			ent.Key.Initial.Port(),
		)
		if act == policy.ActionBlock {
			return false, errors.New("blocked by policy")
		}
		if isExcluded && r.nat != nil && r.nat.CountByExcludedApp(matchedApp.AppID) >= MaxUDPFlowsPerExcludedApp {
			return false, errors.New("excluded app udp flow limit exceeded")
		}
		rc := r.routeClassFor(act, t, false)
		_, ep := r.epochContextForClass(rc)
		ent.mu.Lock()
		ent.Action = act
		ent.RouteClass = rc
		ent.EgressEpoch = ep
		if isExcluded {
			ent.ExcludedAppID = matchedApp.AppID
			ent.ExcludedDNSMode = matchedApp.DNSMode
			ent.OwnerPID = matchedApp.PID
		}
		ent.mu.Unlock()
	}

	if act == policy.ActionDirect {
		directCtx := r.getDirectEpochCtx()
		if isFake && ent.TargetHost != "" {
			ent.mu.Lock()
			appDNSMode := ent.ExcludedDNSMode
			ent.mu.Unlock()
			ips, err := r.resolveDirectAsWithMode(directCtx, ent.TargetHost, appDNSMode)
			if err != nil {
				if errors.Is(err, dns.ErrDNSSinkholed) && r.logs != nil {
					r.logs.Warn("dns", "dns: domain %s poisoned/blocked by ISP DNS — failing closed without VPN fallback", ent.TargetHost)
				}
				return false, err
			}
			if len(ips) == 0 {
				return false, errors.New("no A record found")
			}
			ent.mu.Lock()
			ent.TargetIP = netip.AddrPortFrom(ips[0], ent.TargetIP.Port())
			ent.mu.Unlock()
		}
		if r.bindDirectUDP != nil {
			pc, err := r.bindDirectUDP(directCtx, t.PhyIfIndex)
			if err != nil {
				return false, err
			}
			ent.mu.Lock()
			ent.Conn = pc
			ent.mu.Unlock()
			go r.pumpUDPReplies(ent, pc)
			return false, nil
		}
		if r.egress == nil || t.PhyIfIndex == 0 {
			return false, errors.New("no physical egress")
		}
		pc, _, err := r.egress.BindUDP(directCtx, t.PhyIfIndex, false)
		if err != nil && errors.Is(err, syscall.EPERM) && r.pf != nil && t.PhyIFName != "" {
			if allowAsyncEPERM {
				// Copy payloads so utunReadLoop scratch buffer can be recycled immediately.
				var copies [][]byte
				if len(retryPayloads) > 0 {
					copies = make([][]byte, len(retryPayloads))
					for i, p := range retryPayloads {
						copies[i] = append([]byte(nil), p...)
					}
				}
				phyIFName := t.PhyIFName
				phyIfIdx := t.PhyIfIndex
				key := ent.Key
				ent.mu.Lock()
				ent.Dialing = true
				ent.mu.Unlock()
				r.wg.Add(1)
				go func() {
					defer r.wg.Done()
					defer func() {
						ent.mu.Lock()
						ent.Dialing = false
						ent.mu.Unlock()
					}()
					if !r.handleDirectEPERM(directCtx, phyIFName) {
						r.nat.Delete(key)
						return
					}
					pc2, _, err2 := r.egress.BindUDP(directCtx, phyIfIdx, false)
					if err2 != nil {
						r.nat.Delete(key)
						return
					}
					ent.mu.Lock()
					if ent.Conn != nil || r.closed.Load() {
						ent.mu.Unlock()
						_ = pc2.Close()
						return
					}
					ent.Conn = pc2
					ent.mu.Unlock()
					go r.pumpUDPReplies(ent, pc2)
					for _, p := range copies {
						r.sendUDPViaEntry(ent, p, dstAP)
					}
				}()
				return true, nil
			}
			if r.handleDirectEPERM(directCtx, t.PhyIFName) {
				pc, _, err = r.egress.BindUDP(directCtx, t.PhyIfIndex, false)
			}
		}
		if err != nil {
			return false, err
		}
		ent.mu.Lock()
		ent.Conn = pc
		ent.mu.Unlock()
		go r.pumpUDPReplies(ent, pc)
		return false, nil
	}

	// ActionVPN
	if t.VPNTransitioning {
		if ent.Key.Initial.Port() == 443 {
			if unreach := BuildICMPv4PortUnreachable(origIP); unreach != nil {
				r.writeRawUTUNPacket(syscall.AF_INET, unreach)
			}
		}
		return false, errors.New("vpn transitioning/fail-closed")
	}
	vpnCtx := r.getVPNEpochCtx()
	if t.VPNIfIndex > 0 {
		if isFake && ent.TargetHost != "" {
			ips, err := r.resolveVPNAs(vpnCtx, ent.TargetHost, t.VPNIfIndex, t.VPNDNSServers)
			if err != nil {
				r.logVPNDNSResolveError("vpn udp dns resolve failed", ent.TargetHost, err)
				if t.OnVPNDataplaneError != nil {
					t.OnVPNDataplaneError(err)
				}
				return false, err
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
			if t.OnVPNDataplaneError != nil {
				t.OnVPNDataplaneError(err)
			}
			return false, err
		}
		ent.mu.Lock()
		ent.Conn = pc
		ent.mu.Unlock()
		go r.pumpUDPReplies(ent, pc)
		return false, nil
	}

	if t.ProxyPort > 0 {
		s5, err := DialSOCKS5UDPAssociate(vpnCtx, t.ProxyPort, 2*time.Second)
		if err != nil {
			// TCP-only Proxy UDP Guard: synthesize ICMP Port Unreachable on UDP/443 (instant HTTP/2 fallback)
			if ent.Key.Initial.Port() == 443 {
				if unreach := BuildICMPv4PortUnreachable(origIP); unreach != nil {
					r.writeRawUTUNPacket(syscall.AF_INET, unreach)
				}
			}
			return false, err
		}
		ent.mu.Lock()
		ent.SOCKS5UDP = s5
		ent.mu.Unlock()
		go r.pumpSOCKS5UDPReplies(ent, s5)
		return false, nil
	}
	return false, errors.New("no vpn upstream")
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
	reportedRX := false
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		ent.mu.Lock()
		ent.LastActive = time.Now()
		srcReturn := ent.Key.Initial
		isVPNFlow := ent.RouteClass == RouteVPN
		if !ent.FakeIP.IsValid() {
			if ua, ok := addr.(*net.UDPAddr); ok {
				if ip, ok := netip.AddrFromSlice(ua.IP); ok {
					srcReturn = netip.AddrPortFrom(ip.Unmap(), uint16(ua.Port))
				}
			}
		}
		ent.mu.Unlock()
		if isVPNFlow && !reportedRX {
			reportedRX = true
			if cb := r.getTarget().OnVPNDataplaneSuccess; cb != nil {
				cb()
			}
		}

		for _, frag := range BuildIPv4UDPReplyFragments(srcReturn, ent.Key.Src, buf[:n], r.EffectiveUTUNMTU()) {
			r.writeRawUTUNPacket(syscall.AF_INET, frag)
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

		for _, frag := range BuildIPv4UDPReplyFragments(srcReturn, ent.Key.Src, data, r.EffectiveUTUNMTU()) {
			r.writeRawUTUNPacket(syscall.AF_INET, frag)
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
	// Copy payload so utunReadLoop scratch buffer can be recycled safely.
	payload := append([]byte(nil), ipPkt[ihl+8:]...)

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
	act, matchedApp, isExcluded := r.evaluateFlowAction(host, evalIP, syscall.AF_INET, syscall.IPPROTO_ICMP, id, dstIP, 0)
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
				dctx := r.getDirectEpochCtx()
				if isExcluded {
					ips, rerr := r.resolveDirectAsWithMode(dctx, host, matchedApp.DNSMode)
					if rerr != nil || len(ips) == 0 {
						return
					}
					resolved = ips[0]
				} else {
					resolved, err = r.resolveDirectA(dctx, host)
				}
			} else {
				resolved, err = r.resolveVPNA(r.getVPNEpochCtx(), host, t.VPNIfIndex, t.VPNDNSServers)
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
				if r.handleDirectEPERM(r.ctx, t.PhyIFName) {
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
	return r.resolveDirectAsWithMode(ctx, host, "")
}

func (r *Router) resolveDirectAsWithMode(ctx context.Context, host string, dnsMode string) ([]netip.Addr, error) {
	if host == "" {
		return nil, errors.New("empty host")
	}
	dnsSrv := r.getDNS()
	if dnsSrv == nil {
		return nil, errors.New("dns server unavailable")
	}
	if dnsMode != "" {
		return dnsSrv.ResolveDirectAWithMode(ctx, host, dnsMode)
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
	attempts := make([]netip.Addr, 0, 4)
	for _, rawIP := range ips {
		ip := rawIP.Unmap()
		if !ip.IsValid() {
			continue
		}
		// Gate AAAA dials on HasPhysicalIPv6 so direct-egress slots are never wasted.
		if ip.Is6() && !t.HasPhysicalIPv6 {
			continue
		}
		attempts = append(attempts, ip)
		if len(attempts) >= 4 {
			break
		}
	}
	if len(attempts) == 0 {
		return nil, errors.New("no direct candidate IPs")
	}
	if len(attempts) == 1 {
		return r.dialTCPDirectWithPFTimeout(t, netip.AddrPortFrom(attempts[0], dstPort), 5*time.Second)
	}

	// Happy Eyeballs v2: 250ms stagger, cancel losers immediately.
	const stagger = 250 * time.Millisecond
	const perAttemptTimeout = 2500 * time.Millisecond
	dialCtx, dialCancel := context.WithCancel(r.getDirectEpochCtx())
	defer dialCancel()

	type dialRes struct {
		conn net.Conn
		err  error
	}
	ch := make(chan dialRes, len(attempts))
	var won atomic.Bool

	launchAttempt := func(ip netip.Addr) {
		go func() {
			conn, err := r.dialTCPDirectWithPFTimeout(t, netip.AddrPortFrom(ip, dstPort), perAttemptTimeout)
			if err == nil {
				if !won.CompareAndSwap(false, true) {
					_ = conn.Close()
					return
				}
			}
			ch <- dialRes{conn: conn, err: err}
		}()
	}

	nextIdx := 0
	inFlight := 0
	launchNext := func() bool {
		if nextIdx >= len(attempts) {
			return false
		}
		launchAttempt(attempts[nextIdx])
		nextIdx++
		inFlight++
		return true
	}

	launchNext()
	timer := time.NewTimer(stagger)
	defer timer.Stop()

	var lastErr error
	for inFlight > 0 || nextIdx < len(attempts) {
		var timerC <-chan time.Time
		if nextIdx < len(attempts) {
			timerC = timer.C
		}
		select {
		case res := <-ch:
			inFlight--
			if res.err == nil && res.conn != nil {
				dialCancel()
				return res.conn, nil
			}
			if res.err != nil {
				lastErr = res.err
			}
			if nextIdx < len(attempts) {
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				if launchNext() && nextIdx < len(attempts) {
					timer.Reset(stagger)
				}
			}
		case <-timerC:
			if launchNext() && nextIdx < len(attempts) {
				timer.Reset(stagger)
			}
		case <-dialCtx.Done():
			if lastErr == nil {
				lastErr = dialCtx.Err()
			}
			return nil, lastErr
		}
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

func dnsListKey(addrs []netip.Addr) string {
	if len(addrs) == 0 {
		return ""
	}
	var b strings.Builder
	for i, a := range addrs {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(a.Unmap().String())
	}
	return b.String()
}

func (r *Router) clearVPNDNSCache() {
	r.vpnDNSMu.Lock()
	clear(r.vpnDNSCache)
	r.vpnDNSMu.Unlock()
}

func buildVPNResolverCandidates(dnsServers []netip.Addr) []netip.Addr {
	seen := make(map[netip.Addr]struct{}, len(dnsServers)+2)
	candidates := make([]netip.Addr, 0, len(dnsServers)+2)
	appendUnique := func(ip netip.Addr) {
		ip = ip.Unmap()
		if !ip.IsValid() || !ip.Is4() || ip.IsLoopback() || ip.IsUnspecified() {
			return
		}
		if _, dup := seen[ip]; dup {
			return
		}
		seen[ip] = struct{}{}
		candidates = append(candidates, ip)
	}
	for _, s := range dnsServers {
		appendUnique(s)
	}
	if len(candidates) < 2 {
		appendUnique(netip.MustParseAddr("1.1.1.1"))
		appendUnique(netip.MustParseAddr("8.8.8.8"))
	}
	if len(candidates) > 3 {
		candidates = candidates[:3]
	}
	return candidates
}

// ResolveVPNARecordsWithTTL resolves IPv4 A records for host strictly over vpnIfIdx
// with a bounded 2200ms timeout, returning (ips, ttl, err).
// Cached 198.18.0.0/15 Happ Fake-IP entries never use stale fallback.
func (r *Router) ResolveVPNARecordsWithTTL(ctx context.Context, host string, vpnIfIdx uint32, dnsServers []netip.Addr) ([]netip.Addr, uint32, error) {
	qctx, cancel := context.WithTimeout(ctx, vpnDNSQueryTimeout)
	defer cancel()
	return r.resolveVPNAsWithTTL(qctx, host, vpnIfIdx, dnsServers)
}

func (r *Router) resolveVPNAs(ctx context.Context, host string, vpnIfIdx uint32, dnsServers []netip.Addr) ([]netip.Addr, error) {
	ips, _, err := r.resolveVPNAsWithTTL(ctx, host, vpnIfIdx, dnsServers)
	return ips, err
}

func (r *Router) resolveVPNAsWithTTL(ctx context.Context, host string, vpnIfIdx uint32, dnsServers []netip.Addr) ([]netip.Addr, uint32, error) {
	normHost := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if normHost == "" || vpnIfIdx == 0 {
		return nil, 0, errors.New("cannot resolve over vpn")
	}

	candidates := buildVPNResolverCandidates(dnsServers)
	fp := dnsListKey(candidates)
	cacheKey := vpnDNSCacheKey{ifIdx: vpnIfIdx, host: normHost}

	// Fast cache lookup & singleflight dedup
	var staleFallback []netip.Addr
	r.vpnDNSMu.Lock()
	if r.vpnDNSCache == nil {
		r.vpnDNSCache = make(map[vpnDNSCacheKey]vpnDNSCacheEntry)
	}
	if r.vpnDNSInflight == nil {
		r.vpnDNSInflight = make(map[vpnDNSCacheKey]*vpnDNSInflight)
	}
	now := time.Now()
	if ent, ok := r.vpnDNSCache[cacheKey]; ok && ent.dnsFingerprint == fp && len(ent.ips) > 0 {
		if now.Before(ent.expiresAt) {
			out := append([]netip.Addr(nil), ent.ips...)
			remTTL := uint32(ent.expiresAt.Sub(now) / time.Second)
			if remTTL == 0 {
				remTTL = 1
			}
			r.vpnDNSMu.Unlock()
			return out, remTTL, nil
		}
		if now.Before(ent.staleUntil) && !anyHappFakeIP(ent.ips) {
			staleFallback = append([]netip.Addr(nil), ent.ips...)
		}
	}
	if fl, active := r.vpnDNSInflight[cacheKey]; active {
		r.vpnDNSMu.Unlock()
		select {
		case <-ctx.Done():
			return nil, 0, ctx.Err()
		case <-fl.done:
			if fl.err == nil && len(fl.ips) > 0 {
				return append([]netip.Addr(nil), fl.ips...), fl.ttl, nil
			}
			if len(staleFallback) > 0 {
				return staleFallback, 1, nil
			}
			return nil, 0, fl.err
		}
	}
	fl := &vpnDNSInflight{done: make(chan struct{})}
	r.vpnDNSInflight[cacheKey] = fl
	r.vpnDNSMu.Unlock()

	// Run the shared upstream lookup on a detached bounded context so a single
	// cancelled caller never aborts the query for waiting singleflight followers.
	baseCtx := r.ctx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	go func() {
		sharedCtx, sharedCancel := context.WithTimeout(baseCtx, vpnDNSQueryTimeout)
		defer sharedCancel()
		ips, minTTL, err := r.resolveVPNLive(sharedCtx, normHost, vpnIfIdx, candidates)

		r.vpnDNSMu.Lock()
		delete(r.vpnDNSInflight, cacheKey)
		if err == nil && len(ips) > 0 {
			ttl := time.Duration(minTTL) * time.Second
			if ttl < minVPNDNSCacheTTL {
				ttl = minVPNDNSCacheTTL
			} else if ttl > maxVPNDNSCacheTTL {
				ttl = maxVPNDNSCacheTTL
			}
			ts := time.Now()
			r.setVPNDNSCacheLocked(cacheKey, vpnDNSCacheEntry{
				ips:            append([]netip.Addr(nil), ips...),
				expiresAt:      ts.Add(ttl),
				staleUntil:     ts.Add(ttl + vpnDNSCacheStale),
				dnsFingerprint: fp,
			}, ts)
			fl.ips = append([]netip.Addr(nil), ips...)
			fl.ttl = minTTL
		} else {
			fl.err = err
		}
		close(fl.done)
		r.vpnDNSMu.Unlock()
	}()

	select {
	case <-ctx.Done():
		return nil, 0, ctx.Err()
	case <-fl.done:
		if fl.err == nil && len(fl.ips) > 0 {
			return append([]netip.Addr(nil), fl.ips...), fl.ttl, nil
		}
		if len(staleFallback) > 0 {
			return staleFallback, 1, nil
		}
		return nil, 0, fl.err
	}
}

// setVPNDNSCacheLocked inserts ent into r.vpnDNSCache while enforcing maxVPNDNSCacheEntries.
// Caller must hold r.vpnDNSMu.
func (r *Router) setVPNDNSCacheLocked(key vpnDNSCacheKey, ent vpnDNSCacheEntry, ts time.Time) {
	if r.vpnDNSCache == nil {
		r.vpnDNSCache = make(map[vpnDNSCacheKey]vpnDNSCacheEntry)
	}
	if _, exists := r.vpnDNSCache[key]; !exists && len(r.vpnDNSCache) >= maxVPNDNSCacheEntries {
		for k, cur := range r.vpnDNSCache {
			if !ts.Before(cur.staleUntil) {
				delete(r.vpnDNSCache, k)
			}
		}
		if len(r.vpnDNSCache) >= maxVPNDNSCacheEntries {
			var (
				victimKey vpnDNSCacheKey
				victimEnt vpnDNSCacheEntry
				hasVictim bool
			)
			for k, cur := range r.vpnDNSCache {
				if !hasVictim ||
					cur.staleUntil.Before(victimEnt.staleUntil) ||
					(cur.staleUntil.Equal(victimEnt.staleUntil) && cur.expiresAt.Before(victimEnt.expiresAt)) {
					victimKey = k
					victimEnt = cur
					hasVictim = true
				}
			}
			if hasVictim {
				delete(r.vpnDNSCache, victimKey)
			}
		}
	}
	r.vpnDNSCache[key] = ent
}

// ForwardVPNWireQuery forwards a raw DNS wire query strictly over vpnIfIdx to dnsServers
// using UDP with TCP/53 fallback (bound via IP_BOUND_IF, 2200ms timeout). Never falls back to en0.
func (r *Router) ForwardVPNWireQuery(ctx context.Context, vpnIfIdx uint32, dnsServers []netip.Addr, wireQuery []byte) ([]byte, error) {
	if vpnIfIdx == 0 || len(wireQuery) == 0 {
		return nil, errors.New("cannot forward dns query over vpn")
	}
	candidates := buildVPNResolverCandidates(dnsServers)
	if len(candidates) == 0 {
		return nil, errors.New("no vpn dns resolver candidates")
	}
	qctx, cancel := context.WithTimeout(ctx, vpnDNSQueryTimeout)
	defer cancel()

	type resMsg struct {
		resp []byte
		err  error
	}
	ch := make(chan resMsg, len(candidates))
	for _, srv := range candidates {
		go func(serverIP netip.Addr) {
			resp, err := forwardVPNWireQuerySingle(qctx, vpnIfIdx, serverIP, wireQuery)
			ch <- resMsg{resp: resp, err: err}
		}(srv)
	}

	var lastErr error
	for i := 0; i < len(candidates); i++ {
		select {
		case res := <-ch:
			if res.err == nil && len(res.resp) > 0 {
				return res.resp, nil
			}
			if res.err != nil {
				lastErr = res.err
			}
		case <-qctx.Done():
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, qctx.Err()
		}
	}
	if lastErr == nil {
		lastErr = errors.New("vpn dns forward failed")
	}
	return nil, lastErr
}

func forwardVPNWireQuerySingle(ctx context.Context, vpnIfIdx uint32, serverIP netip.Addr, wireQuery []byte) ([]byte, error) {
	resp, err := forwardVPNWireQueryUDP(ctx, vpnIfIdx, serverIP, wireQuery)
	if err == nil && len(resp) >= 12 {
		// Retry over TCP/53 if truncated (TC bit set in DNS header byte 2).
		if (resp[2] & 0x02) == 0 {
			return resp, nil
		}
	}
	tcpResp, tcpErr := forwardVPNWireQueryTCP(ctx, vpnIfIdx, serverIP, wireQuery)
	if tcpErr == nil && len(tcpResp) >= 12 {
		return tcpResp, nil
	}
	if err != nil {
		return nil, err
	}
	return nil, tcpErr
}

func forwardVPNWireQueryUDP(ctx context.Context, vpnIfIdx uint32, serverIP netip.Addr, q []byte) ([]byte, error) {
	conn, err := dialUDPBoundIF(vpnIfIdx, netip.AddrPortFrom(serverIP, 53))
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	dl := time.Now().Add(vpnDNSQueryTimeout)
	if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(dl) {
		dl = ctxDL
	}
	_ = conn.SetDeadline(dl)
	stopDone := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stopDone()

	if _, werr := conn.Write(q); werr != nil {
		return nil, werr
	}
	buf := make([]byte, 4096)
	for attempt := 0; attempt < 8; attempt++ {
		n, rerr := conn.Read(buf)
		if rerr != nil {
			return nil, rerr
		}
		if n >= 2 && len(q) >= 2 && buf[0] == q[0] && buf[1] == q[1] {
			return append([]byte(nil), buf[:n]...), nil
		}
	}
	return nil, errors.New("dns txid mismatch")
}

func forwardVPNWireQueryTCP(ctx context.Context, vpnIfIdx uint32, serverIP netip.Addr, q []byte) ([]byte, error) {
	conn, err := dialTCPBoundIF(ctx, vpnIfIdx, netip.AddrPortFrom(serverIP, 53), vpnDNSQueryTimeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	dl := time.Now().Add(vpnDNSQueryTimeout)
	if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(dl) {
		dl = ctxDL
	}
	_ = conn.SetDeadline(dl)

	frame := make([]byte, 2+len(q))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(q)))
	copy(frame[2:], q)
	if _, werr := conn.Write(frame); werr != nil {
		return nil, werr
	}
	var lenBuf [2]byte
	if _, rerr := io.ReadFull(conn, lenBuf[:]); rerr != nil {
		return nil, rerr
	}
	respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if respLen <= 0 || respLen > 8192 {
		return nil, errors.New("invalid tcp dns response length")
	}
	buf := make([]byte, respLen)
	if _, rerr := io.ReadFull(conn, buf); rerr != nil {
		return nil, rerr
	}
	return buf, nil
}

func (r *Router) resolveVPNLive(ctx context.Context, host string, vpnIfIdx uint32, candidates []netip.Addr) ([]netip.Addr, uint32, error) {
	qctx, qcancel := context.WithTimeout(ctx, 4500*time.Millisecond)
	defer qcancel()

	type resMsg struct {
		ips    []netip.Addr
		minTTL uint32
		err    error
	}
	ch := make(chan resMsg, len(candidates))
	for _, srv := range candidates {
		go func(serverIP netip.Addr) {
			ips, minTTL, err := r.querySingleVPNResolver(qctx, host, vpnIfIdx, serverIP)
			ch <- resMsg{ips: ips, minTTL: minTTL, err: err}
		}(srv)
	}

	seen := make(map[netip.Addr]struct{}, 8)
	var merged []netip.Addr
	var minTTL uint32
	var lastErr error
	var mergeTimer *time.Timer
	var mergeC <-chan time.Time
	defer func() {
		if mergeTimer != nil {
			mergeTimer.Stop()
		}
	}()

	remaining := len(candidates)
	for remaining > 0 {
		select {
		case res := <-ch:
			remaining--
			if res.err != nil {
				lastErr = res.err
				continue
			}
			for _, ip := range res.ips {
				if _, dup := seen[ip]; !dup {
					seen[ip] = struct{}{}
					merged = append(merged, ip)
				}
			}
			if res.minTTL > 0 && (minTTL == 0 || res.minTTL < minTTL) {
				minTTL = res.minTTL
			}
			// If we already have multiple distinct PoP IPs, return immediately (draining any buffered reply non-blockingly).
			if len(merged) >= 2 || remaining == 0 {
				return merged, minTTL, nil
			}
			// Otherwise wait briefly (150ms) for another concurrent resolver (e.g. 8.8.8.8 alongside 1.1.1.1)
			// so single-IP Google PoP responses gain an alternate edge IP before TCP dialing begins.
			if mergeTimer == nil {
				mergeTimer = time.NewTimer(150 * time.Millisecond)
				mergeC = mergeTimer.C
			}
		case <-mergeC:
			if len(merged) > 0 {
				return merged, minTTL, nil
			}
			mergeC = nil
		case <-qctx.Done():
			if len(merged) > 0 {
				return merged, minTTL, nil
			}
			if lastErr != nil {
				return nil, 0, lastErr
			}
			return nil, 0, qctx.Err()
		}
	}

	if len(merged) > 0 {
		return merged, minTTL, nil
	}
	if lastErr == nil {
		lastErr = errors.New("vpn dns lookup failed")
	}
	return nil, 0, lastErr
}

// querySingleVPNResolver sends an initial UDP DNS query to serverIP over vpnIfIdx,
// hedging with a UDP retry + TCP/53 fallback after 600ms if UDP stalls or drops.
func (r *Router) querySingleVPNResolver(ctx context.Context, host string, vpnIfIdx uint32, serverIP netip.Addr) ([]netip.Addr, uint32, error) {
	txid := uint16(r.dnsTxSeq.Add(1))
	if txid == 0 {
		txid = 1
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: txid, RecursionDesired: true})
	_ = b.StartQuestions()
	if err := b.Question(dnsmessage.Question{
		Name:  dnsmessage.MustNewName(host + "."),
		Type:  dnsmessage.TypeA,
		Class: dnsmessage.ClassINET,
	}); err != nil {
		return nil, 0, err
	}
	q, err := b.Finish()
	if err != nil {
		return nil, 0, err
	}

	type attemptRes struct {
		ips    []netip.Addr
		minTTL uint32
		err    error
	}
	ch := make(chan attemptRes, 3)

	sendUDP := func(subCtx context.Context) {
		ips, minTTL, uerr := queryVPNResolverUDP(subCtx, vpnIfIdx, serverIP, q)
		ch <- attemptRes{ips: ips, minTTL: minTTL, err: uerr}
	}
	sendTCP := func(subCtx context.Context) {
		ips, minTTL, terr := queryVPNResolverTCP(subCtx, vpnIfIdx, serverIP, q)
		ch <- attemptRes{ips: ips, minTTL: minTTL, err: terr}
	}

	subCtx, subCancel := context.WithCancel(ctx)
	defer subCancel()

	go sendUDP(subCtx)
	hedgeTimer := time.NewTimer(600 * time.Millisecond)
	defer hedgeTimer.Stop()

	launched := 1
	hedged := false
	var lastErr error

	for launched > 0 || !hedged {
		var hedgeC <-chan time.Time
		if !hedged {
			hedgeC = hedgeTimer.C
		}
		select {
		case res := <-ch:
			launched--
			if res.err == nil && len(res.ips) > 0 {
				return res.ips, res.minTTL, nil
			}
			lastErr = res.err
			// Trigger immediate retry/TCP hedge on early UDP error (unless resolver cleanly returned no A record).
			if !hedged && !errors.Is(res.err, errVPNNoARecord) {
				hedged = true
				hedgeTimer.Stop()
				launched += 2
				go sendUDP(subCtx)
				go sendTCP(subCtx)
			}
		case <-hedgeC:
			hedged = true
			launched += 2
			go sendUDP(subCtx)
			go sendTCP(subCtx)
		case <-ctx.Done():
			if lastErr != nil {
				return nil, 0, lastErr
			}
			return nil, 0, ctx.Err()
		}
	}
	if lastErr == nil {
		lastErr = errors.New("vpn dns lookup failed")
	}
	return nil, 0, lastErr
}

func queryVPNResolverUDP(ctx context.Context, vpnIfIdx uint32, serverIP netip.Addr, q []byte) ([]netip.Addr, uint32, error) {
	conn, err := dialUDPBoundIF(vpnIfIdx, netip.AddrPortFrom(serverIP, 53))
	if err != nil {
		return nil, 0, err
	}
	defer conn.Close()

	dl := time.Now().Add(2200 * time.Millisecond)
	if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(dl) {
		dl = ctxDL
	}
	_ = conn.SetDeadline(dl)
	stopDone := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stopDone()

	if _, werr := conn.Write(q); werr != nil {
		return nil, 0, werr
	}
	buf := make([]byte, 2048)
	for attempt := 0; attempt < 8; attempt++ {
		n, rerr := conn.Read(buf)
		if rerr != nil {
			return nil, 0, rerr
		}
		if n >= 2 && len(q) >= 2 && buf[0] == q[0] && buf[1] == q[1] {
			return extractValidARecordsWithTTL(buf[:n])
		}
	}
	return nil, 0, errors.New("dns txid mismatch")
}

func queryVPNResolverTCP(ctx context.Context, vpnIfIdx uint32, serverIP netip.Addr, q []byte) ([]netip.Addr, uint32, error) {
	conn, err := dialTCPBoundIF(ctx, vpnIfIdx, netip.AddrPortFrom(serverIP, 53), 2500*time.Millisecond)
	if err != nil {
		return nil, 0, err
	}
	defer conn.Close()

	dl := time.Now().Add(2500 * time.Millisecond)
	if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(dl) {
		dl = ctxDL
	}
	_ = conn.SetDeadline(dl)

	frame := make([]byte, 2+len(q))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(q)))
	copy(frame[2:], q)
	if _, werr := conn.Write(frame); werr != nil {
		return nil, 0, werr
	}
	var lenBuf [2]byte
	if _, rerr := io.ReadFull(conn, lenBuf[:]); rerr != nil {
		return nil, 0, rerr
	}
	respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if respLen <= 0 || respLen > 8192 {
		return nil, 0, errors.New("invalid tcp dns response length")
	}
	buf := make([]byte, respLen)
	if _, rerr := io.ReadFull(conn, buf); rerr != nil {
		return nil, 0, rerr
	}
	return extractValidARecordsWithTTL(buf)
}

// extractValidARecords extracts all valid IPv4 A records from a VPN DNS response,
// intentionally permitting 198.18.0.0/15 Happ Fake-IPs without sinkhole rejection.
func extractValidARecords(raw []byte) ([]netip.Addr, error) {
	ips, _, err := extractValidARecordsWithTTL(raw)
	return ips, err
}

var errVPNNoARecord = errors.New("no A record found")

func extractValidARecordsWithTTL(raw []byte) ([]netip.Addr, uint32, error) {
	var p dnsmessage.Parser
	if _, err := p.Start(raw); err != nil {
		return nil, 0, err
	}
	_, _ = p.AllQuestions()
	ans, err := p.AllAnswers()
	if err != nil {
		return nil, 0, err
	}
	seen := make(map[netip.Addr]struct{}, len(ans))
	var ips []netip.Addr
	var minTTL uint32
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
		if a.Header.TTL > 0 && (minTTL == 0 || a.Header.TTL < minTTL) {
			minTTL = a.Header.TTL
		}
	}
	if len(ips) == 0 {
		return nil, 0, errVPNNoARecord
	}
	return ips, minTTL, nil
}

// dialTCPVPNCandidates uses Happy Eyeballs v2 staggered parallel dialing across unique
// resolved VPN candidates (250ms stagger), and hedges with fresh-socket retries (900ms stagger)
// when only a single candidate IP exists so intermittent SYN drops over lossy VPNs recover cleanly.
func (r *Router) dialTCPVPNCandidates(ctx context.Context, vpnIfIdx uint32, ips []netip.Addr, dstPort uint16) (net.Conn, error) {
	if vpnIfIdx == 0 {
		return nil, errors.New("no vpn interface")
	}

	seen := make(map[netip.Addr]struct{}, len(ips))
	unique := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		ip = ip.Unmap()
		if !ip.IsValid() {
			continue
		}
		if _, dup := seen[ip]; dup {
			continue
		}
		seen[ip] = struct{}{}
		unique = append(unique, ip)
		if len(unique) >= 6 {
			break
		}
	}
	if len(unique) == 0 {
		return nil, errors.New("no vpn candidate IPs")
	}

	var attempts []netip.Addr
	stagger := 250 * time.Millisecond
	perAttemptTimeout := 4500 * time.Millisecond
	totalBudget := 9 * time.Second

	if len(unique) == 1 {
		// Single candidate IP: launch fresh parallel sockets at t=0, t=900ms, t=2000ms
		attempts = []netip.Addr{unique[0], unique[0], unique[0]}
		stagger = 900 * time.Millisecond
		perAttemptTimeout = 5500 * time.Millisecond
	} else {
		attempts = append(attempts, unique...)
		// Append primary fallback slot after diverse IPs in case early SYNs dropped
		attempts = append(attempts, unique[0])
	}

	dialCtx, dialCancel := context.WithTimeout(ctx, totalBudget)
	defer dialCancel()

	type dialRes struct {
		conn net.Conn
		err  error
	}
	ch := make(chan dialRes, len(attempts))
	var won atomic.Bool

	launchAttempt := func(ip netip.Addr) {
		go func() {
			conn, err := dialTCPBoundIF(dialCtx, vpnIfIdx, netip.AddrPortFrom(ip, dstPort), perAttemptTimeout)
			if err == nil {
				if !won.CompareAndSwap(false, true) {
					_ = conn.Close()
					return
				}
			}
			ch <- dialRes{conn: conn, err: err}
		}()
	}

	nextIdx := 0
	inFlight := 0
	launchNext := func() bool {
		if nextIdx >= len(attempts) {
			return false
		}
		launchAttempt(attempts[nextIdx])
		nextIdx++
		inFlight++
		return true
	}

	launchNext()
	timer := time.NewTimer(stagger)
	defer timer.Stop()

	var lastErr error
	for inFlight > 0 || nextIdx < len(attempts) {
		var timerC <-chan time.Time
		if nextIdx < len(attempts) {
			timerC = timer.C
		}
		select {
		case res := <-ch:
			inFlight--
			if res.err == nil && res.conn != nil {
				dialCancel()
				return res.conn, nil
			}
			if res.err != nil {
				lastErr = res.err
			}
			// Fast error (e.g. ECONNREFUSED on candidate #1): advance immediately instead of waiting for stagger
			if nextIdx < len(attempts) {
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				if launchNext() && nextIdx < len(attempts) {
					timer.Reset(stagger)
				}
			}
		case <-timerC:
			if launchNext() && nextIdx < len(attempts) {
				timer.Reset(stagger)
			}
		case <-dialCtx.Done():
			if lastErr == nil {
				lastErr = dialCtx.Err()
			}
			return nil, lastErr
		}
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
	if !t.VPNIP.IsValid() || !dstIP.IsValid() {
		return false
	}
	dst := dstIP.Unmap()
	r.targetMu.RLock()
	activePool := r.pool
	gracePools := r.gracePools
	var excluded bool
	if activePool != nil && activePool.Prefix().IsValid() && activePool.Prefix().Contains(dst) {
		excluded = true
	} else {
		for _, gp := range gracePools {
			if gp != nil && gp.Prefix().IsValid() && gp.Prefix().Contains(dst) {
				excluded = true
				break
			}
		}
	}
	r.targetMu.RUnlock()
	if excluded {
		return false
	}
	if happFakeIPPrefix.Contains(t.VPNIP.Unmap()) && happFakeIPPrefix.Contains(dst) {
		return true
	}
	return false
}

func (r *Router) dialTCPDirectWithPF(t RouteTarget, dialAP netip.AddrPort) (net.Conn, error) {
	return r.dialTCPDirectWithPFTimeout(t, dialAP, 5*time.Second)
}

func (r *Router) dialTCPDirectWithPFLogged(t RouteTarget, dialAP netip.AddrPort, timeout time.Duration, reason string) (net.Conn, error) {
	start := time.Now()
	conn, err := r.dialTCPDirectWithPFTimeout(t, dialAP, timeout)
	if err != nil {
		elapsed := time.Since(start).Milliseconds()
		r.warnRateLimited("vpn_raw_dial_err:"+dialAP.String(), "router", "%s direct dial failed: dst=%s phyIF=%s phyIfIdx=%d elapsed_ms=%d err=%v", reason, dialAP, t.PhyIFName, t.PhyIfIndex, elapsed, err)
	}
	return conn, err
}

func (r *Router) dialTCPDirectWithPFTimeout(t RouteTarget, dialAP netip.AddrPort, timeout time.Duration) (net.Conn, error) {
	if r.dialDirectFn != nil {
		if t.PhyIfIndex == 0 {
			return nil, errors.New("no physical egress")
		}
		return r.dialDirectFn(r.ctx, t.PhyIfIndex, dialAP, timeout)
	}
	if r.egress == nil || t.PhyIfIndex == 0 {
		return nil, errors.New("no physical egress")
	}
	conn, err := r.egress.DialTCP(r.ctx, t.PhyIfIndex, dialAP, timeout)
	if err != nil && errors.Is(err, syscall.EPERM) && r.pf != nil && t.PhyIFName != "" {
		if r.handleDirectEPERM(r.ctx, t.PhyIFName) {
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

func (r *Router) scanSocketsSingleflight() ([]darwin.SocketEndpoint, error) {
	return r.scanSF.Do(r.scanSockets)
}

func (r *Router) isSocketOwnedByAnyPID(pids []int, proto uint8, srcPort uint16, dstIP netip.Addr, dstPort uint16) bool {
	owned, _ := r.isSocketOwnedByAnyPIDWithID(pids, proto, netip.Addr{}, srcPort, dstIP, dstPort)
	return owned
}

func (r *Router) isSocketOwnedByAnyPIDWithID(pids []int, proto uint8, srcIP netip.Addr, srcPort uint16, dstIP netip.Addr, dstPort uint16) (bool, darwin.ProcessIdentity) {
	if len(pids) == 0 {
		return false, darwin.ProcessIdentity{}
	}
	dstIP = dstIP.Unmap()
	srcIP = srcIP.Unmap()
	ep := r.currentPolicyEpoch()
	fk := flowEpochKey{
		proto:   proto,
		srcIP:   srcIP,
		srcPort: srcPort,
		dstIP:   dstIP,
		dstPort: dstPort,
		epoch:   ep,
	}
	if srcIP.IsValid() {
		if owned, id, hit := r.tombstones.Lookup(fk); hit {
			return owned, id
		}
	}

	// Unit tests that inject scanSocketsFn always route through the singleflight-coalesced scan.
	if r.scanSocketsFn != nil {
		return r.scanFallbackForPIDs(pids, proto, srcPort, dstIP, dstPort)
	}

	// Production path: targeted per-PID proc_pidfdinfo guarded by start timestamp (anti PID-reuse).
	pidOwnsFn := r.pidOwnsSocketFn
	if pidOwnsFn == nil {
		pidOwnsFn = darwin.PidOwnsSocket
	}
	r.vpnIDMu.RLock()
	cachedIDs := r.vpnIdentities
	r.vpnIDMu.RUnlock()

	if len(cachedIDs) > 0 {
		pidSet := make(map[int]struct{}, len(pids))
		for _, pid := range pids {
			if pid > 0 {
				pidSet[pid] = struct{}{}
			}
		}
		covered := 0
		for _, id := range cachedIDs {
			if _, want := pidSet[id.PID]; !want {
				continue
			}
			covered++
			if pidOwnsFn(id, proto, srcPort, dstIP, dstPort) {
				return true, id
			}
		}
		if covered >= len(pidSet) {
			return false, darwin.ProcessIdentity{}
		}
	}

	// Identities missing (e.g. helper spawned before UpdateTarget refreshed cache): singleflight fallback scan.
	return r.scanFallbackForPIDs(pids, proto, srcPort, dstIP, dstPort)
}

func (r *Router) scanFallbackForPIDs(pids []int, proto uint8, srcPort uint16, dstIP netip.Addr, dstPort uint16) (bool, darwin.ProcessIdentity) {
	pidSet := make(map[int]struct{}, len(pids))
	for _, pid := range pids {
		if pid > 0 {
			pidSet[pid] = struct{}{}
		}
	}
	if len(pidSet) == 0 {
		return false, darwin.ProcessIdentity{}
	}
	eps, err := r.scanSocketsSingleflight()
	if err != nil {
		return false, darwin.ProcessIdentity{}
	}
	for _, ep := range eps {
		if _, ok := pidSet[ep.PID]; !ok {
			continue
		}
		if ep.Proto == proto && ep.LocalPort == srcPort && ep.RemotePort == dstPort && ep.RemoteAddr.Unmap() == dstIP {
			return true, darwin.ProcessIdentity{PID: ep.PID, Name: ep.ProcName}
		}
	}
	return false, darwin.ProcessIdentity{}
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

func (r *Router) cachedBrowserScanSockets() ([]darwin.SocketEndpoint, error) {
	now := time.Now()
	r.browserScanMu.Lock()
	if !r.browserScanAt.IsZero() && now.Sub(r.browserScanAt) < browserScanMinInt {
		cached := r.browserScanItems
		r.browserScanMu.Unlock()
		return cached, nil
	}
	if !r.browserScanAt.IsZero() && now.Sub(r.browserScanAt) < browserScanCacheTTL && len(r.browserScanItems) > 0 {
		cached := r.browserScanItems
		r.browserScanMu.Unlock()
		return cached, nil
	}
	r.browserScanMu.Unlock()

	eps, err := r.scanSocketsSingleflight()
	if err != nil {
		return nil, err
	}
	r.browserScanMu.Lock()
	r.browserScanAt = time.Now()
	r.browserScanItems = eps
	r.browserScanMu.Unlock()
	return eps, nil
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

	sIP := srcIP.Unmap()
	dIP := dstIP.Unmap()
	negKey := flowEpochKey{
		proto:   proto,
		srcIP:   sIP,
		srcPort: srcPort,
		dstIP:   dIP,
		dstPort: dstPort,
		epoch:   r.currentPolicyEpoch(),
	}
	if r.browserResetNeg.Contains(negKey) {
		return false
	}

	eps, err := r.cachedBrowserScanSockets()
	if err != nil {
		return false
	}
	vpnSet := make(map[int]struct{}, len(t.VPNPIDs)+1)
	for _, pid := range allVPNPIDs(t) {
		if pid > 0 {
			vpnSet[pid] = struct{}{}
		}
	}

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
			r.browserResetNeg.Add(negKey)
			return false
		}
		if at := r.getAppTracker(); at != nil && at.HasActivePIDs() {
			if _, isExcluded := at.IsPIDExcluded(ep.PID); isExcluded {
				r.browserResetNeg.Add(negKey)
				return false
			}
		}
		if isBrowserProcessName(ep.ProcName) {
			return true
		}
	}
	r.browserResetNeg.Add(negKey)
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
