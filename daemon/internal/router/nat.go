package router

import (
	"net"
	"net/netip"
	"sync"
	"time"

	"co.directroute/daemon/internal/policy"
	"co.directroute/daemon/internal/sni"
)

const (
	MaxUDPNATFlows    = 2048
	DNSUDPIdleTimeout = 10 * time.Second
	UDPIdleTimeout    = 30 * time.Second
	QUICIdleTimeout   = 120 * time.Second
)

// OwnerClass records the classified owner of a NAT flow so established packets
// do not re-query proc_pidfdinfo.
type OwnerClass uint8

const (
	OwnerUnknown OwnerClass = iota
	OwnerVPN
	OwnerNonVPN
	OwnerBrowser
)

// RouteClass identifies the orthogonal egress class of a flow for surgical epoch invalidation.
type RouteClass uint8

const (
	RouteUnknown RouteClass = iota
	RouteDirect
	RouteVPN
	RouteProxy
)

type NATKey struct {
	Src     netip.AddrPort
	Initial netip.AddrPort // initial destination to distinguish client sockets cleanly
}

type NATEntry struct {
	Key            NATKey
	Action         policy.Action
	RouteClass     RouteClass
	EgressEpoch    uint64
	TargetHost     string
	TargetIP       netip.AddrPort
	FakeIP         netip.Addr
	IsQUIC         bool
	VPNOwned       bool
	OwnerClass     OwnerClass
	OwnerPID        int
	OwnerStartSec   uint64
	OwnerStartUsec  uint64
	ExcludedAppID   string
	ExcludedDNSMode string
	PolicyEpoch     uint64
	LastOrigIP     []byte
	CreatedAt      time.Time
	LastActive     time.Time
	Conn           net.PacketConn
	SOCKS5UDP      *SOCKS5UDPConn
	QUICAcc        *sni.QUICInitialAccumulator
	PendingPkts    [][]byte
	Decided        bool
	Dialing        bool
	mu             sync.Mutex
}

func (e *NATEntry) IdleTTL() time.Duration {
	if e.Key.Initial.Port() == 53 {
		return DNSUDPIdleTimeout
	}
	if e.IsQUIC {
		return QUICIdleTimeout
	}
	return UDPIdleTimeout
}

func (e *NATEntry) Close(onReleaseFakeIP func(netip.Addr)) {
	e.mu.Lock()
	c := e.Conn
	s5 := e.SOCKS5UDP
	fip := e.FakeIP
	e.Conn = nil
	e.SOCKS5UDP = nil
	e.FakeIP = netip.Addr{}
	e.mu.Unlock()

	if c != nil {
		_ = c.Close()
	}
	if s5 != nil {
		_ = s5.Close()
	}
	if fip.IsValid() && onReleaseFakeIP != nil {
		onReleaseFakeIP(fip)
	}
}

type NATTable struct {
	mu        sync.Mutex
	maxSlots  int
	entries   map[NATKey]*NATEntry
	onRelease  func(netip.Addr)
	onEvict    func(*NATEntry)
	onFullDrop func(NATKey)
	wakeC      chan struct{}
	nowFn      func() time.Time
}

func NewNATTable(maxSlots int, onRelease func(netip.Addr)) *NATTable {
	if maxSlots <= 0 {
		maxSlots = MaxUDPNATFlows
	}
	return &NATTable{
		maxSlots:  maxSlots,
		entries:   make(map[NATKey]*NATEntry),
		onRelease: onRelease,
		wakeC:     make(chan struct{}, 1),
		nowFn:     time.Now,
	}
}

// WakeC signals when an entry is inserted so the janitor ticker can sleep while empty.
func (t *NATTable) WakeC() <-chan struct{} {
	return t.wakeC
}

func (t *NATTable) notifyWake() {
	if t.wakeC == nil {
		return
	}
	select {
	case t.wakeC <- struct{}{}:
	default:
	}
}

func (t *NATTable) Get(key NATKey) (*NATEntry, bool) {
	now := t.nowFn()
	t.mu.Lock()
	ent, ok := t.entries[key]
	if ok {
		ent.mu.Lock()
		ent.LastActive = now
		ent.mu.Unlock()
	}
	t.mu.Unlock()
	return ent, ok
}

// GetForEpoch returns an entry only if its PolicyEpoch matches epoch; mismatched
// entries are evicted immediately so stale policy decisions are never reused.
func (t *NATTable) GetForEpoch(key NATKey, epoch uint64) (*NATEntry, bool) {
	now := t.nowFn()
	var stale *NATEntry
	t.mu.Lock()
	ent, ok := t.entries[key]
	if ok {
		ent.mu.Lock()
		if ent.PolicyEpoch != epoch {
			ent.mu.Unlock()
			delete(t.entries, key)
			stale = ent
			ent = nil
			ok = false
		} else {
			ent.LastActive = now
			ent.mu.Unlock()
		}
	}
	t.mu.Unlock()
	if stale != nil {
		stale.Close(t.onRelease)
		if t.onEvict != nil {
			t.onEvict(stale)
		}
	}
	return ent, ok
}

// EvictByRouteClass removes and closes ONLY NAT entries matching one of classes.
// Used on VPN switch so RouteDirect UDP/QUIC flows survive untouched.
func (t *NATTable) EvictByRouteClass(classes ...RouteClass) int {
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
	var stale []*NATEntry
	t.mu.Lock()
	for k, cand := range t.entries {
		cand.mu.Lock()
		rc := cand.RouteClass
		if rc == RouteUnknown {
			if cand.VPNOwned || cand.Action == policy.ActionDirect {
				rc = RouteDirect
			} else if cand.Action == policy.ActionVPN {
				rc = RouteVPN
			}
		}
		cand.mu.Unlock()
		if match(rc) {
			delete(t.entries, k)
			stale = append(stale, cand)
		}
	}
	t.mu.Unlock()
	for _, e := range stale {
		e.Close(t.onRelease)
		if t.onEvict != nil {
			t.onEvict(e)
		}
	}
	return len(stale)
}

// GetForRouteEpoch returns an entry only if its EgressEpoch matches the current epoch for its RouteClass.
func (t *NATTable) GetForRouteEpoch(key NATKey, directEpoch, vpnEpoch uint64) (*NATEntry, bool) {
	now := t.nowFn()
	var stale *NATEntry
	t.mu.Lock()
	ent, ok := t.entries[key]
	if ok {
		ent.mu.Lock()
		want := directEpoch
		if ent.RouteClass == RouteVPN || ent.RouteClass == RouteProxy || (ent.RouteClass == RouteUnknown && ent.Action == policy.ActionVPN) {
			want = vpnEpoch
		}
		mismatch := ent.EgressEpoch != 0 && ent.EgressEpoch != want
		if mismatch {
			ent.mu.Unlock()
			delete(t.entries, key)
			stale = ent
			ent = nil
			ok = false
		} else {
			ent.LastActive = now
			ent.mu.Unlock()
		}
	}
	t.mu.Unlock()
	if stale != nil {
		stale.Close(t.onRelease)
		if t.onEvict != nil {
			t.onEvict(stale)
		}
	}
	return ent, ok
}

// EvictOtherEpoch removes and closes all NAT entries whose PolicyEpoch != epoch.
func (t *NATTable) EvictOtherEpoch(epoch uint64) int {
	var stale []*NATEntry
	t.mu.Lock()
	for k, cand := range t.entries {
		cand.mu.Lock()
		mismatch := cand.PolicyEpoch != epoch
		cand.mu.Unlock()
		if mismatch {
			delete(t.entries, k)
			stale = append(stale, cand)
		}
	}
	t.mu.Unlock()
	for _, e := range stale {
		e.Close(t.onRelease)
		if t.onEvict != nil {
			t.onEvict(e)
		}
	}
	return len(stale)
}

func (t *NATTable) Insert(ent *NATEntry) bool {
	now := t.nowFn()
	var evicted []*NATEntry
	var forcedEvictedKey NATKey
	var forcedEvicted bool

	t.mu.Lock()
	if _, exists := t.entries[ent.Key]; exists {
		t.mu.Unlock()
		return true
	}

	if len(t.entries) >= t.maxSlots {
		// 1. Evict any expired entries first
		for k, cand := range t.entries {
			cand.mu.Lock()
			expired := now.Sub(cand.LastActive) >= cand.IdleTTL()
			cand.mu.Unlock()
			if expired {
				delete(t.entries, k)
				evicted = append(evicted, cand)
			}
		}
	}

	if len(t.entries) >= t.maxSlots {
		// 2. Evict single oldest idle entry to enforce hard 2048 cap
		var oldestKey NATKey
		var oldestEnt *NATEntry
		var oldestTime time.Time
		for k, cand := range t.entries {
			cand.mu.Lock()
			la := cand.LastActive
			cand.mu.Unlock()
			if oldestEnt == nil || la.Before(oldestTime) {
				oldestKey = k
				oldestEnt = cand
				oldestTime = la
			}
		}
		if oldestEnt != nil {
			delete(t.entries, oldestKey)
			evicted = append(evicted, oldestEnt)
			forcedEvictedKey = oldestKey
			forcedEvicted = true
		}
	}

	ent.mu.Lock()
	ent.CreatedAt = now
	ent.LastActive = now
	ent.mu.Unlock()
	wasEmpty := len(t.entries) == 0
	t.entries[ent.Key] = ent
	onFullDrop := t.onFullDrop
	t.mu.Unlock()

	if wasEmpty {
		t.notifyWake()
	}
	if forcedEvicted && onFullDrop != nil {
		onFullDrop(forcedEvictedKey)
	}
	for _, e := range evicted {
		e.Close(t.onRelease)
		if t.onEvict != nil {
			t.onEvict(e)
		}
	}
	return true
}

func (t *NATTable) EvictExpired() int {
	now := t.nowFn()
	var expired []*NATEntry
	t.mu.Lock()
	for k, cand := range t.entries {
		cand.mu.Lock()
		isExp := now.Sub(cand.LastActive) >= cand.IdleTTL()
		cand.mu.Unlock()
		if isExp {
			delete(t.entries, k)
			expired = append(expired, cand)
		}
	}
	t.mu.Unlock()
	for _, e := range expired {
		e.Close(t.onRelease)
		if t.onEvict != nil {
			t.onEvict(e)
		}
	}
	return len(expired)
}

func (t *NATTable) Delete(key NATKey) {
	t.mu.Lock()
	ent, ok := t.entries[key]
	if ok {
		delete(t.entries, key)
	}
	t.mu.Unlock()
	if ok {
		ent.Close(t.onRelease)
		if t.onEvict != nil {
			t.onEvict(ent)
		}
	}
}

func (t *NATTable) CloseAll() {
	t.mu.Lock()
	all := make([]*NATEntry, 0, len(t.entries))
	for k, e := range t.entries {
		delete(t.entries, k)
		all = append(all, e)
	}
	t.mu.Unlock()
	for _, e := range all {
		e.Close(t.onRelease)
	}
}

func (t *NATTable) Len() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.entries)
}

// CountByExcludedApp returns the number of active NAT entries tagged with appID.
func (t *NATTable) CountByExcludedApp(appID string) int {
	if appID == "" {
		return 0
	}
	count := 0
	t.mu.Lock()
	for _, ent := range t.entries {
		ent.mu.Lock()
		if ent.ExcludedAppID == appID {
			count++
		}
		ent.mu.Unlock()
	}
	t.mu.Unlock()
	return count
}

// EvictByExcludedApp removes and closes all NAT entries tagged with appID, releasing Fake-IPs.
func (t *NATTable) EvictByExcludedApp(appID string) int {
	if appID == "" {
		return 0
	}
	var stale []*NATEntry
	t.mu.Lock()
	for k, ent := range t.entries {
		ent.mu.Lock()
		match := ent.ExcludedAppID == appID
		ent.mu.Unlock()
		if match {
			delete(t.entries, k)
			stale = append(stale, ent)
		}
	}
	t.mu.Unlock()
	for _, e := range stale {
		e.Close(t.onRelease)
		if t.onEvict != nil {
			t.onEvict(e)
		}
	}
	return len(stale)
}

// EvictVPNFlowsByPIDs removes and closes existing VPN/Proxy NAT entries owned by any PID in pids.
func (t *NATTable) EvictVPNFlowsByPIDs(pids map[int]struct{}) int {
	if len(pids) == 0 {
		return 0
	}
	var stale []*NATEntry
	t.mu.Lock()
	for k, ent := range t.entries {
		ent.mu.Lock()
		isVPN := ent.RouteClass == RouteVPN || ent.RouteClass == RouteProxy || (ent.RouteClass == RouteUnknown && ent.Action == policy.ActionVPN)
		_, hit := pids[ent.OwnerPID]
		ent.mu.Unlock()
		if isVPN && hit {
			delete(t.entries, k)
			stale = append(stale, ent)
		}
	}
	t.mu.Unlock()
	for _, e := range stale {
		e.Close(t.onRelease)
		if t.onEvict != nil {
			t.onEvict(e)
		}
	}
	return len(stale)
}
