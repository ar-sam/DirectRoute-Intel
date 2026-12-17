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
	MaxUDPNATFlows   = 2048
	UDPIdleTimeout   = 30 * time.Second
	QUICIdleTimeout  = 120 * time.Second
)

type NATKey struct {
	Src     netip.AddrPort
	Initial netip.AddrPort // initial destination to distinguish client sockets cleanly
}

type NATEntry struct {
	Key         NATKey
	Action      policy.Action
	TargetHost  string
	TargetIP    netip.AddrPort
	FakeIP      netip.Addr
	IsQUIC      bool
	VPNOwned    bool
	LastOrigIP  []byte
	CreatedAt   time.Time
	LastActive  time.Time
	Conn        net.PacketConn
	SOCKS5UDP   *SOCKS5UDPConn
	QUICAcc     *sni.QUICInitialAccumulator
	PendingPkts [][]byte
	Decided     bool
	mu          sync.Mutex
}

func (e *NATEntry) IdleTTL() time.Duration {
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
	onRelease func(netip.Addr)
	nowFn     func() time.Time
}

func NewNATTable(maxSlots int, onRelease func(netip.Addr)) *NATTable {
	if maxSlots <= 0 {
		maxSlots = MaxUDPNATFlows
	}
	return &NATTable{
		maxSlots:  maxSlots,
		entries:   make(map[NATKey]*NATEntry),
		onRelease: onRelease,
		nowFn:     time.Now,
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

func (t *NATTable) Insert(ent *NATEntry) bool {
	now := t.nowFn()
	var evicted []*NATEntry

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
		}
	}

	ent.mu.Lock()
	ent.CreatedAt = now
	ent.LastActive = now
	ent.mu.Unlock()
	t.entries[ent.Key] = ent
	t.mu.Unlock()

	for _, e := range evicted {
		e.Close(t.onRelease)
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
