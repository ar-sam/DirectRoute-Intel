package dns

import (
	"container/list"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
)

var ErrPoolExhausted = errors.New("fake-ip pool exhausted (all entries active)")

type FakeIPConfig struct {
	Prefix    netip.Prefix // /16 prefix, e.g. 198.19.0.0/16
	GatewayIP netip.Addr   // .0.1 (local utun / DNS listener)
	PeerIP    netip.Addr   // .0.2 (utun peer)
}

var candidateFakeSubnets = func() []netip.Prefix {
	out := make([]netip.Prefix, 0, 64)
	for second := 126; second >= 65; second-- {
		out = append(out, netip.PrefixFrom(netip.AddrFrom4([4]byte{100, byte(second), 0, 0}), 16))
	}
	out = append(out,
		netip.MustParsePrefix("198.19.0.0/16"),
		netip.MustParsePrefix("198.18.0.0/16"),
	)
	return out
}()

var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

// IsLegacyOrCandidateFakePrefix returns true if p is a /16 or narrower IPv4 prefix
// within the legacy or candidate Fake-IP ranges (100.65..126.0.0/16 or 198.18..19.0.0/16).
func IsLegacyOrCandidateFakePrefix(p netip.Prefix) bool {
	if !p.IsValid() || !p.Addr().Is4() {
		return false
	}
	p = p.Masked()
	if p.Bits() < 16 {
		return false
	}
	for _, cand := range candidateFakeSubnets {
		if cand.Contains(p.Addr()) {
			return true
		}
	}
	return false
}

// SelectNonCollidingSubnet picks a /16 Fake-IP range that does not overlap
// any currently active interface subnet or explicit avoidPrefixes.
func SelectNonCollidingSubnet(avoidPrefixes []netip.Prefix) FakeIPConfig {
	return SelectNonCollidingSubnetIgnoring(avoidPrefixes, "")
}

// SelectNonCollidingSubnetIgnoring picks a /16 Fake-IP range that does not overlap
// any currently active interface subnet (excluding ignoreIface, e.g. DirectRoute's own utun)
// or explicit avoidPrefixes.
func SelectNonCollidingSubnetIgnoring(avoidPrefixes []netip.Prefix, ignoreIface string) FakeIPConfig {
	busy := make([]netip.Prefix, 0, len(avoidPrefixes)+16)
	busy = append(busy, avoidPrefixes...)

	if ifaces, err := net.Interfaces(); err == nil {
		for _, ifc := range ifaces {
			if ignoreIface != "" && ifc.Name == ignoreIface {
				continue
			}
			addrs, err := ifc.Addrs()
			if err != nil {
				continue
			}
			for _, a := range addrs {
				if p, err := netip.ParsePrefix(a.String()); err == nil {
					if p.Addr().Is4() {
						busy = append(busy, p)
					}
				}
			}
		}
	}

	chosen := netip.MustParsePrefix("100.126.0.0/16")
	picked := false
	for _, cand := range candidateFakeSubnets {
		overlaps := false
		for _, b := range busy {
			if cand.Overlaps(b) {
				overlaps = true
				break
			}
			// If any active 100.64.0.0/10 route/iface overlaps this candidate, skip it.
			if cgnatPrefix.Contains(cand.Addr()) && cgnatPrefix.Overlaps(b) && b.Bits() <= 10 {
				overlaps = true
				break
			}
		}
		if !overlaps {
			chosen = cand
			picked = true
			break
		}
	}
	if !picked {
		chosen = netip.MustParsePrefix("198.19.0.0/16")
	}

	base := chosen.Addr().As4()
	gw := netip.AddrFrom4([4]byte{base[0], base[1], 0, 1})
	peer := netip.AddrFrom4([4]byte{base[0], base[1], 0, 2})
	return FakeIPConfig{
		Prefix:    chosen,
		GatewayIP: gw,
		PeerIP:    peer,
	}
}

// IsCandidateFakeIP returns true if ip belongs to any candidate Fake-IP /16
// range (198.18.0.0/15 or 100.65.0.0..100.126.0.0/16).
func IsCandidateFakeIP(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	if !ip.Is4() {
		return false
	}
	for _, cand := range candidateFakeSubnets {
		if cand.Contains(ip) {
			return true
		}
	}
	return false
}

type fakeEntry struct {
	domain   string
	ip       netip.Addr
	refcount int
	elem     *list.Element
}

// FakeIPPool is a sticky refcounted LRU allocator within a /16 subnet.
type FakeIPPool struct {
	mu       sync.Mutex
	prefix   netip.Prefix
	baseU32  uint32
	startOff uint32
	maxSlots int

	nextOff uint32
	byDom   map[string]*fakeEntry
	byIP    map[netip.Addr]*fakeEntry
	lru     *list.List // front = most recently used
}

// NewFakeIPPool creates a Fake-IP pool inside prefix. If maxSlots <= 0, defaults to 65000.
func NewFakeIPPool(prefix netip.Prefix, maxSlots int) (*FakeIPPool, error) {
	if !prefix.IsValid() || !prefix.Addr().Is4() || prefix.Bits() != 16 {
		return nil, errors.New("fake-ip pool requires an IPv4 /16 prefix")
	}
	if maxSlots <= 0 || maxSlots > 65000 {
		maxSlots = 65000
	}
	b := prefix.Masked().Addr().As4()
	baseU32 := binary.BigEndian.Uint32(b[:])
	return &FakeIPPool{
		prefix:   prefix.Masked(),
		baseU32:  baseU32,
		startOff: 10, // reserve .0.0 .. .0.9 for gateway/DNS/peer
		nextOff:  10,
		maxSlots: maxSlots,
		byDom:    make(map[string]*fakeEntry),
		byIP:     make(map[netip.Addr]*fakeEntry),
		lru:      list.New(),
	}, nil
}

func (p *FakeIPPool) Prefix() netip.Prefix {
	return p.prefix
}

func (p *FakeIPPool) Contains(ip netip.Addr) bool {
	return p.prefix.Contains(ip.Unmap())
}

func normalizeDomain(d string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), ".")
}

func (p *FakeIPPool) ipFromOffset(off uint32) netip.Addr {
	v := p.baseU32 + off
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return netip.AddrFrom4(b)
}

// Allocate returns a sticky Fake-IP for domain, allocating or LRU-evicting an
// unreferenced entry if the pool is at capacity.
func (p *FakeIPPool) Allocate(domain string) (netip.Addr, error) {
	dom := normalizeDomain(domain)
	if dom == "" {
		return netip.Addr{}, errors.New("empty domain")
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	if ent, ok := p.byDom[dom]; ok {
		p.lru.MoveToFront(ent.elem)
		return ent.ip, nil
	}

	var ip netip.Addr
	if len(p.byIP) < p.maxSlots && int(p.nextOff-p.startOff) < p.maxSlots {
		ip = p.ipFromOffset(p.nextOff)
		p.nextOff++
	} else {
		// Evict least-recently-used entry with refcount == 0
		var victim *fakeEntry
		for el := p.lru.Back(); el != nil; el = el.Prev() {
			cand := el.Value.(*fakeEntry)
			if cand.refcount == 0 {
				victim = cand
				break
			}
		}
		if victim == nil {
			return netip.Addr{}, ErrPoolExhausted
		}
		ip = victim.ip
		delete(p.byDom, victim.domain)
		delete(p.byIP, victim.ip)
		p.lru.Remove(victim.elem)
	}

	ent := &fakeEntry{
		domain: dom,
		ip:     ip,
	}
	ent.elem = p.lru.PushFront(ent)
	p.byDom[dom] = ent
	p.byIP[ip] = ent
	return ip, nil
}

// Acquire increments the active flow refcount for a Fake-IP and returns its domain.
func (p *FakeIPPool) Acquire(ip netip.Addr) (string, bool) {
	ip = ip.Unmap()
	p.mu.Lock()
	defer p.mu.Unlock()
	ent, ok := p.byIP[ip]
	if !ok {
		return "", false
	}
	ent.refcount++
	p.lru.MoveToFront(ent.elem)
	return ent.domain, true
}

// Release decrements the active flow refcount for a Fake-IP.
func (p *FakeIPPool) Release(ip netip.Addr) {
	ip = ip.Unmap()
	p.mu.Lock()
	defer p.mu.Unlock()
	ent, ok := p.byIP[ip]
	if !ok {
		return
	}
	if ent.refcount > 0 {
		ent.refcount--
	}
}

// Lookup returns the mapped domain without modifying refcount.
func (p *FakeIPPool) Lookup(ip netip.Addr) (string, bool) {
	ip = ip.Unmap()
	p.mu.Lock()
	defer p.mu.Unlock()
	ent, ok := p.byIP[ip]
	if !ok {
		return "", false
	}
	return ent.domain, true
}

func (p *FakeIPPool) Stats() (total, activeRef int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, ent := range p.byIP {
		total++
		if ent.refcount > 0 {
			activeRef++
		}
	}
	return total, activeRef
}
