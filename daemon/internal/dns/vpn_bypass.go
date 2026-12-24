package dns

import (
	"container/list"
	"context"
	"errors"
	"net/netip"
	"os/exec"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	// Adaptive Fake-IP TTLs (R5)
	FakeIPTTLArmedSec      uint32 = 5
	FakeIPTTLRestrictedSec uint32 = 1

	// Real-IP TTL cap for VPN bypass domains
	VPNBypassRealIPMaxTTLSec uint32 = 60

	// LearnedVPNBypassSet limits
	learnedVPNBypassMaxEntries = 256
	learnedVPNBypassTTL        = 24 * time.Hour

	// Rate-limited mDNSResponder flush interval (<= 1x per 3s)
	dnsFlushMinInterval = 3 * time.Second

	// Encrypted budget before fast fallback to physical en0 DHCP DNS (R2)
	vpnBypassEncryptedTimeout = 1500 * time.Millisecond
)

// multiTenantCDNDenylist prevents auto-learning or poisoning generic multi-tenant
// CDN / cloud apex domains into LearnedVPNBypassSet.
var multiTenantCDNDenylist = []string{
	"cloudflare.com",
	"cloudflare.net",
	"cloudflare-dns.com",
	"googleapis.com",
	"google.com",
	"gstatic.com",
	"amazonaws.com",
	"cloudfront.net",
	"github.com",
	"githubusercontent.com",
	"azure.com",
	"microsoft.com",
	"apple.com",
	"icloud.com",
	"akamai.net",
	"akamaiedge.net",
	"fastly.net",
}

// IsMultiTenantCDNDomain returns true if host is an exact or subdomain match for
// a generic multi-tenant CDN/cloud domain that must never be auto-learned into
// LearnedVPNBypassSet.
func IsMultiTenantCDNDomain(host string) bool {
	h := normalizeDomain(host)
	if h == "" {
		return false
	}
	for _, d := range multiTenantCDNDenylist {
		if h == d || strings.HasSuffix(h, "."+d) {
			return true
		}
	}
	return false
}

type learnedBypassEntry struct {
	domain    string
	expiresAt time.Time
	elem      *list.Element
}

// LearnedVPNBypassSet is a bounded LRU (256 entries, 24h TTL) of domains
// dynamically learned via Hook B1 / Hook B2.
type LearnedVPNBypassSet struct {
	mu      sync.Mutex
	maxSize int
	ttl     time.Duration
	nowFn   func() time.Time
	byDom   map[string]*learnedBypassEntry
	lru     *list.List // front = most recently used
}

// NewLearnedVPNBypassSet creates a LearnedVPNBypassSet with default 256 cap and 24h TTL.
func NewLearnedVPNBypassSet(maxSize int, ttl time.Duration) *LearnedVPNBypassSet {
	if maxSize <= 0 {
		maxSize = learnedVPNBypassMaxEntries
	}
	if ttl <= 0 {
		ttl = learnedVPNBypassTTL
	}
	return &LearnedVPNBypassSet{
		maxSize: maxSize,
		ttl:     ttl,
		nowFn:   time.Now,
		byDom:   make(map[string]*learnedBypassEntry),
		lru:     list.New(),
	}
}

func (l *LearnedVPNBypassSet) now() time.Time {
	if l.nowFn != nil {
		return l.nowFn()
	}
	return time.Now()
}

// Add inserts or refreshes domain in the learned bypass set.
// Returns true if the domain was newly added or refreshed, false if rejected
// (empty, protected local, or on the multi-tenant CDN denylist).
func (l *LearnedVPNBypassSet) Add(domain string) bool {
	dom := normalizeDomain(domain)
	if dom == "" || IsMultiTenantCDNDomain(dom) {
		return false
	}
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()

	if ent, ok := l.byDom[dom]; ok {
		ent.expiresAt = now.Add(l.ttl)
		l.lru.MoveToFront(ent.elem)
		return true
	}

	// Evict expired entries from tail first
	for el := l.lru.Back(); el != nil; {
		prev := el.Prev()
		ent := el.Value.(*learnedBypassEntry)
		if !now.Before(ent.expiresAt) {
			delete(l.byDom, ent.domain)
			l.lru.Remove(el)
		}
		el = prev
	}

	for len(l.byDom) >= l.maxSize {
		tail := l.lru.Back()
		if tail == nil {
			break
		}
		victim := tail.Value.(*learnedBypassEntry)
		delete(l.byDom, victim.domain)
		l.lru.Remove(tail)
	}

	ent := &learnedBypassEntry{
		domain:    dom,
		expiresAt: now.Add(l.ttl),
	}
	ent.elem = l.lru.PushFront(ent)
	l.byDom[dom] = ent
	return true
}

// Contains returns true if domain is present and unexpired.
func (l *LearnedVPNBypassSet) Contains(domain string) bool {
	dom := normalizeDomain(domain)
	if dom == "" {
		return false
	}
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()

	ent, ok := l.byDom[dom]
	if !ok {
		return false
	}
	if !now.Before(ent.expiresAt) {
		delete(l.byDom, dom)
		l.lru.Remove(ent.elem)
		return false
	}
	l.lru.MoveToFront(ent.elem)
	return true
}

// Clear removes all learned entries.
func (l *LearnedVPNBypassSet) Clear() {
	l.mu.Lock()
	clear(l.byDom)
	l.lru.Init()
	l.mu.Unlock()
}

// Len returns the number of entries currently stored.
func (l *LearnedVPNBypassSet) Len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.byDom)
}

// Snapshot returns a copy of currently unexpired learned domains.
func (l *LearnedVPNBypassSet) Snapshot() []string {
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]string, 0, len(l.byDom))
	for dom, ent := range l.byDom {
		if now.Before(ent.expiresAt) {
			out = append(out, dom)
		}
	}
	return out
}

// defaultFlushSystemDNS runs macOS mDNSResponder flush.
func defaultFlushSystemDNS() {
	_ = exec.Command("/usr/bin/dscacheutil", "-flushcache").Run()
	_ = exec.Command("/usr/bin/killall", "-HUP", "mDNSResponder").Run()
}

// VPNBypassDomainSet management on Server:

// SetVPNBypassDomains replaces the user/UI-supplied VPN bypass domain set.
// Multi-tenant CDN domains are rejected for safety. Autonomous daemon-discovered
// domains are stored separately so UI updates never wipe them.
func (s *Server) SetVPNBypassDomains(domains []string) {
	m := make(map[string]struct{}, len(domains))
	for _, raw := range domains {
		dom := normalizeDomain(raw)
		if dom == "" || IsMultiTenantCDNDomain(dom) {
			continue
		}
		m[dom] = struct{}{}
	}
	s.mu.Lock()
	s.vpnBypassDomains = m
	s.mu.Unlock()
}

// SetAutonomousVPNBypassEndpoints replaces the daemon-discovered VPN server domains and IPs.
func (s *Server) SetAutonomousVPNBypassEndpoints(eps DiscoveredVPNEndpoints) {
	doms := make(map[string]struct{}, len(eps.Domains))
	for _, raw := range eps.Domains {
		dom := normalizeDomain(raw)
		if dom == "" || IsMultiTenantCDNDomain(dom) {
			continue
		}
		doms[dom] = struct{}{}
	}
	ips := make(map[netip.Addr]struct{}, len(eps.IPs))
	for _, ip := range eps.IPs {
		ip = ip.Unmap()
		if ip.Is4() && !ip.IsLoopback() && !ip.IsPrivate() && !ip.IsUnspecified() && !IsKnownDoHBootstrapIP(ip) {
			ips[ip] = struct{}{}
		}
	}
	s.mu.Lock()
	s.autonomousVPNBypassDomains = doms
	s.autonomousVPNBypassIPs = ips
	s.mu.Unlock()
}

// IsVPNBypassIP reports whether ip matches an autonomously discovered VPN server endpoint IP.
func (s *Server) IsVPNBypassIP(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	s.mu.Lock()
	ips := s.autonomousVPNBypassIPs
	s.mu.Unlock()
	if ips == nil {
		return false
	}
	_, ok := ips[ip]
	return ok
}

// LearnVPNBypassDomain promotes domain into the bounded LRU LearnedVPNBypassSet.
// Returns true if accepted (not empty and not on the multi-tenant CDN denylist).
func (s *Server) LearnVPNBypassDomain(domain string) bool {
	s.ensureLearnedSet()
	return s.learnedVPNBypass.Add(domain)
}

// IsVPNBypassDomain returns true if host matches VPNBypassDomainSet, autonomousVPNBypassDomains,
// or LearnedVPNBypassSet (exact match or subdomain of an explicit bypass domain).
func (s *Server) IsVPNBypassDomain(host string) bool {
	dom := normalizeDomain(host)
	if dom == "" {
		return false
	}
	s.mu.Lock()
	bypass := s.vpnBypassDomains
	auto := s.autonomousVPNBypassDomains
	learned := s.learnedVPNBypass
	s.mu.Unlock()

	matchMap := func(m map[string]struct{}) bool {
		if m == nil {
			return false
		}
		if _, ok := m[dom]; ok {
			return true
		}
		for b := range m {
			if strings.HasSuffix(dom, "."+b) {
				return true
			}
		}
		return false
	}
	if matchMap(bypass) || matchMap(auto) {
		return true
	}
	if learned != nil && learned.Contains(dom) {
		return true
	}
	return false
}

// LearnedVPNBypassSnapshot returns a copy of currently active learned VPN bypass domains.
func (s *Server) LearnedVPNBypassSnapshot() []string {
	s.ensureLearnedSet()
	return s.learnedVPNBypass.Snapshot()
}

func (s *Server) ensureLearnedSet() {
	s.mu.Lock()
	if s.learnedVPNBypass == nil {
		s.learnedVPNBypass = NewLearnedVPNBypassSet(learnedVPNBypassMaxEntries, learnedVPNBypassTTL)
	}
	s.mu.Unlock()
}

// SetRestrictedState sets whether the daemon is currently in Grace or FailClosed state.
// When restricted=true, Fake-IP TTL drops to 1s; when Armed (restricted=false), Fake-IP TTL is 5s.
func (s *Server) SetRestrictedState(restricted bool) {
	s.restrictedState.Store(restricted)
}

// FakeIPTTLSec returns the active adaptive Fake-IP TTL (5s Armed, 1s Grace/FailClosed).
func (s *Server) FakeIPTTLSec() uint32 {
	if s.restrictedState.Load() {
		return FakeIPTTLRestrictedSec
	}
	return FakeIPTTLArmedSec
}

// LookupFakeIP performs a reverse lookup on the Fake-IP pool without modifying refcounts.
func (s *Server) LookupFakeIP(ip netip.Addr) (string, bool) {
	if s.pool == nil || !ip.IsValid() {
		return "", false
	}
	return s.pool.Lookup(ip)
}

// SetFlushDNSFunc overrides the system DNS flush callback (primarily for unit tests).
func (s *Server) SetFlushDNSFunc(fn func()) {
	s.mu.Lock()
	s.flushDNSFn = fn
	s.mu.Unlock()
}

// FlushDNSRateLimited triggers an mDNSResponder flush at most once per 3 seconds.
// Returns true if the flush executed, false if rate-limited.
func (s *Server) FlushDNSRateLimited() bool {
	s.mu.Lock()
	now := time.Now()
	if s.nowFn != nil {
		now = s.nowFn()
	}
	if !s.lastDNSFlush.IsZero() && now.Sub(s.lastDNSFlush) < dnsFlushMinInterval {
		s.mu.Unlock()
		return false
	}
	s.lastDNSFlush = now
	fn := s.flushDNSFn
	s.mu.Unlock()

	if fn != nil {
		fn()
	} else {
		go defaultFlushSystemDNS()
	}
	return true
}

// ResolveVPNBypassRealIP resolves real IP records for a VPN bypass domain over en0:
// tries encrypted DoH/DoT with a 1.5s budget, then falls back quickly to physical en0
// DHCP DNS with targeted sinkhole filtering (rejects 10.10.34.0/24, 0.0.0.0, ::, 127.0.0.1).
// Returns the DNS wire response with answer TTLs capped at 60s.
func (r *PhysicalDoHResolver) ResolveVPNBypassRealIP(ctx context.Context, wireQuery []byte) ([]byte, error) {
	if r.dialer == nil {
		return nil, errors.New("no direct dialer configured")
	}
	_, _, qname, isTypeA := parseSingleQuestion(wireQuery)

	// 1. Encrypted DoH/DoT attempt with 1.5s timeout
	encCtx, encCancel := context.WithTimeout(ctx, vpnBypassEncryptedTimeout)
	resp, err := r.resolveEncryptedOnly(encCtx, qname, isTypeA, wireQuery)
	encCancel()
	if err == nil && len(resp) > 0 {
		return capWireResponseTTL(resp, VPNBypassRealIPMaxTTLSec), nil
	}

	// 2. Fast fallback to physical en0 DHCP DNS with targeted sinkhole filter
	udpCtx, udpCancel := context.WithTimeout(ctx, 2*time.Second)
	defer udpCancel()
	uresp, _, _, uerr := r.runUDPFallback(udpCtx, qname, isTypeA, true, wireQuery)
	if uerr != nil {
		if err != nil {
			return nil, uerr
		}
		return nil, uerr
	}
	return capWireResponseTTL(uresp, VPNBypassRealIPMaxTTLSec), nil
}

// resolveEncryptedOnly attempts strictly encrypted DoH/DoT without touching UDP/53.
func (r *PhysicalDoHResolver) resolveEncryptedOnly(ctx context.Context, qname string, isTypeA bool, wireQuery []byte) ([]byte, error) {
	now := r.now()
	r.mu.Lock()
	dohAllowed, dohProbe := r.dohBreaker.allow(now)
	dotAllowed, dotProbe := r.dotBreaker.allow(now)
	r.mu.Unlock()

	if !dohAllowed && !dotAllowed {
		return nil, ErrEncryptedDNSUnavailable
	}

	raceCtx, raceCancel := context.WithCancel(ctx)
	defer raceCancel()

	resCh := make(chan transportOutcome, 2)
	started := 0
	if dohAllowed {
		started++
		go func() {
			resp, ips, minTTL, err := r.raceDoH(raceCtx, qname, isTypeA, wireQuery)
			resCh <- transportOutcome{kind: "doh", resp: resp, ips: ips, minTTL: minTTL, err: err}
		}()
	}
	if dotAllowed {
		started++
		go func() {
			resp, ips, minTTL, err := r.raceDoT(raceCtx, qname, isTypeA, wireQuery)
			resCh <- transportOutcome{kind: "dot", resp: resp, ips: ips, minTTL: minTTL, err: err}
		}()
	}

	var lastErr error
	var sawSinkhole bool
	releaseProbes := func() {
		r.mu.Lock()
		if dohProbe {
			r.dohBreaker.halfOpen = false
		}
		if dotProbe {
			r.dotBreaker.halfOpen = false
		}
		r.mu.Unlock()
	}

	for i := 0; i < started; i++ {
		select {
		case out := <-resCh:
			if out.err == nil && len(out.resp) > 0 {
				raceCancel()
				r.mu.Lock()
				if out.kind == "doh" {
					r.dohBreaker.recordSuccess()
					if dotProbe {
						r.dotBreaker.halfOpen = false
					}
				} else {
					r.dotBreaker.recordSuccess()
					if dohProbe {
						r.dohBreaker.halfOpen = false
					}
				}
				r.mu.Unlock()
				return out.resp, nil
			}
			if errors.Is(out.err, ErrDNSSinkholed) {
				sawSinkhole = true
			}
			if out.err != nil {
				lastErr = out.err
			}
		case <-ctx.Done():
			releaseProbes()
			if sawSinkhole {
				return nil, ErrDNSSinkholed
			}
			return nil, ctx.Err()
		}
	}
	releaseProbes()
	if sawSinkhole {
		return nil, ErrDNSSinkholed
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, ErrEncryptedDNSUnavailable
}

// capWireResponseTTL caps TTL values on all answer records in raw to maxTTL.
func capWireResponseTTL(raw []byte, maxTTL uint32) []byte {
	var p dnsmessage.Parser
	hdr, err := p.Start(raw)
	if err != nil {
		return raw
	}
	qs, err := p.AllQuestions()
	if err != nil {
		return raw
	}
	ans, err := p.AllAnswers()
	if err != nil {
		return raw
	}
	changed := false
	for i := range ans {
		if ans[i].Header.TTL > maxTTL {
			ans[i].Header.TTL = maxTTL
			changed = true
		}
	}
	if !changed {
		return raw
	}

	b := dnsmessage.NewBuilder(nil, hdr)
	b.EnableCompression()
	if err := b.StartQuestions(); err != nil {
		return raw
	}
	for _, q := range qs {
		if err := b.Question(q); err != nil {
			return raw
		}
	}
	if err := b.StartAnswers(); err != nil {
		return raw
	}
	for _, r := range ans {
		switch body := r.Body.(type) {
		case *dnsmessage.AResource:
			_ = b.AResource(r.Header, *body)
		case *dnsmessage.AAAAResource:
			_ = b.AAAAResource(r.Header, *body)
		case *dnsmessage.CNAMEResource:
			_ = b.CNAMEResource(r.Header, *body)
		case *dnsmessage.TXTResource:
			_ = b.TXTResource(r.Header, *body)
		case *dnsmessage.UnknownResource:
			_ = b.UnknownResource(r.Header, *body)
		}
	}
	out, err := b.Finish()
	if err != nil {
		return raw
	}
	return out
}
