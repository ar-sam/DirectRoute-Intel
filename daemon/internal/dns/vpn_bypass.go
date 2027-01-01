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

	// Fail-Closed Gatekeeper DNS reply TTL bounds (Q2 decoupled TTL)
	VPNBypassFailClosedMinTTLSec uint32 = 5
	VPNBypassFailClosedMaxTTLSec uint32 = 15

	// Reconnect Pause short-TTL pass-through bounds (Q2 captive portals / new VPN servers)
	ReconnectPauseMinTTLSec uint32 = 1
	ReconnectPauseMaxTTLSec uint32 = 5

	// BypassDoHBreaker thresholds and exponential cooldowns (Q6)
	BypassBreakerFailThreshold = 2

	// Single-flight A+AAAA coalescing bounds (Q2 IPv4-first)
	bypassAWaitTimeout = 2500 * time.Millisecond
	bypassLastV4TTL    = 2 * time.Second

	// LearnedVPNBypassSet limits
	learnedVPNBypassMaxEntries = 256
	learnedVPNBypassTTL        = 24 * time.Hour

	// Rate-limited mDNSResponder flush interval (<= 1x per 3s)
	dnsFlushMinInterval = 3 * time.Second

	// Encrypted budget before fast fallback to physical en0 DHCP DNS (R2)
	vpnBypassEncryptedTimeout = 1500 * time.Millisecond
)

// GatekeeperMode selects L7 DNS gatekeeping behavior on Server (Q2).
type GatekeeperMode uint8

const (
	GatekeeperModeOff GatekeeperMode = iota
	GatekeeperModeFailClosed
	GatekeeperModeReconnectPause
)

func (m GatekeeperMode) String() string {
	switch m {
	case GatekeeperModeFailClosed:
		return "failClosed"
	case GatekeeperModeReconnectPause:
		return "reconnectPause"
	default:
		return "off"
	}
}

// BypassBreakerState represents the state of BypassDoHBreaker.
type BypassBreakerState uint8

const (
	BypassBreakerClosed BypassBreakerState = iota
	BypassBreakerOpen
	BypassBreakerHalfOpen
)

func (st BypassBreakerState) String() string {
	switch st {
	case BypassBreakerOpen:
		return "open"
	case BypassBreakerHalfOpen:
		return "halfOpen"
	default:
		return "closed"
	}
}

var bypassBreakerCooldownSteps = []time.Duration{
	60 * time.Second,
	300 * time.Second,
	900 * time.Second,
}

// BypassDoHBreaker is a dedicated stateful circuit breaker for pinned-IP DoH/DoT
// VPN bypass lookups:
//   - Closed -> Open after 2 consecutive failures
//   - Exponential cooldown: 60s -> 300s -> 900s
//   - Reset() immediately closes on network change
//   - HalfOpen probe runs asynchronously off the hot DNS path so bootstrap queries
//     never block 1.5s while the circuit is open.
type BypassDoHBreaker struct {
	mu            sync.Mutex
	state         BypassBreakerState
	consecFails   int
	tripLevel     int
	openUntil     time.Time
	probeInFlight bool
	cooldownSteps []time.Duration
	failThreshold int
}

// NewBypassDoHBreaker returns a BypassDoHBreaker with default v1.5.0 thresholds.
func NewBypassDoHBreaker() *BypassDoHBreaker {
	return &BypassDoHBreaker{
		state:         BypassBreakerClosed,
		cooldownSteps: bypassBreakerCooldownSteps,
		failThreshold: BypassBreakerFailThreshold,
	}
}

func (b *BypassDoHBreaker) steps() []time.Duration {
	if len(b.cooldownSteps) > 0 {
		return b.cooldownSteps
	}
	return bypassBreakerCooldownSteps
}

func (b *BypassDoHBreaker) threshold() int {
	if b.failThreshold > 0 {
		return b.failThreshold
	}
	return BypassBreakerFailThreshold
}

// State reports the effective breaker state at now.
func (b *BypassDoHBreaker) State(now time.Time) BypassBreakerState {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.state == BypassBreakerOpen && !b.openUntil.IsZero() && !now.Before(b.openUntil) {
		return BypassBreakerHalfOpen
	}
	return b.state
}

// Allow determines whether the caller should execute encrypted DoH/DoT on the hot
// DNS path (allowHotPath=true) or dispatch a single asynchronous HalfOpen probe off
// the hot path (shouldStartAsyncProbe=true) while immediately falling back to
// physical DNS.
func (b *BypassDoHBreaker) Allow(now time.Time) (allowHotPath bool, shouldStartAsyncProbe bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	switch b.state {
	case BypassBreakerClosed:
		return true, false
	case BypassBreakerOpen:
		if !b.openUntil.IsZero() && !now.Before(b.openUntil) {
			b.state = BypassBreakerHalfOpen
			if !b.probeInFlight {
				b.probeInFlight = true
				return false, true
			}
		}
		return false, false
	case BypassBreakerHalfOpen:
		if !b.probeInFlight {
			b.probeInFlight = true
			return false, true
		}
		return false, false
	default:
		return true, false
	}
}

// RecordSuccess resets the breaker to Closed and clears failure/backoff counters.
func (b *BypassDoHBreaker) RecordSuccess() {
	b.mu.Lock()
	b.state = BypassBreakerClosed
	b.consecFails = 0
	b.tripLevel = 0
	b.openUntil = time.Time{}
	b.probeInFlight = false
	b.mu.Unlock()
}

// RecordFailure records a DoH/DoT timeout, reset, or TLS failure.
func (b *BypassDoHBreaker) RecordFailure(now time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	steps := b.steps()
	if b.state == BypassBreakerHalfOpen {
		b.probeInFlight = false
		b.state = BypassBreakerOpen
		cd := steps[b.tripLevel]
		if b.tripLevel < len(steps)-1 {
			b.tripLevel++
		}
		b.openUntil = now.Add(cd)
		return
	}
	if b.state == BypassBreakerOpen {
		b.probeInFlight = false
		return
	}
	b.consecFails++
	if b.consecFails >= b.threshold() {
		b.consecFails = 0
		b.state = BypassBreakerOpen
		cd := steps[b.tripLevel]
		if b.tripLevel < len(steps)-1 {
			b.tripLevel++
		}
		b.openUntil = now.Add(cd)
	}
}

// Reset immediately restores the breaker to Closed (e.g. on network change).
func (b *BypassDoHBreaker) Reset() {
	b.mu.Lock()
	b.state = BypassBreakerClosed
	b.consecFails = 0
	b.tripLevel = 0
	b.openUntil = time.Time{}
	b.probeInFlight = false
	b.mu.Unlock()
}

var (
	bypassExtraBogonV4 = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),       // "this" network
		netip.MustParsePrefix("10.0.0.0/8"),      // RFC1918 (includes 10.10.34.0/24)
		netip.MustParsePrefix("100.64.0.0/10"),   // CGNAT
		netip.MustParsePrefix("127.0.0.0/8"),     // loopback
		netip.MustParsePrefix("169.254.0.0/16"),  // link-local
		netip.MustParsePrefix("172.16.0.0/12"),   // RFC1918
		netip.MustParsePrefix("192.0.0.0/24"),    // IETF protocol assignments
		netip.MustParsePrefix("192.0.2.0/24"),    // TEST-NET-1
		netip.MustParsePrefix("192.168.0.0/16"),  // RFC1918
		netip.MustParsePrefix("198.18.0.0/15"),   // benchmarking / fake-IP
		netip.MustParsePrefix("198.51.100.0/24"), // TEST-NET-2
		netip.MustParsePrefix("203.0.113.0/24"),  // TEST-NET-3
		netip.MustParsePrefix("224.0.0.0/4"),     // multicast
		netip.MustParsePrefix("240.0.0.0/4"),     // reserved / broadcast
	}
	bypassExtraBogonV6 = []netip.Prefix{
		netip.MustParsePrefix("::/128"),        // unspecified
		netip.MustParsePrefix("::1/128"),       // loopback
		netip.MustParsePrefix("::/96"),         // deprecated IPv4-compatible
		netip.MustParsePrefix("64:ff9b::/96"),  // NAT64 well-known
		netip.MustParsePrefix("64:ff9b:1::/48"),// NAT64 local-use
		netip.MustParsePrefix("100::/64"),      // discard-only
		netip.MustParsePrefix("2001::/32"),     // Teredo
		netip.MustParsePrefix("2001:2::/48"),   // benchmarking
		netip.MustParsePrefix("2001:db8::/32"), // documentation
		netip.MustParsePrefix("fc00::/7"),      // ULA
		netip.MustParsePrefix("fe80::/10"),     // link-local
		netip.MustParsePrefix("ff00::/8"),      // multicast
	}
)

// IsBypassBogonOrSinkholeIP returns true for ALL bogon, special-use, RFC1918,
// 10.10.34.0/24, loopback, link-local, CGNAT, unspecified, multicast, and FakeDNSIP
// addresses that must never be accepted for VPN bypass domains.
func IsBypassBogonOrSinkholeIP(ip netip.Addr, fakeDNSIP netip.Addr) bool {
	if !ip.IsValid() {
		return true
	}
	ip = ip.Unmap()
	if fakeDNSIP.IsValid() && ip == fakeDNSIP.Unmap() {
		return true
	}
	if ip.IsUnspecified() || ip.IsLoopback() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsPrivate() {
		return true
	}
	if ip.Is4() {
		if iranianSinkholePrefix.Contains(ip) {
			return true
		}
		for _, p := range bypassExtraBogonV4 {
			if p.Contains(ip) {
				return true
			}
		}
		return false
	}
	if !ip.IsGlobalUnicast() {
		return true
	}
	for _, p := range bypassExtraBogonV6 {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// ExtractValidBypassRecords extracts all A and AAAA answers from raw and rejects
// the entire response with ErrDNSSinkholed if any answer matches
// IsBypassBogonOrSinkholeIP(ip, fakeDNSIP).
func ExtractValidBypassRecords(raw []byte, fakeDNSIP netip.Addr) ([]netip.Addr, uint32, error) {
	var p dnsmessage.Parser
	if _, err := p.Start(raw); err != nil {
		return nil, 0, err
	}
	_, _ = p.AllQuestions()
	ans, err := p.AllAnswers()
	if err != nil {
		return nil, 0, err
	}
	var ips []netip.Addr
	var minTTL uint32
	for _, a := range ans {
		var ip netip.Addr
		switch body := a.Body.(type) {
		case *dnsmessage.AResource:
			ip = netip.AddrFrom4(body.A)
		case *dnsmessage.AAAAResource:
			ip = netip.AddrFrom16(body.AAAA).Unmap()
		default:
			continue
		}
		if IsBypassBogonOrSinkholeIP(ip, fakeDNSIP) {
			return nil, 0, ErrDNSSinkholed
		}
		if len(ips) == 0 || a.Header.TTL < minTTL {
			minTTL = a.Header.TTL
		}
		ips = append(ips, ip)
	}
	return ips, minTTL, nil
}

// sharedCDNPrefixes is a static curated table of well-known shared CDN edge IPv4
// and IPv6 prefixes (Cloudflare, Fastly, CloudFront, Akamai) used for Q5 quarantine
// classification. It is intentionally static and does not claim exhaustiveness over
// dynamic cloud allocations.
var sharedCDNPrefixes = []netip.Prefix{
	// Cloudflare IPv4
	netip.MustParsePrefix("103.21.244.0/22"),
	netip.MustParsePrefix("103.22.200.0/22"),
	netip.MustParsePrefix("103.31.4.0/22"),
	netip.MustParsePrefix("104.16.0.0/13"),
	netip.MustParsePrefix("104.24.0.0/14"),
	netip.MustParsePrefix("108.162.192.0/18"),
	netip.MustParsePrefix("131.0.72.0/22"),
	netip.MustParsePrefix("141.101.64.0/18"),
	netip.MustParsePrefix("162.158.0.0/15"),
	netip.MustParsePrefix("172.64.0.0/13"),
	netip.MustParsePrefix("173.245.48.0/20"),
	netip.MustParsePrefix("188.114.96.0/20"),
	netip.MustParsePrefix("190.93.240.0/20"),
	netip.MustParsePrefix("197.234.240.0/22"),
	netip.MustParsePrefix("198.41.128.0/17"),
	// Cloudflare IPv6
	netip.MustParsePrefix("2400:cb00::/32"),
	netip.MustParsePrefix("2405:8100::/32"),
	netip.MustParsePrefix("2405:b500::/32"),
	netip.MustParsePrefix("2606:4700::/32"),
	netip.MustParsePrefix("2803:f800::/32"),
	netip.MustParsePrefix("2a06:98c0::/29"),
	netip.MustParsePrefix("2c0f:f248::/32"),

	// Fastly IPv4
	netip.MustParsePrefix("23.235.32.0/20"),
	netip.MustParsePrefix("43.249.72.0/22"),
	netip.MustParsePrefix("103.244.50.0/24"),
	netip.MustParsePrefix("103.245.222.0/23"),
	netip.MustParsePrefix("103.245.224.0/24"),
	netip.MustParsePrefix("104.156.80.0/20"),
	netip.MustParsePrefix("140.248.64.0/18"),
	netip.MustParsePrefix("140.248.128.0/17"),
	netip.MustParsePrefix("146.75.0.0/17"),
	netip.MustParsePrefix("151.101.0.0/16"),
	netip.MustParsePrefix("157.52.64.0/18"),
	netip.MustParsePrefix("167.82.0.0/17"),
	netip.MustParsePrefix("167.82.128.0/20"),
	netip.MustParsePrefix("167.82.160.0/20"),
	netip.MustParsePrefix("167.82.224.0/20"),
	netip.MustParsePrefix("172.111.64.0/18"),
	netip.MustParsePrefix("185.31.16.0/22"),
	netip.MustParsePrefix("199.27.72.0/21"),
	netip.MustParsePrefix("199.232.0.0/16"),
	// Fastly IPv6
	netip.MustParsePrefix("2a04:4e40::/32"),
	netip.MustParsePrefix("2a04:4e42::/32"),

	// CloudFront IPv4
	netip.MustParsePrefix("13.32.0.0/15"),
	netip.MustParsePrefix("13.35.0.0/16"),
	netip.MustParsePrefix("13.224.0.0/14"),
	netip.MustParsePrefix("13.249.0.0/16"),
	netip.MustParsePrefix("18.64.0.0/14"),
	netip.MustParsePrefix("18.154.0.0/15"),
	netip.MustParsePrefix("18.160.0.0/15"),
	netip.MustParsePrefix("18.164.0.0/15"),
	netip.MustParsePrefix("18.238.0.0/15"),
	netip.MustParsePrefix("18.244.0.0/15"),
	netip.MustParsePrefix("52.84.0.0/15"),
	netip.MustParsePrefix("54.182.0.0/16"),
	netip.MustParsePrefix("54.192.0.0/16"),
	netip.MustParsePrefix("54.230.0.0/16"),
	netip.MustParsePrefix("54.239.128.0/18"),
	netip.MustParsePrefix("64.252.64.0/18"),
	netip.MustParsePrefix("65.8.0.0/16"),
	netip.MustParsePrefix("65.9.0.0/17"),
	netip.MustParsePrefix("70.132.0.0/18"),
	netip.MustParsePrefix("99.84.0.0/16"),
	netip.MustParsePrefix("99.86.0.0/16"),
	netip.MustParsePrefix("108.138.0.0/15"),
	netip.MustParsePrefix("108.156.0.0/14"),
	netip.MustParsePrefix("116.129.226.0/25"),
	netip.MustParsePrefix("130.176.0.0/17"),
	netip.MustParsePrefix("143.204.0.0/16"),
	netip.MustParsePrefix("144.220.0.0/16"),
	netip.MustParsePrefix("204.246.164.0/22"),
	netip.MustParsePrefix("204.246.168.0/22"),
	netip.MustParsePrefix("205.251.192.0/19"),
	netip.MustParsePrefix("216.137.32.0/19"),
	// CloudFront IPv6
	netip.MustParsePrefix("2600:9000::/28"),

	// Akamai IPv4
	netip.MustParsePrefix("2.16.0.0/13"),
	netip.MustParsePrefix("23.0.0.0/12"),
	netip.MustParsePrefix("23.32.0.0/11"),
	netip.MustParsePrefix("23.64.0.0/14"),
	netip.MustParsePrefix("23.72.0.0/13"),
	netip.MustParsePrefix("23.192.0.0/11"),
	netip.MustParsePrefix("104.64.0.0/10"),
	netip.MustParsePrefix("184.24.0.0/13"),
	netip.MustParsePrefix("184.50.0.0/15"),
	netip.MustParsePrefix("184.84.0.0/14"),
	// Akamai IPv6
	netip.MustParsePrefix("2600:1400::/24"),
	netip.MustParsePrefix("2a02:26f0::/29"),
}

// IsSharedCDNIP reports whether ip belongs to a known shared CDN edge prefix
// (Cloudflare, Fastly, CloudFront, or Akamai) for Q5 quarantine classification.
func IsSharedCDNIP(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	for _, p := range sharedCDNPrefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// ValidateBypassFQDN strictly validates raw as an RFC 1123 FQDN suitable for
// VPN bypass allowlisting: no wildcards, no IP literals, no .local/localhost,
// max 253 chars, max label 63 chars, at least two labels, non-numeric TLD.
func ValidateBypassFQDN(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	s = strings.TrimSuffix(s, ".")
	s = strings.ToLower(s)
	if s == "" || len(s) > 253 {
		return "", false
	}
	if strings.ContainsRune(s, '*') {
		return "", false
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return "", false
	}
	if s == "localhost" || strings.HasSuffix(s, ".localhost") || s == "local" || strings.HasSuffix(s, ".local") {
		return "", false
	}
	labels := strings.Split(s, ".")
	if len(labels) < 2 {
		return "", false
	}
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return "", false
		}
		if lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return "", false
		}
		for i := 0; i < len(lbl); i++ {
			c := lbl[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return "", false
			}
		}
	}
	tld := labels[len(labels)-1]
	allDigits := true
	for i := 0; i < len(tld); i++ {
		if tld[i] < '0' || tld[i] > '9' {
			allDigits = false
			break
		}
	}
	if allDigits {
		return "", false
	}
	return s, true
}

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
	if s.restrictedState.Load() || s.GatekeeperMode() != GatekeeperModeOff {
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
//   - Guards encrypted DoH/DoT with the dedicated stateful BypassDoHBreaker
//     (2 consecutive failures -> Open for 60s -> 300s -> 900s; HalfOpen probes run
//     asynchronously off the hot path so bootstrap queries never stall 1.5s).
//   - Falls back to physical en0 DHCP DNS with COMPLETE bogon/sinkhole/FakeDNSIP
//     filtering (never caches, never counts poisoned responses as healthy).
//
// Returns the DNS wire response with answer TTLs capped at 60s.
func (r *PhysicalDoHResolver) ResolveVPNBypassRealIP(ctx context.Context, wireQuery []byte) ([]byte, error) {
	return r.ResolveVPNBypassRealIPWithBounds(ctx, wireQuery, 0, VPNBypassRealIPMaxTTLSec)
}

// ResolveVPNBypassRealIPRaw resolves real IP records for a VPN bypass domain and
// returns the unmodified wire response (plus extracted IPs and original minTTL)
// so callers can apply decoupled PF vs DNS reply TTLs and invoke PF callbacks
// synchronously before replying.
func (r *PhysicalDoHResolver) ResolveVPNBypassRealIPRaw(ctx context.Context, wireQuery []byte) ([]byte, []netip.Addr, uint32, error) {
	if r.dialer == nil {
		return nil, nil, 0, errors.New("no direct dialer configured")
	}
	_, _, qname, isTypeA := parseSingleQuestion(wireQuery)
	fakeDNSIP := r.getFakeDNSIP()
	br := r.ensureBypassBreaker()

	// 1. Dedicated BypassDoHBreaker check
	allowHot, startAsyncProbe := br.Allow(r.now())
	if startAsyncProbe {
		// Off-hot-path HalfOpen probe: never block the incoming bootstrap query!
		qCopy := append([]byte(nil), wireQuery...)
		go func() {
			pctx, pcancel := context.WithTimeout(context.Background(), vpnBypassEncryptedTimeout)
			defer pcancel()
			resp, _, _, err := r.queryBypassEncrypted(pctx, qname, isTypeA, qCopy, fakeDNSIP)
			if err == nil && len(resp) > 0 {
				br.RecordSuccess()
			} else {
				br.RecordFailure(r.now())
			}
		}()
	}

	if allowHot {
		encCtx, encCancel := context.WithTimeout(ctx, vpnBypassEncryptedTimeout)
		resp, ips, minTTL, err := r.queryBypassEncrypted(encCtx, qname, isTypeA, wireQuery, fakeDNSIP)
		encCancel()
		if err == nil && len(resp) > 0 {
			br.RecordSuccess()
			return resp, ips, minTTL, nil
		}
		if errors.Is(err, ErrDNSSinkholed) {
			br.RecordFailure(r.now())
			return nil, nil, 0, ErrDNSSinkholed
		}
		br.RecordFailure(r.now())
	}

	// 2. Fast fallback to physical en0 DHCP DNS with COMPLETE bogon/sinkhole/FakeDNSIP filter
	udpCtx, udpCancel := context.WithTimeout(ctx, 2*time.Second)
	defer udpCancel()
	uresp, ips, minTTL, uerr := r.runBypassUDPFallback(udpCtx, qname, wireQuery, fakeDNSIP)
	if uerr != nil {
		if errors.Is(uerr, ErrDNSSinkholed) {
			return nil, nil, 0, ErrDNSSinkholed
		}
		return nil, nil, 0, uerr
	}
	return uresp, ips, minTTL, nil
}

// ResolveVPNBypassRealIPWithBounds resolves real IP records for a VPN bypass domain
// and clamps DNS wire answer TTLs to [minTTL, maxTTL] (when minTTL > 0).
func (r *PhysicalDoHResolver) ResolveVPNBypassRealIPWithBounds(ctx context.Context, wireQuery []byte, minTTL, maxTTL uint32) ([]byte, error) {
	resp, _, _, err := r.ResolveVPNBypassRealIPRaw(ctx, wireQuery)
	if err != nil {
		return nil, err
	}
	return clampWireResponseTTL(resp, minTTL, maxTTL), nil
}

// queryBypassEncrypted races DoH and DoT directly for bypass domains under the
// dedicated BypassDoHBreaker, enforcing complete bogon/sinkhole/FakeDNSIP filtering.
func (r *PhysicalDoHResolver) queryBypassEncrypted(ctx context.Context, qname string, isTypeA bool, wireQuery []byte, fakeDNSIP netip.Addr) ([]byte, []netip.Addr, uint32, error) {
	_ = qname
	_ = isTypeA
	r.mu.RLock()
	dohEps := append([]dohEndpoint(nil), r.dohEndpoints...)
	dotEps := append([]dotEndpoint(nil), r.dotEndpoints...)
	r.mu.RUnlock()

	if len(dohEps) == 0 && len(dotEps) == 0 {
		return nil, nil, 0, ErrEncryptedDNSUnavailable
	}

	raceCtx, raceCancel := context.WithCancel(ctx)
	defer raceCancel()

	validate := func(resp []byte) ([]netip.Addr, uint32, error) {
		if len(resp) < 12 {
			return nil, 0, errors.New("short dns response")
		}
		return ExtractValidBypassRecords(resp, fakeDNSIP)
	}

	resCh := make(chan transportOutcome, 2)
	started := 0
	if len(dohEps) > 0 {
		started++
		go func() {
			resp, ips, minTTL, err := raceGeneric(raceCtx, dohEps, func(subCtx context.Context, ep dohEndpoint) ([]byte, []netip.Addr, uint32, error) {
				b, err := r.queryDoH(subCtx, ep, wireQuery)
				if err != nil {
					return nil, nil, 0, err
				}
				ips, ttl, verr := validate(b)
				if verr != nil {
					return nil, nil, 0, verr
				}
				return b, ips, ttl, nil
			})
			resCh <- transportOutcome{kind: "doh", resp: resp, ips: ips, minTTL: minTTL, err: err}
		}()
	}
	if len(dotEps) > 0 {
		started++
		go func() {
			resp, ips, minTTL, err := raceGeneric(raceCtx, dotEps, func(subCtx context.Context, ep dotEndpoint) ([]byte, []netip.Addr, uint32, error) {
				b, err := r.queryDoT(subCtx, ep, wireQuery)
				if err != nil {
					return nil, nil, 0, err
				}
				ips, ttl, verr := validate(b)
				if verr != nil {
					return nil, nil, 0, verr
				}
				return b, ips, ttl, nil
			})
			resCh <- transportOutcome{kind: "dot", resp: resp, ips: ips, minTTL: minTTL, err: err}
		}()
	}

	var lastErr error
	var sawSinkhole bool
	for i := 0; i < started; i++ {
		select {
		case out := <-resCh:
			if out.err == nil && len(out.resp) > 0 {
				raceCancel()
				return out.resp, out.ips, out.minTTL, nil
			}
			if errors.Is(out.err, ErrDNSSinkholed) {
				sawSinkhole = true
			}
			if out.err != nil {
				lastErr = out.err
			}
		case <-ctx.Done():
			if sawSinkhole {
				return nil, nil, 0, ErrDNSSinkholed
			}
			return nil, nil, 0, ctx.Err()
		}
	}
	if sawSinkhole {
		return nil, nil, 0, ErrDNSSinkholed
	}
	if lastErr != nil {
		return nil, nil, 0, lastErr
	}
	return nil, nil, 0, ErrEncryptedDNSUnavailable
}

// runBypassUDPFallback queries physical en0 DHCP DNS with complete bogon/sinkhole/FakeDNSIP
// filtering. Never caches and never counts a poisoned response as healthy.
func (r *PhysicalDoHResolver) runBypassUDPFallback(ctx context.Context, qname string, wireQuery []byte, fakeDNSIP netip.Addr) ([]byte, []netip.Addr, uint32, error) {
	_ = qname
	r.mu.RLock()
	udps := append([]netip.AddrPort(nil), r.udpFallback...)
	r.mu.RUnlock()
	if len(udps) == 0 {
		return nil, nil, 0, errors.New("no physical dhcp dns resolvers configured")
	}

	type udpRes struct {
		resp   []byte
		ips    []netip.Addr
		minTTL uint32
		err    error
	}
	subCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	queryOne := func(ep netip.AddrPort) udpRes {
		resp, err := r.queryUDP(subCtx, ep, wireQuery)
		if err != nil {
			return udpRes{err: err}
		}
		if len(resp) < 12 {
			return udpRes{err: errors.New("short dns response")}
		}
		ips, minTTL, verr := ExtractValidBypassRecords(resp, fakeDNSIP)
		if verr != nil {
			return udpRes{err: verr}
		}
		return udpRes{resp: resp, ips: ips, minTTL: minTTL}
	}

	resCh := make(chan udpRes, len(udps))
	go func() {
		resCh <- queryOne(udps[0])
	}()

	hedged := len(udps) == 1
	totalExpected := 1
	startRest := func() {
		if hedged || len(udps) <= 1 {
			return
		}
		hedged = true
		totalExpected = len(udps)
		for _, ep := range udps[1:] {
			go func(target netip.AddrPort) {
				resCh <- queryOne(target)
			}(ep)
		}
	}

	hedgeTimer := time.NewTimer(180 * time.Millisecond)
	defer hedgeTimer.Stop()

	var sawSinkhole bool
	var lastErr error
	received := 0
	for {
		select {
		case res := <-resCh:
			received++
			if res.err == nil && len(res.resp) > 0 {
				cancel()
				return res.resp, res.ips, res.minTTL, nil
			}
			if errors.Is(res.err, ErrDNSSinkholed) {
				sawSinkhole = true
			}
			if res.err != nil {
				lastErr = res.err
			}
			if !hedged {
				startRest()
			}
			if hedged && received >= totalExpected {
				if sawSinkhole {
					return nil, nil, 0, ErrDNSSinkholed
				}
				if lastErr != nil {
					return nil, nil, 0, lastErr
				}
				return nil, nil, 0, errors.New("udp resolvers failed")
			}
		case <-hedgeTimer.C:
			startRest()
		case <-ctx.Done():
			if sawSinkhole {
				return nil, nil, 0, ErrDNSSinkholed
			}
			return nil, nil, 0, ctx.Err()
		}
	}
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
	return clampWireResponseTTL(raw, 0, maxTTL)
}

// clampWireResponseTTL clamps TTL values on all answer records in raw to [minTTL, maxTTL].
func clampWireResponseTTL(raw []byte, minTTL, maxTTL uint32) []byte {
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
		t := ans[i].Header.TTL
		if maxTTL > 0 && t > maxTTL {
			t = maxTTL
		}
		if minTTL > 0 && t < minTTL {
			t = minTTL
		}
		if t != ans[i].Header.TTL {
			ans[i].Header.TTL = t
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
		case *dnsmessage.NSResource:
			_ = b.NSResource(r.Header, *body)
		case *dnsmessage.PTRResource:
			_ = b.PTRResource(r.Header, *body)
		case *dnsmessage.MXResource:
			_ = b.MXResource(r.Header, *body)
		case *dnsmessage.SRVResource:
			_ = b.SRVResource(r.Header, *body)
		case *dnsmessage.UnknownResource:
			_ = b.UnknownResource(r.Header, *body)
		default:
			return raw
		}
	}
	out, err := b.Finish()
	if err != nil {
		return raw
	}
	return out
}

func responseRCode(raw []byte) dnsmessage.RCode {
	if len(raw) < 12 {
		return dnsmessage.RCodeServerFailure
	}
	return dnsmessage.RCode(raw[3] & 0x0f)
}
