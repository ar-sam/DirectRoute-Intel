package dns

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"co.directroute/daemon/internal/logbuf"
	"co.directroute/daemon/internal/policy"
	"golang.org/x/net/dns/dnsmessage"
)

const (
	TypeHTTPS      dnsmessage.Type = 65
	echSvcParamKey uint16          = 5
	fakeIPTTLSec   uint32          = 1

	defaultBreakerCooldown = 120 * time.Second
	defaultHeadStart       = 200 * time.Millisecond
	defaultResolveBudget   = 1500 * time.Millisecond
	minRealACacheTTL       = 30 * time.Second
	maxRealACacheTTL       = 300 * time.Second
)

var ErrDNSSinkholed = errors.New("dns response poisoned/sinkholed")

var sinkholeBogonPrefixes = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("198.18.0.0/15"),
}

// IsSinkholedOrBogonIP returns true for RFC1918, loopback, link-local, CGNAT,
// 0.0.0.0/8, and benchmark 198.18.0.0/15 addresses (including Iranian ISP sinkholes
// such as 10.10.34.34-36) that must never be accepted for public FQDNs.
func IsSinkholedOrBogonIP(ip netip.Addr) bool {
	if !ip.IsValid() {
		return true
	}
	ip = ip.Unmap()
	if !ip.Is4() {
		return ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsPrivate()
	}
	for _, p := range sinkholeBogonPrefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

var knownDoHBootstrapIPs = map[netip.Addr]struct{}{
	netip.MustParseAddr("1.1.1.1"):              {},
	netip.MustParseAddr("1.0.0.1"):              {},
	netip.MustParseAddr("8.8.8.8"):              {},
	netip.MustParseAddr("8.8.4.4"):              {},
	netip.MustParseAddr("9.9.9.9"):              {},
	netip.MustParseAddr("149.112.112.112"):      {},
	netip.MustParseAddr("94.140.14.14"):         {},
	netip.MustParseAddr("94.140.15.15"):         {},
	netip.MustParseAddr("208.67.222.222"):       {},
	netip.MustParseAddr("208.67.220.220"):       {},
	netip.MustParseAddr("2606:4700:4700::1111"): {},
	netip.MustParseAddr("2606:4700:4700::1001"): {},
	netip.MustParseAddr("2001:4860:4860::8888"): {},
	netip.MustParseAddr("2001:4860:4860::8844"): {},
	netip.MustParseAddr("2620:fe::fe"):          {},
	netip.MustParseAddr("2620:fe::9"):           {},
}

func IsKnownDoHBootstrapIP(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	_, ok := knownDoHBootstrapIPs[ip.Unmap()]
	return ok
}

var knownDoHHostnames = []string{
	"dns.google",
	"dns.quad9.net",
	"cloudflare-dns.com",
	"chrome.cloudflare-dns.com",
	"mozilla.cloudflare-dns.com",
	"doh.opendns.com",
	"dns.adguard-dns.com",
}

// IsKnownDoHHostname returns true if host matches a known public DoH endpoint hostname
// (exact or subdomain) so browsers fall back to system DNS when BlockDoH is enabled.
func IsKnownDoHHostname(host string) bool {
	h := normalizeDomain(host)
	if h == "" {
		return false
	}
	for _, dom := range knownDoHHostnames {
		if h == dom || strings.HasSuffix(h, "."+dom) {
			return true
		}
	}
	return false
}

// StripECHFromHTTPSData parses RFC 9460 SVCB/HTTPS RDATA:
// SvcPriority (2 bytes) + TargetName (DNS wire name) + SvcParams (key uint16, len uint16, val)...
// and returns RDATA with SvcParam key 5 (ech) stripped.
func StripECHFromHTTPSData(rdata []byte) ([]byte, bool) {
	if len(rdata) < 3 {
		return rdata, false
	}
	pos := 2 // skip SvcPriority
	// Walk DNS wire name (uncompressed per RFC 9460)
	for pos < len(rdata) {
		l := int(rdata[pos])
		pos++
		if l == 0 {
			break
		}
		if l >= 0xc0 || pos+l > len(rdata) {
			return rdata, false
		}
		pos += l
	}
	if pos > len(rdata) {
		return rdata, false
	}

	out := make([]byte, 0, len(rdata))
	out = append(out, rdata[:pos]...)
	stripped := false

	for pos+4 <= len(rdata) {
		key := binary.BigEndian.Uint16(rdata[pos : pos+2])
		vlen := int(binary.BigEndian.Uint16(rdata[pos+2 : pos+4]))
		pos += 4
		if pos+vlen > len(rdata) {
			return rdata, false
		}
		if key == echSvcParamKey {
			stripped = true
		} else {
			out = append(out, rdata[pos-4:pos+vlen]...)
		}
		pos += vlen
	}
	if pos != len(rdata) {
		return rdata, false
	}
	if !stripped {
		return rdata, false
	}
	return out, true
}

// StripECHFromWireResponse rewrites raw DNS wire responses to strip ECH (SvcParam 5)
// from any HTTPS (Type 65) answer records.
func StripECHFromWireResponse(raw []byte) ([]byte, error) {
	return stripECHSafe(raw)
}

// DirectDialer abstracts physical-interface TCP/UDP dialing (implemented by egress.Client).
type DirectDialer interface {
	DialTCPDirect(ctx context.Context, dst netip.AddrPort, timeout time.Duration) (net.Conn, error)
	DialUDPDirect(ctx context.Context, dst netip.AddrPort) (net.Conn, error)
}

type UpstreamResolver interface {
	ResolveDirect(ctx context.Context, wireQuery []byte) ([]byte, error)
}

type aCacheEntry struct {
	ips       []netip.Addr
	expiresAt time.Time
}

// PhysicalDoHResolver resolves DNS over TLS/HTTPS or UDP/53 bound explicitly to the physical interface.
type PhysicalDoHResolver struct {
	dialer       DirectDialer
	dohEndpoints []netip.AddrPort
	dotEndpoints []netip.AddrPort

	mu           sync.RWMutex
	udpFallback  []netip.AddrPort
	dohOpenUntil time.Time
	dotOpenUntil time.Time
	dohMisses    int
	dotMisses    int
	aCache       map[string]aCacheEntry

	nowFn           func() time.Time
	breakerCooldown time.Duration
	headStart       time.Duration
	totalBudget     time.Duration
}

func NewPhysicalDoHResolver(dialer DirectDialer, phyDNS []netip.Addr) *PhysicalDoHResolver {
	r := &PhysicalDoHResolver{
		dialer: dialer,
		dohEndpoints: []netip.AddrPort{
			netip.MustParseAddrPort("1.1.1.1:443"),
			netip.MustParseAddrPort("9.9.9.9:443"),
			netip.MustParseAddrPort("8.8.8.8:443"),
		},
		dotEndpoints: []netip.AddrPort{
			netip.MustParseAddrPort("1.1.1.1:853"),
			netip.MustParseAddrPort("8.8.8.8:853"),
		},
		aCache:          make(map[string]aCacheEntry),
		nowFn:           time.Now,
		breakerCooldown: defaultBreakerCooldown,
		headStart:       defaultHeadStart,
		totalBudget:     defaultResolveBudget,
	}
	r.SetPhysicalDNS(phyDNS)
	return r
}

func (r *PhysicalDoHResolver) SetPhysicalDNS(phyDNS []netip.Addr) {
	seen := make(map[netip.Addr]struct{}, len(phyDNS)+2)
	var list []netip.AddrPort
	add := func(ip netip.Addr) {
		if !ip.IsValid() {
			return
		}
		ip = ip.Unmap()
		if !ip.Is4() || ip.IsLoopback() || ip.IsUnspecified() {
			return
		}
		if _, ok := seen[ip]; ok {
			return
		}
		seen[ip] = struct{}{}
		list = append(list, netip.AddrPortFrom(ip, 53))
	}
	for _, ip := range phyDNS {
		add(ip)
	}
	add(netip.MustParseAddr("1.1.1.1"))
	add(netip.MustParseAddr("8.8.8.8"))

	r.mu.Lock()
	r.udpFallback = list
	r.mu.Unlock()
}

// ResetBreakers closes both DoH and DoT circuit breakers (e.g. on physical link/gateway change).
func (r *PhysicalDoHResolver) ResetBreakers() {
	r.mu.Lock()
	r.dohOpenUntil = time.Time{}
	r.dotOpenUntil = time.Time{}
	r.dohMisses = 0
	r.dotMisses = 0
	r.mu.Unlock()
}

// ClearCache clears the cached real-A answers (e.g. on physical link/gateway change).
func (r *PhysicalDoHResolver) ClearCache() {
	r.mu.Lock()
	clear(r.aCache)
	r.mu.Unlock()
}

func (r *PhysicalDoHResolver) now() time.Time {
	if r.nowFn != nil {
		return r.nowFn()
	}
	return time.Now()
}

type transportOutcome struct {
	kind   string
	resp   []byte
	ips    []netip.Addr
	minTTL uint32
	err    error
}

func parseSingleQuestion(wireQuery []byte) (dnsmessage.Header, dnsmessage.Question, string, bool) {
	var p dnsmessage.Parser
	hdr, err := p.Start(wireQuery)
	if err != nil {
		return dnsmessage.Header{}, dnsmessage.Question{}, "", false
	}
	q, err := p.Question()
	if err != nil {
		return hdr, dnsmessage.Question{}, "", false
	}
	qname := normalizeDomain(q.Name.String())
	return hdr, q, qname, q.Type == dnsmessage.TypeA && q.Class == dnsmessage.ClassINET
}

// ExtractValidARecords parses all IPv4 A records from a wire DNS response.
// For non-local FQDNs, any sinkholed or bogon IPv4 triggers ErrDNSSinkholed.
func ExtractValidARecords(raw []byte, qname string) ([]netip.Addr, uint32, error) {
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
	checkBogon := !policy.IsProtectedLocalHost(qname)
	for _, a := range ans {
		ar, ok := a.Body.(*dnsmessage.AResource)
		if !ok {
			continue
		}
		ip := netip.AddrFrom4(ar.A)
		if checkBogon && IsSinkholedOrBogonIP(ip) {
			return nil, 0, ErrDNSSinkholed
		}
		if len(ips) == 0 || a.Header.TTL < minTTL {
			minTTL = a.Header.TTL
		}
		ips = append(ips, ip)
	}
	return ips, minTTL, nil
}

func (r *PhysicalDoHResolver) validateWireResponse(resp []byte, qname string, isTypeA bool) ([]netip.Addr, uint32, error) {
	if len(resp) < 12 {
		return nil, 0, errors.New("short dns response")
	}
	if !isTypeA || qname == "" {
		return nil, 0, nil
	}
	return ExtractValidARecords(resp, qname)
}

func (r *PhysicalDoHResolver) cacheRealA(qname string, ips []netip.Addr, minTTL uint32) {
	if qname == "" || len(ips) == 0 || policy.IsProtectedLocalHost(qname) {
		return
	}
	for _, ip := range ips {
		if IsSinkholedOrBogonIP(ip) {
			return
		}
	}
	ttl := time.Duration(minTTL) * time.Second
	if ttl < minRealACacheTTL {
		ttl = minRealACacheTTL
	} else if ttl > maxRealACacheTTL {
		ttl = maxRealACacheTTL
	}
	cp := append([]netip.Addr(nil), ips...)
	r.mu.Lock()
	if r.aCache == nil {
		r.aCache = make(map[string]aCacheEntry)
	}
	r.aCache[qname] = aCacheEntry{
		ips:       cp,
		expiresAt: r.now().Add(ttl),
	}
	r.mu.Unlock()
}

func (r *PhysicalDoHResolver) ResolveDirect(ctx context.Context, wireQuery []byte) ([]byte, error) {
	if r.dialer == nil {
		return nil, errors.New("no direct dialer configured")
	}

	hdr, q, qname, isTypeA := parseSingleQuestion(wireQuery)
	if isTypeA && qname != "" && !policy.IsProtectedLocalHost(qname) {
		now := r.now()
		r.mu.RLock()
		ent, ok := r.aCache[qname]
		r.mu.RUnlock()
		if ok && now.Before(ent.expiresAt) && len(ent.ips) > 0 {
			rem := uint32(ent.expiresAt.Sub(now).Seconds())
			if rem == 0 {
				rem = 1
			}
			if cachedWire, err := buildAResponseMulti(hdr, q, ent.ips, rem); err == nil {
				return cachedWire, nil
			}
		}
	}

	budget := r.totalBudget
	if budget <= 0 {
		budget = defaultResolveBudget
	}
	resolveCtx, resolveCancel := context.WithTimeout(ctx, budget)
	defer resolveCancel()

	now := r.now()
	r.mu.RLock()
	dohAllowed := !now.Before(r.dohOpenUntil)
	dotAllowed := !now.Before(r.dotOpenUntil)
	r.mu.RUnlock()

	if !dohAllowed && !dotAllowed {
		resp, ips, minTTL, err := r.runUDPFallback(resolveCtx, qname, isTypeA, wireQuery)
		if err != nil {
			return nil, err
		}
		if isTypeA && len(ips) > 0 {
			r.cacheRealA(qname, ips, minTTL)
		}
		return resp, nil
	}

	raceCtx, raceCancel := context.WithCancel(resolveCtx)
	defer raceCancel()

	resCh := make(chan transportOutcome, 3)
	pendingEnc := 0
	if dohAllowed {
		pendingEnc++
		go func() {
			resp, ips, minTTL, err := r.raceDoH(raceCtx, qname, isTypeA, wireQuery)
			resCh <- transportOutcome{kind: "doh", resp: resp, ips: ips, minTTL: minTTL, err: err}
		}()
	}
	if dotAllowed {
		pendingEnc++
		go func() {
			resp, ips, minTTL, err := r.raceDoT(raceCtx, qname, isTypeA, wireQuery)
			resCh <- transportOutcome{kind: "dot", resp: resp, ips: ips, minTTL: minTTL, err: err}
		}()
	}

	udpStarted := false
	udpFinished := false
	var udpErr error
	startUDP := func() {
		if udpStarted {
			return
		}
		udpStarted = true
		go func() {
			resp, ips, minTTL, err := r.runUDPFallback(raceCtx, qname, isTypeA, wireQuery)
			resCh <- transportOutcome{kind: "udp", resp: resp, ips: ips, minTTL: minTTL, err: err}
		}()
	}

	headStart := r.headStart
	if headStart <= 0 {
		headStart = defaultHeadStart
	}
	headTimer := time.NewTimer(headStart)
	defer headTimer.Stop()

	var dohFinished, dotFinished bool
	var dohErr, dotErr error
	var sawSinkhole bool

	recordFailure := func(winKind string) {
		tNow := r.now()
		cooldown := r.breakerCooldown
		if cooldown <= 0 {
			cooldown = defaultBreakerCooldown
		}
		r.mu.Lock()
		defer r.mu.Unlock()

		switch winKind {
		case "doh":
			r.dohOpenUntil = time.Time{}
			r.dohMisses = 0
			if dotAllowed && dotFinished && dotErr != nil && !errors.Is(dotErr, context.Canceled) {
				r.dotOpenUntil = tNow.Add(cooldown)
			}
		case "dot":
			r.dotOpenUntil = time.Time{}
			r.dotMisses = 0
			if dohAllowed && dohFinished && dohErr != nil && !errors.Is(dohErr, context.Canceled) {
				r.dohOpenUntil = tNow.Add(cooldown)
			}
		case "udp":
			if dohAllowed {
				if dohFinished && dohErr != nil && !errors.Is(dohErr, context.Canceled) {
					r.dohOpenUntil = tNow.Add(cooldown)
				} else if !dohFinished {
					r.dohMisses++
					if r.dohMisses >= 2 {
						r.dohOpenUntil = tNow.Add(cooldown)
						r.dohMisses = 0
					}
				}
			}
			if dotAllowed {
				if dotFinished && dotErr != nil && !errors.Is(dotErr, context.Canceled) {
					r.dotOpenUntil = tNow.Add(cooldown)
				} else if !dotFinished {
					r.dotMisses++
					if r.dotMisses >= 2 {
						r.dotOpenUntil = tNow.Add(cooldown)
						r.dotMisses = 0
					}
				}
			}
		default:
			if dohAllowed && (!dohFinished || (dohErr != nil && !errors.Is(dohErr, context.Canceled))) {
				r.dohOpenUntil = tNow.Add(cooldown)
			}
			if dotAllowed && (!dotFinished || (dotErr != nil && !errors.Is(dotErr, context.Canceled))) {
				r.dotOpenUntil = tNow.Add(cooldown)
			}
		}
	}

	for {
		select {
		case out := <-resCh:
			if out.err == nil && len(out.resp) > 0 {
				raceCancel()
				recordFailure(out.kind)
				if isTypeA && len(out.ips) > 0 {
					r.cacheRealA(qname, out.ips, out.minTTL)
				}
				return out.resp, nil
			}
			if errors.Is(out.err, ErrDNSSinkholed) {
				sawSinkhole = true
			}
			switch out.kind {
			case "doh":
				dohFinished = true
				dohErr = out.err
				pendingEnc--
			case "dot":
				dotFinished = true
				dotErr = out.err
				pendingEnc--
			case "udp":
				udpFinished = true
				udpErr = out.err
			}
			if pendingEnc == 0 && !udpStarted {
				startUDP()
			}
			if pendingEnc == 0 && udpFinished {
				recordFailure("")
				if sawSinkhole {
					return nil, ErrDNSSinkholed
				}
				if udpErr != nil {
					return nil, udpErr
				}
				return nil, errors.New("all direct DNS resolvers failed")
			}

		case <-headTimer.C:
			startUDP()

		case <-resolveCtx.Done():
			recordFailure("")
			if sawSinkhole {
				return nil, ErrDNSSinkholed
			}
			return nil, resolveCtx.Err()
		}
	}
}

func (r *PhysicalDoHResolver) raceDoH(ctx context.Context, qname string, isTypeA bool, wireQuery []byte) ([]byte, []netip.Addr, uint32, error) {
	if len(r.dohEndpoints) == 0 {
		return nil, nil, 0, errors.New("no doh endpoints")
	}
	return r.raceValidatedEndpoints(ctx, r.dohEndpoints, qname, isTypeA, wireQuery, r.queryDoH)
}

func (r *PhysicalDoHResolver) raceDoT(ctx context.Context, qname string, isTypeA bool, wireQuery []byte) ([]byte, []netip.Addr, uint32, error) {
	if len(r.dotEndpoints) == 0 {
		return nil, nil, 0, errors.New("no dot endpoints")
	}
	return r.raceValidatedEndpoints(ctx, r.dotEndpoints, qname, isTypeA, wireQuery, r.queryDoT)
}

func (r *PhysicalDoHResolver) raceValidatedEndpoints(
	ctx context.Context,
	endpoints []netip.AddrPort,
	qname string,
	isTypeA bool,
	wireQuery []byte,
	fn func(context.Context, netip.AddrPort, []byte) ([]byte, error),
) ([]byte, []netip.Addr, uint32, error) {
	type epRes struct {
		resp   []byte
		ips    []netip.Addr
		minTTL uint32
		err    error
	}
	subCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	resCh := make(chan epRes, len(endpoints))
	for _, ep := range endpoints {
		go func(target netip.AddrPort) {
			resp, err := fn(subCtx, target, wireQuery)
			if err != nil {
				resCh <- epRes{err: err}
				return
			}
			ips, minTTL, verr := r.validateWireResponse(resp, qname, isTypeA)
			if verr != nil {
				resCh <- epRes{err: verr}
				return
			}
			resCh <- epRes{resp: resp, ips: ips, minTTL: minTTL}
		}(ep)
	}

	var lastErr error
	var sawSinkhole bool
	for i := 0; i < len(endpoints); i++ {
		select {
		case res := <-resCh:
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
	return nil, nil, 0, errors.New("dns endpoint race failed")
}

func (r *PhysicalDoHResolver) runUDPFallback(ctx context.Context, qname string, isTypeA bool, wireQuery []byte) ([]byte, []netip.Addr, uint32, error) {
	r.mu.RLock()
	udps := append([]netip.AddrPort(nil), r.udpFallback...)
	r.mu.RUnlock()
	if len(udps) == 0 {
		return nil, nil, 0, errors.New("no udp fallback resolvers")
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
		ips, minTTL, verr := r.validateWireResponse(resp, qname, isTypeA)
		if verr != nil {
			return udpRes{err: verr}
		}
		return udpRes{resp: resp, ips: ips, minTTL: minTTL}
	}

	// Try primary physical DNS (e.g. en0 DHCP DNS) first; hedge secondary servers after 180ms or immediately on error/sinkhole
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
				return nil, nil, 0, errors.New("udp fallback resolvers failed")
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

func (r *PhysicalDoHResolver) queryDoH(ctx context.Context, ep netip.AddrPort, wireQuery []byte) ([]byte, error) {
	tr := &http.Transport{
		DialContext: func(dctx context.Context, _, _ string) (net.Conn, error) {
			return r.dialer.DialTCPDirect(dctx, ep, 700*time.Millisecond)
		},
		TLSClientConfig: &tls.Config{
			ServerName: ep.Addr().String(),
			MinVersion: tls.VersionTLS12,
		},
	}
	defer tr.CloseIdleConnections()
	cli := &http.Client{Transport: tr, Timeout: 2500 * time.Millisecond}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+ep.Addr().String()+"/dns-query", bytes.NewReader(wireQuery))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := cli.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("doh status %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 64*1024))
}

func (r *PhysicalDoHResolver) queryDoT(ctx context.Context, ep netip.AddrPort, wireQuery []byte) ([]byte, error) {
	rawConn, err := r.dialer.DialTCPDirect(ctx, ep, 650*time.Millisecond)
	if err != nil {
		return nil, err
	}
	tlsConn := tls.Client(rawConn, &tls.Config{
		ServerName: ep.Addr().String(),
		MinVersion: tls.VersionTLS12,
	})
	defer tlsConn.Close()
	dl := time.Now().Add(2500 * time.Millisecond)
	if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(dl) {
		dl = ctxDL
	}
	_ = tlsConn.SetDeadline(dl)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(wireQuery)))
	if _, err := tlsConn.Write(lenBuf[:]); err != nil {
		return nil, err
	}
	if _, err := tlsConn.Write(wireQuery); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(tlsConn, lenBuf[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(lenBuf[:]))
	if n <= 0 || n > 65535 {
		return nil, errors.New("invalid DoT response length")
	}
	out := make([]byte, n)
	if _, err := io.ReadFull(tlsConn, out); err != nil {
		return nil, err
	}
	return out, nil
}

func (r *PhysicalDoHResolver) queryUDP(ctx context.Context, ep netip.AddrPort, wireQuery []byte) ([]byte, error) {
	conn, err := r.dialer.DialUDPDirect(ctx, ep)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	dl := time.Now().Add(2 * time.Second)
	if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(dl) {
		dl = ctxDL
	}
	_ = conn.SetDeadline(dl)
	if _, err := conn.Write(wireQuery); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

// Server handles DNS queries using the policy engine, Fake-IP pool, and direct upstream resolver.
type Server struct {
	policy   *policy.Engine
	pool     *FakeIPPool
	upstream UpstreamResolver
	logs     *logbuf.Buffer

	hasPhysicalIPv6 atomic.Bool

	mu      sync.Mutex
	udpConn net.PacketConn
	tcpLn   net.Listener
	wg      sync.WaitGroup
}

func NewServer(pol *policy.Engine, pool *FakeIPPool, upstream UpstreamResolver, logs *logbuf.Buffer) *Server {
	return &Server{
		policy:   pol,
		pool:     pool,
		upstream: upstream,
		logs:     logs,
	}
}

func (s *Server) SetHasPhysicalIPv6(v bool) {
	s.hasPhysicalIPv6.Store(v)
}

func (s *Server) Start(listenAddr string) error {
	pc, err := net.ListenPacket("udp4", listenAddr)
	if err != nil {
		return fmt.Errorf("dns udp listen %s: %w", listenAddr, err)
	}
	ln, err := net.Listen("tcp4", listenAddr)
	if err != nil {
		_ = pc.Close()
		return fmt.Errorf("dns tcp listen %s: %w", listenAddr, err)
	}
	s.mu.Lock()
	s.udpConn = pc
	s.tcpLn = ln
	s.mu.Unlock()

	s.wg.Add(2)
	go s.serveUDP(pc)
	go s.serveTCP(ln)
	return nil
}

func (s *Server) Stop() {
	s.mu.Lock()
	pc := s.udpConn
	ln := s.tcpLn
	s.udpConn = nil
	s.tcpLn = nil
	s.mu.Unlock()
	if pc != nil {
		_ = pc.Close()
	}
	if ln != nil {
		_ = ln.Close()
	}
	s.wg.Wait()
}

func (s *Server) serveUDP(pc net.PacketConn) {
	defer s.wg.Done()
	buf := make([]byte, 4096)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		pkt := append([]byte(nil), buf[:n]...)
		go func(q []byte, dst net.Addr) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			resp, err := s.HandleQuery(ctx, q)
			if err == nil && len(resp) > 0 {
				_, _ = pc.WriteTo(resp, dst)
			}
		}(pkt, addr)
	}
}

func (s *Server) serveTCP(ln net.Listener) {
	defer s.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(4 * time.Second))
			var lenBuf [2]byte
			if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
				return
			}
			n := int(binary.BigEndian.Uint16(lenBuf[:]))
			if n <= 0 || n > 4096 {
				return
			}
			q := make([]byte, n)
			if _, err := io.ReadFull(c, q); err != nil {
				return
			}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			resp, err := s.HandleQuery(ctx, q)
			if err != nil || len(resp) == 0 {
				return
			}
			binary.BigEndian.PutUint16(lenBuf[:], uint16(len(resp)))
			_, _ = c.Write(lenBuf[:])
			_, _ = c.Write(resp)
		}(conn)
	}
}

// HandleQuery processes a single raw DNS wire query and returns a raw DNS wire response.
func (s *Server) HandleQuery(ctx context.Context, rawQuery []byte) ([]byte, error) {
	var p dnsmessage.Parser
	hdr, err := p.Start(rawQuery)
	if err != nil {
		return nil, err
	}
	q, err := p.Question()
	if err != nil {
		return buildEmptyResponse(hdr, dnsmessage.Question{}, dnsmessage.RCodeFormatError)
	}

	qname := strings.TrimSuffix(strings.ToLower(q.Name.String()), ".")
	act := s.policy.Evaluate(qname, netip.Addr{})

	switch act {
	case policy.ActionBlock:
		return buildEmptyResponse(hdr, q, dnsmessage.RCodeNameError)

	case policy.ActionDirect, policy.ActionVPN:
		if qname == "localhost" || strings.HasSuffix(qname, ".localhost") {
			if q.Type == dnsmessage.TypeA {
				return buildAResponse(hdr, q, netip.MustParseAddr("127.0.0.1"), 60)
			}
			return buildEmptyResponse(hdr, q, dnsmessage.RCodeSuccess)
		}
		if s.pool == nil {
			return buildEmptyResponse(hdr, q, dnsmessage.RCodeServerFailure)
		}
		switch q.Type {
		case dnsmessage.TypeA:
			fip, err := s.pool.Allocate(qname)
			if err != nil {
				return buildEmptyResponse(hdr, q, dnsmessage.RCodeServerFailure)
			}
			return buildAResponse(hdr, q, fip, fakeIPTTLSec)
		case dnsmessage.TypeAAAA, TypeHTTPS:
			// Return NODATA for AAAA and HTTPS (Type 65) so clients use Fake-IPv4 and cannot negotiate ECH or leak AAAA
			return buildEmptyResponse(hdr, q, dnsmessage.RCodeSuccess)
		default:
			return buildEmptyResponse(hdr, q, dnsmessage.RCodeSuccess)
		}
	default:
		return buildEmptyResponse(hdr, q, dnsmessage.RCodeSuccess)
	}
}

// ResolveDirectA resolves real IPv4 A records for host over the physical upstream resolver,
// rejecting sinkholed/bogon ISP DNS answers with ErrDNSSinkholed.
func (s *Server) ResolveDirectA(ctx context.Context, host string) ([]netip.Addr, error) {
	dom := normalizeDomain(host)
	if dom == "" {
		return nil, errors.New("empty host")
	}
	if s.upstream == nil {
		return nil, errors.New("upstream resolver unavailable")
	}
	name, err := dnsmessage.NewName(dom + ".")
	if err != nil {
		return nil, err
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 0x4242, RecursionDesired: true})
	if err := b.StartQuestions(); err != nil {
		return nil, err
	}
	if err := b.Question(dnsmessage.Question{
		Name:  name,
		Type:  dnsmessage.TypeA,
		Class: dnsmessage.ClassINET,
	}); err != nil {
		return nil, err
	}
	q, err := b.Finish()
	if err != nil {
		return nil, err
	}
	resp, err := s.upstream.ResolveDirect(ctx, q)
	if err != nil {
		return nil, err
	}
	ips, _, err := ExtractValidARecords(resp, dom)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, errors.New("no A record found")
	}
	return ips, nil
}

func buildEmptyResponse(reqHdr dnsmessage.Header, q dnsmessage.Question, rcode dnsmessage.RCode) ([]byte, error) {
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{
		ID:                 reqHdr.ID,
		Response:           true,
		OpCode:             reqHdr.OpCode,
		RecursionDesired:   reqHdr.RecursionDesired,
		RecursionAvailable: true,
		RCode:              rcode,
	})
	if q.Name.Length > 0 {
		_ = b.StartQuestions()
		_ = b.Question(q)
	}
	return b.Finish()
}

func buildAResponse(reqHdr dnsmessage.Header, q dnsmessage.Question, ip netip.Addr, ttl uint32) ([]byte, error) {
	return buildAResponseMulti(reqHdr, q, []netip.Addr{ip}, ttl)
}

func buildAResponseMulti(reqHdr dnsmessage.Header, q dnsmessage.Question, ips []netip.Addr, ttl uint32) ([]byte, error) {
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{
		ID:                 reqHdr.ID,
		Response:           true,
		OpCode:             reqHdr.OpCode,
		RecursionDesired:   reqHdr.RecursionDesired,
		RecursionAvailable: true,
		RCode:              dnsmessage.RCodeSuccess,
	})
	if err := b.StartQuestions(); err != nil {
		return nil, err
	}
	if err := b.Question(q); err != nil {
		return nil, err
	}
	if err := b.StartAnswers(); err != nil {
		return nil, err
	}
	for _, ip := range ips {
		ip = ip.Unmap()
		if !ip.Is4() {
			continue
		}
		if err := b.AResource(
			dnsmessage.ResourceHeader{
				Name:  q.Name,
				Type:  dnsmessage.TypeA,
				Class: dnsmessage.ClassINET,
				TTL:   ttl,
			},
			dnsmessage.AResource{A: ip.As4()},
		); err != nil {
			return nil, err
		}
	}
	return b.Finish()
}

// stripECHSafe walks DNS answer records and strips SvcParam key 5 (ech) from TypeHTTPS (65) records,
// preserving all other answer types cleanly.
func stripECHSafe(raw []byte) ([]byte, error) {
	var p dnsmessage.Parser
	hdr, err := p.Start(raw)
	if err != nil {
		return nil, err
	}
	qs, err := p.AllQuestions()
	if err != nil {
		return nil, err
	}
	ans, err := p.AllAnswers()
	if err != nil {
		return nil, err
	}

	anyChanged := false
	for i := range ans {
		if ans[i].Header.Type == TypeHTTPS {
			if unk, ok := ans[i].Body.(*dnsmessage.UnknownResource); ok {
				cleaned, did := StripECHFromHTTPSData(unk.Data)
				if did {
					unk.Data = cleaned
					anyChanged = true
				}
			}
		}
	}
	if !anyChanged {
		return raw, nil
	}

	b := dnsmessage.NewBuilder(nil, hdr)
	b.EnableCompression()
	if err := b.StartQuestions(); err != nil {
		return raw, err
	}
	for _, q := range qs {
		if err := b.Question(q); err != nil {
			return raw, err
		}
	}
	if err := b.StartAnswers(); err != nil {
		return raw, err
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
	return b.Finish()
}
