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
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"co.directroute/daemon/internal/logbuf"
	"co.directroute/daemon/internal/policy"
	"golang.org/x/net/dns/dnsmessage"
)

const (
	TypeSVCB                dnsmessage.Type = 64
	TypeHTTPS               dnsmessage.Type = 65
	ipv4HintSvcParamKey     uint16          = 4
	echSvcParamKey          uint16          = 5
	ipv6HintSvcParamKey     uint16          = 6
	fakeIPTTLSec            uint32          = 5
	maxACacheEntries                        = 2048
	maxConcurrentDNSQueries                 = 64
	dnsBlockWarnInterval                    = 5 * time.Second

	VPNDNSModeFakeIP string = "fakeIP"
	VPNDNSModeRealIP string = "realIP"

	VPNRealIPClientMaxTTLSec uint32 = 30
	VPNRealIPHappMaxTTLSec   uint32 = 15

	breakerFailThreshold = 4
	defaultHeadStart     = 350 * time.Millisecond
	defaultResolveBudget = 2200 * time.Millisecond
	minRealACacheTTL     = 30 * time.Second
	maxRealACacheTTL     = 300 * time.Second
	minFallbackACacheTTL = 5 * time.Second
	maxFallbackACacheTTL = 60 * time.Second
	fallbackWarnInterval = 60 * time.Second
	fallbackUDPBudget    = 1500 * time.Millisecond
	staleIfErrorTTL      = 15 * time.Minute
	staleServeTTLSec     = uint32(5)
)

var breakerCooldownSteps = []time.Duration{
	10 * time.Second,
	20 * time.Second,
	45 * time.Second,
	60 * time.Second,
}

var (
	ErrDNSSinkholed            = errors.New("dns response poisoned/sinkholed")
	ErrEncryptedDNSUnavailable = errors.New("encrypted direct DNS resolvers unavailable")
	ErrUseFakeIPFallback       = errors.New("fallback to fake-ip")
)

var happFakeIPPrefix = netip.MustParsePrefix("198.18.0.0/15")

var sinkholeBogonPrefixes = []netip.Prefix{
	netip.MustParsePrefix("10.10.34.0/24"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

var sinkholeBogonPrefixesV6 = []netip.Prefix{
	netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("ff00::/8"),
}

var iranianSinkholePrefix = netip.MustParsePrefix("10.10.34.0/24")

var iranianServiceSuffixes = []string{
	"digikala.com",
	"blubank.com",
	"zarinpal.com",
	"torob.com",
	"aparat.com",
	"filimo.com",
	"telewebion.com",
	"varzesh3.com",
	"sheypoor.com",
	"eitaa.com",
	"basalam.com",
	"snappfood.com",
	"digiato.com",
	"farsnews.com",
	"tasnimnews.com",
	"mehrnews.com",
	"eghtesadonline.com",
	"boursenews.ir",
	"tsetmc.com",
	"emofid.com",
	"agah.com",
	"farabixo.com",
	"sb24.com",
	"samanbank.com",
	"parsian-bank.com",
	"sina-bank.com",
	"bankshahr.net",
	"bale.ai",
	"gap.im",
	"abantether.com",
	"banimode.com",
	"khanoumi.com",
	"lioncomputer.com",
	"meghdadit.com",
	"arzdigital.com",
	"mihanblockchain.com",
	"parsonline.com",
	"sepehr360.com",
	"flightio.com",
	"mrbilit.com",
	"jabama.com",
	"otaghak.com",
	"doctoreto.com",
	"paziresh24.com",
	"fidibo.com",
	"taaghche.com",
	"downloadha.com",
	"asriran.com",
	"achareh.co",
	"ok-ex.io",
	"sanjesh.org",
}

// IsDomesticDomain returns true if host is an Iranian .ir domain or matches a built-in
// Iranian service suffix eligible for Split Direct DNS via en0 DHCP.
func IsDomesticDomain(host string) bool {
	h := normalizeDomain(host)
	if h == "" {
		return false
	}
	if h == "ir" || strings.HasSuffix(h, ".ir") {
		return true
	}
	for _, suf := range iranianServiceSuffixes {
		if h == suf || strings.HasSuffix(h, "."+suf) {
			return true
		}
	}
	return false
}

// IsDomesticSinkholedIP returns true only for targeted ISP sinkhole answers
// (10.10.34.0/24, 0.0.0.0, ::, and 127.0.0.1/::1 for non-localhost names).
// Legitimate RFC1918 LAN answers (e.g. 192.168.1.1, 10.0.0.5, 172.16.0.1) are ALLOWED.
func IsDomesticSinkholedIP(ip netip.Addr, qname string) bool {
	if !ip.IsValid() {
		return true
	}
	ip = ip.Unmap()
	if ip.IsUnspecified() {
		return true
	}
	if ip.IsLoopback() && !policy.IsProtectedLocalHost(qname) {
		return true
	}
	if ip.Is4() && iranianSinkholePrefix.Contains(ip) {
		return true
	}
	return false
}

// IsSinkholedOrBogonIP returns true for RFC1918, loopback, link-local, CGNAT,
// 0.0.0.0/8, TEST-NETs, multicast/reserved, and benchmark 198.18.0.0/15 addresses
// (including Iranian ISP sinkholes such as 10.10.34.34-36) that must never be
// accepted for public FQDNs.
func IsSinkholedOrBogonIP(ip netip.Addr) bool {
	if !ip.IsValid() {
		return true
	}
	ip = ip.Unmap()
	if !ip.Is4() {
		if ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsPrivate() || ip.IsMulticast() {
			return true
		}
		for _, p := range sinkholeBogonPrefixesV6 {
			if p.Contains(ip) {
				return true
			}
		}
		return false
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

// IsKnownDoHHostname returns true if host matches a known public DoH endpoint hostname
// (exact or subdomain) so browsers fall back to system DNS when BlockDoH is enabled.
func IsKnownDoHHostname(host string) bool {
	return policy.IsKnownDoHHostname(host)
}

// StripHTTPSSvcParams parses RFC 9460 SVCB/HTTPS RDATA:
// SvcPriority (2 bytes) + TargetName (DNS wire name) + SvcParams (key uint16, len uint16, val)...
// and returns RDATA with the requested SvcParams stripped:
//   - ipv4hint (key 4) when stripIPv4Hint is true
//   - ech (key 5) when stripECH is true
//   - ipv6hint (key 6) when stripIPv6Hint is true
//
// Other SvcParams such as alpn (key 1) and port (key 3) are preserved.
func StripHTTPSSvcParams(rdata []byte, stripIPv4Hint, stripIPv6Hint, stripECH bool) ([]byte, bool) {
	if (!stripIPv4Hint && !stripIPv6Hint && !stripECH) || len(rdata) < 3 {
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
		drop := (stripIPv4Hint && key == ipv4HintSvcParamKey) ||
			(stripECH && key == echSvcParamKey) ||
			(stripIPv6Hint && key == ipv6HintSvcParamKey)
		if drop {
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

// StripECHFromHTTPSData parses RFC 9460 SVCB/HTTPS RDATA and returns RDATA with
// SvcParam key 5 (ech) stripped.
func StripECHFromHTTPSData(rdata []byte) ([]byte, bool) {
	return StripHTTPSSvcParams(rdata, false, false, true)
}

// StripHTTPSSvcParamsFromWireResponse rewrites raw DNS wire responses to strip
// requested SvcParams (ipv4hint, ipv6hint, ech) from any HTTPS (Type 65) or SVCB (Type 64) answer records.
func StripHTTPSSvcParamsFromWireResponse(raw []byte, stripIPv4Hint, stripIPv6Hint, stripECH bool) ([]byte, error) {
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
		if ans[i].Header.Type == TypeHTTPS || ans[i].Header.Type == TypeSVCB {
			if unk, ok := ans[i].Body.(*dnsmessage.UnknownResource); ok {
				cleaned, did := StripHTTPSSvcParams(unk.Data, stripIPv4Hint, stripIPv6Hint, stripECH)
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
		var rerr error
		switch body := r.Body.(type) {
		case *dnsmessage.AResource:
			rerr = b.AResource(r.Header, *body)
		case *dnsmessage.AAAAResource:
			rerr = b.AAAAResource(r.Header, *body)
		case *dnsmessage.CNAMEResource:
			rerr = b.CNAMEResource(r.Header, *body)
		case *dnsmessage.TXTResource:
			rerr = b.TXTResource(r.Header, *body)
		case *dnsmessage.NSResource:
			rerr = b.NSResource(r.Header, *body)
		case *dnsmessage.PTRResource:
			rerr = b.PTRResource(r.Header, *body)
		case *dnsmessage.MXResource:
			rerr = b.MXResource(r.Header, *body)
		case *dnsmessage.SRVResource:
			rerr = b.SRVResource(r.Header, *body)
		case *dnsmessage.UnknownResource:
			rerr = b.UnknownResource(r.Header, *body)
		default:
			return raw, fmt.Errorf("unsupported rr type %d during svc param strip", r.Header.Type)
		}
		if rerr != nil {
			return raw, rerr
		}
	}
	out, err := b.Finish()
	if err != nil {
		return raw, err
	}
	return out, nil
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

// ForwardFunc forwards non-A/AAAA/HTTPS record types (TXT, SRV, MX, CNAME, PTR, CAA, SVCB)
// to the upstream resolver matching the policy action.
type ForwardFunc func(ctx context.Context, action policy.Action, qname string, wireQuery []byte) ([]byte, error)

// VPNRealIPFunc resolves real IPv4 A records for ActionVPN domains when vpnDNSMode is "realIP".
// Returning ErrUseFakeIPFallback cleanly falls back to Fake-IP allocation.
type VPNRealIPFunc func(ctx context.Context, qname string, rawQuery []byte) (ips []netip.Addr, ttl uint32, err error)

type dohEndpoint struct {
	addr       netip.AddrPort
	url        string
	serverName string
	hostHeader string
}

type dotEndpoint struct {
	addr       netip.AddrPort
	serverName string
}

type dohPooledClient struct {
	transport *http.Transport
	client    *http.Client
}

type dotResult struct {
	resp []byte
	err  error
}

// dotConn maintains a persistent RFC 7766 pipelined TLS DoT connection with auto-reconnect.
type dotConn struct {
	dialer DirectDialer
	ep     dotEndpoint
	cache  tls.ClientSessionCache

	mu      sync.Mutex
	conn    *tls.Conn
	writeMu sync.Mutex
	nextID  uint16
	pending map[uint16]chan dotResult
	closed  bool
}

func newDotConn(dialer DirectDialer, ep dotEndpoint, cache tls.ClientSessionCache) *dotConn {
	return &dotConn{
		dialer:  dialer,
		ep:      ep,
		cache:   cache,
		pending: make(map[uint16]chan dotResult),
	}
}

func (d *dotConn) closeLocked(err error) {
	if d.conn != nil {
		_ = d.conn.Close()
		d.conn = nil
	}
	for id, ch := range d.pending {
		delete(d.pending, id)
		ch <- dotResult{err: err}
		close(ch)
	}
}

func (d *dotConn) Close() {
	d.mu.Lock()
	d.closed = true
	d.closeLocked(errors.New("dot connection closed"))
	d.mu.Unlock()
}

func (d *dotConn) ensureConn(ctx context.Context) (*tls.Conn, error) {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return nil, errors.New("dot connection closed")
	}
	if d.conn != nil {
		c := d.conn
		d.mu.Unlock()
		return c, nil
	}
	d.mu.Unlock()

	rawConn, err := d.dialer.DialTCPDirect(ctx, d.ep.addr, 900*time.Millisecond)
	if err != nil {
		return nil, err
	}
	tlsConn := tls.Client(rawConn, &tls.Config{
		ServerName:         d.ep.serverName,
		MinVersion:         tls.VersionTLS12,
		ClientSessionCache: d.cache,
	})
	hsCtx, hsCancel := context.WithTimeout(ctx, 2*time.Second)
	defer hsCancel()
	if err := tlsConn.HandshakeContext(hsCtx); err != nil {
		_ = tlsConn.Close()
		return nil, err
	}

	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		_ = tlsConn.Close()
		return nil, errors.New("dot connection closed")
	}
	if d.conn != nil {
		existing := d.conn
		d.mu.Unlock()
		_ = tlsConn.Close()
		return existing, nil
	}
	d.conn = tlsConn
	go d.readLoop(tlsConn)
	d.mu.Unlock()
	return tlsConn, nil
}

func (d *dotConn) readLoop(c *tls.Conn) {
	var lenBuf [2]byte
	for {
		_ = c.SetReadDeadline(time.Now().Add(90 * time.Second))
		if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
			d.mu.Lock()
			if d.conn == c {
				d.closeLocked(err)
			}
			d.mu.Unlock()
			return
		}
		n := int(binary.BigEndian.Uint16(lenBuf[:]))
		if n < 12 || n > 65535 {
			d.mu.Lock()
			if d.conn == c {
				d.closeLocked(errors.New("invalid DoT response length"))
			}
			d.mu.Unlock()
			return
		}
		out := make([]byte, n)
		if _, err := io.ReadFull(c, out); err != nil {
			d.mu.Lock()
			if d.conn == c {
				d.closeLocked(err)
			}
			d.mu.Unlock()
			return
		}
		txID := binary.BigEndian.Uint16(out[0:2])
		d.mu.Lock()
		ch, ok := d.pending[txID]
		if ok {
			delete(d.pending, txID)
		}
		d.mu.Unlock()
		if ok {
			ch <- dotResult{resp: out}
			close(ch)
		}
	}
}

func (d *dotConn) query(ctx context.Context, wireQuery []byte) ([]byte, error) {
	if len(wireQuery) < 2 || len(wireQuery) > 65535 {
		return nil, errors.New("invalid dns query length")
	}
	c, err := d.ensureConn(ctx)
	if err != nil {
		return nil, err
	}

	origID := wireQuery[0:2]
	qCopy := append([]byte(nil), wireQuery...)
	ch := make(chan dotResult, 1)

	d.mu.Lock()
	var wireID uint16
	for tries := 0; tries < 65536; tries++ {
		d.nextID++
		cand := d.nextID
		if _, used := d.pending[cand]; !used {
			wireID = cand
			break
		}
	}
	if _, used := d.pending[wireID]; used {
		d.mu.Unlock()
		return nil, errors.New("dot pipeline full")
	}
	d.pending[wireID] = ch
	d.mu.Unlock()

	binary.BigEndian.PutUint16(qCopy[0:2], wireID)
	frame := make([]byte, 2+len(qCopy))
	binary.BigEndian.PutUint16(frame[0:2], uint16(len(qCopy)))
	copy(frame[2:], qCopy)

	d.writeMu.Lock()
	dl := time.Now().Add(2500 * time.Millisecond)
	if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(dl) {
		dl = ctxDL
	}
	_ = c.SetWriteDeadline(dl)
	_, werr := c.Write(frame)
	d.writeMu.Unlock()
	if werr != nil {
		d.mu.Lock()
		delete(d.pending, wireID)
		if d.conn == c {
			d.closeLocked(werr)
		}
		d.mu.Unlock()
		return nil, werr
	}

	select {
	case res, ok := <-ch:
		if !ok {
			return nil, errors.New("dot connection reset")
		}
		if res.err != nil {
			return nil, res.err
		}
		if len(res.resp) >= 2 {
			res.resp[0] = origID[0]
			res.resp[1] = origID[1]
		}
		return res.resp, nil
	case <-ctx.Done():
		d.mu.Lock()
		delete(d.pending, wireID)
		d.mu.Unlock()
		return nil, ctx.Err()
	}
}

type aCacheEntry struct {
	ips        []netip.Addr
	expiresAt  time.Time
	staleUntil time.Time
	fallback   bool
}

type inflightCall struct {
	done   chan struct{}
	resp   []byte
	ips    []netip.Addr
	minTTL uint32
	err    error
}

type breakerState struct {
	consecFails int
	tripLevel   int
	openUntil   time.Time
	halfOpen    bool
}

func (b *breakerState) allow(now time.Time) (allowed bool, isProbe bool) {
	if b.openUntil.IsZero() {
		return true, false
	}
	if !now.Before(b.openUntil) {
		if b.halfOpen {
			// Allow a single half-open probe at a time.
			return false, false
		}
		b.halfOpen = true
		return true, true
	}
	return false, false
}

func (b *breakerState) recordSuccess() {
	b.consecFails = 0
	b.tripLevel = 0
	b.openUntil = time.Time{}
	b.halfOpen = false
}

func (b *breakerState) recordFailure(now time.Time, steps []time.Duration) {
	if b.halfOpen {
		b.halfOpen = false
		cooldown := steps[b.tripLevel]
		if b.tripLevel < len(steps)-1 {
			b.tripLevel++
		}
		b.openUntil = now.Add(cooldown)
		return
	}
	b.consecFails++
	if b.consecFails >= breakerFailThreshold {
		b.consecFails = 0
		cooldown := steps[b.tripLevel]
		if b.tripLevel < len(steps)-1 {
			b.tripLevel++
		}
		b.openUntil = now.Add(cooldown)
	}
}

func (b *breakerState) reset() {
	b.consecFails = 0
	b.tripLevel = 0
	b.openUntil = time.Time{}
	b.halfOpen = false
}

func (b *breakerState) isOpen(now time.Time) bool {
	return !b.openUntil.IsZero() && now.Before(b.openUntil)
}

func defaultDoHEndpoints() []dohEndpoint {
	return []dohEndpoint{
		{addr: netip.MustParseAddrPort("1.1.1.1:443"), url: "https://1.1.1.1/dns-query", serverName: "1.1.1.1", hostHeader: "1.1.1.1"},
		{addr: netip.MustParseAddrPort("9.9.9.9:443"), url: "https://9.9.9.9/dns-query", serverName: "9.9.9.9", hostHeader: "9.9.9.9"},
		{addr: netip.MustParseAddrPort("8.8.8.8:443"), url: "https://8.8.8.8/dns-query", serverName: "8.8.8.8", hostHeader: "8.8.8.8"},
	}
}

func defaultDoTEndpoints() []dotEndpoint {
	return []dotEndpoint{
		{addr: netip.MustParseAddrPort("1.1.1.1:853"), serverName: "1.1.1.1"},
		{addr: netip.MustParseAddrPort("8.8.8.8:853"), serverName: "8.8.8.8"},
	}
}

// PhysicalDoHResolver implements Split Direct DNS:
//   - Domestic domains (.ir, Iranian service suffixes, or DNSMode=localDHCP) resolve via en0 DHCP UDP/53
//     with targeted sinkhole filtering (rejects 10.10.34.0/24, 0.0.0.0, ::, 127.0.0.1 for non-localhost;
//     allows legitimate RFC1918 LAN answers).
//   - Non-Iranian Direct domains (or DNSMode=encrypted) resolve STRICTLY via encrypted DoH/DoT
//     with persistent pooled HTTP/2 / pipelined TLS connections, hedging, adaptive half-open circuit
//     breakers, singleflight deduplication, and 15m RFC 8767 stale-if-error caching.
type PhysicalDoHResolver struct {
	dialer       DirectDialer
	sessionCache tls.ClientSessionCache

	mu               sync.RWMutex
	policy           *policy.Engine
	dohEndpoints     []dohEndpoint
	dotEndpoints     []dotEndpoint
	dohClients       map[dohEndpoint]*dohPooledClient
	dotConns         map[dotEndpoint]*dotConn
	udpFallback      []netip.AddrPort
	dohBreaker       breakerState
	dotBreaker       breakerState
	bypassDoHBreaker *BypassDoHBreaker
	fakeDNSIP        netip.Addr
	aCache           map[string]aCacheEntry
	inflight         map[string]*inflightCall
	cooldownSteps    []time.Duration
	logs             *logbuf.Buffer
	lastFallbackWarn time.Time
	fallbackCount    uint64

	nowFn       func() time.Time
	headStart   time.Duration
	totalBudget time.Duration
}

func NewPhysicalDoHResolver(dialer DirectDialer, phyDNS []netip.Addr) *PhysicalDoHResolver {
	r := &PhysicalDoHResolver{
		dialer:           dialer,
		sessionCache:     tls.NewLRUClientSessionCache(64),
		dohEndpoints:     defaultDoHEndpoints(),
		dotEndpoints:     defaultDoTEndpoints(),
		dohClients:       make(map[dohEndpoint]*dohPooledClient),
		dotConns:         make(map[dotEndpoint]*dotConn),
		bypassDoHBreaker: NewBypassDoHBreaker(),
		aCache:           make(map[string]aCacheEntry),
		inflight:         make(map[string]*inflightCall),
		cooldownSteps:    breakerCooldownSteps,
		nowFn:            time.Now,
		headStart:        defaultHeadStart,
		totalBudget:      defaultResolveBudget,
	}
	r.SetPhysicalDNS(phyDNS)
	return r
}

func (r *PhysicalDoHResolver) ensureBypassBreaker() *BypassDoHBreaker {
	r.mu.Lock()
	if r.bypassDoHBreaker == nil {
		r.bypassDoHBreaker = NewBypassDoHBreaker()
	}
	br := r.bypassDoHBreaker
	r.mu.Unlock()
	return br
}

// BypassDoHBreaker returns the dedicated circuit breaker used for VPN bypass DoH/DoT lookups.
func (r *PhysicalDoHResolver) BypassDoHBreaker() *BypassDoHBreaker {
	return r.ensureBypassBreaker()
}

// SetFakeDNSIP configures the FakeDNS listen IP so bypass bogon filtering always rejects it.
func (r *PhysicalDoHResolver) SetFakeDNSIP(ip netip.Addr) {
	if ip.IsValid() {
		ip = ip.Unmap()
	}
	r.mu.Lock()
	r.fakeDNSIP = ip
	r.mu.Unlock()
}

func (r *PhysicalDoHResolver) getFakeDNSIP() netip.Addr {
	r.mu.RLock()
	ip := r.fakeDNSIP
	r.mu.RUnlock()
	return ip
}

// SetPolicy attaches the policy engine so ResolveDirect honors per-rule dnsMode overrides.
func (r *PhysicalDoHResolver) SetPolicy(pol *policy.Engine) {
	r.mu.Lock()
	r.policy = pol
	r.mu.Unlock()
}

// SetLogger attaches an optional ring-buffer logger for rate-limited fallback warnings.
func (r *PhysicalDoHResolver) SetLogger(logs *logbuf.Buffer) {
	r.mu.Lock()
	r.logs = logs
	r.mu.Unlock()
}

func (r *PhysicalDoHResolver) warnFallbackUsed(qname string, cause error) {
	now := r.now()
	r.mu.Lock()
	r.fallbackCount++
	logs := r.logs
	if logs == nil {
		r.mu.Unlock()
		return
	}
	if !r.lastFallbackWarn.IsZero() && now.Sub(r.lastFallbackWarn) < fallbackWarnInterval {
		r.mu.Unlock()
		return
	}
	total := r.fallbackCount
	r.lastFallbackWarn = now
	r.mu.Unlock()
	logs.Warn("dns", "encrypted DNS unavailable; falling back to physical DHCP UDP/53 domain=%s cause=%v total=%d", qname, cause, total)
}

// SetCustomEncryptedUpstreams configures optional custom DoH URL and/or DoT host with an
// IP-literal bootstrapIP (never bootstrapped via en0 DHCP if bootstrapIP is provided).
// Passing empty strings resets to built-in IP-literal defaults.
func (r *PhysicalDoHResolver) SetCustomEncryptedUpstreams(dohURL, dotHost, bootstrapIP string) error {
	dohURL = strings.TrimSpace(dohURL)
	dotHost = strings.TrimSpace(dotHost)
	bootstrapIP = strings.TrimSpace(bootstrapIP)

	var bootAddr netip.Addr
	if bootstrapIP != "" {
		addr, err := netip.ParseAddr(bootstrapIP)
		if err != nil {
			return fmt.Errorf("invalid bootstrapIP %q: %w", bootstrapIP, err)
		}
		bootAddr = addr.Unmap()
	}

	newDoH := defaultDoHEndpoints()
	if dohURL != "" {
		u, err := url.Parse(dohURL)
		if err != nil {
			return fmt.Errorf("invalid custom DoH URL %q: %w", dohURL, err)
		}
		if u.Scheme != "https" {
			return fmt.Errorf("custom DoH URL must use https:// scheme, got %q", u.Scheme)
		}
		host := u.Hostname()
		if host == "" {
			return fmt.Errorf("custom DoH URL missing host")
		}
		port := uint16(443)
		if p := u.Port(); p != "" {
			pv, perr := net.LookupPort("tcp", p)
			if perr != nil || pv <= 0 || pv > 65535 {
				return fmt.Errorf("invalid custom DoH port %q", p)
			}
			port = uint16(pv)
		}
		var dialIP netip.Addr
		if parsed, err := netip.ParseAddr(host); err == nil {
			dialIP = parsed.Unmap()
		} else if bootAddr.IsValid() {
			dialIP = bootAddr
		} else {
			return fmt.Errorf("custom DoH hostname %q requires an IP-literal bootstrapIP", host)
		}
		customEP := dohEndpoint{
			addr:       netip.AddrPortFrom(dialIP, port),
			url:        u.String(),
			serverName: host,
			hostHeader: u.Host,
		}
		newDoH = append([]dohEndpoint{customEP}, newDoH...)
	}

	newDoT := defaultDoTEndpoints()
	if dotHost != "" {
		host := dotHost
		port := uint16(853)
		if h, p, err := net.SplitHostPort(dotHost); err == nil {
			host = h
			pv, perr := net.LookupPort("tcp", p)
			if perr != nil || pv <= 0 || pv > 65535 {
				return fmt.Errorf("invalid custom DoT port %q", p)
			}
			port = uint16(pv)
		}
		if host == "" {
			return fmt.Errorf("custom DoT host is empty")
		}
		var dialIP netip.Addr
		if parsed, err := netip.ParseAddr(host); err == nil {
			dialIP = parsed.Unmap()
		} else if bootAddr.IsValid() {
			dialIP = bootAddr
		} else {
			return fmt.Errorf("custom DoT hostname %q requires an IP-literal bootstrapIP", host)
		}
		customEP := dotEndpoint{
			addr:       netip.AddrPortFrom(dialIP, port),
			serverName: host,
		}
		newDoT = append([]dotEndpoint{customEP}, newDoT...)
	}

	r.mu.Lock()
	r.closePoolsLocked()
	r.dohEndpoints = newDoH
	r.dotEndpoints = newDoT
	r.dohBreaker.reset()
	r.dotBreaker.reset()
	r.mu.Unlock()
	return nil
}

func (r *PhysicalDoHResolver) closePoolsLocked() {
	for k, cli := range r.dohClients {
		cli.transport.CloseIdleConnections()
		delete(r.dohClients, k)
	}
	for k, dc := range r.dotConns {
		dc.Close()
		delete(r.dotConns, k)
	}
}

func (r *PhysicalDoHResolver) SetPhysicalDNS(phyDNS []netip.Addr) {
	seen := make(map[netip.Addr]struct{}, len(phyDNS))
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
	r.mu.Lock()
	r.udpFallback = list
	r.mu.Unlock()
}

// ResetBreakers closes DoH, DoT, and bypass DoH circuit breakers and refreshes pooled connections
// (e.g. on physical link/gateway change).
func (r *PhysicalDoHResolver) ResetBreakers() {
	r.mu.Lock()
	r.dohBreaker.reset()
	r.dotBreaker.reset()
	if r.bypassDoHBreaker != nil {
		r.bypassDoHBreaker.Reset()
	}
	r.closePoolsLocked()
	r.mu.Unlock()
}

// IsEncryptedDegraded returns true when both DoH and DoT circuit breakers are currently open.
func (r *PhysicalDoHResolver) IsEncryptedDegraded() bool {
	now := r.now()
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.dohBreaker.isOpen(now) && r.dotBreaker.isOpen(now)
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

func (r *PhysicalDoHResolver) getCooldownSteps() []time.Duration {
	if len(r.cooldownSteps) > 0 {
		return r.cooldownSteps
	}
	return breakerCooldownSteps
}

func (r *PhysicalDoHResolver) isDomesticForDNS(qname string) bool {
	return r.isDomesticForDNSWithMode(qname, "")
}

func (r *PhysicalDoHResolver) isDomesticForDNSWithMode(qname, dnsMode string) bool {
	switch dnsMode {
	case policy.DNSModeLocalDHCP:
		return true
	case policy.DNSModeEncrypted:
		return false
	}
	r.mu.RLock()
	pol := r.policy
	r.mu.RUnlock()
	if pol != nil {
		switch pol.LookupDNSMode(qname) {
		case policy.DNSModeLocalDHCP:
			return true
		case policy.DNSModeEncrypted:
			return false
		}
	}
	return IsDomesticDomain(qname)
}

func (r *PhysicalDoHResolver) isExplicitEncryptedMode(qname, dnsMode string) bool {
	if dnsMode == policy.DNSModeEncrypted {
		return true
	}
	if dnsMode == policy.DNSModeLocalDHCP {
		return false
	}
	r.mu.RLock()
	pol := r.policy
	r.mu.RUnlock()
	return pol != nil && pol.LookupDNSMode(qname) == policy.DNSModeEncrypted
}

func (r *PhysicalDoHResolver) allowPhysicalDHCPFallback(qname, dnsMode string) bool {
	if r.isExplicitEncryptedMode(qname, dnsMode) {
		return false
	}
	r.mu.RLock()
	pol := r.policy
	r.mu.RUnlock()
	if pol != nil {
		expAct, explicit := pol.EvaluateExplicit(qname, netip.Addr{})
		return explicit && expAct == policy.ActionDirect
	}
	return true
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
// For non-local FQDNs, any sinkholed or bogon IPv4/IPv6 answer rejects the entire
// response with ErrDNSSinkholed (no cherry-picking surviving IPs).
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
		switch body := a.Body.(type) {
		case *dnsmessage.AResource:
			ip := netip.AddrFrom4(body.A)
			if checkBogon && IsSinkholedOrBogonIP(ip) {
				return nil, 0, ErrDNSSinkholed
			}
			if len(ips) == 0 || a.Header.TTL < minTTL {
				minTTL = a.Header.TTL
			}
			ips = append(ips, ip)
		case *dnsmessage.AAAAResource:
			if checkBogon && IsSinkholedOrBogonIP(netip.AddrFrom16(body.AAAA)) {
				return nil, 0, ErrDNSSinkholed
			}
		}
	}
	return ips, minTTL, nil
}

// ExtractValidDomesticARecords parses all IPv4 A records for domestic Split Direct DNS
// queries using targeted sinkhole filtering (rejects 10.10.34.0/24, 0.0.0.0, 127.0.0.1
// for non-localhost; allows legitimate RFC1918 LAN answers).
func ExtractValidDomesticARecords(raw []byte, qname string) ([]netip.Addr, uint32, error) {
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
		ar, ok := a.Body.(*dnsmessage.AResource)
		if !ok {
			continue
		}
		ip := netip.AddrFrom4(ar.A)
		if IsDomesticSinkholedIP(ip, qname) {
			return nil, 0, ErrDNSSinkholed
		}
		if len(ips) == 0 || a.Header.TTL < minTTL {
			minTTL = a.Header.TTL
		}
		ips = append(ips, ip)
	}
	return ips, minTTL, nil
}

func (r *PhysicalDoHResolver) validateWireResponse(resp []byte, qname string, isTypeA bool, domestic bool) ([]netip.Addr, uint32, error) {
	if len(resp) < 12 {
		return nil, 0, errors.New("short dns response")
	}
	if qname == "" {
		return nil, 0, nil
	}
	if !isTypeA {
		if !domestic && !policy.IsProtectedLocalHost(qname) {
			if _, _, err := ExtractValidARecords(resp, qname); err != nil {
				return nil, 0, err
			}
		}
		return nil, 0, nil
	}
	if domestic {
		return ExtractValidDomesticARecords(resp, qname)
	}
	return ExtractValidARecords(resp, qname)
}

func (r *PhysicalDoHResolver) cacheRealA(qname string, ips []netip.Addr, minTTL uint32, domestic bool) {
	r.cacheRealAWithProvenance(qname, ips, minTTL, domestic, false)
}

func (r *PhysicalDoHResolver) cacheRealAWithProvenance(qname string, ips []netip.Addr, minTTL uint32, domestic bool, fallback bool) {
	if qname == "" || len(ips) == 0 || policy.IsProtectedLocalHost(qname) {
		return
	}
	for _, ip := range ips {
		if domestic {
			if IsDomesticSinkholedIP(ip, qname) {
				return
			}
		} else if IsSinkholedOrBogonIP(ip) {
			return
		}
	}
	ttl := time.Duration(minTTL) * time.Second
	if fallback {
		if ttl < minFallbackACacheTTL {
			ttl = minFallbackACacheTTL
		} else if ttl > maxFallbackACacheTTL {
			ttl = maxFallbackACacheTTL
		}
	} else {
		if ttl < minRealACacheTTL {
			ttl = minRealACacheTTL
		} else if ttl > maxRealACacheTTL {
			ttl = maxRealACacheTTL
		}
	}
	cp := append([]netip.Addr(nil), ips...)
	now := r.now()
	staleUntil := now.Add(ttl + staleIfErrorTTL)
	if fallback {
		staleUntil = now.Add(ttl)
	}
	r.mu.Lock()
	if r.aCache == nil {
		r.aCache = make(map[string]aCacheEntry)
	}
	if fallback {
		if cur, ok := r.aCache[qname]; ok && !cur.fallback && now.Before(cur.expiresAt) {
			r.mu.Unlock()
			return
		}
	}
	r.setACacheLocked(qname, aCacheEntry{
		ips:        cp,
		expiresAt:  now.Add(ttl),
		staleUntil: staleUntil,
		fallback:   fallback,
	}, now)
	r.mu.Unlock()
}

// flushFallbackCacheLocked removes all UDP-fallback cached answers. Caller must hold r.mu.
func (r *PhysicalDoHResolver) flushFallbackCacheLocked() {
	for k, ent := range r.aCache {
		if ent.fallback {
			delete(r.aCache, k)
		}
	}
}

// setACacheLocked inserts ent into r.aCache while enforcing maxACacheEntries with
// expired-first / oldest-expiry eviction. Caller must hold r.mu.
func (r *PhysicalDoHResolver) setACacheLocked(key string, ent aCacheEntry, now time.Time) {
	if _, exists := r.aCache[key]; !exists && len(r.aCache) >= maxACacheEntries {
		// 1. Evict fully stale entries first.
		for k, cur := range r.aCache {
			if !now.Before(cur.staleUntil) {
				delete(r.aCache, k)
			}
		}
		// 2. Evict expired entries if still full.
		if len(r.aCache) >= maxACacheEntries {
			for k, cur := range r.aCache {
				if !now.Before(cur.expiresAt) {
					delete(r.aCache, k)
				}
			}
		}
		// 3. Evict oldest expiry if still full.
		if len(r.aCache) >= maxACacheEntries {
			var (
				victimKey string
				victimEnt aCacheEntry
				hasVictim bool
			)
			for k, cur := range r.aCache {
				if !hasVictim ||
					cur.expiresAt.Before(victimEnt.expiresAt) ||
					(cur.expiresAt.Equal(victimEnt.expiresAt) && cur.staleUntil.Before(victimEnt.staleUntil)) {
					victimKey = k
					victimEnt = cur
					hasVictim = true
				}
			}
			if hasVictim {
				delete(r.aCache, victimKey)
			}
		}
	}
	r.aCache[key] = ent
}

func rewriteDNSID(resp []byte, id uint16) []byte {
	if len(resp) < 2 {
		return resp
	}
	out := append([]byte(nil), resp...)
	binary.BigEndian.PutUint16(out[0:2], id)
	return out
}

func (r *PhysicalDoHResolver) ResolveDirect(ctx context.Context, wireQuery []byte) ([]byte, error) {
	return r.ResolveDirectWithMode(ctx, wireQuery, "")
}

// ResolveDirectWithMode resolves wireQuery directly, honoring an optional per-app
// dnsMode override ("auto", "localDHCP", or "encrypted").
func (r *PhysicalDoHResolver) ResolveDirectWithMode(ctx context.Context, wireQuery []byte, dnsMode string) ([]byte, error) {
	if r.dialer == nil {
		return nil, errors.New("no direct dialer configured")
	}

	hdr, q, qname, isTypeA := parseSingleQuestion(wireQuery)
	// Do not share cached answers across incompatible dnsMode overrides.
	cacheKey := qname
	if dnsMode == policy.DNSModeLocalDHCP || dnsMode == policy.DNSModeEncrypted {
		cacheKey = qname + "|" + dnsMode
	}
	canCache := isTypeA && qname != "" && !policy.IsProtectedLocalHost(qname)

	var staleEnt aCacheEntry
	var hasStale bool
	if canCache {
		now := r.now()
		r.mu.RLock()
		ent, ok := r.aCache[cacheKey]
		r.mu.RUnlock()
		if ok && len(ent.ips) > 0 {
			if now.Before(ent.expiresAt) {
				rem := uint32(ent.expiresAt.Sub(now).Seconds())
				if rem == 0 {
					rem = 1
				}
				if cachedWire, err := buildAResponseMulti(hdr, q, ent.ips, rem); err == nil {
					return cachedWire, nil
				}
			} else if now.Before(ent.staleUntil) {
				staleEnt = ent
				hasStale = true
			}
		}
	}

	// Singleflight deduplication for TypeA queries
	if canCache {
		r.mu.Lock()
		if r.inflight == nil {
			r.inflight = make(map[string]*inflightCall)
		}
		if existing, ok := r.inflight[cacheKey]; ok {
			r.mu.Unlock()
			select {
			case <-existing.done:
				if existing.err == nil && len(existing.resp) > 0 {
					return rewriteDNSID(existing.resp, hdr.ID), nil
				}
				if hasStale && !errors.Is(existing.err, ErrDNSSinkholed) {
					if staleWire, err := buildAResponseMulti(hdr, q, staleEnt.ips, staleServeTTLSec); err == nil {
						return staleWire, nil
					}
				}
				return nil, existing.err
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		call := &inflightCall{done: make(chan struct{})}
		r.inflight[cacheKey] = call
		r.mu.Unlock()

		// Run the shared upstream lookup on a detached bounded context so a single
		// cancelled caller never aborts the query for waiting singleflight followers.
		budget := r.totalBudget
		if budget <= 0 {
			budget = defaultResolveBudget
		}
		sharedBudget := budget
		if !r.isDomesticForDNSWithMode(qname, dnsMode) && r.allowPhysicalDHCPFallback(qname, dnsMode) {
			sharedBudget += fallbackUDPBudget
		}
		go func() {
			sharedCtx, sharedCancel := context.WithTimeout(context.Background(), sharedBudget)
			defer sharedCancel()
			resp, ips, minTTL, err := r.resolveUncachedWithMode(sharedCtx, qname, cacheKey, isTypeA, dnsMode, wireQuery)
			call.resp = resp
			call.ips = ips
			call.minTTL = minTTL
			call.err = err

			r.mu.Lock()
			delete(r.inflight, cacheKey)
			close(call.done)
			r.mu.Unlock()
		}()

		select {
		case <-call.done:
			if call.err == nil && len(call.resp) > 0 {
				return call.resp, nil
			}
			if hasStale && !errors.Is(call.err, ErrDNSSinkholed) {
				if staleWire, serr := buildAResponseMulti(hdr, q, staleEnt.ips, staleServeTTLSec); serr == nil {
					return staleWire, nil
				}
			}
			return nil, call.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}

	resp, _, _, err := r.resolveUncachedWithMode(ctx, qname, cacheKey, isTypeA, dnsMode, wireQuery)
	return resp, err
}

func (r *PhysicalDoHResolver) resolveUncached(ctx context.Context, qname string, isTypeA bool, wireQuery []byte) ([]byte, []netip.Addr, uint32, error) {
	return r.resolveUncachedWithMode(ctx, qname, qname, isTypeA, "", wireQuery)
}

func (r *PhysicalDoHResolver) resolveUncachedWithMode(ctx context.Context, qname, cacheKey string, isTypeA bool, dnsMode string, wireQuery []byte) ([]byte, []netip.Addr, uint32, error) {
	budget := r.totalBudget
	if budget <= 0 {
		budget = defaultResolveBudget
	}
	resolveCtx, resolveCancel := context.WithTimeout(ctx, budget)
	defer resolveCancel()

	// Split Direct DNS: domestic domains (or DNSMode=localDHCP) use physical en0 DHCP UDP/53 with targeted sinkhole filter.
	if r.isDomesticForDNSWithMode(qname, dnsMode) {
		resp, ips, minTTL, err := r.runUDPFallback(resolveCtx, qname, isTypeA, true, wireQuery)
		if err != nil {
			return nil, nil, 0, err
		}
		if isTypeA && len(ips) > 0 {
			r.cacheRealA(cacheKey, ips, minTTL, true)
		}
		return resp, ips, minTTL, nil
	}

	// Non-Iranian Direct domains (or DNSMode=encrypted): try encrypted DoH/DoT first.
	// Physical DHCP UDP/53 fallback (with strict IsSinkholedOrBogonIP filtering and
	// provenance caching) is permitted ONLY when !isExplicitEncryptedMode and not an
	// explicit ActionVPN/ActionBlock domain.
	tryFallback := func(origErr error) ([]byte, []netip.Addr, uint32, error) {
		if !r.allowPhysicalDHCPFallback(qname, dnsMode) {
			return nil, nil, 0, origErr
		}
		fbCtx, fbCancel := context.WithTimeout(ctx, fallbackUDPBudget)
		defer fbCancel()
		r.warnFallbackUsed(qname, origErr)
		resp, ips, minTTL, ferr := r.runUDPFallback(fbCtx, qname, isTypeA, false, wireQuery)
		if ferr != nil {
			if errors.Is(ferr, ErrDNSSinkholed) {
				return nil, nil, 0, ErrDNSSinkholed
			}
			return nil, nil, 0, origErr
		}
		minSec := uint32(minFallbackACacheTTL / time.Second)
		maxSec := uint32(maxFallbackACacheTTL / time.Second)
		resp = clampWireResponseTTL(resp, minSec, maxSec)
		if isTypeA && len(ips) > 0 {
			r.cacheRealAWithProvenance(cacheKey, ips, minTTL, false, true)
		}
		return resp, ips, minTTL, nil
	}

	now := r.now()
	r.mu.Lock()
	dohAllowed, dohProbe := r.dohBreaker.allow(now)
	dotAllowed, dotProbe := r.dotBreaker.allow(now)
	r.mu.Unlock()

	if !dohAllowed && !dotAllowed {
		return tryFallback(ErrEncryptedDNSUnavailable)
	}

	raceCtx, raceCancel := context.WithCancel(resolveCtx)
	defer raceCancel()

	resCh := make(chan transportOutcome, 2)
	started := 0
	var dohStarted, dotStarted bool
	var dohFinished, dotFinished bool
	var dohErr, dotErr error

	startDoH := func() {
		if !dohAllowed || dohStarted {
			return
		}
		dohStarted = true
		started++
		go func() {
			resp, ips, minTTL, err := r.raceDoH(raceCtx, qname, isTypeA, wireQuery)
			resCh <- transportOutcome{kind: "doh", resp: resp, ips: ips, minTTL: minTTL, err: err}
		}()
	}
	startDoT := func() {
		if !dotAllowed || dotStarted {
			return
		}
		dotStarted = true
		started++
		go func() {
			resp, ips, minTTL, err := r.raceDoT(raceCtx, qname, isTypeA, wireQuery)
			resCh <- transportOutcome{kind: "dot", resp: resp, ips: ips, minTTL: minTTL, err: err}
		}()
	}

	// Hedged encrypted queries: start primary (DoH) immediately, hedge secondary (DoT) after 350ms
	// (or immediately if DoH is not allowed).
	if dohAllowed {
		startDoH()
	} else {
		startDoT()
	}

	headStart := r.headStart
	if headStart <= 0 {
		headStart = defaultHeadStart
	}
	headTimer := time.NewTimer(headStart)
	defer headTimer.Stop()

	finishBreakers := func(winKind string) {
		tNow := r.now()
		steps := r.getCooldownSteps()
		r.mu.Lock()
		defer r.mu.Unlock()

		releaseProbe := func(b *breakerState, wasProbe bool) {
			if wasProbe {
				b.halfOpen = false
			}
		}

		wasOpenOrHalfOpen := !r.dohBreaker.openUntil.IsZero() || r.dohBreaker.halfOpen || !r.dotBreaker.openUntil.IsZero() || r.dotBreaker.halfOpen
		switch winKind {
		case "doh":
			r.dohBreaker.recordSuccess()
			if wasOpenOrHalfOpen {
				r.flushFallbackCacheLocked()
			}
			if dotStarted {
				if dotFinished && dotErr != nil && !errors.Is(dotErr, context.Canceled) {
					r.dotBreaker.recordFailure(tNow, steps)
				} else {
					releaseProbe(&r.dotBreaker, dotProbe)
				}
			} else if dotProbe {
				r.dotBreaker.halfOpen = false
			}
		case "dot":
			r.dotBreaker.recordSuccess()
			if wasOpenOrHalfOpen {
				r.flushFallbackCacheLocked()
			}
			if dohStarted {
				if dohFinished && dohErr != nil && !errors.Is(dohErr, context.Canceled) {
					r.dohBreaker.recordFailure(tNow, steps)
				} else {
					releaseProbe(&r.dohBreaker, dohProbe)
				}
			} else if dohProbe {
				r.dohBreaker.halfOpen = false
			}
		default:
			if dohAllowed {
				if dohStarted && (!dohFinished || (dohErr != nil && !errors.Is(dohErr, context.Canceled))) {
					r.dohBreaker.recordFailure(tNow, steps)
				} else {
					releaseProbe(&r.dohBreaker, dohProbe)
				}
			}
			if dotAllowed {
				if dotStarted && (!dotFinished || (dotErr != nil && !errors.Is(dotErr, context.Canceled))) {
					r.dotBreaker.recordFailure(tNow, steps)
				} else {
					releaseProbe(&r.dotBreaker, dotProbe)
				}
			}
		}
	}

	var sawSinkhole bool
	received := 0
	for {
		select {
		case out := <-resCh:
			received++
			if out.err == nil && len(out.resp) > 0 {
				raceCancel()
				finishBreakers(out.kind)
				if isTypeA && len(out.ips) > 0 {
					r.cacheRealA(cacheKey, out.ips, out.minTTL, false)
				}
				return out.resp, out.ips, out.minTTL, nil
			}
			if errors.Is(out.err, ErrDNSSinkholed) {
				sawSinkhole = true
			}
			if out.kind == "doh" {
				dohFinished = true
				dohErr = out.err
				if dotAllowed && !dotStarted {
					startDoT()
				}
			} else if out.kind == "dot" {
				dotFinished = true
				dotErr = out.err
				if dohAllowed && !dohStarted {
					startDoH()
				}
			}
			if received >= started {
				finishBreakers("")
				if sawSinkhole {
					return nil, nil, 0, ErrDNSSinkholed
				}
				origErr := dohErr
				if origErr == nil {
					origErr = dotErr
				}
				if origErr == nil {
					origErr = ErrEncryptedDNSUnavailable
				}
				return tryFallback(origErr)
			}

		case <-headTimer.C:
			if dohAllowed && !dohStarted {
				startDoH()
			} else if dotAllowed && !dotStarted {
				startDoT()
			}

		case <-resolveCtx.Done():
			finishBreakers("")
			if sawSinkhole {
				return nil, nil, 0, ErrDNSSinkholed
			}
			if ctx.Err() != nil {
				return nil, nil, 0, ctx.Err()
			}
			return tryFallback(resolveCtx.Err())
		}
	}
}

func (r *PhysicalDoHResolver) raceDoH(ctx context.Context, qname string, isTypeA bool, wireQuery []byte) ([]byte, []netip.Addr, uint32, error) {
	r.mu.RLock()
	eps := append([]dohEndpoint(nil), r.dohEndpoints...)
	r.mu.RUnlock()
	if len(eps) == 0 {
		return nil, nil, 0, errors.New("no doh endpoints")
	}
	return r.raceDoHEndpoints(ctx, eps, qname, isTypeA, wireQuery)
}

func (r *PhysicalDoHResolver) raceDoT(ctx context.Context, qname string, isTypeA bool, wireQuery []byte) ([]byte, []netip.Addr, uint32, error) {
	r.mu.RLock()
	eps := append([]dotEndpoint(nil), r.dotEndpoints...)
	r.mu.RUnlock()
	if len(eps) == 0 {
		return nil, nil, 0, errors.New("no dot endpoints")
	}
	return r.raceDoTEndpoints(ctx, eps, qname, isTypeA, wireQuery)
}

func (r *PhysicalDoHResolver) raceDoHEndpoints(
	ctx context.Context,
	endpoints []dohEndpoint,
	qname string,
	isTypeA bool,
	wireQuery []byte,
) ([]byte, []netip.Addr, uint32, error) {
	return raceGeneric(ctx, endpoints, func(subCtx context.Context, ep dohEndpoint) ([]byte, []netip.Addr, uint32, error) {
		resp, err := r.queryDoH(subCtx, ep, wireQuery)
		if err != nil {
			return nil, nil, 0, err
		}
		ips, minTTL, verr := r.validateWireResponse(resp, qname, isTypeA, false)
		if verr != nil {
			return nil, nil, 0, verr
		}
		return resp, ips, minTTL, nil
	})
}

func (r *PhysicalDoHResolver) raceDoTEndpoints(
	ctx context.Context,
	endpoints []dotEndpoint,
	qname string,
	isTypeA bool,
	wireQuery []byte,
) ([]byte, []netip.Addr, uint32, error) {
	return raceGeneric(ctx, endpoints, func(subCtx context.Context, ep dotEndpoint) ([]byte, []netip.Addr, uint32, error) {
		resp, err := r.queryDoT(subCtx, ep, wireQuery)
		if err != nil {
			return nil, nil, 0, err
		}
		ips, minTTL, verr := r.validateWireResponse(resp, qname, isTypeA, false)
		if verr != nil {
			return nil, nil, 0, verr
		}
		return resp, ips, minTTL, nil
	})
}

func raceGeneric[T any](
	ctx context.Context,
	endpoints []T,
	fn func(context.Context, T) ([]byte, []netip.Addr, uint32, error),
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
		go func(target T) {
			resp, ips, minTTL, err := fn(subCtx, target)
			resCh <- epRes{resp: resp, ips: ips, minTTL: minTTL, err: err}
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

func (r *PhysicalDoHResolver) runUDPFallback(ctx context.Context, qname string, isTypeA bool, domestic bool, wireQuery []byte) ([]byte, []netip.Addr, uint32, error) {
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
		ips, minTTL, verr := r.validateWireResponse(resp, qname, isTypeA, domestic)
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

func (r *PhysicalDoHResolver) getDoHClient(ep dohEndpoint) *http.Client {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.dohClients == nil {
		r.dohClients = make(map[dohEndpoint]*dohPooledClient)
	}
	if pooled, ok := r.dohClients[ep]; ok {
		return pooled.client
	}
	tr := &http.Transport{
		DialContext: func(dctx context.Context, _, _ string) (net.Conn, error) {
			return r.dialer.DialTCPDirect(dctx, ep.addr, 900*time.Millisecond)
		},
		TLSClientConfig: &tls.Config{
			ServerName:         ep.serverName,
			MinVersion:         tls.VersionTLS12,
			ClientSessionCache: r.sessionCache,
		},
		ForceAttemptHTTP2:   true,
		MaxIdleConns:        16,
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     90 * time.Second,
	}
	cli := &http.Client{Transport: tr, Timeout: 2500 * time.Millisecond}
	r.dohClients[ep] = &dohPooledClient{transport: tr, client: cli}
	return cli
}

func (r *PhysicalDoHResolver) queryDoH(ctx context.Context, ep dohEndpoint, wireQuery []byte) ([]byte, error) {
	cli := r.getDoHClient(ep)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ep.url, bytes.NewReader(wireQuery))
	if err != nil {
		return nil, err
	}
	if ep.hostHeader != "" {
		req.Host = ep.hostHeader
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

func (r *PhysicalDoHResolver) getDotConn(ep dotEndpoint) *dotConn {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.dotConns == nil {
		r.dotConns = make(map[dotEndpoint]*dotConn)
	}
	if dc, ok := r.dotConns[ep]; ok {
		return dc
	}
	dc := newDotConn(r.dialer, ep, r.sessionCache)
	r.dotConns[ep] = dc
	return dc
}

func (r *PhysicalDoHResolver) queryDoT(ctx context.Context, ep dotEndpoint, wireQuery []byte) ([]byte, error) {
	dc := r.getDotConn(ep)
	return dc.query(ctx, wireQuery)
}

func (r *PhysicalDoHResolver) queryUDP(ctx context.Context, ep netip.AddrPort, wireQuery []byte) ([]byte, error) {
	if len(wireQuery) < 2 {
		return nil, errors.New("short dns query")
	}
	var qp dnsmessage.Parser
	if _, err := qp.Start(wireQuery); err != nil {
		return nil, errors.New("invalid dns query header")
	}
	wantQ, err := qp.Question()
	if err != nil {
		return nil, errors.New("missing dns query question")
	}
	wantQName := normalizeDomain(wantQ.Name.String())
	wantID := binary.BigEndian.Uint16(wireQuery[0:2])
	wantIP := ep.Addr().Unmap()

	conn, err := r.dialer.DialUDPDirect(ctx, ep)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if !matchesExpectedAddr(conn.RemoteAddr(), wantIP) {
		return nil, errors.New("dns udp remote ip mismatch")
	}
	dl := time.Now().Add(2 * time.Second)
	if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(dl) {
		dl = ctxDL
	}
	_ = conn.SetDeadline(dl)
	if _, err := conn.Write(wireQuery); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	var (
		n     int
		raddr net.Addr
	)
	if pc, ok := conn.(net.PacketConn); ok {
		n, raddr, err = pc.ReadFrom(buf)
	} else {
		n, err = conn.Read(buf)
	}
	if err != nil {
		return nil, err
	}
	if raddr != nil && !matchesExpectedAddr(raddr, wantIP) {
		return nil, errors.New("dns udp source ip mismatch")
	}
	if n < 12 {
		return nil, errors.New("short dns udp response")
	}
	if buf[2]&0x80 == 0 {
		return nil, errors.New("dns udp packet is not a response")
	}
	if binary.BigEndian.Uint16(buf[0:2]) != wantID {
		return nil, errors.New("dns udp txid mismatch")
	}
	var rp dnsmessage.Parser
	if _, err := rp.Start(buf[:n]); err != nil {
		return nil, errors.New("invalid dns udp response header")
	}
	gotQ, err := rp.Question()
	if err != nil {
		return nil, errors.New("missing dns udp response question")
	}
	if normalizeDomain(gotQ.Name.String()) != wantQName || gotQ.Type != wantQ.Type || gotQ.Class != wantQ.Class {
		return nil, errors.New("dns udp question mismatch")
	}
	return buf[:n], nil
}

func matchesExpectedAddr(addr net.Addr, wantIP netip.Addr) bool {
	if addr == nil || !wantIP.IsValid() {
		return false
	}
	ua, ok := addr.(*net.UDPAddr)
	if !ok || ua == nil {
		return false
	}
	got, ok2 := netip.AddrFromSlice(ua.IP)
	return ok2 && got.Unmap() == wantIP.Unmap()
}

type bypassAFlight struct {
	done  chan struct{}
	hasV4 bool
	err   error
}

type bypassLastV4Entry struct {
	hasV4     bool
	expiresAt time.Time
}

// Server handles DNS queries using the policy engine, Fake-IP pool, and direct upstream resolver.
type Server struct {
	policy   *policy.Engine
	pool     *FakeIPPool
	upstream UpstreamResolver
	logs     *logbuf.Buffer

	hasPhysicalIPv6 atomic.Bool
	hasVPNIPv6      atomic.Bool
	onQuery         atomic.Pointer[func(qname string, action policy.Action, dohSuspected bool)]
	restrictedState atomic.Bool   // true during Grace / FailClosed (adaptive Fake-IP TTL = 1s)
	gatekeeperMode  atomic.Uint32 // GatekeeperMode

	mu                         sync.Mutex
	forwardFn                  ForwardFunc
	vpnRealIPFn                VPNRealIPFunc
	onBypassIPsResolved        func(domain string, ips []netip.Addr, isCDN bool, ttl uint32) error
	fakeDNSIP                  netip.Addr
	vpnDNSMode                 string
	vpnBypassDomains           map[string]struct{}
	autonomousVPNBypassDomains map[string]struct{}
	autonomousVPNBypassIPs     map[netip.Addr]struct{}
	learnedVPNBypass           *LearnedVPNBypassSet
	bypassAFlights             map[string]*bypassAFlight
	bypassLastV4               map[string]bypassLastV4Entry
	lastDNSFlush               time.Time
	lastBlockWarn              time.Time
	blockDropCount             uint64
	lastNonNoErrorWarn         map[string]time.Time
	nonNoErrorCount            map[string]uint64
	flushDNSFn                 func()
	nowFn                      func() time.Time
	udpConn                    net.PacketConn
	tcpLn                      net.Listener
	querySem                   chan struct{}
	wg                         sync.WaitGroup
}

func NewServer(pol *policy.Engine, pool *FakeIPPool, upstream UpstreamResolver, logs *logbuf.Buffer) *Server {
	if pr, ok := upstream.(*PhysicalDoHResolver); ok {
		if pol != nil {
			pr.SetPolicy(pol)
		}
		if logs != nil {
			pr.SetLogger(logs)
		}
	}
	return &Server{
		policy:             pol,
		pool:               pool,
		upstream:           upstream,
		logs:               logs,
		vpnDNSMode:         VPNDNSModeFakeIP,
		learnedVPNBypass:   NewLearnedVPNBypassSet(learnedVPNBypassMaxEntries, learnedVPNBypassTTL),
		bypassAFlights:     make(map[string]*bypassAFlight),
		bypassLastV4:       make(map[string]bypassLastV4Entry),
		lastNonNoErrorWarn: make(map[string]time.Time),
		nonNoErrorCount:    make(map[string]uint64),
		querySem:           make(chan struct{}, maxConcurrentDNSQueries),
	}
}

func (s *Server) serverNow() time.Time {
	s.mu.Lock()
	fn := s.nowFn
	s.mu.Unlock()
	if fn != nil {
		return fn()
	}
	return time.Now()
}

func rcodeLabel(rc dnsmessage.RCode) string {
	switch rc {
	case dnsmessage.RCodeSuccess:
		return "NOERROR"
	case dnsmessage.RCodeFormatError:
		return "FORMERR"
	case dnsmessage.RCodeServerFailure:
		return "SERVFAIL"
	case dnsmessage.RCodeNameError:
		return "NXDOMAIN"
	case dnsmessage.RCodeNotImplemented:
		return "NOTIMP"
	case dnsmessage.RCodeRefused:
		return "REFUSED"
	default:
		return rc.String()
	}
}

func (s *Server) warnNonNoError(contextLabel, qname string, rcode dnsmessage.RCode) {
	if s.logs == nil || rcode == dnsmessage.RCodeSuccess {
		return
	}
	now := s.serverNow()
	rcStr := rcodeLabel(rcode)
	key := contextLabel + ":" + rcStr
	s.mu.Lock()
	if s.lastNonNoErrorWarn == nil {
		s.lastNonNoErrorWarn = make(map[string]time.Time)
	}
	if s.nonNoErrorCount == nil {
		s.nonNoErrorCount = make(map[string]uint64)
	}
	s.nonNoErrorCount[key]++
	last := s.lastNonNoErrorWarn[key]
	if !last.IsZero() && now.Sub(last) < dnsBlockWarnInterval {
		s.mu.Unlock()
		return
	}
	total := s.nonNoErrorCount[key]
	s.lastNonNoErrorWarn[key] = now
	s.mu.Unlock()

	s.logs.Warn("dns", "[WARN] non-NOERROR DNS response ctx=%s rcode=%s domain=%s total=%d", contextLabel, rcStr, qname, total)
}

// SetGatekeeperMode switches L7 Fail-Closed / Reconnect Pause DNS gatekeeping.
func (s *Server) SetGatekeeperMode(mode GatekeeperMode) {
	s.gatekeeperMode.Store(uint32(mode))
}

// GatekeeperMode returns the active L7 DNS gatekeeper mode.
func (s *Server) GatekeeperMode() GatekeeperMode {
	return GatekeeperMode(s.gatekeeperMode.Load())
}

// SetFakeDNSIP configures the FakeDNS listen IP so bogon filtering always excludes it.
func (s *Server) SetFakeDNSIP(ip netip.Addr) {
	if ip.IsValid() {
		ip = ip.Unmap()
	}
	s.mu.Lock()
	s.fakeDNSIP = ip
	s.mu.Unlock()
	if pr, ok := s.upstream.(*PhysicalDoHResolver); ok {
		pr.SetFakeDNSIP(ip)
	}
}

func (s *Server) getFakeDNSIP() netip.Addr {
	s.mu.Lock()
	ip := s.fakeDNSIP
	s.mu.Unlock()
	return ip
}

// SetOnBypassIPsResolved registers the synchronous callback invoked BEFORE returning
// a VPN bypass DNS wire reply to mDNSResponder. If the callback returns an error,
// the DNS server replies with SERVFAIL.
func (s *Server) SetOnBypassIPsResolved(fn func(domain string, ips []netip.Addr, isCDN bool, ttl uint32) error) {
	s.mu.Lock()
	s.onBypassIPsResolved = fn
	s.mu.Unlock()
}

func (s *Server) warnBlockDrop(qname string) {
	if s.logs == nil {
		return
	}
	now := time.Now()
	if s.nowFn != nil {
		now = s.nowFn()
	}
	s.mu.Lock()
	s.blockDropCount++
	if !s.lastBlockWarn.IsZero() && now.Sub(s.lastBlockWarn) < dnsBlockWarnInterval {
		s.mu.Unlock()
		return
	}
	total := s.blockDropCount
	s.lastBlockWarn = now
	s.mu.Unlock()

	strict := s.policy != nil && s.policy.StrictUnlisted()
	s.logs.Warn("dns", "[WARN] blocked DNS query domain=%s strictUnlisted=%v total_blocked=%d", qname, strict, total)
}

// SetForwardFunc registers an optional callback used to forward non-A/AAAA/HTTPS record types
// (TXT, SRV, MX, CNAME, PTR, CAA, SVCB) to the domain's matched upstream resolver.
func (s *Server) SetForwardFunc(fn ForwardFunc) {
	s.mu.Lock()
	s.forwardFn = fn
	s.mu.Unlock()
}

// SetVPNRealIPFunc registers the resolver callback used for ActionVPN TypeA queries
// when vpnDNSMode is set to VPNDNSModeRealIP.
func (s *Server) SetVPNRealIPFunc(fn VPNRealIPFunc) {
	s.mu.Lock()
	s.vpnRealIPFn = fn
	s.mu.Unlock()
}

// SetVPNDNSMode configures DNS handling for ActionVPN domains ("realIP" or "fakeIP").
// Unknown values default to VPNDNSModeFakeIP for backwards compatibility.
func (s *Server) SetVPNDNSMode(mode string) {
	if mode != VPNDNSModeRealIP {
		mode = VPNDNSModeFakeIP
	}
	s.mu.Lock()
	s.vpnDNSMode = mode
	s.mu.Unlock()
}

// VPNDNSMode returns the current ActionVPN DNS mode ("fakeIP" or "realIP").
func (s *Server) VPNDNSMode() string {
	s.mu.Lock()
	mode := s.vpnDNSMode
	s.mu.Unlock()
	if mode == VPNDNSModeRealIP {
		return VPNDNSModeRealIP
	}
	return VPNDNSModeFakeIP
}

func (s *Server) SetHasPhysicalIPv6(v bool) {
	s.hasPhysicalIPv6.Store(v)
}

func (s *Server) SetHasVPNIPv6(v bool) {
	s.hasVPNIPv6.Store(v)
}

// SetOnQuery installs an optional non-blocking hook notified with each DNS QNAME
// (never CNAME targets) for Stage 2 passive live capture.
func (s *Server) SetOnQuery(fn func(qname string, action policy.Action, dohSuspected bool)) {
	if fn == nil {
		s.onQuery.Store(nil)
		return
	}
	s.onQuery.Store(&fn)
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
		select {
		case s.querySem <- struct{}{}:
		default:
			continue
		}
		pkt := append([]byte(nil), buf[:n]...)
		s.wg.Add(1)
		go func(q []byte, dst net.Addr) {
			defer s.wg.Done()
			defer func() { <-s.querySem }()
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
		select {
		case s.querySem <- struct{}{}:
		default:
			_ = conn.Close()
			continue
		}
		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			defer func() { <-s.querySem }()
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
	return s.HandleQueryWithMode(ctx, rawQuery, false, "")
}

// HandleQueryWithMode processes a single raw DNS wire query. When directRealIP is true
// (e.g. for an excluded app sending UDP/53 queries), it resolves real IPs directly using
// dnsMode ("auto", "localDHCP", or "encrypted") without allocating Fake-IPs.
func (s *Server) HandleQueryWithMode(ctx context.Context, rawQuery []byte, directRealIP bool, dnsMode string) ([]byte, error) {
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
	gkMode := s.GatekeeperMode()
	act := policy.ActionVPN
	if s.policy != nil {
		act = s.policy.Evaluate(qname, netip.Addr{})
	}
	if fn := s.onQuery.Load(); fn != nil && *fn != nil && qname != "" {
		(*fn)(qname, act, IsKnownDoHHostname(qname))
	}

	// Q2: L7 Gatekeeper Mode (FailClosed / ReconnectPause) intercepts queries BEFORE
	// normal excluded-app or Fake-IP handling.
	if gkMode == GatekeeperModeFailClosed {
		if !s.IsVPNBypassDomain(qname) || policy.IsProtectedLocalHost(qname) {
			s.warnNonNoError("failClosed", qname, dnsmessage.RCodeRefused)
			return buildEmptyResponse(hdr, q, dnsmessage.RCodeRefused)
		}
		return s.handleBypassGatekeeperQuery(ctx, hdr, q, qname, rawQuery, VPNBypassFailClosedMinTTLSec, VPNBypassFailClosedMaxTTLSec, "failClosed")
	}
	if gkMode == GatekeeperModeReconnectPause {
		if s.IsVPNBypassDomain(qname) && !policy.IsProtectedLocalHost(qname) {
			return s.handleBypassGatekeeperQuery(ctx, hdr, q, qname, rawQuery, ReconnectPauseMinTTLSec, ReconnectPauseMaxTTLSec, "reconnectPause")
		}
		return s.handleReconnectPausePassThrough(ctx, hdr, q, qname, rawQuery)
	}

	if directRealIP && !policy.IsProtectedLocalHost(qname) {
		// Decision 1 precedence: explicit Block and explicit VPN rules override
		// excluded-app direct real-IP resolution.
		forceVPN := false
		if s.policy != nil {
			if expAct, explicit := s.policy.EvaluateExplicit(qname, netip.Addr{}); explicit {
				if expAct == policy.ActionBlock {
					s.warnBlockDrop(qname)
					return buildEmptyResponse(hdr, q, dnsmessage.RCodeNameError)
				}
				if expAct == policy.ActionVPN {
					forceVPN = true
				}
			}
		}
		if !forceVPN {
			if q.Type == dnsmessage.TypeAAAA && !s.hasPhysicalIPv6.Load() {
				return buildEmptyResponse(hdr, q, dnsmessage.RCodeSuccess)
			}
			if s.upstream == nil {
				return buildEmptyResponse(hdr, q, dnsmessage.RCodeServerFailure)
			}
			var resp []byte
			var rerr error
			if pr, ok := s.upstream.(*PhysicalDoHResolver); ok {
				resp, rerr = pr.ResolveDirectWithMode(ctx, rawQuery, dnsMode)
			} else {
				resp, rerr = s.upstream.ResolveDirect(ctx, rawQuery)
			}
			if rerr != nil || len(resp) == 0 {
				return buildEmptyResponse(hdr, q, dnsmessage.RCodeServerFailure)
			}
			return resp, nil
		}
	}

	// Layer 1 (v1.2.1): Any domain in VPNBypassDomainSet U LearnedVPNBypassSet returns
	// Real IP across ALL states (Armed, Grace, FailClosed), including A, AAAA (if
	// physical IPv6 exists), and HTTPS/SVCB untouched, with TTL <= 60s.
	if s.IsVPNBypassDomain(qname) && !policy.IsProtectedLocalHost(qname) {
		if q.Type == dnsmessage.TypeAAAA && !s.hasPhysicalIPv6.Load() {
			return buildEmptyResponse(hdr, q, dnsmessage.RCodeSuccess)
		}
		return s.resolveAndServeBypass(ctx, hdr, q, qname, rawQuery, 0, VPNBypassRealIPMaxTTLSec, "bypass")
	}

	switch act {
	case policy.ActionBlock:
		s.warnBlockDrop(qname)
		return buildEmptyResponse(hdr, q, dnsmessage.RCodeNameError)

	case policy.ActionDirect, policy.ActionVPN:
		if qname == "localhost" || strings.HasSuffix(qname, ".localhost") {
			if q.Type == dnsmessage.TypeA {
				return buildAResponse(hdr, q, netip.MustParseAddr("127.0.0.1"), 60)
			}
			return buildEmptyResponse(hdr, q, dnsmessage.RCodeSuccess)
		}
		switch q.Type {
		case dnsmessage.TypeA:
			if act == policy.ActionVPN {
				s.mu.Lock()
				mode := s.vpnDNSMode
				realIPFn := s.vpnRealIPFn
				s.mu.Unlock()
				if mode == VPNDNSModeRealIP && realIPFn != nil {
					ips, ttl, rerr := realIPFn(ctx, qname, rawQuery)
					if errors.Is(rerr, ErrUseFakeIPFallback) {
						// Cleanly fall through to Fake-IP allocation below.
					} else if rerr != nil || len(ips) == 0 {
						return buildEmptyResponse(hdr, q, dnsmessage.RCodeServerFailure)
					} else {
						v4ips := make([]netip.Addr, 0, len(ips))
						maxTTL := VPNRealIPClientMaxTTLSec
						for _, ip := range ips {
							ip = ip.Unmap()
							if !ip.Is4() {
								continue
							}
							if happFakeIPPrefix.Contains(ip) {
								maxTTL = VPNRealIPHappMaxTTLSec
							}
							v4ips = append(v4ips, ip)
						}
						if len(v4ips) == 0 {
							return buildEmptyResponse(hdr, q, dnsmessage.RCodeServerFailure)
						}
						if ttl == 0 || ttl > maxTTL {
							ttl = maxTTL
						}
						return buildAResponseMulti(hdr, q, v4ips, ttl)
					}
				}
			}
			if s.pool == nil {
				return buildEmptyResponse(hdr, q, dnsmessage.RCodeServerFailure)
			}
			fip, err := s.pool.Allocate(qname)
			if err != nil {
				return buildEmptyResponse(hdr, q, dnsmessage.RCodeServerFailure)
			}
			return buildAResponse(hdr, q, fip, s.FakeIPTTLSec())
		case dnsmessage.TypeAAAA:
			// Return NODATA for AAAA so clients use IPv4 and never leak/stall AAAA
			// when physical or VPN IPv6 is unavailable.
			if act == policy.ActionVPN && !s.hasVPNIPv6.Load() {
				return buildEmptyResponse(hdr, q, dnsmessage.RCodeSuccess)
			}
			return buildEmptyResponse(hdr, q, dnsmessage.RCodeSuccess)
		case TypeHTTPS, TypeSVCB:
			if act == policy.ActionVPN {
				s.mu.Lock()
				mode := s.vpnDNSMode
				fwd := s.forwardFn
				s.mu.Unlock()
				if mode == VPNDNSModeRealIP && fwd != nil {
					if resp, ferr := fwd(ctx, act, qname, rawQuery); ferr == nil && len(resp) > 0 {
						if sanitized, serr := StripHTTPSSvcParamsFromWireResponse(resp, true, !s.hasVPNIPv6.Load(), true); serr == nil && len(sanitized) > 0 {
							return sanitized, nil
						}
					}
				}
			}
			// Return NODATA for HTTPS (Type 65) / SVCB (Type 64) so clients cannot negotiate ECH or use unrouted hints.
			return buildEmptyResponse(hdr, q, dnsmessage.RCodeSuccess)
		default:
			// Forward non-A/AAAA/HTTPS record types (TXT, SRV, MX, CNAME, PTR, CAA, SVCB) to matched upstream.
			s.mu.Lock()
			fwd := s.forwardFn
			s.mu.Unlock()
			if fwd != nil {
				if resp, ferr := fwd(ctx, act, qname, rawQuery); ferr == nil && len(resp) > 0 {
					return resp, nil
				}
			} else if act == policy.ActionDirect && s.upstream != nil {
				if resp, ferr := s.upstream.ResolveDirect(ctx, rawQuery); ferr == nil && len(resp) > 0 {
					return resp, nil
				}
			}
			return buildEmptyResponse(hdr, q, dnsmessage.RCodeSuccess)
		}
	default:
		return buildEmptyResponse(hdr, q, dnsmessage.RCodeSuccess)
	}
}

// handleBypassGatekeeperQuery serves allowlisted VPN bypass domains in FailClosed
// or ReconnectPause mode with:
//   - Single-flight A+AAAA coalescing enforcing strict IPv4-first
//   - NODATA for HTTPS/SVCB in FailClosed to prevent ECH/hint leaks before PF insert
//   - Complete bogon/sinkhole/FakeDNSIP validation
//   - Synchronous onBypassIPsResolved callback BEFORE returning the wire reply
//   - Decoupled DNS wire reply TTL clamping ([minTTL, maxTTL]).
func (s *Server) handleBypassGatekeeperQuery(
	ctx context.Context,
	hdr dnsmessage.Header,
	q dnsmessage.Question,
	qname string,
	rawQuery []byte,
	minTTL, maxTTL uint32,
	ctxLabel string,
) ([]byte, error) {
	switch q.Type {
	case TypeHTTPS, TypeSVCB:
		return buildEmptyResponse(hdr, q, dnsmessage.RCodeSuccess)

	case dnsmessage.TypeAAAA:
		if !s.hasPhysicalIPv6.Load() {
			return buildEmptyResponse(hdr, q, dnsmessage.RCodeSuccess)
		}
		// Single-flight A+AAAA coalescing: wait for any in-flight A lookup,
		// or check the short-lived A outcome, or probe A first when AAAA arrives first.
		hasV4, aErr := s.waitOrProbeBypassA(ctx, qname, minTTL, maxTTL, ctxLabel)
		if errors.Is(aErr, ErrDNSSinkholed) {
			s.warnNonNoError(ctxLabel, qname, dnsmessage.RCodeServerFailure)
			return buildEmptyResponse(hdr, q, dnsmessage.RCodeServerFailure)
		}
		if hasV4 {
			// Strict IPv4-first: suppress AAAA when >=1 valid IPv4 exists.
			return buildEmptyResponse(hdr, q, dnsmessage.RCodeSuccess)
		}
		return s.resolveAndServeBypass(ctx, hdr, q, qname, rawQuery, minTTL, maxTTL, ctxLabel)

	case dnsmessage.TypeA:
		resp, _, _, err := s.resolveBypassAWithFlight(ctx, hdr, q, qname, rawQuery, minTTL, maxTTL, ctxLabel)
		return resp, err

	default:
		return s.resolveAndServeBypass(ctx, hdr, q, qname, rawQuery, minTTL, maxTTL, ctxLabel)
	}
}

func (s *Server) resolveBypassAWithFlight(
	ctx context.Context,
	hdr dnsmessage.Header,
	q dnsmessage.Question,
	qname string,
	rawQuery []byte,
	minTTL, maxTTL uint32,
	ctxLabel string,
) ([]byte, bool, error, error) {
	s.mu.Lock()
	if s.bypassAFlights == nil {
		s.bypassAFlights = make(map[string]*bypassAFlight)
	}
	flight := &bypassAFlight{done: make(chan struct{})}
	if _, exists := s.bypassAFlights[qname]; !exists {
		s.bypassAFlights[qname] = flight
	} else {
		// Another A lookup already owns the map slot; still track our own flight completion
		// without overwriting the active slot.
		flight = nil
	}
	s.mu.Unlock()

	resp, ips, rerr := s.resolveBypassRawAndNotify(ctx, qname, rawQuery, ctxLabel)
	hasV4 := false
	if rerr == nil {
		for _, ip := range ips {
			if ip.Unmap().Is4() {
				hasV4 = true
				break
			}
		}
	}

	now := s.serverNow()
	s.mu.Lock()
	if s.bypassLastV4 == nil {
		s.bypassLastV4 = make(map[string]bypassLastV4Entry)
	}
	if rerr == nil {
		s.bypassLastV4[qname] = bypassLastV4Entry{
			hasV4:     hasV4,
			expiresAt: now.Add(bypassLastV4TTL),
		}
	}
	if flight != nil {
		flight.hasV4 = hasV4
		flight.err = rerr
		if cur, ok := s.bypassAFlights[qname]; ok && cur == flight {
			delete(s.bypassAFlights, qname)
		}
		close(flight.done)
	}
	s.mu.Unlock()

	if rerr != nil || len(resp) == 0 {
		s.warnNonNoError(ctxLabel, qname, dnsmessage.RCodeServerFailure)
		out, err := buildEmptyResponse(hdr, q, dnsmessage.RCodeServerFailure)
		return out, false, rerr, err
	}
	if rc := responseRCode(resp); rc != dnsmessage.RCodeSuccess {
		s.warnNonNoError(ctxLabel, qname, rc)
	}
	return clampWireResponseTTL(resp, minTTL, maxTTL), hasV4, nil, nil
}

func (s *Server) waitOrProbeBypassA(ctx context.Context, qname string, minTTL, maxTTL uint32, ctxLabel string) (bool, error) {
	now := s.serverNow()
	s.mu.Lock()
	flight := s.bypassAFlights[qname]
	cached, hasCached := s.bypassLastV4[qname]
	if hasCached && !now.Before(cached.expiresAt) {
		delete(s.bypassLastV4, qname)
		hasCached = false
	}
	s.mu.Unlock()

	if flight != nil {
		waitTimer := time.NewTimer(bypassAWaitTimeout)
		defer waitTimer.Stop()
		select {
		case <-flight.done:
			return flight.hasV4, flight.err
		case <-waitTimer.C:
			return false, context.DeadlineExceeded
		case <-ctx.Done():
			return false, ctx.Err()
		}
	}
	if hasCached {
		return cached.hasV4, nil
	}

	// AAAA arrived before A: probe A first so IPv4-first policy holds.
	name, err := dnsmessage.NewName(qname + ".")
	if err != nil {
		return false, err
	}
	aq := dnsmessage.Question{
		Name:  name,
		Type:  dnsmessage.TypeA,
		Class: dnsmessage.ClassINET,
	}
	ahdr := dnsmessage.Header{ID: 0x51a0, RecursionDesired: true}
	b := dnsmessage.NewBuilder(nil, ahdr)
	if err := b.StartQuestions(); err != nil {
		return false, err
	}
	if err := b.Question(aq); err != nil {
		return false, err
	}
	aWire, err := b.Finish()
	if err != nil {
		return false, err
	}
	_, hasV4, aErr, _ := s.resolveBypassAWithFlight(ctx, ahdr, aq, qname, aWire, minTTL, maxTTL, ctxLabel)
	if errors.Is(aErr, ErrDNSSinkholed) {
		return false, aErr
	}
	return hasV4, nil
}

func (s *Server) resolveBypassRawAndNotify(ctx context.Context, qname string, rawQuery []byte, ctxLabel string) ([]byte, []netip.Addr, error) {
	if s.upstream == nil {
		return nil, nil, errors.New("upstream resolver unavailable")
	}
	fakeDNSIP := s.getFakeDNSIP()
	var (
		resp    []byte
		ips     []netip.Addr
		origTTL uint32
		rerr    error
	)
	if pr, ok := s.upstream.(*PhysicalDoHResolver); ok {
		resp, ips, origTTL, rerr = pr.ResolveVPNBypassRealIPRaw(ctx, rawQuery)
	} else {
		resp, rerr = s.upstream.ResolveDirect(ctx, rawQuery)
		if rerr == nil && len(resp) > 0 {
			ips, origTTL, rerr = ExtractValidBypassRecords(resp, fakeDNSIP)
		}
	}
	if rerr != nil || len(resp) == 0 {
		if rerr == nil {
			rerr = errors.New("empty upstream response")
		}
		return nil, nil, rerr
	}

	// Re-verify all returned A/AAAA records (defense in depth) before PF callback.
	if len(ips) > 0 {
		isCDN := false
		for _, ip := range ips {
			if IsBypassBogonOrSinkholeIP(ip, fakeDNSIP) {
				return nil, nil, ErrDNSSinkholed
			}
			if IsSharedCDNIP(ip) {
				isCDN = true
			}
		}
		s.mu.Lock()
		cb := s.onBypassIPsResolved
		s.mu.Unlock()
		if cb != nil {
			if cbErr := cb(qname, append([]netip.Addr(nil), ips...), isCDN, origTTL); cbErr != nil {
				_ = ctxLabel
				return nil, nil, cbErr
			}
		}
	}
	return resp, ips, nil
}

func (s *Server) resolveAndServeBypass(
	ctx context.Context,
	hdr dnsmessage.Header,
	q dnsmessage.Question,
	qname string,
	rawQuery []byte,
	minTTL, maxTTL uint32,
	ctxLabel string,
) ([]byte, error) {
	resp, _, rerr := s.resolveBypassRawAndNotify(ctx, qname, rawQuery, ctxLabel)
	if rerr != nil || len(resp) == 0 {
		s.warnNonNoError(ctxLabel, qname, dnsmessage.RCodeServerFailure)
		return buildEmptyResponse(hdr, q, dnsmessage.RCodeServerFailure)
	}
	if rc := responseRCode(resp); rc != dnsmessage.RCodeSuccess {
		s.warnNonNoError(ctxLabel, qname, rc)
	}
	return clampWireResponseTTL(resp, minTTL, maxTTL), nil
}

func (s *Server) handleReconnectPausePassThrough(
	ctx context.Context,
	hdr dnsmessage.Header,
	q dnsmessage.Question,
	qname string,
	rawQuery []byte,
) ([]byte, error) {
	if s.upstream == nil {
		s.warnNonNoError("reconnectPause", qname, dnsmessage.RCodeServerFailure)
		return buildEmptyResponse(hdr, q, dnsmessage.RCodeServerFailure)
	}
	var (
		resp []byte
		rerr error
	)
	isExplicitDirect := false
	if s.policy != nil {
		if expAct, explicit := s.policy.EvaluateExplicit(qname, netip.Addr{}); explicit && expAct == policy.ActionDirect {
			isExplicitDirect = true
		}
	}
	if !isExplicitDirect {
		if mr, ok := s.upstream.(interface {
			ResolveDirectWithMode(ctx context.Context, wireQuery []byte, dnsMode string) ([]byte, error)
		}); ok {
			resp, rerr = mr.ResolveDirectWithMode(ctx, rawQuery, policy.DNSModeEncrypted)
		} else {
			resp, rerr = s.upstream.ResolveDirect(ctx, rawQuery)
		}
	} else {
		resp, rerr = s.upstream.ResolveDirect(ctx, rawQuery)
	}
	if rerr != nil || len(resp) == 0 {
		s.warnNonNoError("reconnectPause", qname, dnsmessage.RCodeServerFailure)
		return buildEmptyResponse(hdr, q, dnsmessage.RCodeServerFailure)
	}
	if rc := responseRCode(resp); rc != dnsmessage.RCodeSuccess {
		s.warnNonNoError("reconnectPause", qname, rc)
	}
	return clampWireResponseTTL(resp, ReconnectPauseMinTTLSec, ReconnectPauseMaxTTLSec), nil
}

// ResolveDirectA resolves real IPv4 A records for host over the physical upstream resolver,
// rejecting sinkholed/bogon ISP DNS answers with ErrDNSSinkholed.
func (s *Server) ResolveDirectA(ctx context.Context, host string) ([]netip.Addr, error) {
	return s.ResolveDirectAWithMode(ctx, host, "")
}

// ResolveDirectAWithMode resolves real IPv4 A records for host over the physical upstream
// resolver honoring an optional per-app dnsMode override ("auto", "localDHCP", or "encrypted").
func (s *Server) ResolveDirectAWithMode(ctx context.Context, host string, dnsMode string) ([]netip.Addr, error) {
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
	var resp []byte
	if pr, ok := s.upstream.(*PhysicalDoHResolver); ok {
		resp, err = pr.ResolveDirectWithMode(ctx, q, dnsMode)
	} else {
		resp, err = s.upstream.ResolveDirect(ctx, q)
	}
	if err != nil {
		return nil, err
	}
	domestic := IsDomesticDomain(dom)
	switch dnsMode {
	case policy.DNSModeLocalDHCP:
		domestic = true
	case policy.DNSModeEncrypted:
		domestic = false
	default:
		if s.policy != nil {
			switch s.policy.LookupDNSMode(dom) {
			case policy.DNSModeLocalDHCP:
				domestic = true
			case policy.DNSModeEncrypted:
				domestic = false
			}
		}
	}
	var ips []netip.Addr
	if domestic {
		ips, _, err = ExtractValidDomesticARecords(resp, dom)
	} else {
		ips, _, err = ExtractValidARecords(resp, dom)
	}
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
	return StripHTTPSSvcParamsFromWireResponse(raw, false, false, true)
}
