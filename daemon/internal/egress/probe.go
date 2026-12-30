package egress

import (
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	MaxRedirects          = 3
	MaxHTMLBytes          = 384 << 10 // 384 KiB after decompression
	MaxTotalCSSBytes      = 128 << 10 // 128 KiB total across all CSS files after decompression
	MaxRawCompressedBytes = 2 << 20   // 2 MiB raw wire cap BEFORE decompression
	MaxJSONBudgetBytes    = 768 << 10 // 768 KiB hard JSON-encoded cap (under 1 MiB IPC frame limit)
	MaxCSSFiles           = 5
	MaxHeaderBytes        = 64 << 10 // 64 KiB
	ProbeTotalTimeout     = 10 * time.Second
	ProbeTLSTimeout       = 5 * time.Second
	ProbeHdrTimeout       = 4 * time.Second
)

var (
	ErrProbeBusy       = errors.New("another direct probe is already running")
	ErrSSRFBlocked     = errors.New("destination IP blocked by SSRF policy")
	ErrInvalidProbeURL = errors.New("invalid probe URL")
)

var ssrfDenyPrefixes = []netip.Prefix{
	// IPv4 non-public / special-use
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
	// IPv6 non-public / special-use
	netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
}

// IsBlockedProbeIP enforces the strict SSRF deny-list after addr.Unmap().
func IsBlockedProbeIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	addr = addr.Unmap()
	if addr.IsUnspecified() || addr.IsLoopback() || addr.IsMulticast() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() {
		return true
	}
	for _, p := range ssrfDenyPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// ProbeDialFunc dials a pinned IP:port over the physical direct interface.
type ProbeDialFunc func(ctx context.Context, dst netip.AddrPort, timeout time.Duration) (net.Conn, error)

// ProbeResolveFunc resolves a hostname to IP addresses over direct DNS.
type ProbeResolveFunc func(ctx context.Context, host string) ([]netip.Addr, error)

// ProbeResult is returned by ProbeHTML.
type ProbeResult struct {
	FinalURL      string `json:"final_url"`
	ResolvedIP    string `json:"resolved_ip"`
	StatusCode    int    `json:"status_code"`
	ContentType   string `json:"content_type"`
	WAFSuspected  bool   `json:"waf_suspected"`
	HTML          string `json:"html"`
	HTMLTruncated bool   `json:"html_truncated"`
}

// StylesheetResult represents one fetched same-host CSS file.
type StylesheetResult struct {
	URL       string `json:"url"`
	Content   string `json:"content"`
	Truncated bool   `json:"truncated"`
}

// ProbeCSSResult is returned by ProbeSameHostCSS.
type ProbeCSSResult struct {
	Stylesheets []StylesheetResult `json:"stylesheets"`
}

// Prober performs hardened, single-host direct HTTP fetches without any HTML/CSS parsing.
type Prober struct {
	dialFn    ProbeDialFunc
	resolveFn ProbeResolveFunc
	sem       chan struct{} // buffered size 1 for max 1 concurrent probe
	mu        sync.Mutex
	closed    bool
}

// NewProber creates a Prober using the provided direct TCP dialer and direct DNS resolver.
func NewProber(dialFn ProbeDialFunc, resolveFn ProbeResolveFunc) *Prober {
	return &Prober{
		dialFn:    dialFn,
		resolveFn: resolveFn,
		sem:       make(chan struct{}, 1),
	}
}

func hasControlChar(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c == 0x7f {
			return true
		}
	}
	return false
}

func normalizeProbeHost(h string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
}

func isAllowedRedirectHost(origHost, nextHost string) bool {
	a := normalizeProbeHost(origHost)
	b := normalizeProbeHost(nextHost)
	if a == "" || b == "" {
		return false
	}
	if a == b {
		return true
	}
	if strings.HasPrefix(a, "www.") && strings.TrimPrefix(a, "www.") == b {
		return true
	}
	if strings.HasPrefix(b, "www.") && strings.TrimPrefix(b, "www.") == a {
		return true
	}
	return false
}

func validateProbeURL(raw string) (*url.URL, string, uint16, error) {
	if raw == "" || hasControlChar(raw) || strings.ContainsAny(raw, " \t") {
		return nil, "", 0, fmt.Errorf("%w: empty, whitespace, or control characters", ErrInvalidProbeURL)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, "", 0, fmt.Errorf("%w: %v", ErrInvalidProbeURL, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, "", 0, fmt.Errorf("%w: unsupported scheme %q", ErrInvalidProbeURL, u.Scheme)
	}
	if u.User != nil {
		return nil, "", 0, fmt.Errorf("%w: userinfo not allowed", ErrInvalidProbeURL)
	}
	host := normalizeProbeHost(u.Hostname())
	if host == "" {
		return nil, "", 0, fmt.Errorf("%w: missing host", ErrInvalidProbeURL)
	}
	if hasControlChar(host) || strings.ContainsAny(host, " \t\\/") {
		return nil, "", 0, fmt.Errorf("%w: invalid host", ErrInvalidProbeURL)
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return nil, "", 0, fmt.Errorf("%w: raw IP literals not allowed", ErrInvalidProbeURL)
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || host == "local" || strings.HasSuffix(host, ".local") {
		return nil, "", 0, fmt.Errorf("%w: local host not allowed", ErrInvalidProbeURL)
	}
	if !strings.Contains(host, ".") {
		return nil, "", 0, fmt.Errorf("%w: single-label host not allowed", ErrInvalidProbeURL)
	}

	var port uint16 = 80
	if scheme == "https" {
		port = 443
	}
	if pStr := u.Port(); pStr != "" {
		p, err := strconv.Atoi(pStr)
		if err != nil || (p != 80 && p != 443) {
			return nil, "", 0, fmt.Errorf("%w: only ports 80 and 443 are allowed", ErrInvalidProbeURL)
		}
		port = uint16(p)
	}
	return u, host, port, nil
}

func (p *Prober) acquire() error {
	p.mu.Lock()
	closed := p.closed
	p.mu.Unlock()
	if closed {
		return errors.New("prober closed")
	}
	select {
	case p.sem <- struct{}{}:
		return nil
	default:
		return ErrProbeBusy
	}
}

func (p *Prober) release() {
	<-p.sem
}

func (p *Prober) Close() {
	p.mu.Lock()
	p.closed = true
	p.mu.Unlock()
}

func (p *Prober) resolveAndValidate(ctx context.Context, host string) ([]netip.Addr, error) {
	if p.resolveFn == nil {
		return nil, errors.New("direct DNS resolver unavailable")
	}
	ips, err := p.resolveFn(ctx, host)
	if err != nil || len(ips) == 0 {
		if err == nil {
			err = errors.New("no IP addresses resolved")
		}
		return nil, err
	}
	v4 := make([]netip.Addr, 0, len(ips))
	v6 := make([]netip.Addr, 0, len(ips))
	for _, rawIP := range ips {
		ip := rawIP.Unmap()
		if IsBlockedProbeIP(ip) {
			return nil, fmt.Errorf("%w: %s resolved to %s", ErrSSRFBlocked, host, ip)
		}
		if ip.Is4() {
			v4 = append(v4, ip)
		} else {
			v6 = append(v6, ip)
		}
	}
	// Prefer IPv4 first so IPv4-only physical interfaces never fail on IPv6 ips[0].
	return append(v4, v6...), nil
}

func isAllowedContentType(rawCT string) bool {
	ct := strings.TrimSpace(rawCT)
	if ct == "" {
		return true
	}
	mediaType, _, err := mime.ParseMediaType(ct)
	if err != nil {
		mediaType = strings.ToLower(strings.TrimSpace(strings.SplitN(ct, ";", 2)[0]))
	}
	switch mediaType {
	case "", "text/html", "application/xhtml+xml", "text/css", "text/plain":
		return true
	default:
		return false
	}
}

func sanitizeText(s string) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	if strings.IndexByte(s, 0) >= 0 {
		s = strings.ReplaceAll(s, "\x00", "")
	}
	return s
}

func jsonEncodedLen(s string) int {
	b, err := json.Marshal(s)
	if err != nil {
		return len(s) * 6
	}
	return len(b)
}

func truncateToJSONBudget(s string, maxJSONBytes int) (string, bool) {
	if maxJSONBytes <= 2 {
		return "", len(s) > 0
	}
	if jsonEncodedLen(s) <= maxJSONBytes {
		return s, false
	}
	lo, hi := 0, len(s)
	best := 0
	for lo <= hi {
		mid := lo + (hi-lo)/2
		for mid > 0 && mid < len(s) && !utf8.RuneStart(s[mid]) {
			mid--
		}
		if mid < lo {
			break
		}
		if jsonEncodedLen(s[:mid]) <= maxJSONBytes {
			best = mid
			lo = mid + 1
			for lo < len(s) && !utf8.RuneStart(s[lo]) {
				lo++
			}
		} else {
			hi = mid - 1
		}
	}
	return s[:best], true
}

type recordingReader struct {
	r   io.Reader
	buf bytes.Buffer
	cap int
}

func (rr *recordingReader) Read(p []byte) (int, error) {
	n, err := rr.r.Read(p)
	if n > 0 && rr.buf.Len() < rr.cap {
		rem := rr.cap - rr.buf.Len()
		if rem > n {
			rem = n
		}
		rr.buf.Write(p[:rem])
	}
	return n, err
}

func readBodyLimited(resp *http.Response, limit int64) (string, bool, error) {
	// Cap raw wire bytes BEFORE decompression so zero-output streams cannot stall the probe.
	rawLimited := io.LimitReader(resp.Body, MaxRawCompressedBytes)
	var r io.Reader = rawLimited
	enc := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Encoding")))
	switch enc {
	case "gzip":
		gr, err := gzip.NewReader(rawLimited)
		if err != nil {
			return "", false, err
		}
		defer gr.Close()
		r = gr
	case "deflate":
		// Support RFC 1950 zlib framing with raw DEFLATE (RFC 1951) fallback.
		rec := &recordingReader{r: rawLimited, cap: 64}
		zr, zerr := zlib.NewReader(rec)
		if zerr == nil {
			defer zr.Close()
			r = zr
		} else {
			replay := io.MultiReader(bytes.NewReader(rec.buf.Bytes()), rawLimited)
			fr := flate.NewReader(replay)
			defer fr.Close()
			r = fr
		}
	case "", "identity":
	default:
		// Unsupported encoding; do not attempt to decode.
		return "", false, fmt.Errorf("unsupported content-encoding %q", enc)
	}

	// Read limit+1 bytes AFTER decompression so gzip bombs stop immediately.
	lr := io.LimitReader(r, limit+1)
	b, err := io.ReadAll(lr)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return "", false, err
	}
	truncated := int64(len(b)) > limit
	if truncated {
		b = b[:limit]
	}
	return sanitizeText(string(b)), truncated, nil
}

func isWAFSuspected(status int, hdr http.Header) bool {
	if status == http.StatusForbidden || status == http.StatusTooManyRequests || status == http.StatusServiceUnavailable {
		return true
	}
	if hdr.Get("Cf-Mitigated") != "" || strings.EqualFold(hdr.Get("Server"), "arvancloud") {
		if status >= 400 {
			return true
		}
	}
	return false
}

type limitedHeaderConn struct {
	net.Conn
}

func (p *Prober) fetchSingleHop(ctx context.Context, u *url.URL, host string, port uint16, pinnedIP netip.Addr) (*http.Response, error) {
	if p.dialFn == nil {
		return nil, errors.New("direct TCP dialer unavailable")
	}
	dst := netip.AddrPortFrom(pinnedIP, port)
	rawConn, err := p.dialFn(ctx, dst, ProbeTotalTimeout)
	if err != nil {
		return nil, err
	}

	conn := rawConn
	if strings.EqualFold(u.Scheme, "https") {
		tlsConn := tls.Client(rawConn, &tls.Config{
			ServerName: host,
			MinVersion: tls.VersionTLS12,
		})
		tlsCtx, tlsCancel := context.WithTimeout(ctx, ProbeTLSTimeout)
		if err := tlsConn.HandshakeContext(tlsCtx); err != nil {
			tlsCancel()
			_ = rawConn.Close()
			return nil, err
		}
		tlsCancel()
		conn = tlsConn
	}

	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}

	reqURI := u.RequestURI()
	if reqURI == "" {
		reqURI = "/"
	}
	if hasControlChar(reqURI) || strings.ContainsAny(reqURI, " \t") {
		_ = conn.Close()
		return nil, fmt.Errorf("%w: invalid chars in path", ErrInvalidProbeURL)
	}
	hostHdr := host
	if (strings.EqualFold(u.Scheme, "http") && port != 80) || (strings.EqualFold(u.Scheme, "https") && port != 443) {
		hostHdr = net.JoinHostPort(host, strconv.Itoa(int(port)))
	}

	var sb strings.Builder
	sb.WriteString("GET ")
	sb.WriteString(reqURI)
	sb.WriteString(" HTTP/1.1\r\n")
	sb.WriteString("Host: ")
	sb.WriteString(hostHdr)
	sb.WriteString("\r\nUser-Agent: DirectRoute/1.3 Probe\r\n")
	sb.WriteString("Accept: text/html,text/css;q=0.9,*/*;q=0.1\r\n")
	sb.WriteString("Accept-Encoding: gzip, deflate\r\n")
	sb.WriteString("Connection: close\r\n\r\n")

	if _, err := io.WriteString(conn, sb.String()); err != nil {
		_ = conn.Close()
		return nil, err
	}

	// Enforce response header timeout and 64 KiB max header size.
	hdrDeadline := time.Now().Add(ProbeHdrTimeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(hdrDeadline) {
		hdrDeadline = dl
	}
	_ = conn.SetReadDeadline(hdrDeadline)

	br := bufio.NewReaderSize(conn, 8192)
	hdrBytes, err := readHeaderBlock(br, MaxHeaderBytes)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}

	// Restore overall deadline for body read.
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetReadDeadline(dl)
	} else {
		_ = conn.SetReadDeadline(time.Time{})
	}

	reqStub, _ := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	hdrReader := bufio.NewReader(io.MultiReader(strings.NewReader(string(hdrBytes)), br))
	resp, err := http.ReadResponse(hdrReader, reqStub)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	// Ensure closing resp.Body closes the underlying socket.
	resp.Body = &closeWithConn{ReadCloser: resp.Body, conn: conn}
	return resp, nil
}

type closeWithConn struct {
	io.ReadCloser
	conn net.Conn
}

func (c *closeWithConn) Close() error {
	e1 := c.ReadCloser.Close()
	e2 := c.conn.Close()
	if e1 != nil {
		return e1
	}
	return e2
}

// readHeaderBlock reads HTTP status line + headers up to maxBytes until \r\n\r\n.
func readHeaderBlock(br *bufio.Reader, maxBytes int) ([]byte, error) {
	buf := make([]byte, 0, 1024)
	for len(buf) < maxBytes {
		line, err := br.ReadSlice('\n')
		if len(buf)+len(line) > maxBytes {
			return nil, fmt.Errorf("response headers exceed %d bytes", maxBytes)
		}
		buf = append(buf, line...)
		if err != nil {
			if errors.Is(err, bufio.ErrBufferFull) {
				continue
			}
			return nil, err
		}
		if len(buf) >= 4 && string(buf[len(buf)-4:]) == "\r\n\r\n" {
			return buf, nil
		}
		if len(buf) >= 2 && string(buf[len(buf)-2:]) == "\n\n" {
			return buf, nil
		}
	}
	return nil, fmt.Errorf("response headers exceed %d bytes", maxBytes)
}

func (p *Prober) fetchWithRedirects(ctx context.Context, rawURL string, limit int64, pinnedHostOnly string) (finalURL string, resolvedIP netip.Addr, resp *http.Response, body string, truncated bool, err error) {
	u, origHost, port, err := validateProbeURL(rawURL)
	if err != nil {
		return "", netip.Addr{}, nil, "", false, err
	}
	if pinnedHostOnly != "" && normalizeProbeHost(pinnedHostOnly) != origHost {
		return "", netip.Addr{}, nil, "", false, fmt.Errorf("%w: URL host %q does not match pinned host %q", ErrInvalidProbeURL, origHost, pinnedHostOnly)
	}

	curURL := u
	curHost := origHost
	curPort := port
	wasHTTPS := strings.EqualFold(curURL.Scheme, "https")

	for hop := 0; hop <= MaxRedirects; hop++ {
		ips, rerr := p.resolveAndValidate(ctx, curHost)
		if rerr != nil {
			return "", netip.Addr{}, nil, "", false, rerr
		}
		var (
			ip    netip.Addr
			hresp *http.Response
			ferr  error
		)
		for _, cand := range ips {
			if ctx.Err() != nil {
				return "", netip.Addr{}, nil, "", false, ctx.Err()
			}
			hresp, ferr = p.fetchSingleHop(ctx, curURL, curHost, curPort, cand)
			if ferr == nil {
				ip = cand
				break
			}
			if errors.Is(ferr, ErrInvalidProbeURL) {
				return "", netip.Addr{}, nil, "", false, ferr
			}
		}
		if ferr != nil {
			return "", netip.Addr{}, nil, "", false, ferr
		}

		if hresp.StatusCode >= 300 && hresp.StatusCode < 400 {
			loc := hresp.Header.Get("Location")
			_ = hresp.Body.Close()
			if loc == "" {
				return curURL.String(), ip, hresp, "", false, nil
			}
			if hop == MaxRedirects {
				return "", netip.Addr{}, nil, "", false, errors.New("too many redirects")
			}
			if hasControlChar(loc) {
				return "", netip.Addr{}, nil, "", false, fmt.Errorf("%w: control chars in redirect Location", ErrInvalidProbeURL)
			}
			nextRaw, perr := curURL.Parse(loc)
			if perr != nil {
				return "", netip.Addr{}, nil, "", false, fmt.Errorf("%w: invalid redirect Location", ErrInvalidProbeURL)
			}
			nextU, nextHost, nextPort, verr := validateProbeURL(nextRaw.String())
			if verr != nil {
				return "", netip.Addr{}, nil, "", false, verr
			}
			if wasHTTPS && !strings.EqualFold(nextU.Scheme, "https") {
				return "", netip.Addr{}, nil, "", false, errors.New("redirect downgrade from https to http forbidden")
			}
			if pinnedHostOnly != "" {
				if normalizeProbeHost(pinnedHostOnly) != nextHost {
					return "", netip.Addr{}, nil, "", false, errors.New("cross-host redirect forbidden")
				}
			} else if !isAllowedRedirectHost(origHost, nextHost) {
				return "", netip.Addr{}, nil, "", false, fmt.Errorf("cross-host redirect from %q to %q forbidden", origHost, nextHost)
			}
			if strings.EqualFold(nextU.Scheme, "https") {
				wasHTTPS = true
			}
			curURL = nextU
			curHost = nextHost
			curPort = nextPort
			continue
		}

		ct := hresp.Header.Get("Content-Type")
		if !isAllowedContentType(ct) {
			_ = hresp.Body.Close()
			return "", netip.Addr{}, nil, "", false, fmt.Errorf("disallowed content-type %q", ct)
		}

		b, trunc, berr := readBodyLimited(hresp, limit)
		_ = hresp.Body.Close()
		if berr != nil {
			return "", netip.Addr{}, nil, "", false, berr
		}
		return curURL.String(), ip, hresp, b, trunc, nil
	}
	return "", netip.Addr{}, nil, "", false, errors.New("too many redirects")
}

// ProbeHTML fetches a single HTML document over the direct interface with strict SSRF,
// timeout, redirect, header, and post-decompression body limits. No HTML parsing is performed.
func (p *Prober) ProbeHTML(ctx context.Context, rawURL string) (ProbeResult, error) {
	if err := p.acquire(); err != nil {
		return ProbeResult{}, err
	}
	defer p.release()

	pctx, cancel := context.WithTimeout(ctx, ProbeTotalTimeout)
	defer cancel()

	finalURL, ip, resp, body, trunc, err := p.fetchWithRedirects(pctx, rawURL, MaxHTMLBytes, "")
	if err != nil {
		return ProbeResult{}, err
	}
	res := ProbeResult{
		FinalURL:      sanitizeText(finalURL),
		ResolvedIP:    ip.String(),
		StatusCode:    resp.StatusCode,
		ContentType:   sanitizeText(resp.Header.Get("Content-Type")),
		WAFSuspected:  isWAFSuspected(resp.StatusCode, resp.Header),
		HTMLTruncated: trunc,
	}
	metaBytes, _ := json.Marshal(res)
	budget := MaxJSONBudgetBytes - len(metaBytes)
	if budget < 2 {
		budget = 2
	}
	trimmed, jsonTrunc := truncateToJSONBudget(body, budget)
	res.HTML = trimmed
	if jsonTrunc {
		res.HTMLTruncated = true
	}
	return res, nil
}

// ProbeSameHostCSS fetches up to 5 stylesheets strictly matching the pinned host,
// enforcing a combined 128 KiB post-decompression cap. No CSS parsing is performed.
func (p *Prober) ProbeSameHostCSS(ctx context.Context, pinnedHost string, rawURLs []string) (ProbeCSSResult, error) {
	host := normalizeProbeHost(pinnedHost)
	if host == "" || hasControlChar(host) || !strings.Contains(host, ".") {
		return ProbeCSSResult{}, fmt.Errorf("%w: invalid pinned host", ErrInvalidProbeURL)
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return ProbeCSSResult{}, fmt.Errorf("%w: raw IP not allowed as pinned host", ErrInvalidProbeURL)
	}
	if len(rawURLs) > MaxCSSFiles {
		return ProbeCSSResult{}, fmt.Errorf("%w: at most %d CSS files allowed", ErrInvalidProbeURL, MaxCSSFiles)
	}

	// Validate all URLs before acquiring the probe slot.
	for _, raw := range rawURLs {
		_, uHost, _, err := validateProbeURL(raw)
		if err != nil {
			return ProbeCSSResult{}, err
		}
		if uHost != host {
			return ProbeCSSResult{}, fmt.Errorf("%w: CSS URL host %q != pinned host %q", ErrInvalidProbeURL, uHost, host)
		}
	}

	if err := p.acquire(); err != nil {
		return ProbeCSSResult{}, err
	}
	defer p.release()

	pctx, cancel := context.WithTimeout(ctx, ProbeTotalTimeout)
	defer cancel()

	out := make([]StylesheetResult, 0, len(rawURLs))
	remaining := int64(MaxTotalCSSBytes)
	jsonUsed := 32 // {"stylesheets":[]}
	for _, raw := range rawURLs {
		if remaining <= 0 || jsonUsed >= MaxJSONBudgetBytes {
			break
		}
		finalURL, _, _, body, trunc, err := p.fetchWithRedirects(pctx, raw, remaining, host)
		if err != nil {
			if errors.Is(err, ErrSSRFBlocked) {
				return ProbeCSSResult{}, err
			}
			continue
		}
		remaining -= int64(len(body))
		cleanURL := sanitizeText(finalURL)
		entryOverhead := jsonEncodedLen(cleanURL) + 64
		avail := MaxJSONBudgetBytes - jsonUsed - entryOverhead
		if avail <= 2 {
			break
		}
		trimmed, jsonTrunc := truncateToJSONBudget(body, avail)
		if jsonTrunc {
			trunc = true
		}
		jsonUsed += entryOverhead + jsonEncodedLen(trimmed)
		out = append(out, StylesheetResult{
			URL:       cleanURL,
			Content:   trimmed,
			Truncated: trunc,
		})
	}
	return ProbeCSSResult{Stylesheets: out}, nil
}
