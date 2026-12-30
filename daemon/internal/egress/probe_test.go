package egress

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestIsBlockedProbeIP(t *testing.T) {
	blocked := []string{
		"0.0.0.0",
		"0.1.2.3",
		"10.0.0.1",
		"100.64.0.1",
		"127.0.0.1",
		"169.254.169.254",
		"172.16.0.1",
		"192.0.0.1",
		"192.0.2.1",
		"192.168.1.1",
		"198.18.0.1",
		"198.51.100.1",
		"203.0.113.1",
		"224.0.0.1",
		"240.0.0.1",
		"::",
		"::1",
		"::ffff:127.0.0.1",
		"::ffff:169.254.169.254",
		"64:ff9b::127.0.0.1",
		"100::1",
		"2001:db8::1",
		"fc00::1",
		"fd12:3456::1",
		"fe80::1",
		"ff02::1",
	}
	for _, s := range blocked {
		ip := netip.MustParseAddr(s)
		if !IsBlockedProbeIP(ip) {
			t.Fatalf("expected IP %s to be blocked by SSRF policy", s)
		}
	}

	allowed := []string{
		"1.1.1.1",
		"8.8.8.8",
		"185.143.234.120",
		"2606:4700:4700::1111",
	}
	for _, s := range allowed {
		ip := netip.MustParseAddr(s)
		if IsBlockedProbeIP(ip) {
			t.Fatalf("expected public IP %s to be allowed", s)
		}
	}
}

func TestValidateProbeURLRejections(t *testing.T) {
	bad := []string{
		"",
		"ftp://example.com/",
		"http://user:pass@example.com/",
		"http://example.com/\r\nX-Injected: 1",
		"http://1.2.3.4/",
		"http://[::1]/",
		"http://printer.local/",
		"http://localhost/",
		"http://intranet/",
		"http://example.com:8080/",
		"https://example.com:8443/",
	}
	for _, u := range bad {
		if _, _, _, err := validateProbeURL(u); err == nil {
			t.Fatalf("expected URL %q to be rejected", u)
		}
	}
}

func pipeHTTPResponder(t *testing.T, rawResp []byte) ProbeDialFunc {
	t.Helper()
	return func(_ context.Context, _ netip.AddrPort, _ time.Duration) (net.Conn, error) {
		c, s := net.Pipe()
		go func() {
			defer s.Close()
			buf := make([]byte, 4096)
			_, _ = s.Read(buf)
			_, _ = s.Write(rawResp)
		}()
		return c, nil
	}
}

func TestProbeDNSRebindingBlocked(t *testing.T) {
	var calls atomic.Int32
	resolveFn := func(_ context.Context, _ string) ([]netip.Addr, error) {
		if calls.Add(1) == 1 {
			return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
		}
		// Rebind to loopback on redirect hop.
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	resp := []byte("HTTP/1.1 302 Found\r\nLocation: http://www.example.com/next\r\nContent-Length: 0\r\n\r\n")
	p := NewProber(pipeHTTPResponder(t, resp), resolveFn)

	_, err := p.ProbeHTML(context.Background(), "http://example.com/")
	if !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("expected ErrSSRFBlocked on DNS rebinding redirect, got %v", err)
	}
}

func TestProbeCrossHostRedirectForbidden(t *testing.T) {
	resolveFn := func(_ context.Context, _ string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
	}
	resp := []byte("HTTP/1.1 302 Found\r\nLocation: http://evil.example.org/\r\nContent-Length: 0\r\n\r\n")
	p := NewProber(pipeHTTPResponder(t, resp), resolveFn)

	_, err := p.ProbeHTML(context.Background(), "http://example.com/")
	if err == nil || !strings.Contains(err.Error(), "cross-host redirect") {
		t.Fatalf("expected cross-host redirect error, got %v", err)
	}
}

func TestProbeWWWToggleRedirectAllowed(t *testing.T) {
	var hop atomic.Int32
	resolveFn := func(_ context.Context, _ string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
	}
	dialFn := func(_ context.Context, _ netip.AddrPort, _ time.Duration) (net.Conn, error) {
		c, s := net.Pipe()
		go func() {
			defer s.Close()
			buf := make([]byte, 4096)
			_, _ = s.Read(buf)
			if hop.Add(1) == 1 {
				_, _ = s.Write([]byte("HTTP/1.1 301 Moved Permanently\r\nLocation: http://www.example.com/\r\nContent-Length: 0\r\n\r\n"))
			} else {
				_, _ = s.Write([]byte("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 14\r\n\r\n<html>ok</html>"))
			}
		}()
		return c, nil
	}
	p := NewProber(dialFn, resolveFn)
	res, err := p.ProbeHTML(context.Background(), "http://example.com/")
	if err != nil {
		t.Fatalf("expected www-toggle redirect to succeed, got %v", err)
	}
	if res.FinalURL != "http://www.example.com/" || res.StatusCode != 200 {
		t.Fatalf("unexpected ProbeResult: %+v", res)
	}
}

func TestProbeGzipBombTruncated(t *testing.T) {
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	// Write 1 MiB of highly compressible bytes (> MaxHTMLBytes = 384 KiB).
	chunk := bytes.Repeat([]byte("A"), 64*1024)
	for i := 0; i < 16; i++ {
		if _, err := gw.Write(chunk); err != nil {
			t.Fatalf("gzip write: %v", err)
		}
	}
	if err := gw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	payload := gzBuf.Bytes()
	header := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Encoding: gzip\r\nContent-Length: %d\r\n\r\n", len(payload))
	raw := append([]byte(header), payload...)

	resolveFn := func(_ context.Context, _ string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
	}
	p := NewProber(pipeHTTPResponder(t, raw), resolveFn)
	res, err := p.ProbeHTML(context.Background(), "http://example.com/")
	if err != nil {
		t.Fatalf("ProbeHTML gzip bomb: %v", err)
	}
	if !res.HTMLTruncated {
		t.Fatalf("expected HTMLTruncated=true for 1 MiB gzip bomb")
	}
	if len(res.HTML) != MaxHTMLBytes {
		t.Fatalf("expected len(HTML)=%d, got %d", MaxHTMLBytes, len(res.HTML))
	}
}

func TestProbeSameHostCSSValidation(t *testing.T) {
	resolveFn := func(_ context.Context, _ string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
	}
	p := NewProber(pipeHTTPResponder(t, []byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")), resolveFn)

	// Cross-host CSS URL rejected
	if _, err := p.ProbeSameHostCSS(context.Background(), "example.com", []string{"http://cdn.other.org/a.css"}); err == nil {
		t.Fatal("expected cross-host CSS URL to be rejected")
	}
	// >5 CSS files rejected
	six := []string{
		"http://example.com/1.css",
		"http://example.com/2.css",
		"http://example.com/3.css",
		"http://example.com/4.css",
		"http://example.com/5.css",
		"http://example.com/6.css",
	}
	if _, err := p.ProbeSameHostCSS(context.Background(), "example.com", six); err == nil {
		t.Fatal("expected >5 CSS files to be rejected")
	}
}
