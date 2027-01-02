package ipc

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"co.directroute/daemon/internal/capture"
	"co.directroute/daemon/internal/darwin"
	"co.directroute/daemon/internal/egress"
	"co.directroute/daemon/internal/logbuf"
	"co.directroute/daemon/internal/policy"
)

type Handler interface {
	GetStatus(ctx context.Context) DaemonStatus
	Enable(ctx context.Context, rules []policy.Rule, blockDoH, strictUnlisted bool) (DaemonStatus, error)
	Disable(ctx context.Context) (DaemonStatus, error)
	ApplyRules(ctx context.Context, rules []policy.Rule, blockDoH bool) (DaemonStatus, error)
	GetLogs(ctx context.Context, limit int) DaemonLogsResult
	SelfUninstall(ctx context.Context, removeUserData bool) (DaemonUninstallResult, error)
}

const (
	MaxEventSubscribers = 8
	eventWriteTimeout   = 2 * time.Second

	MaxProbesPerMinute   = 10
	MaxCapturesPerMinute = 4
)

// ProbeHandler is optionally implemented by Handler implementations supporting
// hardened Stage 1 direct probes (probe_direct_url / probe_direct_same_host_css).
type ProbeHandler interface {
	ProbeDirectURL(ctx context.Context, rawURL string) (egress.ProbeResult, error)
	ProbeDirectSameHostCSS(ctx context.Context, host string, urls []string) (egress.ProbeCSSResult, error)
}

// CaptureHandler is optionally implemented by Handler implementations supporting
// Stage 2 passive live capture (start_capture / poll_capture / stop_capture).
type CaptureHandler interface {
	StartCapture(ctx context.Context, cfg capture.StartConfig) (capture.StartResult, error)
	PollCapture(ctx context.Context) capture.PollResult
	StopCapture(ctx context.Context) capture.PollResult
}

// CaptureSessionHandler is optionally implemented alongside CaptureHandler to
// enforce session_id matching on poll_capture / stop_capture so stale clients
// cannot poll-refresh or terminate a newer capture session.
type CaptureSessionHandler interface {
	PollCaptureSession(ctx context.Context, sessionID string) (capture.PollResult, error)
	StopCaptureSession(ctx context.Context, sessionID string) (capture.PollResult, error)
}

func sanitizeLogField(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c == 0x7f {
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

type slidingRateLimiter struct {
	mu     sync.Mutex
	max    int
	window time.Duration
	hits   []time.Time
}

func newSlidingRateLimiter(max int, window time.Duration) *slidingRateLimiter {
	return &slidingRateLimiter{max: max, window: window}
}

func (l *slidingRateLimiter) allow(now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	cutoff := now.Add(-l.window)
	keep := l.hits[:0]
	for _, t := range l.hits {
		if t.After(cutoff) {
			keep = append(keep, t)
		}
	}
	l.hits = keep
	if len(l.hits) >= l.max {
		return false
	}
	l.hits = append(l.hits, now)
	return true
}

// UIActivityHandler is optionally implemented by Handler implementations that
// adjust background polling cadence based on whether a UI window/popover is open.
type UIActivityHandler interface {
	SetUIActive(ctx context.Context, active bool)
}

// RuntimeOptions carries optional v1.2.0/v1.2.1/v1.3.0 runtime settings passed on enable/apply_rules.
type RuntimeOptions struct {
	StrictKillSwitch           *bool
	CustomProxyPort            *int
	CustomDoHURL               *string
	CustomDoTHost              *string
	CustomDoHBootstrapIP       *string
	VPNBypassDomains           []string
	VPNBypassScanOK            *bool
	DiscoveredVPNBypassDomains []string
	ExcludedApps               []ExcludedAppDTO
	VPNDNSMode                 *string
}

// AppLifecycleHintHandler is optionally implemented by Handler implementations
// that process per-app launch/exit hints from NSWorkspace (app_lifecycle_hint RPC).
type AppLifecycleHintHandler interface {
	HandleAppLifecycleHint(pid int, bundlePath string, launched bool)
}

// KillSwitchPauseHandler is optionally implemented by Handler implementations
// that support temporary fail-closed pauses (pause_kill_switch RPC).
type KillSwitchPauseHandler interface {
	PauseKillSwitch(ctx context.Context, durationSeconds int) (DaemonStatus, error)
}

// RuntimeOptionsHandler is optionally implemented by Handler implementations that
// consume v1.2.0 runtime settings (strictKillSwitch, customProxyPort, custom DoH/DoT).
type RuntimeOptionsHandler interface {
	ApplyRuntimeOptions(ctx context.Context, opts RuntimeOptions) error
}

func validateRuntimeOptions(opts RuntimeOptions) error {
	if opts.CustomProxyPort != nil {
		p := *opts.CustomProxyPort
		if p < 1 || p > 65535 {
			return fmt.Errorf("customProxyPort must be between 1 and 65535 (got %d)", p)
		}
	}
	if opts.CustomDoHURL != nil {
		raw := strings.TrimSpace(*opts.CustomDoHURL)
		if raw != "" {
			u, err := url.Parse(raw)
			if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Host == "" {
				return fmt.Errorf("customDoHURL must be a valid https:// URL")
			}
		}
	}
	if opts.CustomDoHBootstrapIP != nil {
		raw := strings.TrimSpace(*opts.CustomDoHBootstrapIP)
		if raw != "" {
			if _, err := netip.ParseAddr(raw); err != nil {
				return fmt.Errorf("customDoHBootstrapIP must be a valid IP literal: %w", err)
			}
		}
	}
	if opts.VPNDNSMode != nil {
		raw := strings.TrimSpace(*opts.VPNDNSMode)
		if raw != "" && raw != "realIP" && raw != "fakeIP" {
			return fmt.Errorf("vpnDNSMode must be \"realIP\" or \"fakeIP\" (got %q)", raw)
		}
	}
	return nil
}

type subscriber struct {
	ch     chan DaemonStatus
	lastFP string
}

type rawRequest struct {
	ID     string          `json:"id"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params"`
}

type Server struct {
	socketPath string
	authCfg    darwin.PeerAuthConfig
	handler    Handler
	logs       *logbuf.Buffer

	mu       sync.Mutex
	listener net.Listener
	closeCh  chan struct{}
	closed   bool
	wg       sync.WaitGroup

	subMu sync.Mutex
	subs  map[*subscriber]struct{}

	probeLimiter   *slidingRateLimiter
	captureLimiter *slidingRateLimiter
	probeInFlight  atomic.Bool
}

func NewServer(socketPath string, authCfg darwin.PeerAuthConfig, handler Handler, logs *logbuf.Buffer) *Server {
	if socketPath == "" {
		socketPath = DefaultSocketPath
	}
	return &Server{
		socketPath:     socketPath,
		authCfg:        authCfg,
		handler:        handler,
		logs:           logs,
		closeCh:        make(chan struct{}),
		subs:           make(map[*subscriber]struct{}),
		probeLimiter:   newSlidingRateLimiter(MaxProbesPerMinute, time.Minute),
		captureLimiter: newSlidingRateLimiter(MaxCapturesPerMinute, time.Minute),
	}
}

func (s *Server) Start(ctx context.Context) error {
	dir := filepath.Dir(s.socketPath)
	if info, err := os.Lstat(dir); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing symlinked socket directory %s", dir)
		}
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("mkdir %s: %w", dir, err)
	}
	_ = os.Chmod(dir, 0o755)
	_ = os.Remove(s.socketPath)

	ln, err := net.Listen("unix", s.socketPath)
	if err != nil {
		return fmt.Errorf("listen %s: %w", s.socketPath, err)
	}
	if err := os.Chmod(s.socketPath, 0o666); err != nil {
		_ = ln.Close()
		return fmt.Errorf("chmod %s: %w", s.socketPath, err)
	}

	s.mu.Lock()
	s.listener = ln
	s.mu.Unlock()

	s.wg.Add(1)
	go s.acceptLoop(ctx, ln)
	return nil
}

func (s *Server) Stop() {
	s.mu.Lock()
	ln := s.listener
	s.listener = nil
	if !s.closed {
		s.closed = true
		close(s.closeCh)
	}
	s.mu.Unlock()
	if ln != nil {
		_ = ln.Close()
	}
	s.wg.Wait()
	_ = os.Remove(s.socketPath)
}

func (s *Server) SubscriberCount() int {
	s.subMu.Lock()
	n := len(s.subs)
	s.subMu.Unlock()
	return n
}

func statusFingerprint(st DaemonStatus) string {
	st.UptimeSeconds = nil
	b, err := json.Marshal(st)
	if err != nil {
		return ""
	}
	return string(b)
}

// BroadcastStatus pushes a status update to all connected event subscribers
// whose last sent snapshot differs (ignoring UptimeSeconds). Delivery is
// strictly non-blocking and coalesces slow consumers to the latest snapshot so
// packet routing and reconciliation can never stall.
func (s *Server) BroadcastStatus(st DaemonStatus) {
	s.subMu.Lock()
	if len(s.subs) == 0 {
		s.subMu.Unlock()
		return
	}
	fp := statusFingerprint(st)
	for sub := range s.subs {
		if fp != "" && fp == sub.lastFP {
			continue
		}
		sub.lastFP = fp
		select {
		case sub.ch <- st:
		default:
			// Slow consumer: drop stale buffered state and enqueue latest.
			select {
			case <-sub.ch:
			default:
			}
			select {
			case sub.ch <- st:
			default:
			}
		}
	}
	s.subMu.Unlock()
}

func (s *Server) acceptLoop(ctx context.Context, ln net.Listener) {
	defer s.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			s.handleConn(ctx, c)
		}(conn)
	}
}

func (s *Server) handleConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))

	peerID, err := darwin.VerifyPeerConn(conn, s.authCfg)
	if err != nil {
		if s.logs != nil {
			s.logs.Warn("ipc", "rejected unauthorized peer: %v", err)
		}
		return
	}
	_ = peerID

	line, err := readFrame(conn, MaxFrameBytes)
	if err != nil {
		if errors.Is(err, errFrameTooLarge) {
			writeResponse(conn, Response{
				OK:    false,
				Error: &ErrorPayload{Code: "frame_too_large", Message: "IPC frame exceeds 1 MiB limit"},
			})
		}
		return
	}

	var req rawRequest
	if err := json.Unmarshal(line, &req); err != nil {
		writeResponse(conn, Response{
			OK:    false,
			Error: &ErrorPayload{Code: "invalid_json", Message: "Malformed JSON request"},
		})
		return
	}

	if req.Method == "subscribe_events" {
		s.handleSubscribe(ctx, conn, req.ID)
		return
	}

	resp := s.dispatch(ctx, req)
	writeResponse(conn, resp)
}

func (s *Server) handleSubscribe(ctx context.Context, conn net.Conn, reqID string) {
	sub := &subscriber{
		ch: make(chan DaemonStatus, 1),
	}

	s.subMu.Lock()
	if len(s.subs) >= MaxEventSubscribers {
		s.subMu.Unlock()
		writeResponse(conn, errResp(reqID, "too_many_subscribers", "Maximum concurrent event subscribers reached"))
		return
	}
	s.subs[sub] = struct{}{}
	s.subMu.Unlock()

	defer func() {
		s.subMu.Lock()
		delete(s.subs, sub)
		s.subMu.Unlock()
	}()

	// Clear connect/auth deadline; per-write deadlines guard against stalled readers.
	_ = conn.SetDeadline(time.Time{})

	initial := s.handler.GetStatus(ctx)
	fp := statusFingerprint(initial)
	s.subMu.Lock()
	sub.lastFP = fp
	// Drain any stale pre-snapshot update that matches initial.
	select {
	case pending := <-sub.ch:
		if statusFingerprint(pending) != fp {
			sub.ch <- pending
		}
	default:
	}
	s.subMu.Unlock()

	if err := writeJSONLine(conn, Response{ID: reqID, OK: true, Result: initial}, eventWriteTimeout); err != nil {
		return
	}

	// Detect client close / EOF immediately without polling.
	peerClosed := make(chan struct{})
	go func() {
		defer close(peerClosed)
		var b [1]byte
		for {
			if _, err := conn.Read(b[:]); err != nil {
				return
			}
		}
	}()
	defer func() {
		_ = conn.Close()
		<-peerClosed
	}()

	for {
		select {
		case <-ctx.Done():
			return
		case <-s.closeCh:
			return
		case <-peerClosed:
			return
		case st := <-sub.ch:
			ev := Event{Event: "status", Status: &st}
			if err := writeJSONLine(conn, ev, eventWriteTimeout); err != nil {
				return
			}
		}
	}
}

var errFrameTooLarge = errors.New("frame exceeds max size")

func readFrame(r io.Reader, maxBytes int) ([]byte, error) {
	br := bufio.NewReaderSize(io.LimitReader(r, int64(maxBytes)+1), 4096)
	line, err := br.ReadBytes('\n')
	if len(line) > maxBytes {
		return nil, errFrameTooLarge
	}
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	line = bytes.TrimSpace(line)
	if len(line) == 0 {
		return nil, io.EOF
	}
	return line, nil
}

func writeResponse(w io.Writer, resp Response) {
	b, err := json.Marshal(resp)
	if err != nil {
		return
	}
	b = append(b, '\n')
	_, _ = w.Write(b)
}

func writeJSONLine(conn net.Conn, v any, timeout time.Duration) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if timeout > 0 {
		_ = conn.SetWriteDeadline(time.Now().Add(timeout))
	}
	_, err = conn.Write(b)
	return err
}

func normalizeWireRules(in []WireRule) ([]policy.Rule, error) {
	if len(in) > MaxRules {
		return nil, fmt.Errorf("rule count %d exceeds maximum %d", len(in), MaxRules)
	}
	out := make([]policy.Rule, 0, len(in))
	for _, w := range in {
		if len(strings.TrimSpace(w.Target)) > MaxTargetBytes {
			return nil, fmt.Errorf("rule target exceeds %d bytes", MaxTargetBytes)
		}
		nr, err := policy.ValidateAndNormalizeRule(w.ToPolicyRule())
		if err != nil {
			return nil, err
		}
		out = append(out, nr)
	}
	return out, nil
}

func (s *Server) dispatch(ctx context.Context, req rawRequest) Response {
	switch req.Method {
	case "get_status":
		st := s.handler.GetStatus(ctx)
		return Response{ID: req.ID, OK: true, Result: st}

	case "enable":
		var p EnableParams
		if len(req.Params) > 0 {
			if err := json.Unmarshal(req.Params, &p); err != nil {
				return errResp(req.ID, "invalid_params", err.Error())
			}
		}
		rules, err := normalizeWireRules(p.Rules)
		if err != nil {
			return errResp(req.ID, "invalid_rules", err.Error())
		}
		opts := RuntimeOptions{
			StrictKillSwitch:           p.StrictKillSwitch,
			CustomProxyPort:            p.CustomProxyPort,
			CustomDoHURL:               p.CustomDoHURL,
			CustomDoTHost:              p.CustomDoTHost,
			CustomDoHBootstrapIP:       p.CustomDoHBootstrapIP,
			VPNBypassDomains:           p.VPNBypassDomains,
			VPNBypassScanOK:            p.VPNBypassScanOK,
			DiscoveredVPNBypassDomains: p.DiscoveredVPNBypassDomains,
			ExcludedApps:               p.ExcludedApps,
			VPNDNSMode:                 p.VPNDNSMode,
		}
		if err := validateRuntimeOptions(opts); err != nil {
			return errResp(req.ID, "invalid_params", err.Error())
		}
		if oh, ok := s.handler.(RuntimeOptionsHandler); ok {
			if err := oh.ApplyRuntimeOptions(ctx, opts); err != nil {
				return errResp(req.ID, "invalid_params", err.Error())
			}
		}
		st, err := s.handler.Enable(ctx, rules, p.BlockDoH, p.StrictUnlisted)
		if err != nil {
			return errResp(req.ID, "enable_failed", err.Error())
		}
		s.BroadcastStatus(st)
		return Response{ID: req.ID, OK: true, Result: st}

	case "disable":
		// Detach teardown onto an independent context so a GUI quit timeout (e.g. 1.5s)
		// never aborts route/DNS cleanup mid-way.
		disableCtx, disableCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer disableCancel()
		st, err := s.handler.Disable(disableCtx)
		if err != nil {
			return errResp(req.ID, "disable_failed", err.Error())
		}
		s.BroadcastStatus(st)
		return Response{ID: req.ID, OK: true, Result: st}

	case "apply_rules":
		var p ApplyRulesParams
		if len(req.Params) > 0 {
			if err := json.Unmarshal(req.Params, &p); err != nil {
				return errResp(req.ID, "invalid_params", err.Error())
			}
		}
		rules, err := normalizeWireRules(p.Rules)
		if err != nil {
			return errResp(req.ID, "invalid_rules", err.Error())
		}
		opts := RuntimeOptions{
			StrictKillSwitch:           p.StrictKillSwitch,
			CustomProxyPort:            p.CustomProxyPort,
			CustomDoHURL:               p.CustomDoHURL,
			CustomDoTHost:              p.CustomDoTHost,
			CustomDoHBootstrapIP:       p.CustomDoHBootstrapIP,
			VPNBypassDomains:           p.VPNBypassDomains,
			VPNBypassScanOK:            p.VPNBypassScanOK,
			DiscoveredVPNBypassDomains: p.DiscoveredVPNBypassDomains,
			ExcludedApps:               p.ExcludedApps,
			VPNDNSMode:                 p.VPNDNSMode,
		}
		if err := validateRuntimeOptions(opts); err != nil {
			return errResp(req.ID, "invalid_params", err.Error())
		}
		if oh, ok := s.handler.(RuntimeOptionsHandler); ok {
			if err := oh.ApplyRuntimeOptions(ctx, opts); err != nil {
				return errResp(req.ID, "invalid_params", err.Error())
			}
		}
		st, err := s.handler.ApplyRules(ctx, rules, p.BlockDoH)
		if err != nil {
			return errResp(req.ID, "apply_rules_failed", err.Error())
		}
		s.BroadcastStatus(st)
		return Response{ID: req.ID, OK: true, Result: st}

	case "set_ui_active":
		var p SetUIActiveParams
		if len(req.Params) > 0 {
			if err := json.Unmarshal(req.Params, &p); err != nil {
				return errResp(req.ID, "invalid_params", err.Error())
			}
		}
		if uh, ok := s.handler.(UIActivityHandler); ok {
			uh.SetUIActive(ctx, p.Active)
		}
		st := s.handler.GetStatus(ctx)
		return Response{ID: req.ID, OK: true, Result: st}

	case "get_logs":
		p := GetLogsParams{Limit: 200}
		if len(req.Params) > 0 {
			if err := json.Unmarshal(req.Params, &p); err != nil {
				return errResp(req.ID, "invalid_params", err.Error())
			}
		}
		if p.Limit <= 0 {
			p.Limit = 200
		}
		if p.Limit > 1000 {
			p.Limit = 1000
		}
		return Response{ID: req.ID, OK: true, Result: s.handler.GetLogs(ctx, p.Limit)}

	case "pause_kill_switch":
		p := PauseKillSwitchParams{DurationSeconds: 60}
		if len(req.Params) > 0 {
			if err := json.Unmarshal(req.Params, &p); err != nil {
				return errResp(req.ID, "invalid_params", err.Error())
			}
		}
		if p.DurationSeconds <= 0 {
			p.DurationSeconds = 60
		}
		if p.DurationSeconds > 300 {
			p.DurationSeconds = 300
		}
		ph, ok := s.handler.(KillSwitchPauseHandler)
		if !ok {
			return errResp(req.ID, "unsupported", "pause_kill_switch is not supported")
		}
		pauseCtx, pauseCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer pauseCancel()
		st, err := ph.PauseKillSwitch(pauseCtx, p.DurationSeconds)
		if err != nil {
			return errResp(req.ID, "pause_failed", err.Error())
		}
		s.BroadcastStatus(st)
		return Response{ID: req.ID, OK: true, Result: st}

	case "app_lifecycle_hint":
		var p AppLifecycleHintParams
		if len(req.Params) > 0 {
			if err := json.Unmarshal(req.Params, &p); err != nil {
				return errResp(req.ID, "invalid_params", err.Error())
			}
		}
		if ah, ok := s.handler.(AppLifecycleHintHandler); ok {
			ah.HandleAppLifecycleHint(p.PID, p.BundlePath, p.Launched)
		}
		return Response{ID: req.ID, OK: true, Result: map[string]bool{"ok": true}}

	case "probe_direct_url":
		var p ProbeDirectURLParams
		if len(req.Params) > 0 {
			if err := json.Unmarshal(req.Params, &p); err != nil {
				return errResp(req.ID, "invalid_params", err.Error())
			}
		}
		ph, ok := s.handler.(ProbeHandler)
		if !ok {
			return errResp(req.ID, "unsupported", "probe_direct_url is not supported")
		}
		if !s.probeLimiter.allow(time.Now()) {
			if s.logs != nil {
				s.logs.Warn("audit", "probe_direct_url rate limited")
			}
			return errResp(req.ID, "rate_limited", "probe rate limit exceeded (max 10/min)")
		}
		if !s.probeInFlight.CompareAndSwap(false, true) {
			return errResp(req.ID, "probe_busy", "another direct probe is already running")
		}
		defer s.probeInFlight.Store(false)

		if s.logs != nil {
			s.logs.Info("audit", "probe_direct_url requested")
		}
		probeCtx, probeCancel := context.WithTimeout(ctx, egress.ProbeTotalTimeout+time.Second)
		defer probeCancel()
		res, err := ph.ProbeDirectURL(probeCtx, p.URL)
		if err != nil {
			if errors.Is(err, egress.ErrProbeBusy) {
				return errResp(req.ID, "probe_busy", err.Error())
			}
			if errors.Is(err, egress.ErrSSRFBlocked) {
				if s.logs != nil {
					s.logs.Warn("audit", "probe_direct_url SSRF blocked: %v", err)
				}
				return errResp(req.ID, "ssrf_blocked", err.Error())
			}
			return errResp(req.ID, "probe_failed", err.Error())
		}
		return Response{ID: req.ID, OK: true, Result: res}

	case "probe_direct_same_host_css":
		var p ProbeDirectSameHostCSSParams
		if len(req.Params) > 0 {
			if err := json.Unmarshal(req.Params, &p); err != nil {
				return errResp(req.ID, "invalid_params", err.Error())
			}
		}
		ph, ok := s.handler.(ProbeHandler)
		if !ok {
			return errResp(req.ID, "unsupported", "probe_direct_same_host_css is not supported")
		}
		if !s.probeLimiter.allow(time.Now()) {
			if s.logs != nil {
				s.logs.Warn("audit", "probe_direct_same_host_css rate limited")
			}
			return errResp(req.ID, "rate_limited", "probe rate limit exceeded (max 10/min)")
		}
		if !s.probeInFlight.CompareAndSwap(false, true) {
			return errResp(req.ID, "probe_busy", "another direct probe is already running")
		}
		defer s.probeInFlight.Store(false)

		if s.logs != nil {
			s.logs.Info("audit", "probe_direct_same_host_css host=%s count=%d", sanitizeLogField(p.Host), len(p.URLs))
		}
		probeCtx, probeCancel := context.WithTimeout(ctx, egress.ProbeTotalTimeout+time.Second)
		defer probeCancel()
		res, err := ph.ProbeDirectSameHostCSS(probeCtx, p.Host, p.URLs)
		if err != nil {
			if errors.Is(err, egress.ErrProbeBusy) {
				return errResp(req.ID, "probe_busy", err.Error())
			}
			if errors.Is(err, egress.ErrSSRFBlocked) {
				return errResp(req.ID, "ssrf_blocked", err.Error())
			}
			return errResp(req.ID, "probe_failed", err.Error())
		}
		return Response{ID: req.ID, OK: true, Result: res}

	case "start_capture":
		var p StartCaptureParams
		if len(req.Params) > 0 {
			if err := json.Unmarshal(req.Params, &p); err != nil {
				return errResp(req.ID, "invalid_params", err.Error())
			}
		}
		ch, ok := s.handler.(CaptureHandler)
		if !ok {
			return errResp(req.ID, "unsupported", "start_capture is not supported")
		}
		if !s.captureLimiter.allow(time.Now()) {
			if s.logs != nil {
				s.logs.Warn("audit", "start_capture rate limited")
			}
			return errResp(req.ID, "rate_limited", "capture rate limit exceeded (max 4/min)")
		}
		if s.logs != nil {
			s.logs.Info("audit", "start_capture host=%s duration=%d baseline=%d tempApex=%v", sanitizeLogField(p.TargetHost), p.DurationSec, p.BaselineSec, p.TempApexDirect)
		}
		res, err := ch.StartCapture(ctx, capture.StartConfig{
			TargetHost:     p.TargetHost,
			DurationSec:    p.DurationSec,
			BaselineSec:    p.BaselineSec,
			TempApexDirect: p.TempApexDirect,
		})
		if err != nil {
			if errors.Is(err, capture.ErrSessionActive) {
				return errResp(req.ID, "capture_active", err.Error())
			}
			return errResp(req.ID, "capture_failed", err.Error())
		}
		return Response{ID: req.ID, OK: true, Result: res}

	case "poll_capture":
		var p CaptureSessionParams
		if len(req.Params) > 0 {
			if err := json.Unmarshal(req.Params, &p); err != nil {
				return errResp(req.ID, "invalid_params", err.Error())
			}
		}
		ch, ok := s.handler.(CaptureHandler)
		if !ok {
			return errResp(req.ID, "unsupported", "poll_capture is not supported")
		}
		if p.SessionID != "" {
			if csh, ok := s.handler.(CaptureSessionHandler); ok {
				res, err := csh.PollCaptureSession(ctx, p.SessionID)
				if err != nil {
					if errors.Is(err, capture.ErrSessionMismatch) {
						return errResp(req.ID, "session_mismatch", err.Error())
					}
					return errResp(req.ID, "capture_failed", err.Error())
				}
				return Response{ID: req.ID, OK: true, Result: res}
			}
			return errResp(req.ID, "session_mismatch", "session_id validation not supported by handler")
		}
		return Response{ID: req.ID, OK: true, Result: ch.PollCapture(ctx)}

	case "stop_capture":
		var p CaptureSessionParams
		if len(req.Params) > 0 {
			if err := json.Unmarshal(req.Params, &p); err != nil {
				return errResp(req.ID, "invalid_params", err.Error())
			}
		}
		ch, ok := s.handler.(CaptureHandler)
		if !ok {
			return errResp(req.ID, "unsupported", "stop_capture is not supported")
		}
		if s.logs != nil {
			s.logs.Info("audit", "stop_capture requested")
		}
		if p.SessionID != "" {
			if csh, ok := s.handler.(CaptureSessionHandler); ok {
				res, err := csh.StopCaptureSession(ctx, p.SessionID)
				if err != nil {
					if errors.Is(err, capture.ErrSessionMismatch) {
						return errResp(req.ID, "session_mismatch", err.Error())
					}
					return errResp(req.ID, "capture_failed", err.Error())
				}
				return Response{ID: req.ID, OK: true, Result: res}
			}
			return errResp(req.ID, "session_mismatch", "session_id validation not supported by handler")
		}
		return Response{ID: req.ID, OK: true, Result: ch.StopCapture(ctx)}

	case "self_uninstall":
		var p SelfUninstallParams
		if len(req.Params) > 0 {
			if err := json.Unmarshal(req.Params, &p); err != nil {
				return errResp(req.ID, "invalid_params", err.Error())
			}
		}
		res, err := s.handler.SelfUninstall(ctx, p.RemoveUserData)
		if err != nil {
			return errResp(req.ID, "uninstall_failed", err.Error())
		}
		return Response{ID: req.ID, OK: true, Result: res}

	default:
		return errResp(req.ID, "unknown_method", "Unsupported RPC method: "+req.Method)
	}
}

func errResp(id, code, msg string) Response {
	return Response{
		ID:    id,
		OK:    false,
		Error: &ErrorPayload{Code: code, Message: msg},
	}
}
