package ipc

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"co.directroute/daemon/internal/capture"
	"co.directroute/daemon/internal/darwin"
	"co.directroute/daemon/internal/egress"
	"co.directroute/daemon/internal/logbuf"
	"co.directroute/daemon/internal/policy"
)

type mockHandler struct {
	mu       sync.Mutex
	status   DaemonStatus
	logs     *logbuf.Buffer
	uiActive atomic.Bool
}

func (m *mockHandler) GetStatus(context.Context) DaemonStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.status
}
func (m *mockHandler) Enable(_ context.Context, rules []policy.Rule, blockDoH, strict bool) (DaemonStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.status.Enabled = true
	m.status.State = StateArmed
	m.status.RuleCount = len(rules)
	m.status.BlockDoH = blockDoH
	m.status.StrictUnlisted = strict
	return m.status, nil
}
func (m *mockHandler) Disable(context.Context) (DaemonStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.status.Enabled = false
	m.status.State = StateStandby
	return m.status, nil
}
func (m *mockHandler) ApplyRules(_ context.Context, rules []policy.Rule, blockDoH bool) (DaemonStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.status.RuleCount = len(rules)
	m.status.BlockDoH = blockDoH
	return m.status, nil
}
func (m *mockHandler) GetLogs(_ context.Context, limit int) DaemonLogsResult {
	return DaemonLogsResult{Entries: m.logs.Tail(limit)}
}
func (m *mockHandler) SelfUninstall(_ context.Context, _ bool) (DaemonUninstallResult, error) {
	msg := "ok"
	return DaemonUninstallResult{Uninstalled: true, Message: &msg}, nil
}
func (m *mockHandler) SetUIActive(_ context.Context, active bool) {
	m.uiActive.Store(active)
}

func sendRPC(t *testing.T, sock string, payload []byte) Response {
	t.Helper()
	conn, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatalf("dial unix: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("write: %v", err)
	}
	line, err := bufio.NewReader(conn).ReadBytes('\n')
	if err != nil {
		t.Fatalf("read resp: %v", err)
	}
	var resp Response
	if err := json.Unmarshal(line, &resp); err != nil {
		t.Fatalf("unmarshal resp %q: %v", line, err)
	}
	return resp
}

func TestIPCAllMethodsAndValidation(t *testing.T) {
	logs := logbuf.New(50)
	logs.Info("test", "booted")
	h := &mockHandler{
		status: DaemonStatus{State: StateStandby, ActiveVPN: ActiveVPNInfo{Kind: VPNKindNone}},
		logs:   logs,
	}
	authCfg, err := darwin.ParsePinnedCDHash("DEV_UNPINNED", true)
	if err != nil {
		t.Fatalf("authCfg: %v", err)
	}
	dir1, err := os.MkdirTemp("", "dri")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir1) })
	sock := filepath.Join(dir1, "c.sock")
	srv := NewServer(sock, authCfg, h, logs)
	if err := srv.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Stop()

	// 1. enable with valid rules
	r1 := sendRPC(t, sock, []byte(`{"id":"1","method":"enable","params":{"rules":[{"id":"r1","target":"shaparak.ir","action":"direct","kind":"exact","enabled":true,"group":"Bank"}],"blockDoH":true,"strictUnlisted":false}}`+"\n"))
	if !r1.OK || r1.ID != "1" {
		t.Fatalf("enable failed: %+v", r1)
	}

	// 2. apply_rules rejects shell injection
	rBad := sendRPC(t, sock, []byte(`{"id":"2","method":"apply_rules","params":{"rules":[{"id":"r2","target":"foo.com;id","action":"direct","kind":"exact","enabled":true,"group":"G"}],"blockDoH":true}}`+"\n"))
	if rBad.OK || rBad.Error == nil || rBad.Error.Code != "invalid_rules" {
		t.Fatalf("expected invalid_rules rejection, got %+v", rBad)
	}

	// 3. get_status, get_logs, disable, self_uninstall
	r3 := sendRPC(t, sock, []byte(`{"id":"3","method":"get_status","params":{}}`+"\n"))
	if !r3.OK {
		t.Fatalf("get_status failed: %+v", r3)
	}
	r4 := sendRPC(t, sock, []byte(`{"id":"4","method":"get_logs","params":{"limit":10}}`+"\n"))
	if !r4.OK {
		t.Fatalf("get_logs failed: %+v", r4)
	}
	r5 := sendRPC(t, sock, []byte(`{"id":"5","method":"disable","params":{}}`+"\n"))
	if !r5.OK {
		t.Fatalf("disable failed: %+v", r5)
	}
	r6 := sendRPC(t, sock, []byte(`{"id":"6","method":"self_uninstall","params":{"removeUserData":false}}`+"\n"))
	if !r6.OK {
		t.Fatalf("self_uninstall failed: %+v", r6)
	}

	// 4. oversized frame > 1 MiB
	big := append(bytes.Repeat([]byte("a"), MaxFrameBytes+100), '\n')
	rBig := sendRPC(t, sock, big)
	if rBig.OK || rBig.Error == nil || rBig.Error.Code != "frame_too_large" {
		t.Fatalf("expected frame_too_large, got %+v", rBig)
	}
}

func TestIPCPeerAuthRejectsUnpinnedInProdMode(t *testing.T) {
	logs := logbuf.New(10)
	h := &mockHandler{logs: logs}
	pinCfg, err := darwin.ParsePinnedCDHash("0123456789abcdef0123456789abcdef01234567", false)
	if err != nil {
		t.Fatalf("ParsePinnedCDHash: %v", err)
	}
	dir2, err := os.MkdirTemp("", "drp")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir2) })
	sock := filepath.Join(dir2, "p.sock")
	srv := NewServer(sock, pinCfg, h, logs)
	if err := srv.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Stop()

	conn, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	_, _ = conn.Write([]byte(`{"id":"1","method":"get_status","params":{}}` + "\n"))
	buf := make([]byte, 128)
	n, err := conn.Read(buf)
	if n > 0 || err == nil {
		t.Fatalf("expected connection closed on auth failure, got n=%d err=%v", n, err)
	}
}

func TestIPCSubscribeEventsPushDedupeAndCap(t *testing.T) {
	logs := logbuf.New(20)
	up1 := 10
	h := &mockHandler{
		status: DaemonStatus{
			State:         StateStandby,
			ActiveVPN:     ActiveVPNInfo{Kind: VPNKindNone},
			UptimeSeconds: &up1,
		},
		logs: logs,
	}
	authCfg, err := darwin.ParsePinnedCDHash("DEV_UNPINNED", true)
	if err != nil {
		t.Fatalf("authCfg: %v", err)
	}
	dir, err := os.MkdirTemp("", "drev")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "ev.sock")
	srv := NewServer(sock, authCfg, h, logs)
	if err := srv.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Stop()

	// Subscribe client 1
	conn, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatalf("dial subscribe: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte(`{"id":"sub1","method":"subscribe_events","params":{}}` + "\n")); err != nil {
		t.Fatalf("write subscribe: %v", err)
	}
	br := bufio.NewReader(conn)
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	initLine, err := br.ReadBytes('\n')
	if err != nil {
		t.Fatalf("read initial snapshot: %v", err)
	}
	var initResp struct {
		ID     string       `json:"id"`
		OK     bool         `json:"ok"`
		Result DaemonStatus `json:"result"`
	}
	if err := json.Unmarshal(initLine, &initResp); err != nil || !initResp.OK || initResp.ID != "sub1" {
		t.Fatalf("bad initial subscribe response: %q err=%v", initLine, err)
	}
	if initResp.Result.State != StateStandby {
		t.Fatalf("expected initial standby, got %+v", initResp.Result)
	}

	// set_ui_active RPC toggles handler flag
	rUI := sendRPC(t, sock, []byte(`{"id":"u1","method":"set_ui_active","params":{"active":true}}`+"\n"))
	if !rUI.OK || !h.uiActive.Load() {
		t.Fatalf("set_ui_active(true) failed: resp=%+v active=%v", rUI, h.uiActive.Load())
	}

	// Broadcast identical state with only UptimeSeconds changed -> MUST be deduplicated
	up2 := 99
	same := initResp.Result
	same.UptimeSeconds = &up2
	srv.BroadcastStatus(same)
	_ = conn.SetReadDeadline(time.Now().Add(120 * time.Millisecond))
	if line, err := br.ReadBytes('\n'); err == nil {
		t.Fatalf("expected uptime-only change to be deduplicated, got %q", line)
	}

	// Broadcast DNS poison notice change -> delivered immediately
	notice := "ISP DNS poisoning detected"
	next := same
	next.DNSPoisonNotice = &notice
	next.PoisonedDomains = []string{"youtube.com"}
	srv.BroadcastStatus(next)

	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	evLine, err := br.ReadBytes('\n')
	if err != nil {
		t.Fatalf("read event push: %v", err)
	}
	var ev Event
	if err := json.Unmarshal(evLine, &ev); err != nil || ev.Event != "status" || ev.Status == nil {
		t.Fatalf("bad event frame: %q err=%v", evLine, err)
	}
	if ev.Status.DNSPoisonNotice == nil || *ev.Status.DNSPoisonNotice != notice {
		t.Fatalf("expected DNSPoisonNotice %q, got %+v", notice, ev.Status)
	}
	if len(ev.Status.PoisonedDomains) != 1 || ev.Status.PoisonedDomains[0] != "youtube.com" {
		t.Fatalf("expected PoisonedDomains [youtube.com], got %+v", ev.Status.PoisonedDomains)
	}

	// Slow consumer coalescing: push multiple updates without reading -> must never block
	for i := 0; i < 10; i++ {
		s := next
		s.RuleCount = i + 1
		srv.BroadcastStatus(s)
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	lastRuleCount := 0
	for lastRuleCount < 10 {
		coalescedLine, err := br.ReadBytes('\n')
		if err != nil {
			t.Fatalf("read coalesced event (last=%d): %v", lastRuleCount, err)
		}
		var cev Event
		if err := json.Unmarshal(coalescedLine, &cev); err != nil || cev.Status == nil {
			t.Fatalf("bad coalesced event frame: %q err=%v", coalescedLine, err)
		}
		if cev.Status.RuleCount <= lastRuleCount {
			t.Fatalf("expected monotonic RuleCount > %d, got %d", lastRuleCount, cev.Status.RuleCount)
		}
		lastRuleCount = cev.Status.RuleCount
	}

	// Concurrent subscriber cap (MaxEventSubscribers)
	var extraConns []net.Conn
	defer func() {
		for _, c := range extraConns {
			_ = c.Close()
		}
	}()
	for i := 1; i < MaxEventSubscribers; i++ {
		c, err := net.Dial("unix", sock)
		if err != nil {
			t.Fatalf("dial extra %d: %v", i, err)
		}
		extraConns = append(extraConns, c)
		_, _ = c.Write([]byte(`{"id":"ex","method":"subscribe_events","params":{}}` + "\n"))
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := bufio.NewReader(c).ReadBytes('\n'); err != nil {
			t.Fatalf("extra %d initial read failed: %v", i, err)
		}
	}
	rCap := sendRPC(t, sock, []byte(`{"id":"overflow","method":"subscribe_events","params":{}}`+"\n"))
	if rCap.OK || rCap.Error == nil || rCap.Error.Code != "too_many_subscribers" {
		t.Fatalf("expected too_many_subscribers, got %+v", rCap)
	}

	// Closing client removes subscriber cleanly
	_ = conn.Close()
	for _, c := range extraConns {
		_ = c.Close()
	}
	extraConns = nil
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && srv.SubscriberCount() > 0 {
		time.Sleep(20 * time.Millisecond)
	}
	if got := srv.SubscriberCount(); got != 0 {
		t.Fatalf("expected 0 subscribers after client close, got %d", got)
	}
}

type optionsMockHandler struct {
	mockHandler
	mu            sync.Mutex
	lastOpts      RuntimeOptions
	disableCtxErr error
	disableHasDL  bool
}

func (m *optionsMockHandler) ApplyRuntimeOptions(_ context.Context, opts RuntimeOptions) error {
	m.mu.Lock()
	m.lastOpts = opts
	m.mu.Unlock()
	return nil
}

func (m *optionsMockHandler) Disable(ctx context.Context) (DaemonStatus, error) {
	_, hasDL := ctx.Deadline()
	m.mu.Lock()
	m.disableCtxErr = ctx.Err()
	m.disableHasDL = hasDL
	m.mu.Unlock()
	return DaemonStatus{State: StateStandby, Enabled: false}, nil
}

func TestOptionalV120IPCFieldsValidationAndDetachedDisable(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "dr-ipc-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "c.sock")
	h := &optionsMockHandler{}
	srv := NewServer(sock, darwin.PeerAuthConfig{AllowDevUnpinnedInTest: true}, h, nil)
	ctx, cancel := context.WithCancel(context.Background())
	if err := srv.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Stop()

	// Invalid customDoHURL (http:// instead of https://) must be rejected.
	badURL := sendRPC(t, sock, []byte(`{"id":"1","method":"enable","params":{"rules":[],"blockDoH":true,"strictUnlisted":false,"customDoHURL":"http://1.1.1.1/dns-query"}}`+"\n"))
	if badURL.OK || badURL.Error == nil || badURL.Error.Code != "invalid_params" {
		t.Fatalf("expected invalid_params for http:// customDoHURL, got %+v", badURL)
	}

	// Invalid customProxyPort (0 / >65535) must be rejected.
	badPort := sendRPC(t, sock, []byte(`{"id":"2","method":"apply_rules","params":{"rules":[],"blockDoH":true,"customProxyPort":70000}}`+"\n"))
	if badPort.OK || badPort.Error == nil || badPort.Error.Code != "invalid_params" {
		t.Fatalf("expected invalid_params for customProxyPort=70000, got %+v", badPort)
	}

	// Valid optional v1.2.0 fields accepted & forwarded.
	okResp := sendRPC(t, sock, []byte(`{"id":"3","method":"enable","params":{"rules":[],"blockDoH":true,"strictUnlisted":false,"strictKillSwitch":true,"customProxyPort":10808,"customDoHURL":"https://1.1.1.1/dns-query","customDoTHost":"one.one.one.one","customDoHBootstrapIP":"1.1.1.1"}}`+"\n"))
	if !okResp.OK {
		t.Fatalf("expected valid v1.2.0 enable to succeed, got %+v", okResp)
	}
	h.mu.Lock()
	if h.lastOpts.StrictKillSwitch == nil || !*h.lastOpts.StrictKillSwitch {
		t.Fatalf("expected strictKillSwitch=true forwarded")
	}
	if h.lastOpts.CustomProxyPort == nil || *h.lastOpts.CustomProxyPort != 10808 {
		t.Fatalf("expected customProxyPort=10808 forwarded")
	}
	h.mu.Unlock()

	// Detached disable must still receive a live independent context with deadline even if server ctx is cancelled.
	cancel()
	resp := srv.dispatch(ctx, rawRequest{ID: "d", Method: "disable"})
	if !resp.OK {
		t.Fatalf("expected detached disable OK, got %+v", resp)
	}
	h.mu.Lock()
	if h.disableCtxErr != nil || !h.disableHasDL {
		t.Fatalf("expected detached disable ctx alive with deadline, got err=%v hasDL=%v", h.disableCtxErr, h.disableHasDL)
	}
	h.mu.Unlock()
}

type pauseMockHandler struct {
	optionsMockHandler
	pausedSec int
}

func (m *pauseMockHandler) PauseKillSwitch(_ context.Context, dur int) (DaemonStatus, error) {
	m.mu.Lock()
	m.pausedSec = dur
	m.mu.Unlock()
	return DaemonStatus{State: StateStandby, Enabled: false}, nil
}

func TestPauseKillSwitchAndVPNBypassDomainsIPC(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "dr-ipc-p-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "c.sock")

	h := &pauseMockHandler{}
	srv := NewServer(sock, darwin.PeerAuthConfig{AllowDevUnpinnedInTest: true}, h, nil)
	ctx := context.Background()
	if err := srv.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Stop()

	en := sendRPC(t, sock, []byte(`{"id":"b1","method":"enable","params":{"rules":[],"blockDoH":true,"strictUnlisted":false,"vpnBypassDomains":["us.v2server.arthemis1994.com"]}}`+"\n"))
	if !en.OK {
		t.Fatalf("expected enable with vpnBypassDomains OK, got %+v", en)
	}
	h.mu.Lock()
	if len(h.lastOpts.VPNBypassDomains) != 1 || h.lastOpts.VPNBypassDomains[0] != "us.v2server.arthemis1994.com" {
		t.Fatalf("expected vpnBypassDomains forwarded, got %v", h.lastOpts.VPNBypassDomains)
	}
	h.mu.Unlock()

	ps := sendRPC(t, sock, []byte(`{"id":"p1","method":"pause_kill_switch","params":{"durationSeconds":60}}`+"\n"))
	if !ps.OK {
		t.Fatalf("expected pause_kill_switch OK, got %+v", ps)
	}
	h.mu.Lock()
	if h.pausedSec != 60 {
		t.Fatalf("expected pausedSec=60, got %d", h.pausedSec)
	}
	h.mu.Unlock()
}

type appHintMockHandler struct {
	optionsMockHandler
	mu         sync.Mutex
	lastPID    int
	lastBundle string
	lastLaunch bool
	called     int
}

func (m *appHintMockHandler) HandleAppLifecycleHint(pid int, bundlePath string, launched bool) {
	m.mu.Lock()
	m.lastPID = pid
	m.lastBundle = bundlePath
	m.lastLaunch = launched
	m.called++
	m.mu.Unlock()
}

func TestExcludedAppsAndLifecycleHintIPC(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "dr-ipc-app-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "c.sock")

	h := &appHintMockHandler{}
	srv := NewServer(sock, darwin.PeerAuthConfig{AllowDevUnpinnedInTest: true}, h, nil)
	ctx := context.Background()
	if err := srv.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Stop()

	en := sendRPC(t, sock, []byte(`{"id":"a1","method":"enable","params":{"rules":[],"blockDoH":true,"strictUnlisted":false,"excludedApps":[{"id":"app-1","enabled":true,"displayName":"Slack","bundleID":"com.tinyspeck.slackmacgap","bundlePath":"/Applications/Slack.app","matchScope":"bundle","teamID":"BQR82RBBHL","dnsMode":"encrypted","includeSubprocesses":true}]}}`+"\n"))
	if !en.OK {
		t.Fatalf("expected enable with excludedApps OK, got %+v", en)
	}
	h.optionsMockHandler.mu.Lock()
	if len(h.lastOpts.ExcludedApps) != 1 || h.lastOpts.ExcludedApps[0].ID != "app-1" || h.lastOpts.ExcludedApps[0].DNSMode != "encrypted" {
		t.Fatalf("expected excludedApps forwarded, got %+v", h.lastOpts.ExcludedApps)
	}
	h.optionsMockHandler.mu.Unlock()

	hint := sendRPC(t, sock, []byte(`{"id":"h1","method":"app_lifecycle_hint","params":{"pid":4321,"bundlePath":"/Applications/Slack.app","launched":true}}`+"\n"))
	if !hint.OK {
		t.Fatalf("expected app_lifecycle_hint OK, got %+v", hint)
	}
	h.mu.Lock()
	if h.called != 1 || h.lastPID != 4321 || h.lastBundle != "/Applications/Slack.app" || !h.lastLaunch {
		t.Fatalf("unexpected hint args: called=%d pid=%d bundle=%q launched=%v", h.called, h.lastPID, h.lastBundle, h.lastLaunch)
	}
	h.mu.Unlock()

	// Empty array clears explicitly (non-nil slice), omitted field stays nil.
	clr := sendRPC(t, sock, []byte(`{"id":"a2","method":"apply_rules","params":{"rules":[],"blockDoH":true,"excludedApps":[]}}`+"\n"))
	if !clr.OK {
		t.Fatalf("expected apply_rules with empty excludedApps OK, got %+v", clr)
	}
	h.optionsMockHandler.mu.Lock()
	if h.lastOpts.ExcludedApps == nil || len(h.lastOpts.ExcludedApps) != 0 {
		t.Fatalf("expected non-nil empty slice for excludedApps, got %#v", h.lastOpts.ExcludedApps)
	}
	h.optionsMockHandler.mu.Unlock()

	omit := sendRPC(t, sock, []byte(`{"id":"a3","method":"apply_rules","params":{"rules":[],"blockDoH":true}}`+"\n"))
	if !omit.OK {
		t.Fatalf("expected apply_rules without excludedApps OK, got %+v", omit)
	}
	h.optionsMockHandler.mu.Lock()
	if h.lastOpts.ExcludedApps != nil {
		t.Fatalf("expected nil ExcludedApps when omitted by older client, got %#v", h.lastOpts.ExcludedApps)
	}
	h.optionsMockHandler.mu.Unlock()
}

type discoveryMockHandler struct {
	mockHandler
	mu            sync.Mutex
	lastRules     []policy.Rule
	captureActive bool
	probeBlock    chan struct{}
	probeStarted  chan struct{}
}

func (d *discoveryMockHandler) Enable(_ context.Context, rules []policy.Rule, blockDoH, strict bool) (DaemonStatus, error) {
	d.mu.Lock()
	d.lastRules = rules
	d.mu.Unlock()
	return d.mockHandler.Enable(context.Background(), rules, blockDoH, strict)
}

func (d *discoveryMockHandler) ApplyRules(_ context.Context, rules []policy.Rule, blockDoH bool) (DaemonStatus, error) {
	d.mu.Lock()
	d.lastRules = rules
	d.mu.Unlock()
	return d.mockHandler.ApplyRules(context.Background(), rules, blockDoH)
}

func (d *discoveryMockHandler) ProbeDirectURL(_ context.Context, rawURL string) (egress.ProbeResult, error) {
	if d.probeStarted != nil {
		select {
		case d.probeStarted <- struct{}{}:
		default:
		}
	}
	if d.probeBlock != nil {
		<-d.probeBlock
	}
	return egress.ProbeResult{FinalURL: rawURL, StatusCode: 200}, nil
}

func (d *discoveryMockHandler) ProbeDirectSameHostCSS(_ context.Context, _ string, urls []string) (egress.ProbeCSSResult, error) {
	return egress.ProbeCSSResult{Stylesheets: make([]egress.StylesheetResult, len(urls))}, nil
}

func (d *discoveryMockHandler) StartCapture(_ context.Context, cfg capture.StartConfig) (capture.StartResult, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.captureActive {
		return capture.StartResult{}, capture.ErrSessionActive
	}
	d.captureActive = true
	return capture.StartResult{SessionID: "cap-test", Phase: capture.PhaseBaseline, TempApexActive: cfg.TempApexDirect, TempApexDomain: cfg.TargetHost}, nil
}

func (d *discoveryMockHandler) PollCapture(_ context.Context) capture.PollResult {
	return capture.PollResult{SessionID: "cap-test", Phase: capture.PhaseCapturing, Observations: []capture.Observation{}}
}

func (d *discoveryMockHandler) StopCapture(_ context.Context) capture.PollResult {
	d.mu.Lock()
	d.captureActive = false
	d.mu.Unlock()
	return capture.PollResult{SessionID: "cap-test", Phase: capture.PhaseStopped, Observations: []capture.Observation{}}
}

func TestIPCWireRuleDefaultsAndLimits(t *testing.T) {
	logs := logbuf.New(50)
	h := &discoveryMockHandler{mockHandler: mockHandler{logs: logs}}
	authCfg, err := darwin.ParsePinnedCDHash("DEV_UNPINNED", true)
	if err != nil {
		t.Fatalf("authCfg: %v", err)
	}
	dir, err := os.MkdirTemp("", "drw")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "w.sock")
	srv := NewServer(sock, authCfg, h, logs)
	if err := srv.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Stop()

	// Stripped WireRule without "enabled" MUST default enabled = true.
	r1 := sendRPC(t, sock, []byte(`{"id":"w1","method":"apply_rules","params":{"rules":[{"target":"rtl-theme.com","kind":"domain","action":"direct","dnsMode":"localDHCP"},{"target":"off.ir","kind":"exact","action":"direct","enabled":false}],"blockDoH":true}}`+"\n"))
	if !r1.OK {
		t.Fatalf("stripped WireRule apply_rules failed: %+v", r1)
	}
	h.mu.Lock()
	if len(h.lastRules) != 2 || !h.lastRules[0].Enabled || h.lastRules[0].DNSMode != "localDHCP" || h.lastRules[1].Enabled {
		t.Fatalf("unexpected decoded WireRules: %+v", h.lastRules)
	}
	h.mu.Unlock()

	// MaxTargetBytes (253) exceeded -> rejected.
	longHost := string(bytes.Repeat([]byte("a"), MaxTargetBytes+1)) + ".ir"
	rLong := sendRPC(t, sock, []byte(`{"id":"w2","method":"apply_rules","params":{"rules":[{"target":"`+longHost+`","kind":"domain","action":"direct"}],"blockDoH":true}}`+"\n"))
	if rLong.OK || rLong.Error == nil || rLong.Error.Code != "invalid_rules" {
		t.Fatalf("expected invalid_rules for >253 byte target, got %+v", rLong)
	}

	// MaxRules (2048) exceeded -> rejected.
	rules2049 := make([]WireRule, MaxRules+1)
	for i := range rules2049 {
		rules2049[i] = WireRule{Target: "example.com", Kind: policy.KindDomain, Action: policy.ActionDirect}
	}
	payload, _ := json.Marshal(map[string]any{"id": "w3", "method": "apply_rules", "params": map[string]any{"rules": rules2049, "blockDoH": true}})
	rOver := sendRPC(t, sock, append(payload, '\n'))
	if rOver.OK || rOver.Error == nil || rOver.Error.Code != "invalid_rules" {
		t.Fatalf("expected invalid_rules for 2049 rules, got %+v", rOver)
	}
}

func TestIPCProbeAndCaptureRateLimits(t *testing.T) {
	logs := logbuf.New(50)
	h := &discoveryMockHandler{mockHandler: mockHandler{logs: logs}}
	authCfg, err := darwin.ParsePinnedCDHash("DEV_UNPINNED", true)
	if err != nil {
		t.Fatalf("authCfg: %v", err)
	}
	dir, err := os.MkdirTemp("", "drr")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "r.sock")
	srv := NewServer(sock, authCfg, h, logs)
	if err := srv.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Stop()

	// Probe rate limit: 10 allowed, 11th rejected.
	for i := 0; i < MaxProbesPerMinute; i++ {
		resp := sendRPC(t, sock, []byte(`{"id":"p","method":"probe_direct_url","params":{"url":"https://example.com/"}}`+"\n"))
		if !resp.OK {
			t.Fatalf("probe %d failed unexpectedly: %+v", i, resp)
		}
	}
	rLim := sendRPC(t, sock, []byte(`{"id":"p11","method":"probe_direct_url","params":{"url":"https://example.com/"}}`+"\n"))
	if rLim.OK || rLim.Error == nil || rLim.Error.Code != "rate_limited" {
		t.Fatalf("expected rate_limited on 11th probe, got %+v", rLim)
	}

	// Capture: active conflict + 4/min rate limit.
	c1 := sendRPC(t, sock, []byte(`{"id":"c1","method":"start_capture","params":{"target_host":"rtl-theme.com"}}`+"\n"))
	if !c1.OK {
		t.Fatalf("start_capture 1 failed: %+v", c1)
	}
	cConflict := sendRPC(t, sock, []byte(`{"id":"c2","method":"start_capture","params":{"target_host":"other.com"}}`+"\n"))
	if cConflict.OK || cConflict.Error == nil || cConflict.Error.Code != "capture_active" {
		t.Fatalf("expected capture_active on concurrent start, got %+v", cConflict)
	}
	if resp := sendRPC(t, sock, []byte(`{"id":"poll","method":"poll_capture","params":{}}`+"\n")); !resp.OK {
		t.Fatalf("poll_capture failed: %+v", resp)
	}
	if resp := sendRPC(t, sock, []byte(`{"id":"stop","method":"stop_capture","params":{}}`+"\n")); !resp.OK {
		t.Fatalf("stop_capture failed: %+v", resp)
	}
	// Remaining 2 allowed starts within 1 min (we already used 2: c1 and cConflict).
	for i := 0; i < 2; i++ {
		if resp := sendRPC(t, sock, []byte(`{"id":"c","method":"start_capture","params":{"target_host":"rtl-theme.com"}}`+"\n")); !resp.OK {
			t.Fatalf("start_capture %d failed: %+v", i+3, resp)
		}
		_ = sendRPC(t, sock, []byte(`{"id":"stop","method":"stop_capture","params":{}}`+"\n"))
	}
	cLim := sendRPC(t, sock, []byte(`{"id":"c5","method":"start_capture","params":{"target_host":"rtl-theme.com"}}`+"\n"))
	if cLim.OK || cLim.Error == nil || cLim.Error.Code != "rate_limited" {
		t.Fatalf("expected rate_limited on 5th capture start, got %+v", cLim)
	}
}

type sessionMockHandler struct {
	discoveryMockHandler
	mgr *capture.Manager
}

func (s *sessionMockHandler) StartCapture(_ context.Context, cfg capture.StartConfig) (capture.StartResult, error) {
	return s.mgr.Start(cfg)
}

func (s *sessionMockHandler) PollCapture(_ context.Context) capture.PollResult {
	return s.mgr.Poll()
}

func (s *sessionMockHandler) PollCaptureSession(_ context.Context, sessionID string) (capture.PollResult, error) {
	return s.mgr.PollSession(sessionID)
}

func (s *sessionMockHandler) StopCapture(_ context.Context) capture.PollResult {
	return s.mgr.Stop("stopped_by_user")
}

func (s *sessionMockHandler) StopCaptureSession(_ context.Context, sessionID string) (capture.PollResult, error) {
	return s.mgr.StopSession(sessionID, "stopped_by_user")
}

func TestIPCCaptureSessionIDValidationAndLogSanitization(t *testing.T) {
	logs := logbuf.New(50)
	mgr := capture.NewManager(nil, func() (bool, bool) { return true, false })
	defer mgr.Close()
	h := &sessionMockHandler{discoveryMockHandler: discoveryMockHandler{mockHandler: mockHandler{logs: logs}}, mgr: mgr}
	authCfg, err := darwin.ParsePinnedCDHash("DEV_UNPINNED", true)
	if err != nil {
		t.Fatalf("authCfg: %v", err)
	}
	dir, err := os.MkdirTemp("", "drsid")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "s.sock")
	srv := NewServer(sock, authCfg, h, logs)
	if err := srv.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Stop()

	st := sendRPC(t, sock, []byte(`{"id":"1","method":"start_capture","params":{"target_host":"example.ir","baseline_sec":5,"duration_sec":30}}`+"\n"))
	if !st.OK {
		t.Fatalf("start_capture failed: %+v", st)
	}
	resMap := st.Result.(map[string]any)
	sid := resMap["session_id"].(string)

	// Wrong session_id must fail with session_mismatch without stopping active session.
	badPoll := sendRPC(t, sock, []byte(`{"id":"2","method":"poll_capture","params":{"session_id":"cap-stale"}}`+"\n"))
	if badPoll.OK || badPoll.Error == nil || badPoll.Error.Code != "session_mismatch" {
		t.Fatalf("expected session_mismatch on poll_capture, got %+v", badPoll)
	}
	badStop := sendRPC(t, sock, []byte(`{"id":"3","method":"stop_capture","params":{"session_id":"cap-stale"}}`+"\n"))
	if badStop.OK || badStop.Error == nil || badStop.Error.Code != "session_mismatch" {
		t.Fatalf("expected session_mismatch on stop_capture, got %+v", badStop)
	}
	if !mgr.IsActive() {
		t.Fatal("stale stop_capture must not stop active session")
	}

	okPoll := sendRPC(t, sock, []byte(`{"id":"4","method":"poll_capture","params":{"session_id":"`+sid+`"}}`+"\n"))
	if !okPoll.OK {
		t.Fatalf("matching poll_capture failed: %+v", okPoll)
	}
	okStop := sendRPC(t, sock, []byte(`{"id":"5","method":"stop_capture","params":{"session_id":"`+sid+`"}}`+"\n"))
	if !okStop.OK {
		t.Fatalf("matching stop_capture failed: %+v", okStop)
	}
	if sanitizeLogField("foo\r\nbar\x00baz") != "foobarbaz" {
		t.Fatalf("sanitizeLogField failed: %q", sanitizeLogField("foo\r\nbar\x00baz"))
	}
}
