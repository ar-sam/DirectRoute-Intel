package ipc

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"testing"

	"co.directroute/daemon/internal/darwin"
	"co.directroute/daemon/internal/logbuf"
	"co.directroute/daemon/internal/policy"
)

type mockHandler struct {
	status DaemonStatus
	logs   *logbuf.Buffer
}

func (m *mockHandler) GetStatus(context.Context) DaemonStatus { return m.status }
func (m *mockHandler) Enable(_ context.Context, rules []policy.Rule, blockDoH, strict bool) (DaemonStatus, error) {
	m.status.Enabled = true
	m.status.State = StateArmed
	m.status.RuleCount = len(rules)
	m.status.BlockDoH = blockDoH
	m.status.StrictUnlisted = strict
	return m.status, nil
}
func (m *mockHandler) Disable(context.Context) (DaemonStatus, error) {
	m.status.Enabled = false
	m.status.State = StateStandby
	return m.status, nil
}
func (m *mockHandler) ApplyRules(_ context.Context, rules []policy.Rule, blockDoH bool) (DaemonStatus, error) {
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
