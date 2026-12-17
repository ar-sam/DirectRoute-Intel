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
	"os"
	"path/filepath"
	"sync"
	"time"

	"co.directroute/daemon/internal/darwin"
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
	wg       sync.WaitGroup
}

func NewServer(socketPath string, authCfg darwin.PeerAuthConfig, handler Handler, logs *logbuf.Buffer) *Server {
	if socketPath == "" {
		socketPath = DefaultSocketPath
	}
	return &Server{
		socketPath: socketPath,
		authCfg:    authCfg,
		handler:    handler,
		logs:       logs,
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
	s.mu.Unlock()
	if ln != nil {
		_ = ln.Close()
	}
	s.wg.Wait()
	_ = os.Remove(s.socketPath)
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

	resp := s.dispatch(ctx, req)
	writeResponse(conn, resp)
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

func normalizeRules(in []policy.Rule) ([]policy.Rule, error) {
	out := make([]policy.Rule, 0, len(in))
	for _, r := range in {
		nr, err := policy.ValidateAndNormalizeRule(r)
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
		rules, err := normalizeRules(p.Rules)
		if err != nil {
			return errResp(req.ID, "invalid_rules", err.Error())
		}
		st, err := s.handler.Enable(ctx, rules, p.BlockDoH, p.StrictUnlisted)
		if err != nil {
			return errResp(req.ID, "enable_failed", err.Error())
		}
		return Response{ID: req.ID, OK: true, Result: st}

	case "disable":
		st, err := s.handler.Disable(ctx)
		if err != nil {
			return errResp(req.ID, "disable_failed", err.Error())
		}
		return Response{ID: req.ID, OK: true, Result: st}

	case "apply_rules":
		var p ApplyRulesParams
		if len(req.Params) > 0 {
			if err := json.Unmarshal(req.Params, &p); err != nil {
				return errResp(req.ID, "invalid_params", err.Error())
			}
		}
		rules, err := normalizeRules(p.Rules)
		if err != nil {
			return errResp(req.ID, "invalid_rules", err.Error())
		}
		st, err := s.handler.ApplyRules(ctx, rules, p.BlockDoH)
		if err != nil {
			return errResp(req.ID, "apply_rules_failed", err.Error())
		}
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
