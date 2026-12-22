//go:build devpprof

package main

import (
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	pprof "net/http/pprof"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const (
	defaultDevPprofSock = "/var/run/co.directroute/pprof.sock"
	devPprofEnvVar      = "DIRECTROUTE_PPROF_SOCK"
)

func init() {
	raw := strings.TrimSpace(os.Getenv(devPprofEnvVar))
	if raw == "" {
		return
	}
	sockPath := raw
	if raw == "1" || strings.EqualFold(raw, "default") {
		sockPath = defaultDevPprofSock
	}
	// init() runs before main() spawns goroutines, so narrowing umask here
	// ensures the socket is created 0600 atomically with no permission window.
	oldUmask := syscall.Umask(0o177)
	_, _, err := startDevPprof(sockPath)
	syscall.Umask(oldUmask)
	if err != nil {
		log.Printf("devpprof: disabled (%s): %v", sockPath, err)
		return
	}
	log.Printf("devpprof: listening on unix://%s (mode 0600)", sockPath)
}

func startDevPprof(sockPath string) (net.Listener, *http.Server, error) {
	if !filepath.IsAbs(sockPath) {
		return nil, nil, fmt.Errorf("socket path must be absolute: %q", sockPath)
	}
	cleanPath := filepath.Clean(sockPath)
	if err := os.MkdirAll(filepath.Dir(cleanPath), 0o700); err != nil {
		return nil, nil, fmt.Errorf("mkdir socket dir: %w", err)
	}
	if fi, err := os.Lstat(cleanPath); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, nil, fmt.Errorf("refusing to remove non-socket path: %s", cleanPath)
		}
		if err := os.Remove(cleanPath); err != nil {
			return nil, nil, fmt.Errorf("remove stale socket: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, nil, fmt.Errorf("lstat socket path: %w", err)
	}

	ln, err := net.Listen("unix", cleanPath)
	if err != nil {
		return nil, nil, fmt.Errorf("listen unix: %w", err)
	}
	if err := os.Chmod(cleanPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(cleanPath)
		return nil, nil, fmt.Errorf("chmod 0600: %w", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/debug/pprof/", pprof.Index)
	mux.HandleFunc("/debug/pprof/cmdline", pprof.Cmdline)
	mux.HandleFunc("/debug/pprof/profile", pprof.Profile)
	mux.HandleFunc("/debug/pprof/symbol", pprof.Symbol)
	mux.HandleFunc("/debug/pprof/trace", pprof.Trace)

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("devpprof: server error: %v", err)
		}
	}()
	return ln, srv, nil
}
