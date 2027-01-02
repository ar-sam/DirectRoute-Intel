package darwin

/*
#include "shim.h"
#include <stdlib.h>
*/
import "C"
import (
	"bytes"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

type ProcessInfo struct {
	PID  int
	Name string
	Path string
}

// ProcessIdentity binds a PID to its kernel creation timestamp (pbi_start_tvsec/usec)
// so socket-ownership queries reject recycled PIDs.
type ProcessIdentity struct {
	PID       int
	StartSec  uint64
	StartUsec uint64
	Name      string
	Path      string
}

// PIDCandidate describes a candidate PID bound to its creation timestamp and app index
// for batch MRU socket ownership matching in the C shim.
type PIDCandidate struct {
	PID       int32
	StartSec  uint64
	StartUsec uint64
	AppIdx    int32
}

const (
	PathOK          = int(C.DR_PATH_OK)
	PathErrInvalid  = int(C.DR_PATH_ERR_INVALID)
	PathErrMissing  = int(C.DR_PATH_ERR_MISSING)
	PathErrSymlink  = int(C.DR_PATH_ERR_SYMLINK)
	PathErrWritable = int(C.DR_PATH_ERR_WRITABLE)
	PathErrResolve  = int(C.DR_PATH_ERR_RESOLVE)
)

var knownVPNDaemonNames = []string{
	"tunnel.appex",
	"openvpn",
	"openvpn connect",
	"openvpn connect helper",
	"ovpnagent",
	"ovpnhelper",
	"amneziavpn",
	"amneziawg-go",
	"amneziavpn-service",
	"wireguard",
	"wireguard-go",
	"tailscaled",
	"mullvad-daemon",
	"hiddify",
	"charon",
	"xray",
	"sing-box",
	"clash",
	"mihomo",
	"racoon",
}

var (
	customVPNPathsMu sync.RWMutex
	customVPNPaths   []string

	stickyOwnerMu    sync.RWMutex
	stickyOwnerPaths = make(map[string]time.Time)

	appexCacheMu sync.Mutex
	appexCache   = make(map[string]appexCacheEntry)

	vpnProcCacheMu sync.Mutex
	vpnProcCache   = make(map[int]vpnProcCacheEntry)
)

type appexCacheEntry struct {
	isPacketTunnel bool
	modTime        time.Time
	size           int64
}

const stickyOwnerTTL = 24 * time.Hour

// RecordUTUNOwnerPath remembers a verified utun-owning executable path across tunnel drops
// so a restarted VPN process is exempted even before its new utun exists.
func RecordUTUNOwnerPath(path string) {
	p := strings.ToLower(strings.TrimSpace(path))
	if p == "" || strings.Contains(p, "directroute") || strings.Contains(p, "direct-egress") {
		return
	}
	// Never record generic system daemons as sticky VPN owners.
	base := strings.ToLower(filepath.Base(p))
	switch base {
	case "configd", "mdnsresponder", "launchd", "nesessionmanager", "neagent":
		return
	}
	now := time.Now()
	stickyOwnerMu.Lock()
	if len(stickyOwnerPaths) >= 64 {
		for k, exp := range stickyOwnerPaths {
			if !now.Before(exp) {
				delete(stickyOwnerPaths, k)
			}
		}
		if len(stickyOwnerPaths) >= 64 {
			clear(stickyOwnerPaths)
		}
	}
	stickyOwnerPaths[p] = now.Add(stickyOwnerTTL)
	stickyOwnerMu.Unlock()
}

func isStickyUTUNOwnerPath(lpath string) bool {
	if lpath == "" {
		return false
	}
	now := time.Now()
	stickyOwnerMu.RLock()
	exp, ok := stickyOwnerPaths[lpath]
	stickyOwnerMu.RUnlock()
	return ok && now.Before(exp)
}

// isPacketTunnelAppex inspects the enclosing .appex bundle's Info.plist to confirm
// NSExtensionPointIdentifier == com.apple.networkextension.packet-tunnel.
func isPacketTunnelAppex(execPath string) bool {
	idx := strings.Index(strings.ToLower(execPath), ".appex/")
	if idx < 0 {
		return false
	}
	bundlePath := execPath[:idx+len(".appex")]
	plistPath := filepath.Join(bundlePath, "Contents", "Info.plist")
	fi, err := os.Lstat(plistPath)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() <= 0 || fi.Size() > 128*1024 {
		return false
	}
	appexCacheMu.Lock()
	if ent, ok := appexCache[bundlePath]; ok && ent.modTime.Equal(fi.ModTime()) && ent.size == fi.Size() {
		appexCacheMu.Unlock()
		return ent.isPacketTunnel
	}
	appexCacheMu.Unlock()

	f, err := os.Open(plistPath)
	if err != nil {
		return false
	}
	data, rerr := io.ReadAll(io.LimitReader(f, 128*1024))
	_ = f.Close()
	if rerr != nil {
		return false
	}
	isPT := bytes.Contains(data, []byte("com.apple.networkextension.packet-tunnel"))
	appexCacheMu.Lock()
	if len(appexCache) > 256 {
		clear(appexCache)
	}
	appexCache[bundlePath] = appexCacheEntry{
		isPacketTunnel: isPT,
		modTime:        fi.ModTime(),
		size:           fi.Size(),
	}
	appexCacheMu.Unlock()
	return isPT
}

type vpnProcCacheEntry struct {
	isVPN   bool
	expires time.Time
}

const (
	vpnProcPosCacheTTL = 2 * time.Second
	vpnProcNegCacheTTL = 5 * time.Second
)

// SetCustomVPNBinaryPaths configures Tier-3 user-specified VPN binary path substrings or basenames.
func SetCustomVPNBinaryPaths(paths []string) {
	norm := make([]string, 0, len(paths))
	for _, p := range paths {
		s := strings.ToLower(strings.TrimSpace(p))
		if s != "" {
			norm = append(norm, s)
		}
	}
	customVPNPathsMu.Lock()
	customVPNPaths = norm
	customVPNPathsMu.Unlock()
	vpnProcCacheMu.Lock()
	clear(vpnProcCache)
	vpnProcCacheMu.Unlock()
}

// ClearVPNProcCache clears the 2s positive / 5s negative PID classifier cache.
func ClearVPNProcCache() {
	vpnProcCacheMu.Lock()
	clear(vpnProcCache)
	vpnProcCacheMu.Unlock()
}

// IsVPNProcessCached checks Tier-1/2/3 VPN ownership with a 2s positive / 5s negative cache.
func IsVPNProcessCached(p ProcessInfo) bool {
	if p.PID <= 0 || p.PID == os.Getpid() {
		return false
	}
	now := time.Now()
	vpnProcCacheMu.Lock()
	if ent, ok := vpnProcCache[p.PID]; ok && now.Before(ent.expires) {
		vpnProcCacheMu.Unlock()
		return ent.isVPN
	}
	vpnProcCacheMu.Unlock()

	isVPN := isKnownVPNDaemonProcess(p)
	ttl := vpnProcNegCacheTTL
	if isVPN {
		ttl = vpnProcPosCacheTTL
	}
	vpnProcCacheMu.Lock()
	if len(vpnProcCache) > 2048 {
		clear(vpnProcCache)
	}
	vpnProcCache[p.PID] = vpnProcCacheEntry{isVPN: isVPN, expires: now.Add(ttl)}
	vpnProcCacheMu.Unlock()
	return isVPN
}

// IsOpenVPNPathOrName reports whether name/path identifies an OpenVPN Connect or openvpn process.
func IsOpenVPNPathOrName(name, path string) bool {
	lname := strings.ToLower(strings.TrimSpace(name))
	lpath := strings.ToLower(strings.TrimSpace(path))
	lbase := strings.ToLower(filepath.Base(lpath))
	if strings.Contains(lbase, "directroute") || strings.Contains(lbase, "direct-egress") {
		return false
	}
	return strings.HasPrefix(lname, "openvpn") ||
		strings.HasPrefix(lbase, "openvpn") ||
		lname == "ovpnagent" || lbase == "ovpnagent" ||
		lname == "ovpnhelper" || lbase == "ovpnhelper" ||
		strings.Contains(lpath, "openvpnconnect.framework") ||
		strings.Contains(lpath, "ovpnhelper.framework") ||
		strings.Contains(lpath, "openvpn connect.app")
}

func isOpenVPNProcess(p ProcessInfo) bool {
	if p.PID <= 0 || p.PID == os.Getpid() {
		return false
	}
	return IsOpenVPNPathOrName(p.Name, p.Path)
}

// HasOpenVPNProcess returns true if OpenVPN Connect or openvpn daemon processes are running.
func HasOpenVPNProcess() bool {
	procs, err := ListProcesses()
	if err != nil {
		return false
	}
	hasOpenVPN, _ := FilterOpenVPNAndVPNPIDs(procs, nil)
	return hasOpenVPN
}

// FilterOpenVPNAndVPNPIDs performs a single-pass classification over procs without scanning sockets.
// It returns whether any OpenVPN process is present and the sorted unique list of known VPN daemon PIDs.
func FilterOpenVPNAndVPNPIDs(procs []ProcessInfo, proxyPorts []uint16) (hasOpenVPN bool, vpnPIDs []int) {
	_ = proxyPorts // Reserved; socket scanning is intentionally skipped in TUN / single-pass mode.
	selfPID := os.Getpid()
	seen := make(map[int]struct{})
	for _, p := range procs {
		if p.PID <= 0 || p.PID == selfPID {
			continue
		}
		if isOpenVPNProcess(p) {
			hasOpenVPN = true
			seen[p.PID] = struct{}{}
			continue
		}
		if isKnownVPNDaemonProcess(p) {
			seen[p.PID] = struct{}{}
		}
	}
	if len(seen) == 0 {
		return hasOpenVPN, nil
	}
	vpnPIDs = make([]int, 0, len(seen))
	for pid := range seen {
		vpnPIDs = append(vpnPIDs, pid)
	}
	sort.Ints(vpnPIDs)
	return hasOpenVPN, vpnPIDs
}

// GetProcessIdentity fetches a PID's kernel start timestamp and process name/path.
func GetProcessIdentity(pid int) (ProcessIdentity, bool) {
	if pid <= 0 {
		return ProcessIdentity{}, false
	}
	var cID C.dr_proc_identity_t
	if rc := C.dr_get_process_identity(C.int32_t(pid), &cID); rc != 0 {
		return ProcessIdentity{}, false
	}
	return ProcessIdentity{
		PID:       int(cID.pid),
		StartSec:  uint64(cID.start_tvsec),
		StartUsec: uint64(cID.start_tvusec),
		Name:      strings.TrimSpace(C.GoString(&cID.proc_name[0])),
		Path:      strings.TrimSpace(C.GoString(&cID.proc_path[0])),
	}, true
}

// GetProcessIdentities resolves unique positive PIDs into verified ProcessIdentity values,
// skipping PIDs that have already exited or cannot be inspected.
func GetProcessIdentities(pids []int) []ProcessIdentity {
	if len(pids) == 0 {
		return nil
	}
	seen := make(map[int]struct{}, len(pids))
	out := make([]ProcessIdentity, 0, len(pids))
	for _, pid := range pids {
		if pid <= 0 {
			continue
		}
		if _, dup := seen[pid]; dup {
			continue
		}
		seen[pid] = struct{}{}
		if id, ok := GetProcessIdentity(pid); ok {
			out = append(out, id)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PID < out[j].PID })
	return out
}

// PidOwnsSocket verifies id's kernel start timestamp against PID reuse and checks whether
// that single process currently owns a matching TCP/UDP socket.
func PidOwnsSocket(id ProcessIdentity, proto uint8, srcPort uint16, dstIP netip.Addr, dstPort uint16) bool {
	if id.PID <= 0 || (id.StartSec == 0 && id.StartUsec == 0) {
		return false
	}
	var raddrFamily C.uint8_t
	var raddrBuf [16]byte
	var raddrPtr *C.uint8_t
	if dstIP.IsValid() && dstPort != 0 {
		d := dstIP.Unmap()
		if d.Is4() {
			raddrFamily = C.uint8_t(syscall.AF_INET)
			a4 := d.As4()
			copy(raddrBuf[:4], a4[:])
			raddrPtr = (*C.uint8_t)(unsafe.Pointer(&raddrBuf[0]))
		} else if d.Is6() {
			raddrFamily = C.uint8_t(syscall.AF_INET6)
			a16 := d.As16()
			copy(raddrBuf[:16], a16[:])
			raddrPtr = (*C.uint8_t)(unsafe.Pointer(&raddrBuf[0]))
		}
	}
	rc := C.dr_pid_owns_socket(
		C.int32_t(id.PID),
		C.uint64_t(id.StartSec),
		C.uint64_t(id.StartUsec),
		C.uint8_t(proto),
		C.uint16_t(srcPort),
		raddrFamily,
		raddrPtr,
		C.uint16_t(dstPort),
	)
	return rc == 1
}

// MatchSocketBatch inspects candidate PIDs in order and returns the winning candidate index.
func MatchSocketBatch(cands []PIDCandidate, family uint8, proto uint8, lport uint16, dstIP netip.Addr, dstPort uint16) (int, bool) {
	if len(cands) == 0 {
		return -1, false
	}
	cCands := make([]C.dr_pid_candidate_t, len(cands))
	for i, c := range cands {
		cCands[i] = C.dr_pid_candidate_t{
			pid:          C.int32_t(c.PID),
			start_tvsec:  C.uint64_t(c.StartSec),
			start_tvusec: C.uint64_t(c.StartUsec),
			app_idx:      C.int32_t(c.AppIdx),
		}
	}

	var raddrBuf [16]byte
	var raddrPtr *C.uint8_t
	reqFamily := family
	if dstIP.IsValid() && (dstPort != 0 || proto == syscall.IPPROTO_ICMP || proto == syscall.IPPROTO_ICMPV6) {
		d := dstIP.Unmap()
		if d.Is4() {
			if reqFamily == 0 {
				reqFamily = uint8(syscall.AF_INET)
			}
			a4 := d.As4()
			if reqFamily == uint8(syscall.AF_INET6) {
				a16 := dstIP.As16()
				copy(raddrBuf[:16], a16[:])
			} else {
				copy(raddrBuf[:4], a4[:])
			}
			raddrPtr = (*C.uint8_t)(unsafe.Pointer(&raddrBuf[0]))
		} else if d.Is6() {
			if reqFamily == 0 {
				reqFamily = uint8(syscall.AF_INET6)
			}
			a16 := d.As16()
			copy(raddrBuf[:16], a16[:])
			raddrPtr = (*C.uint8_t)(unsafe.Pointer(&raddrBuf[0]))
		}
	}
	if reqFamily == 0 {
		reqFamily = uint8(syscall.AF_INET)
	}

	var matchedIdx C.int32_t
	rc := C.dr_match_socket_batch(
		&cCands[0],
		C.int32_t(len(cCands)),
		C.uint8_t(reqFamily),
		C.uint8_t(proto),
		C.uint16_t(lport),
		raddrPtr,
		C.uint16_t(dstPort),
		&matchedIdx,
	)
	if rc == 1 && matchedIdx >= 0 && int(matchedIdx) < len(cands) {
		return int(matchedIdx), true
	}
	return -1, false
}

// ListAllPIDs returns currently running PIDs via proc_listallpids without reading names or paths.
func ListAllPIDs() ([]int, error) {
	const maxPIDs = 4096
	buf := make([]C.int32_t, maxPIDs)
	var count C.int32_t
	if rc := C.dr_list_all_pids(&buf[0], C.int32_t(maxPIDs), &count); rc != 0 {
		return nil, errors.New("proc_listallpids failed")
	}
	n := int(count)
	if n > maxPIDs {
		n = maxPIDs
	}
	out := make([]int, 0, n)
	for i := 0; i < n; i++ {
		if buf[i] > 0 {
			out = append(out, int(buf[i]))
		}
	}
	return out, nil
}

// GetPIDPath reads proc_pidpath for a single PID.
func GetPIDPath(pid int) (string, bool) {
	if pid <= 0 {
		return "", false
	}
	buf := make([]C.char, 4096)
	if rc := C.dr_get_pid_path(C.int32_t(pid), &buf[0], C.size_t(len(buf))); rc != 0 {
		return "", false
	}
	return strings.TrimSpace(C.GoString(&buf[0])), true
}

// HasSocketFD returns true if pid owns at least one PROX_FDTYPE_SOCKET descriptor.
func HasSocketFD(pid int) bool {
	if pid <= 0 {
		return false
	}
	return C.dr_has_socket_fd(C.int32_t(pid)) == 1
}

// RealpathNoFollow safely canonicalizes path while rejecting symlinks at the leaf and world-writable targets.
func RealpathNoFollow(path string) (string, int) {
	if path == "" {
		return "", PathErrInvalid
	}
	cPath := C.CString(path)
	defer C.free(unsafe.Pointer(cPath))
	buf := make([]C.char, 4096)
	rc := int(C.dr_realpath_nofollow(cPath, &buf[0], C.size_t(len(buf))))
	if rc != PathOK {
		return "", rc
	}
	return C.GoString(&buf[0]), PathOK
}

// ProcWatcher monitors PIDs via kqueue EVFILT_PROC (NOTE_EXIT|NOTE_FORK|NOTE_EXEC).
type ProcWatcher struct {
	mu      sync.Mutex
	kq      int
	wakeR   int
	wakeW   int
	watched map[int]struct{}
	onEvent func(pid int, flags uint32)
	started bool
	stopped bool
	done    chan struct{}
}

// NewProcWatcher creates a kqueue EVFILT_PROC watcher invoking onEvent(pid, flags).
func NewProcWatcher(onEvent func(pid int, flags uint32)) (*ProcWatcher, error) {
	kq, err := syscall.Kqueue()
	if err != nil {
		return nil, err
	}
	syscall.CloseOnExec(kq)

	var p [2]int
	if err := syscall.Pipe(p[:]); err != nil {
		_ = syscall.Close(kq)
		return nil, err
	}
	syscall.CloseOnExec(p[0])
	syscall.CloseOnExec(p[1])
	_ = syscall.SetNonblock(p[0], true)
	_ = syscall.SetNonblock(p[1], true)

	wakeEv := []syscall.Kevent_t{{
		Ident:  uint64(p[0]),
		Filter: syscall.EVFILT_READ,
		Flags:  syscall.EV_ADD | syscall.EV_ENABLE,
	}}
	if _, err := syscall.Kevent(kq, wakeEv, nil, nil); err != nil {
		_ = syscall.Close(p[0])
		_ = syscall.Close(p[1])
		_ = syscall.Close(kq)
		return nil, err
	}

	return &ProcWatcher{
		kq:      kq,
		wakeR:   p[0],
		wakeW:   p[1],
		watched: make(map[int]struct{}),
		onEvent: onEvent,
		done:    make(chan struct{}),
	}, nil
}

// WatchPIDs updates the set of watched PIDs, adding new ones and deleting removed ones.
// Already-exited PIDs (ESRCH) are silently ignored.
func (w *ProcWatcher) WatchPIDs(pids []int) {
	if w == nil {
		return
	}
	desired := make(map[int]struct{}, len(pids))
	for _, pid := range pids {
		if pid > 0 {
			desired[pid] = struct{}{}
		}
	}

	w.mu.Lock()
	if w.stopped || w.kq < 0 {
		w.mu.Unlock()
		return
	}
	kq := w.kq
	var changes []syscall.Kevent_t
	for pid := range w.watched {
		if _, keep := desired[pid]; !keep {
			changes = append(changes, syscall.Kevent_t{
				Ident:  uint64(pid),
				Filter: syscall.EVFILT_PROC,
				Flags:  syscall.EV_DELETE,
			})
			delete(w.watched, pid)
		}
	}
	var toAdd []int
	for pid := range desired {
		if _, already := w.watched[pid]; !already {
			toAdd = append(toAdd, pid)
		}
	}
	for _, ev := range changes {
		_, _ = syscall.Kevent(kq, []syscall.Kevent_t{ev}, nil, nil)
	}
	for _, pid := range toAdd {
		ev := []syscall.Kevent_t{{
			Ident:  uint64(pid),
			Filter: syscall.EVFILT_PROC,
			Flags:  syscall.EV_ADD | syscall.EV_ENABLE | syscall.EV_CLEAR,
			Fflags: syscall.NOTE_EXIT | syscall.NOTE_FORK | syscall.NOTE_EXEC,
		}}
		if _, err := syscall.Kevent(kq, ev, nil, nil); err == nil {
			w.watched[pid] = struct{}{}
		}
	}
	w.mu.Unlock()
}

// Start launches the background kqueue event loop.
func (w *ProcWatcher) Start() {
	if w == nil {
		return
	}
	w.mu.Lock()
	if w.started || w.stopped {
		w.mu.Unlock()
		return
	}
	w.started = true
	w.mu.Unlock()
	go w.loop()
}

func (w *ProcWatcher) loop() {
	defer close(w.done)
	events := make([]syscall.Kevent_t, 32)
	for {
		w.mu.Lock()
		if w.stopped {
			w.mu.Unlock()
			return
		}
		kq := w.kq
		wakeR := w.wakeR
		w.mu.Unlock()

		n, err := syscall.Kevent(kq, nil, events, nil)
		if err != nil {
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			return
		}
		for i := 0; i < n; i++ {
			ev := events[i]
			if ev.Filter == syscall.EVFILT_READ && int(ev.Ident) == wakeR {
				var drain [64]byte
				for {
					if _, rerr := syscall.Read(wakeR, drain[:]); rerr != nil {
						break
					}
				}
				w.mu.Lock()
				stopped := w.stopped
				w.mu.Unlock()
				if stopped {
					return
				}
				continue
			}
			if ev.Filter == syscall.EVFILT_PROC {
				pid := int(ev.Ident)
				flags := ev.Fflags
				if (flags & syscall.NOTE_EXIT) != 0 {
					w.mu.Lock()
					delete(w.watched, pid)
					w.mu.Unlock()
				}
				w.mu.Lock()
				cb := w.onEvent
				stopped := w.stopped
				w.mu.Unlock()
				if !stopped && cb != nil {
					cb(pid, flags)
				}
			}
		}
	}
}

// Stop terminates the kqueue watcher and releases file descriptors.
func (w *ProcWatcher) Stop() {
	if w == nil {
		return
	}
	w.mu.Lock()
	if w.stopped {
		w.mu.Unlock()
		return
	}
	w.stopped = true
	started := w.started
	kq := w.kq
	wakeR := w.wakeR
	wakeW := w.wakeW
	w.mu.Unlock()

	if wakeW >= 0 {
		_, _ = syscall.Write(wakeW, []byte{1})
	}
	if started {
		<-w.done
	}
	if wakeW >= 0 {
		_ = syscall.Close(wakeW)
	}
	if wakeR >= 0 {
		_ = syscall.Close(wakeR)
	}
	if kq >= 0 {
		_ = syscall.Close(kq)
	}
}

func ListProcesses() ([]ProcessInfo, error) {
	const maxProcs = 4096
	buf := make([]C.dr_proc_info_t, maxProcs)
	var count C.int32_t
	if rc := C.dr_list_processes(&buf[0], C.int32_t(maxProcs), &count); rc != 0 {
		return nil, errors.New("proc_listallpids failed")
	}
	n := int(count)
	if n > maxProcs {
		n = maxProcs
	}
	out := make([]ProcessInfo, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, ProcessInfo{
			PID:  int(buf[i].pid),
			Name: strings.TrimSpace(C.GoString(&buf[i].proc_name[0])),
			Path: strings.TrimSpace(C.GoString(&buf[i].proc_path[0])),
		})
	}
	return out, nil
}

func isKnownVPNDaemonProcess(p ProcessInfo) bool {
	if p.PID <= 0 || p.PID == os.Getpid() {
		return false
	}
	lname := strings.ToLower(strings.TrimSpace(p.Name))
	lpath := strings.ToLower(strings.TrimSpace(p.Path))
	lbase := strings.ToLower(filepath.Base(lpath))

	if strings.Contains(lbase, "directroute") || strings.Contains(lbase, "direct-egress") {
		return false
	}
	// Prefer proc_pidpath / verified NE packet-tunnel .appex bundles (never wildcard all .appex!).
	if isOpenVPNProcess(p) ||
		strings.Contains(lpath, "tunnel.appex") ||
		strings.Contains(lpath, "amneziavpn") ||
		strings.Contains(lpath, "wireguard") ||
		strings.Contains(lpath, "mullvad") ||
		strings.Contains(lpath, "hiddify") ||
		strings.Contains(lpath, "tailscale") ||
		strings.Contains(lpath, "strongswan") ||
		isStickyUTUNOwnerPath(lpath) {
		return true
	}
	if strings.Contains(lpath, ".appex/") && isPacketTunnelAppex(p.Path) {
		return true
	}
	for _, known := range knownVPNDaemonNames {
		if lname == known || lbase == known {
			return true
		}
	}
	customVPNPathsMu.RLock()
	custom := customVPNPaths
	customVPNPathsMu.RUnlock()
	for _, c := range custom {
		if c != "" && (strings.Contains(lpath, c) || lbase == c || lname == c) {
			return true
		}
	}
	return false
}

// DiscoverVPNPIDs discovers active VPN/proxy daemon PIDs by process name/path
// and by TCP listener ports in proxyPorts, in both TUN and Proxy modes.
func DiscoverVPNPIDs(proxyPorts []uint16) []int {
	procs, _ := ListProcesses()
	eps, _ := ScanSockets()
	return filterVPNPIDs(procs, eps, proxyPorts, os.Getpid())
}

func filterVPNPIDs(procs []ProcessInfo, eps []SocketEndpoint, proxyPorts []uint16, selfPID int) []int {
	portSet := make(map[uint16]struct{}, len(proxyPorts))
	for _, p := range proxyPorts {
		portSet[p] = struct{}{}
	}
	seen := make(map[int]struct{})
	for _, p := range procs {
		if p.PID <= 0 || p.PID == selfPID {
			continue
		}
		if isKnownVPNDaemonProcess(p) {
			seen[p.PID] = struct{}{}
		}
	}
	for _, ep := range eps {
		if ep.PID <= 0 || ep.PID == selfPID {
			continue
		}
		if ep.IsListen && ep.Proto == syscall.IPPROTO_TCP {
			if _, ok := portSet[ep.LocalPort]; ok {
				seen[ep.PID] = struct{}{}
			}
		}
	}
	out := make([]int, 0, len(seen))
	for pid := range seen {
		out = append(out, pid)
	}
	sort.Ints(out)
	return out
}

type SocketEndpoint struct {
	PID        int
	Proto      uint8
	LocalPort  uint16
	RemotePort uint16
	IsListen   bool
	RemoteAddr netip.Addr
	ProcName   string
}

// PeerEndpoint represents a proto+port-scoped remote peer endpoint owned by a VPN PID.
type PeerEndpoint struct {
	Proto string
	IP    netip.Addr
	Port  uint16
}

const maxPIDPeerEndpoints = 4

var (
	peerPrefixCGNAT     = netip.MustParsePrefix("100.64.0.0/10")
	peerPrefixBenchmark = netip.MustParsePrefix("198.18.0.0/15")
	peerPrefixVPNProbe  = netip.MustParsePrefix("10.10.34.0/24")
)

func filterPeerEndpoints(endpoints []PeerEndpoint, exclude ...netip.Addr) []PeerEndpoint {
	if len(endpoints) == 0 {
		return nil
	}
	excl := make(map[netip.Addr]struct{}, len(exclude))
	for _, ip := range exclude {
		if ip.IsValid() {
			excl[ip.Unmap()] = struct{}{}
		}
	}
	seen := make(map[PeerEndpoint]struct{}, len(endpoints))
	var out []PeerEndpoint
	for _, ep := range endpoints {
		proto := strings.ToLower(strings.TrimSpace(ep.Proto))
		if proto != "tcp" && proto != "udp" {
			continue
		}
		if ep.Port == 0 || ep.Port == 53 || ep.Port == 853 || ep.Port == 80 {
			continue
		}
		ip := ep.IP.Unmap()
		if !ip.IsValid() || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() ||
			ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
			continue
		}
		if peerPrefixCGNAT.Contains(ip) || peerPrefixBenchmark.Contains(ip) || peerPrefixVPNProbe.Contains(ip) {
			continue
		}
		if _, skip := excl[ip]; skip {
			continue
		}
		norm := PeerEndpoint{Proto: proto, IP: ip, Port: ep.Port}
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
	}
	if len(out) == 0 {
		return nil
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Proto != out[j].Proto {
			return out[i].Proto < out[j].Proto
		}
		if cmp := out[i].IP.Compare(out[j].IP); cmp != 0 {
			return cmp < 0
		}
		return out[i].Port < out[j].Port
	})
	if len(out) > maxPIDPeerEndpoints {
		out = out[:maxPIDPeerEndpoints]
	}
	return out
}

// DiscoverRemotePeerEndpointsForPID inspects only pid's sockets (ESTABLISHED TCP and
// connected UDP bound to physIP for IPv4) and returns up to 4 filtered, sorted remote endpoints.
func DiscoverRemotePeerEndpointsForPID(pid int, physIP netip.Addr, exclude ...netip.Addr) []PeerEndpoint {
	if pid <= 0 {
		return nil
	}
	var physIP4 [4]C.uint8_t
	var physPtr *C.uint8_t
	var hasPhys C.int32_t
	if physIP.IsValid() {
		u := physIP.Unmap()
		if u.Is4() {
			a4 := u.As4()
			for i := 0; i < 4; i++ {
				physIP4[i] = C.uint8_t(a4[i])
			}
			physPtr = &physIP4[0]
			hasPhys = 1
		}
	}
	const maxRaw = 512
	buf := make([]C.dr_pid_peer_t, maxRaw)
	var count C.int32_t
	rc := C.dr_scan_pid_peers(C.int32_t(pid), physPtr, hasPhys, &buf[0], C.int32_t(maxRaw), &count)
	if rc != 0 || count <= 0 {
		return nil
	}
	n := int(count)
	if n > maxRaw {
		n = maxRaw
	}
	raw := make([]PeerEndpoint, 0, n)
	for i := 0; i < n; i++ {
		e := buf[i]
		var proto string
		switch uint8(e.proto) {
		case syscall.IPPROTO_TCP:
			proto = "tcp"
		case syscall.IPPROTO_UDP:
			proto = "udp"
		default:
			continue
		}
		var ip netip.Addr
		switch uint8(e.family) {
		case syscall.AF_INET:
			var b [4]byte
			for k := 0; k < 4; k++ {
				b[k] = byte(e.remote_addr[k])
			}
			ip = netip.AddrFrom4(b)
		case syscall.AF_INET6:
			var b [16]byte
			for k := 0; k < 16; k++ {
				b[k] = byte(e.remote_addr[k])
			}
			ip = netip.AddrFrom16(b).Unmap()
		default:
			continue
		}
		raw = append(raw, PeerEndpoint{
			Proto: proto,
			IP:    ip,
			Port:  uint16(e.remote_port),
		})
	}
	return filterPeerEndpoints(raw, exclude...)
}

func ScanSockets() ([]SocketEndpoint, error) {
	const maxSockets = 4096
	buf := make([]C.dr_sock_endpoint_t, maxSockets)
	var count C.int32_t
	rc := C.dr_scan_sockets(&buf[0], C.int32_t(maxSockets), &count)
	if rc != 0 {
		return nil, errors.New("proc_pidinfo socket scan failed")
	}
	n := int(count)
	if n > maxSockets {
		n = maxSockets
	}
	out := make([]SocketEndpoint, 0, n)
	for i := 0; i < n; i++ {
		e := buf[i]
		var remote netip.Addr
		if e.family == syscall.AF_INET {
			var b [4]byte
			for k := 0; k < 4; k++ {
				b[k] = byte(e.remote_addr[k])
			}
			remote = netip.AddrFrom4(b)
		} else if e.family == syscall.AF_INET6 {
			var b [16]byte
			for k := 0; k < 16; k++ {
				b[k] = byte(e.remote_addr[k])
			}
			remote = netip.AddrFrom16(b).Unmap()
		}
		pname := C.GoString(&e.proc_name[0])
		out = append(out, SocketEndpoint{
			PID:        int(e.pid),
			Proto:      uint8(e.proto),
			LocalPort:  uint16(e.local_port),
			RemotePort: uint16(e.remote_port),
			IsListen:   e.is_listen != 0,
			RemoteAddr: remote,
			ProcName:   strings.TrimSpace(pname),
		})
	}
	return out, nil
}

// DiscoverProxyListenersAndPeers inspects process socket tables via proc_pidinfo
// to find which PID owns any of candidatePorts (e.g. 10808, 10820) and returns
// the listening port, PID, process name, and all external remote peer IPs owned by that PID.
func DiscoverProxyListenersAndPeers(candidatePorts []uint16) (port uint16, pid int, procName string, peers []netip.Addr, err error) {
	endpoints, err := ScanSockets()
	if err != nil {
		return 0, 0, "", nil, err
	}
	portSet := make(map[uint16]struct{}, len(candidatePorts))
	for _, p := range candidatePorts {
		portSet[p] = struct{}{}
	}
	// Preserve candidatePorts priority order when selecting active listener
	for _, wantPort := range candidatePorts {
		for _, ep := range endpoints {
			if ep.IsListen && ep.Proto == syscall.IPPROTO_TCP && ep.LocalPort == wantPort {
				port = wantPort
				pid = ep.PID
				procName = ep.ProcName
				break
			}
		}
		if pid != 0 {
			break
		}
	}
	if pid == 0 {
		return 0, 0, "", nil, nil
	}

	seen := make(map[netip.Addr]struct{})
	for _, ep := range endpoints {
		if ep.PID != pid {
			continue
		}
		// Never pollute /32 exemptions with DNS (port 53) or unbound (port 0) endpoints
		if ep.RemotePort == 0 || ep.RemotePort == 53 {
			continue
		}
		if !ep.RemoteAddr.IsValid() || ep.RemoteAddr.IsUnspecified() || ep.RemoteAddr.IsLoopback() || ep.RemoteAddr.IsMulticast() || ep.RemoteAddr.IsLinkLocalUnicast() {
			continue
		}
		if _, ok := seen[ep.RemoteAddr]; !ok {
			seen[ep.RemoteAddr] = struct{}{}
			peers = append(peers, ep.RemoteAddr)
		}
	}
	_ = portSet
	return port, pid, procName, peers, nil
}

func IsLittleSnitchRunning() bool {
	cSub := C.CString("Little Snitch")
	defer C.free(unsafe.Pointer(cSub))
	if C.dr_find_process_by_name_substr(cSub) != 0 {
		return true
	}
	cDaemon := C.CString("at.obdev.littlesnitch")
	defer C.free(unsafe.Pointer(cDaemon))
	return C.dr_find_process_by_name_substr(cDaemon) != 0
}

type utunOwnerCacheKey struct {
	ifName  string
	ifIndex int
}

type utunOwnerCacheEntry struct {
	pid     int
	ok      bool
	expires time.Time
}

var (
	utunOwnerMu    sync.Mutex
	utunOwnerCache = make(map[utunOwnerCacheKey]utunOwnerCacheEntry)
)

const (
	utunOwnerPosCacheTTL = 10 * time.Second
	utunOwnerNegCacheTTL = 500 * time.Millisecond
)

// GetUTUNOwnerPID returns the owning PID of a utunN interface (wrapper with ifIndex=0).
func GetUTUNOwnerPID(ifName string) (int, bool) {
	return GetUTUNOwnerPIDForIndex(ifName, 0)
}

// GetUTUNOwnerPIDForIndex returns the owning PID of a utunN interface keyed by (ifName, ifIndex).
// Positive entries cache for 10s (verified live via PROC_PIDTBSDINFO); negative entries cache
// for only 500ms so system utuns do not burn CPU while reconnecting VPNs are noticed rapidly.
func GetUTUNOwnerPIDForIndex(ifName string, ifIndex int) (int, bool) {
	if !strings.HasPrefix(ifName, "utun") {
		return 0, false
	}
	key := utunOwnerCacheKey{ifName: ifName, ifIndex: ifIndex}
	now := time.Now()
	utunOwnerMu.Lock()
	if ent, found := utunOwnerCache[key]; found && now.Before(ent.expires) {
		pid, ok := ent.pid, ent.ok
		utunOwnerMu.Unlock()
		if !ok {
			return 0, false
		}
		if _, alive := GetProcessIdentity(pid); alive {
			return pid, true
		}
		// Cached PID exited -> drop and re-scan immediately.
		utunOwnerMu.Lock()
		delete(utunOwnerCache, key)
		utunOwnerMu.Unlock()
	} else {
		utunOwnerMu.Unlock()
	}

	cIf := C.CString(ifName)
	defer C.free(unsafe.Pointer(cIf))
	pid := int(C.dr_utun_owner_pid(cIf))
	ok := pid > 0
	ttl := utunOwnerNegCacheTTL
	if ok {
		ttl = utunOwnerPosCacheTTL
	}

	utunOwnerMu.Lock()
	if len(utunOwnerCache) > 64 {
		clear(utunOwnerCache)
	}
	utunOwnerCache[key] = utunOwnerCacheEntry{
		pid:     pid,
		ok:      ok,
		expires: now.Add(ttl),
	}
	utunOwnerMu.Unlock()
	return pid, ok
}

// InvalidateUTUNOwnerCache removes cached owner PID entries for ifName (or all if empty).
func InvalidateUTUNOwnerCache(ifName string) {
	utunOwnerMu.Lock()
	if ifName == "" {
		clear(utunOwnerCache)
	} else {
		for k := range utunOwnerCache {
			if k.ifName == ifName {
				delete(utunOwnerCache, k)
			}
		}
	}
	utunOwnerMu.Unlock()
}
