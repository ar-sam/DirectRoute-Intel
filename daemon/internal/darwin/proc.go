package darwin

/*
#include "shim.h"
#include <stdlib.h>
*/
import "C"
import (
	"errors"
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

var knownVPNDaemonNames = []string{
	"tunnel",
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
	"neagent",
	"nesessionmanager",
}

var (
	customVPNPathsMu sync.RWMutex
	customVPNPaths   []string

	vpnProcCacheMu sync.Mutex
	vpnProcCache   = make(map[int]vpnProcCacheEntry)
)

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

func isOpenVPNProcess(p ProcessInfo) bool {
	if p.PID <= 0 || p.PID == os.Getpid() {
		return false
	}
	lname := strings.ToLower(strings.TrimSpace(p.Name))
	lpath := strings.ToLower(strings.TrimSpace(p.Path))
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
	// Prefer proc_pidpath / bundle ID to avoid 16-char comm truncation ("OpenVPN Connect Helper").
	if isOpenVPNProcess(p) ||
		strings.Contains(lpath, ".appex/") ||
		strings.HasSuffix(lpath, ".appex") ||
		strings.Contains(lpath, "tunnel.appex") ||
		strings.Contains(lpath, "amneziavpn") ||
		strings.Contains(lpath, "wireguard") ||
		strings.Contains(lpath, "mullvad") ||
		strings.Contains(lpath, "hiddify") ||
		strings.Contains(lpath, "tailscale") ||
		strings.Contains(lpath, "strongswan") {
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

type utunOwnerCacheEntry struct {
	pid     int
	ok      bool
	expires time.Time
}

var (
	utunOwnerMu    sync.Mutex
	utunOwnerCache = make(map[string]utunOwnerCacheEntry)
)

const utunOwnerCacheTTL = 30 * time.Second

// GetUTUNOwnerPID returns the owning PID of a utunN interface by inspecting
// AF_SYSTEM / SYSPROTO_CONTROL com.apple.net.utun_control sockets (sc_unit == N+1).
// Results are cached per interface name for 30s and MUST NOT be called on the packet hot path.
func GetUTUNOwnerPID(ifName string) (int, bool) {
	if !strings.HasPrefix(ifName, "utun") {
		return 0, false
	}
	now := time.Now()
	utunOwnerMu.Lock()
	if ent, found := utunOwnerCache[ifName]; found && now.Before(ent.expires) {
		utunOwnerMu.Unlock()
		return ent.pid, ent.ok
	}
	utunOwnerMu.Unlock()

	cIf := C.CString(ifName)
	defer C.free(unsafe.Pointer(cIf))
	pid := int(C.dr_utun_owner_pid(cIf))
	ok := pid > 0

	utunOwnerMu.Lock()
	utunOwnerCache[ifName] = utunOwnerCacheEntry{
		pid:     pid,
		ok:      ok,
		expires: now.Add(utunOwnerCacheTTL),
	}
	utunOwnerMu.Unlock()
	return pid, ok
}

// InvalidateUTUNOwnerCache removes the cached owner PID for ifName (or all if empty).
func InvalidateUTUNOwnerCache(ifName string) {
	utunOwnerMu.Lock()
	if ifName == "" {
		clear(utunOwnerCache)
	} else {
		delete(utunOwnerCache, ifName)
	}
	utunOwnerMu.Unlock()
}
