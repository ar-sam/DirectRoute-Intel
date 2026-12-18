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
	"syscall"
	"unsafe"
)

type ProcessInfo struct {
	PID  int
	Name string
	Path string
}

var knownVPNDaemonNames = []string{
	"tunnel",
	"tunnel.appex",
	"openvpn",
	"openvpn connect",
	"openvpn connect helper",
	"ovpnagent",
	"ovpnhelper",
	"amneziawg-go",
	"wireguard-go",
	"xray",
	"sing-box",
	"clash",
	"mihomo",
	"racoon",
	"nesessionmanager",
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
	for _, p := range procs {
		if isOpenVPNProcess(p) {
			return true
		}
	}
	return false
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
	if isOpenVPNProcess(p) || strings.Contains(lpath, "tunnel.appex") {
		return true
	}
	for _, known := range knownVPNDaemonNames {
		if lname == known || lbase == known {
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
