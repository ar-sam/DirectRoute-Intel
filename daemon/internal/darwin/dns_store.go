package darwin

/*
#include "shim.h"
#include <stdlib.h>
*/
import "C"
import (
	"context"
	"errors"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
	"unsafe"
)

const EphemeralDNSStoreKey = "State:/Network/Service/co.directroute.dns/DNS"

var (
	excludedDNSMu sync.RWMutex
	excludedDNSIP netip.Addr
)

// SetExcludedDNSIP updates the active Fake-IP gateway IP dynamically excluded
// when reading interface or setup DNS servers from SCDynamicStore.
func SetExcludedDNSIP(ip netip.Addr) {
	excludedDNSMu.Lock()
	if ip.IsValid() {
		excludedDNSIP = ip.Unmap()
	} else {
		excludedDNSIP = netip.Addr{}
	}
	excludedDNSMu.Unlock()
}

func getExcludedDNSIP() netip.Addr {
	excludedDNSMu.RLock()
	ip := excludedDNSIP
	excludedDNSMu.RUnlock()
	return ip
}

// GlobalProxyEntry describes an enabled loopback/host proxy from State:/Network/Global/Proxies.
type GlobalProxyEntry struct {
	Kind string // "socks", "http", "https"
	Host string
	Port uint16
}

func SetEphemeralDNS(dnsIP string) error {
	cKey := C.CString(EphemeralDNSStoreKey)
	defer C.free(unsafe.Pointer(cKey))
	cIP := C.CString(dnsIP)
	defer C.free(unsafe.Pointer(cIP))
	if C.dr_dns_set_ephemeral(cKey, cIP) != 0 {
		return errors.New("SCDynamicStoreAddTemporaryValue failed")
	}
	return nil
}

func ClearEphemeralDNS() error {
	cKey := C.CString(EphemeralDNSStoreKey)
	defer C.free(unsafe.Pointer(cKey))
	C.dr_dns_clear_ephemeral(cKey)
	return nil
}

// GetInterfaceDNSServers reads active IPv4 DNS servers from SCDynamicStore for ifName,
// excluding loopback, the active Fake-IP gateway IP, and any additional excludeIPs.
func GetInterfaceDNSServers(ifName string, excludeIPs ...netip.Addr) []netip.Addr {
	if ifName == "" {
		return nil
	}
	cIf := C.CString(ifName)
	defer C.free(unsafe.Pointer(cIf))
	buf := make([]byte, 4096)
	n := C.dr_dns_get_interface_servers(cIf, (*C.char)(unsafe.Pointer(&buf[0])), C.size_t(len(buf)))
	if n <= 0 {
		return nil
	}
	return parseDNSAddressList(C.GoString((*C.char)(unsafe.Pointer(&buf[0]))), excludeIPs...)
}

// GetSetupDNSServers reads configured IPv4 DNS servers from Setup:/Network/Service/*/DNS
// (used as fallback when OpenVPN Connect's MacDNSAction writes DNS there instead of per-utun State keys).
func GetSetupDNSServers(excludeIPs ...netip.Addr) []netip.Addr {
	return GetSetupDNSServersForInterface("", excludeIPs...)
}

// GetSetupDNSServersForInterface reads configured IPv4 DNS servers from Setup:/Network/Service/*/DNS,
// restricting to services matching ifNameFilter when non-empty so stale DNS from disconnected VPNs never leaks.
func GetSetupDNSServersForInterface(ifNameFilter string, excludeIPs ...netip.Addr) []netip.Addr {
	var cIf *C.char
	if ifNameFilter != "" {
		cIf = C.CString(ifNameFilter)
		defer C.free(unsafe.Pointer(cIf))
	}
	buf := make([]byte, 4096)
	n := C.dr_dns_get_setup_servers(cIf, (*C.char)(unsafe.Pointer(&buf[0])), C.size_t(len(buf)))
	if n <= 0 {
		return nil
	}
	return parseDNSAddressList(C.GoString((*C.char)(unsafe.Pointer(&buf[0]))), excludeIPs...)
}

// GetPrimaryInterface returns State:/Network/Global/IPv4 PrimaryInterface if present.
func GetPrimaryInterface() string {
	buf := make([]byte, 256)
	if C.dr_get_primary_interface((*C.char)(unsafe.Pointer(&buf[0])), C.size_t(len(buf))) <= 0 {
		return ""
	}
	return strings.TrimSpace(C.GoString((*C.char)(unsafe.Pointer(&buf[0]))))
}

// GetPrimaryService returns State:/Network/Global/IPv4 PrimaryService if present.
func GetPrimaryService() string {
	buf := make([]byte, 256)
	if C.dr_get_primary_service((*C.char)(unsafe.Pointer(&buf[0])), C.size_t(len(buf))) <= 0 {
		return ""
	}
	return strings.TrimSpace(C.GoString((*C.char)(unsafe.Pointer(&buf[0]))))
}

// GetOpenVPNSetupDNSServers returns DNS servers from Setup:/Network/Service/*/DNS
// dictionaries annotated by OpenVPN Connect with OpenVPNConnectOrig* keys.
func GetOpenVPNSetupDNSServers(excludeIPs ...netip.Addr) []netip.Addr {
	buf := make([]byte, 4096)
	n := C.dr_dns_get_openvpn_setup_servers((*C.char)(unsafe.Pointer(&buf[0])), C.size_t(len(buf)))
	if n <= 0 {
		return nil
	}
	return parseDNSAddressList(C.GoString((*C.char)(unsafe.Pointer(&buf[0]))), excludeIPs...)
}

// GetGlobalDNSServers returns State:/Network/Global/DNS ServerAddresses and its __CONFIGURATION_ID__.
func GetGlobalDNSServers(excludeIPs ...netip.Addr) (servers []netip.Addr, configID string) {
	buf := make([]byte, 4096)
	cfgBuf := make([]byte, 512)
	n := C.dr_dns_get_global_servers(
		(*C.char)(unsafe.Pointer(&buf[0])), C.size_t(len(buf)),
		(*C.char)(unsafe.Pointer(&cfgBuf[0])), C.size_t(len(cfgBuf)),
	)
	cfgID := strings.TrimSpace(C.GoString((*C.char)(unsafe.Pointer(&cfgBuf[0]))))
	if n <= 0 {
		return nil, cfgID
	}
	return parseDNSAddressList(C.GoString((*C.char)(unsafe.Pointer(&buf[0]))), excludeIPs...), cfgID
}

// GetInterfaceRXBytes returns the atomic 64-bit kernel if_data64.ifi_ibytes counter for ifName.
func GetInterfaceRXBytes(ifName string) (uint64, bool) {
	if ifName == "" {
		return 0, false
	}
	cIf := C.CString(ifName)
	defer C.free(unsafe.Pointer(cIf))
	var bytes C.uint64_t
	if C.dr_if_rx_bytes(cIf, &bytes) != 0 {
		return 0, false
	}
	return uint64(bytes), true
}

// GetInterfaceTXBytes returns the atomic 64-bit kernel if_data64.ifi_obytes counter for ifName.
func GetInterfaceTXBytes(ifName string) (uint64, bool) {
	if ifName == "" {
		return 0, false
	}
	cIf := C.CString(ifName)
	defer C.free(unsafe.Pointer(cIf))
	var bytes C.uint64_t
	if C.dr_if_tx_bytes(cIf, &bytes) != 0 {
		return 0, false
	}
	return uint64(bytes), true
}

// GetInterfaceTrafficBytes returns the atomic 64-bit RX and TX byte counters for ifName
// via sysctl(NET_RT_IFLIST2).
func GetInterfaceTrafficBytes(ifName string) (rx, tx uint64, ok bool) {
	if ifName == "" {
		return 0, 0, false
	}
	cIf := C.CString(ifName)
	defer C.free(unsafe.Pointer(cIf))
	var cRX, cTX C.uint64_t
	if C.dr_if_traffic_bytes(cIf, &cRX, &cTX) != 0 {
		return 0, 0, false
	}
	return uint64(cRX), uint64(cTX), true
}

// GetServiceIPv4Interfaces returns interface names referenced by active State:/Network/Service/*/IPv4 keys.
func GetServiceIPv4Interfaces() []string {
	buf := make([]byte, 4096)
	n := C.dr_get_service_ipv4_ifaces((*C.char)(unsafe.Pointer(&buf[0])), C.size_t(len(buf)))
	if n <= 0 {
		return nil
	}
	raw := C.GoString((*C.char)(unsafe.Pointer(&buf[0])))
	seen := make(map[string]struct{})
	var out []string
	for _, line := range strings.Split(raw, "\n") {
		s := strings.TrimSpace(line)
		if s == "" {
			continue
		}
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

// GetGlobalProxies reads enabled proxy entries from State:/Network/Global/Proxies.
func GetGlobalProxies() []GlobalProxyEntry {
	buf := make([]byte, 4096)
	n := C.dr_get_global_proxies((*C.char)(unsafe.Pointer(&buf[0])), C.size_t(len(buf)))
	if n <= 0 {
		return nil
	}
	raw := C.GoString((*C.char)(unsafe.Pointer(&buf[0])))
	var out []GlobalProxyEntry
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) != 3 {
			continue
		}
		port, err := strconv.Atoi(fields[2])
		if err != nil || port <= 0 || port > 65535 {
			continue
		}
		out = append(out, GlobalProxyEntry{
			Kind: fields[0],
			Host: fields[1],
			Port: uint16(port),
		})
	}
	return out
}

func parseDNSAddressList(raw string, excludeIPs ...netip.Addr) []netip.Addr {
	excluded := make(map[netip.Addr]struct{}, len(excludeIPs)+1)
	if ex := getExcludedDNSIP(); ex.IsValid() {
		excluded[ex] = struct{}{}
	}
	for _, ex := range excludeIPs {
		if ex.IsValid() {
			excluded[ex.Unmap()] = struct{}{}
		}
	}

	seen := make(map[netip.Addr]struct{})
	var out []netip.Addr
	for _, line := range strings.Split(raw, "\n") {
		s := strings.TrimSpace(line)
		if s == "" {
			continue
		}
		ip, err := netip.ParseAddr(s)
		if err != nil {
			continue
		}
		ip = ip.Unmap()
		if !ip.Is4() || ip.IsLoopback() || ip.IsUnspecified() {
			continue
		}
		if _, skip := excluded[ip]; skip {
			continue
		}
		if _, dup := seen[ip]; dup {
			continue
		}
		seen[ip] = struct{}{}
		out = append(out, ip)
	}
	return out
}

// FlushSystemDNSCache clears macOS directoryservice & mDNSResponder DNS caches (bounded 1s exec)
// so browsers immediately receive OnDNSChanged and evict stale DNS/HTTPS-RR/ECH entries.
func FlushSystemDNSCache() {
	ctx1, cancel1 := context.WithTimeout(context.Background(), 1*time.Second)
	_ = exec.CommandContext(ctx1, "/usr/bin/dscacheutil", "-flushcache").Run()
	cancel1()

	ctx2, cancel2 := context.WithTimeout(context.Background(), 1*time.Second)
	_ = exec.CommandContext(ctx2, "/usr/bin/killall", "-HUP", "mDNSResponder").Run()
	cancel2()
}
