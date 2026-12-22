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
	"strings"
	"time"
	"unsafe"
)

const EphemeralDNSStoreKey = "State:/Network/Service/co.directroute.dns/DNS"

var defaultExcludedDNSIP = netip.MustParseAddr("198.19.0.1")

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
// excluding loopback, 198.19.0.1, and any additional excludeIPs.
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
	buf := make([]byte, 4096)
	n := C.dr_dns_get_setup_servers((*C.char)(unsafe.Pointer(&buf[0])), C.size_t(len(buf)))
	if n <= 0 {
		return nil
	}
	return parseDNSAddressList(C.GoString((*C.char)(unsafe.Pointer(&buf[0]))), excludeIPs...)
}

func parseDNSAddressList(raw string, excludeIPs ...netip.Addr) []netip.Addr {
	excluded := make(map[netip.Addr]struct{}, len(excludeIPs)+1)
	excluded[defaultExcludedDNSIP] = struct{}{}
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
