package netcontrol

import (
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"co.directroute/daemon/internal/darwin"
	"co.directroute/daemon/internal/ipc"
	"golang.org/x/net/route"
)

var DefaultProxyPorts = []uint16{10808, 10820, 10809, 7890}

type Snapshot struct {
	ActiveVPN       ipc.ActiveVPNInfo
	PhysicalIF      string
	PhysicalIfIndex uint32
	PhysicalIP      netip.Addr
	PhysicalGateway netip.Addr
	HasPhysicalIPv6 bool
	PhysicalDNS     []netip.Addr
	VPNIfIndex      uint32
	VPNIP           netip.Addr
	VPNDNS          []netip.Addr
	VPNPIDs         []int
	ProxyPID        int
	ProxyRemoteIPs  []netip.Addr
	BusyPrefixes    []netip.Prefix
	LittleSnitch    bool
}

type routeEntry struct {
	dst     netip.Prefix
	gateway netip.Addr
	ifIndex int
	flags   int
}

type ifaceSnapshot struct {
	Name  string
	Index int
	Flags net.Flags
	Addrs []netip.Prefix
}

// DiscoverOptions controls optional expensive scans during discovery.
type DiscoverOptions struct {
	// SkipProxyScan skips DiscoverProxyListenersAndPeers (even when false,
	// strict TUN > Proxy precedence ensures proxyScan never runs in TUN mode).
	SkipProxyScan bool
	// SkipPIDScan skips process-table scanning (reusing caller's cached PIDs/LittleSnitch).
	SkipPIDScan bool
}

type discoverDeps struct {
	ifaces       func() []ifaceSnapshot
	v4Routes     func() []routeEntry
	v6Routes     func() []routeEntry
	proxyScan    func([]uint16) (uint16, int, string, []netip.Addr, error)
	listProcs    func() ([]darwin.ProcessInfo, error)
	vpnPIDs      func([]uint16) []int
	hasOpenVPN   func() bool
	getDNS       func(string, ...netip.Addr) []netip.Addr
	getSetupDNS  func(...netip.Addr) []netip.Addr
	littleSnitch func() bool
}

func defaultDiscoverDeps() discoverDeps {
	return discoverDeps{
		ifaces: func() []ifaceSnapshot {
			raw, _ := net.Interfaces()
			out := make([]ifaceSnapshot, 0, len(raw))
			for _, ifc := range raw {
				snap := ifaceSnapshot{
					Name:  ifc.Name,
					Index: ifc.Index,
					Flags: ifc.Flags,
				}
				if addrs, err := ifc.Addrs(); err == nil {
					for _, a := range addrs {
						if p, perr := netip.ParsePrefix(a.String()); perr == nil {
							snap.Addrs = append(snap.Addrs, p)
						}
					}
				}
				out = append(out, snap)
			}
			return out
		},
		v4Routes:    fetchIPv4Routes,
		v6Routes:    fetchIPv6Routes,
		proxyScan:   darwin.DiscoverProxyListenersAndPeers,
		listProcs:   darwin.ListProcesses,
		getDNS:      darwin.GetInterfaceDNSServers,
		getSetupDNS: darwin.GetSetupDNSServers,
	}
}

func Discover(ownUTUN string, pfActive bool, amnAnchorPresent bool) Snapshot {
	return discoverWithDeps(ownUTUN, pfActive, amnAnchorPresent, defaultDiscoverDeps(), DiscoverOptions{})
}

func DiscoverWithOptions(ownUTUN string, pfActive bool, amnAnchorPresent bool, opts DiscoverOptions) Snapshot {
	return discoverWithDeps(ownUTUN, pfActive, amnAnchorPresent, defaultDiscoverDeps(), opts)
}

func scanProcsForDiscovery(procs []darwin.ProcessInfo) (hasOpenVPN bool, hasAmnezia bool, littleSnitch bool, vpnPIDs []int) {
	hasOpenVPN, vpnPIDs = darwin.FilterOpenVPNAndVPNPIDs(procs, DefaultProxyPorts)
	for _, p := range procs {
		if p.PID <= 0 {
			continue
		}
		lname := strings.ToLower(strings.TrimSpace(p.Name))
		lpath := strings.ToLower(strings.TrimSpace(p.Path))
		if !littleSnitch && (strings.Contains(lname, "little snitch") ||
			strings.Contains(lname, "at.obdev.littlesnitch") ||
			strings.Contains(lpath, "little snitch") ||
			strings.Contains(lpath, "at.obdev.littlesnitch")) {
			littleSnitch = true
		}
		if !hasAmnezia {
			lbase := strings.ToLower(filepath.Base(lpath))
			if strings.Contains(lname, "amnezia") || strings.Contains(lbase, "amnezia") {
				hasAmnezia = true
			}
		}
		if littleSnitch && hasAmnezia {
			break
		}
	}
	return hasOpenVPN, hasAmnezia, littleSnitch, vpnPIDs
}

func discoverWithDeps(ownUTUN string, pfActive bool, amnAnchorPresent bool, deps discoverDeps, opts ...DiscoverOptions) Snapshot {
	var opt DiscoverOptions
	if len(opts) > 0 {
		opt = opts[0]
	}

	var (
		hasOpenVPN   bool
		hasAmnezia   bool
		littleSnitch bool
		procVPNPIDs  []int
		procsLoaded  bool
	)
	if !opt.SkipPIDScan && deps.listProcs != nil {
		if procs, err := deps.listProcs(); err == nil {
			hasOpenVPN, hasAmnezia, littleSnitch, procVPNPIDs = scanProcsForDiscovery(procs)
			procsLoaded = true
		}
	}
	if !procsLoaded && !opt.SkipPIDScan {
		if deps.littleSnitch != nil {
			littleSnitch = deps.littleSnitch()
		}
	}

	snap := Snapshot{
		ActiveVPN: ipc.ActiveVPNInfo{
			Kind: ipc.VPNKindNone,
		},
		LittleSnitch: littleSnitch,
	}

	ifaces := deps.ifaces()
	ifByIndex := make(map[int]ifaceSnapshot, len(ifaces))
	ifByName := make(map[string]ifaceSnapshot, len(ifaces))
	ownIdx := 0
	for _, ifc := range ifaces {
		ifByIndex[ifc.Index] = ifc
		ifByName[ifc.Name] = ifc
		if ownUTUN != "" && ifc.Name == ownUTUN {
			ownIdx = ifc.Index
		}
	}

	v4Routes := deps.v4Routes()
	v6Routes := deps.v6Routes()

	// 1. Discover physical underlay (en*, bridge*, ap* with real gateway, not VPN)
	for _, r := range v4Routes {
		if r.dst.Bits() != 0 || !r.gateway.IsValid() || r.gateway.IsUnspecified() {
			continue
		}
		ifc, ok := ifByIndex[r.ifIndex]
		if !ok || ifc.Flags&net.FlagUp == 0 {
			continue
		}
		if !isPhysicalCandidate(ifc.Name) {
			continue
		}
		// Prefer non-ifscope default first, then scoped default on physical NIC
		if snap.PhysicalIF == "" || (r.flags&syscall.RTF_IFSCOPE) == 0 {
			snap.PhysicalIF = ifc.Name
			snap.PhysicalIfIndex = uint32(ifc.Index)
			snap.PhysicalGateway = r.gateway
		}
	}

	if snap.PhysicalIF != "" {
		if ifc, ok := ifByName[snap.PhysicalIF]; ok {
			snap.HasPhysicalIPv6 = hasGlobalIPv6Addrs(ifc.Addrs)
			snap.PhysicalIP = firstValidIPv4Addr(ifc.Addrs)
		}
		if deps.getDNS != nil {
			snap.PhysicalDNS = deps.getDNS(snap.PhysicalIF)
		}
	}

	// Collect busy IPv4 prefixes from interfaces & VPN routes for Fake-IP collision avoidance
	for _, ifc := range ifaces {
		if ifc.Name == ownUTUN {
			continue
		}
		for _, p := range ifc.Addrs {
			if p.Addr().Is4() {
				snap.BusyPrefixes = append(snap.BusyPrefixes, p)
				if netip.MustParsePrefix("198.18.0.0/15").Contains(p.Addr()) {
					snap.BusyPrefixes = append(snap.BusyPrefixes, netip.MustParsePrefix("198.18.0.0/15"))
				}
			}
		}
	}
	for _, r := range v4Routes {
		// Never treat DirectRoute's own utun Fake-IP route as an external collision
		if ownIdx > 0 && r.ifIndex == ownIdx {
			continue
		}
		if r.dst.Addr().IsValid() && !r.dst.Addr().IsUnspecified() && !r.dst.Addr().IsMulticast() && r.dst.Bits() >= 8 && r.dst.Bits() <= 24 {
			snap.BusyPrefixes = append(snap.BusyPrefixes, r.dst)
		}
	}

	// 2. Discover active VPN interface (utun*, ipsec*, ppp* excluding ownUTUN)
	var vpnIF string
	var vpnIdx int
	var vpnHasIPv6 bool
	for _, ifc := range ifaces {
		if ifc.Name == ownUTUN || ifc.Flags&net.FlagUp == 0 {
			continue
		}
		if !isVPNCandidate(ifc.Name) {
			continue
		}
		if !ifaceSnapHasRoutableTunnel(ifc, v4Routes, v6Routes) {
			continue
		}
		vpnIF = ifc.Name
		vpnIdx = ifc.Index
		vpnHasIPv6 = hasGlobalIPv6Addrs(ifc.Addrs)
		break
	}

	if vpnIF != "" {
		// TUN-Mode VPN: strict TUN > Proxy precedence — never scan proxy sockets or scrape /32 routes.
		if !procsLoaded && !opt.SkipPIDScan && deps.hasOpenVPN != nil {
			hasOpenVPN = deps.hasOpenVPN()
		}
		kind, name := classifyVPNInterfaceWithSignals(vpnIF, ifByIndex[vpnIdx].Addrs, pfActive, amnAnchorPresent, hasOpenVPN, hasAmnezia)
		ifName := vpnIF
		snap.ActiveVPN = ipc.ActiveVPNInfo{
			Kind:             kind,
			Name:             name,
			Interface:        &ifName,
			KillSwitchActive: pfActive && amnAnchorPresent,
			HasIPv6:          vpnHasIPv6,
		}
		snap.VPNIfIndex = uint32(vpnIdx)
		snap.VPNIP = firstValidIPv4Addr(ifByIndex[vpnIdx].Addrs)
		if deps.getDNS != nil {
			snap.VPNDNS = deps.getDNS(vpnIF)
		}
		if len(snap.VPNDNS) == 0 && deps.getSetupDNS != nil {
			var exclude []netip.Addr
			if snap.PhysicalGateway.IsValid() {
				exclude = append(exclude, snap.PhysicalGateway)
			}
			for _, pd := range snap.PhysicalDNS {
				if pd.IsPrivate() || pd.IsLinkLocalUnicast() {
					exclude = append(exclude, pd)
				}
			}
			snap.VPNDNS = deps.getSetupDNS(exclude...)
		}
	} else if !opt.SkipProxyScan && deps.proxyScan != nil {
		// Pure Proxy-Mode only: scan socket endpoints via proc_pidinfo
		proxyPort, proxyPID, proxyProc, proxyPeers, _ := deps.proxyScan(DefaultProxyPorts)
		sortAddrs(proxyPeers)
		snap.ProxyPID = proxyPID
		snap.ProxyRemoteIPs = proxyPeers
		if proxyPort > 0 {
			p := int(proxyPort)
			name := "Happ (Proxy)"
			kind := ipc.VPNKindHappProxy
			if proxyProc != "" && !strings.Contains(strings.ToLower(proxyProc), "tunnel") && !strings.Contains(strings.ToLower(proxyProc), "happ") {
				kind = ipc.VPNKindOther
				name = proxyProc + " (Proxy)"
			}
			snap.ActiveVPN = ipc.ActiveVPNInfo{
				Kind:             kind,
				Name:             name,
				ProxyPort:        &p,
				KillSwitchActive: pfActive && amnAnchorPresent,
				HasIPv6:          false,
			}
		}
	}

	// Always discover active VPN/proxy daemon PIDs in BOTH TUN and Proxy modes
	// (single-pass from listProcs when available; never calls ScanSockets in TUN mode).
	if !opt.SkipPIDScan {
		if procsLoaded {
			snap.VPNPIDs = mergeUniquePIDs(snap.VPNPIDs, procVPNPIDs)
		} else if deps.vpnPIDs != nil {
			snap.VPNPIDs = mergeUniquePIDs(snap.VPNPIDs, deps.vpnPIDs(DefaultProxyPorts))
		}
	}
	if snap.ProxyPID > 0 {
		snap.VPNPIDs = mergeUniquePIDs(snap.VPNPIDs, []int{snap.ProxyPID})
	}

	return snap
}

func sortAddrs(addrs []netip.Addr) {
	if len(addrs) <= 1 {
		return
	}
	slices.SortFunc(addrs, func(a, b netip.Addr) int {
		return a.Compare(b)
	})
}

func firstValidIPv4Addr(addrs []netip.Prefix) netip.Addr {
	for _, p := range addrs {
		ip := p.Addr().Unmap()
		if ip.Is4() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !ip.IsUnspecified() && !ip.IsMulticast() {
			return ip
		}
	}
	return netip.Addr{}
}

func mergeUniquePIDs(base, extra []int) []int {
	if len(base) == 0 && len(extra) == 0 {
		return nil
	}
	seen := make(map[int]struct{}, len(base)+len(extra))
	for _, p := range base {
		if p > 0 {
			seen[p] = struct{}{}
		}
	}
	for _, p := range extra {
		if p > 0 {
			seen[p] = struct{}{}
		}
	}
	out := make([]int, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.Ints(out)
	return out
}

func isPhysicalCandidate(name string) bool {
	return strings.HasPrefix(name, "en") || strings.HasPrefix(name, "bridge") || strings.HasPrefix(name, "ap")
}

func isVPNCandidate(name string) bool {
	return strings.HasPrefix(name, "utun") || strings.HasPrefix(name, "ipsec") || strings.HasPrefix(name, "ppp")
}

func hasGlobalIPv6Addrs(addrs []netip.Prefix) bool {
	for _, p := range addrs {
		if !p.Addr().Is6() {
			continue
		}
		ip := p.Addr()
		if !ip.IsLinkLocalUnicast() && !ip.IsLoopback() && !ip.IsMulticast() && !ip.IsUnspecified() {
			return true
		}
	}
	return false
}

func ifaceSnapHasRoutableTunnel(ifc ifaceSnapshot, v4Routes, v6Routes []routeEntry) bool {
	hasNonLinkLocalAddr := false
	for _, p := range ifc.Addrs {
		addr := p.Addr()
		if addr.Is4() && !addr.IsLinkLocalUnicast() && !addr.IsLoopback() {
			hasNonLinkLocalAddr = true
			break
		}
		// Exclude link-local (fe80::) and ULA (fc00::/7, used by Apple Continuity/Relay utuns)
		if addr.Is6() && !addr.IsLinkLocalUnicast() && !addr.IsLoopback() && !netip.MustParsePrefix("fc00::/7").Contains(addr) {
			hasNonLinkLocalAddr = true
			break
		}
	}
	if !hasNonLinkLocalAddr {
		return false
	}
	for _, r := range v4Routes {
		if r.ifIndex == ifc.Index && !r.dst.Addr().IsLinkLocalUnicast() && !r.dst.Addr().IsMulticast() && r.dst.Bits() <= 1 {
			return true
		}
	}
	for _, r := range v6Routes {
		if r.ifIndex == ifc.Index && !r.dst.Addr().IsLinkLocalUnicast() && !r.dst.Addr().IsMulticast() && r.dst.Bits() <= 1 {
			return true
		}
	}
	return false
}

func classifyVPNInterface(ifName string, addrs []netip.Prefix, amnAnchor bool, hasOpenVPN bool) (ipc.ActiveVPNKind, string) {
	return classifyVPNInterfaceWithSignals(ifName, addrs, amnAnchor, amnAnchor, hasOpenVPN, false)
}

// classifyVPNInterfaceWithSignals prioritizes explicit interface/process signals over amnAnchor.
// amnAnchor is treated as an AmneziaVPN classifier only when PF is active and no stronger signal matched,
// while ActiveVPNInfo.KillSwitchActive reports (pfActive && amnAnchor).
func classifyVPNInterfaceWithSignals(ifName string, addrs []netip.Prefix, pfActive bool, amnAnchor bool, hasOpenVPN bool, hasAmnezia bool) (ipc.ActiveVPNKind, string) {
	if strings.HasPrefix(ifName, "ipsec") {
		return ipc.VPNKindIKEv2, "IKEv2 (" + ifName + ")"
	}
	if strings.HasPrefix(ifName, "ppp") {
		return ipc.VPNKindOther, "PPP (" + ifName + ")"
	}
	for _, p := range addrs {
		if netip.MustParsePrefix("198.18.0.0/15").Contains(p.Addr()) {
			return ipc.VPNKindHappTun, "Happ (" + ifName + ")"
		}
	}
	if hasOpenVPN {
		return ipc.VPNKindOpenVPN, "OpenVPN (" + ifName + ")"
	}
	if hasAmnezia {
		return ipc.VPNKindAmnezia, "AmneziaVPN (" + ifName + ")"
	}
	if pfActive && amnAnchor {
		return ipc.VPNKindAmnezia, "AmneziaVPN (" + ifName + ")"
	}
	return ipc.VPNKindOther, "VPN (" + ifName + ")"
}

func fetchIPv4Routes() []routeEntry {
	rib, err := route.FetchRIB(syscall.AF_INET, route.RIBTypeRoute, 0)
	if err != nil {
		return nil
	}
	msgs, err := route.ParseRIB(route.RIBTypeRoute, rib)
	if err != nil {
		return nil
	}
	var out []routeEntry
	for _, m := range msgs {
		rm, ok := m.(*route.RouteMessage)
		if !ok || len(rm.Addrs) < 3 {
			continue
		}
		dstAddr, ok1 := rm.Addrs[syscall.RTAX_DST].(*route.Inet4Addr)
		if !ok1 {
			continue
		}
		bits := 32
		if mask, ok := rm.Addrs[syscall.RTAX_NETMASK].(*route.Inet4Addr); ok {
			bits = ipv4MaskBits(mask.IP)
		} else if rm.Addrs[syscall.RTAX_NETMASK] == nil {
			if dstAddr.IP == [4]byte{0, 0, 0, 0} {
				bits = 0
			}
		}
		var gw netip.Addr
		if g, ok := rm.Addrs[syscall.RTAX_GATEWAY].(*route.Inet4Addr); ok {
			gw = netip.AddrFrom4(g.IP)
		}
		out = append(out, routeEntry{
			dst:     netip.PrefixFrom(netip.AddrFrom4(dstAddr.IP), bits).Masked(),
			gateway: gw,
			ifIndex: rm.Index,
			flags:   rm.Flags,
		})
	}
	return out
}

func fetchIPv6Routes() []routeEntry {
	rib, err := route.FetchRIB(syscall.AF_INET6, route.RIBTypeRoute, 0)
	if err != nil {
		return nil
	}
	msgs, err := route.ParseRIB(route.RIBTypeRoute, rib)
	if err != nil {
		return nil
	}
	var out []routeEntry
	for _, m := range msgs {
		rm, ok := m.(*route.RouteMessage)
		if !ok || len(rm.Addrs) < 3 {
			continue
		}
		dstAddr, ok1 := rm.Addrs[syscall.RTAX_DST].(*route.Inet6Addr)
		if !ok1 {
			continue
		}
		bits := 128
		if mask, ok := rm.Addrs[syscall.RTAX_NETMASK].(*route.Inet6Addr); ok {
			bits = ipv6MaskBits(mask.IP)
		} else if rm.Addrs[syscall.RTAX_NETMASK] == nil {
			if dstAddr.IP == [16]byte{} {
				bits = 0
			}
		}
		var gw netip.Addr
		if g, ok := rm.Addrs[syscall.RTAX_GATEWAY].(*route.Inet6Addr); ok {
			gw = netip.AddrFrom16(g.IP)
		}
		out = append(out, routeEntry{
			dst:     netip.PrefixFrom(netip.AddrFrom16(dstAddr.IP), bits).Masked(),
			gateway: gw,
			ifIndex: rm.Index,
			flags:   rm.Flags,
		})
	}
	return out
}

func ipv4MaskBits(mask [4]byte) int {
	ones := 0
	for _, b := range mask {
		for bit := 7; bit >= 0; bit-- {
			if b&(1<<bit) != 0 {
				ones++
			} else {
				return ones
			}
		}
	}
	return ones
}

func ipv6MaskBits(mask [16]byte) int {
	ones := 0
	for _, b := range mask {
		for bit := 7; bit >= 0; bit-- {
			if b&(1<<bit) != 0 {
				ones++
			} else {
				return ones
			}
		}
	}
	return ones
}

func formatPort(p int) string {
	return strconv.Itoa(p)
}
