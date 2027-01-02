package netcontrol

import (
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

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
	VPNUTUNOwnerPID int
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
	// CustomProxyPort enables probing a user-specified loopback proxy port (1..65535).
	CustomProxyPort int
}

type discoverDeps struct {
	ifaces          func() []ifaceSnapshot
	v4Routes        func() []routeEntry
	v6Routes        func() []routeEntry
	proxyScan       func([]uint16) (uint16, int, string, []netip.Addr, error)
	listProcs       func() ([]darwin.ProcessInfo, error)
	vpnPIDs         func([]uint16) []int
	hasOpenVPN      func() bool
	getDNS          func(string, ...netip.Addr) []netip.Addr
	getSetupDNS     func(...netip.Addr) []netip.Addr
	getSetupDNSIF   func(string, ...netip.Addr) []netip.Addr
	getOpenVPNDNS   func(...netip.Addr) []netip.Addr
	getGlobalDNS    func(...netip.Addr) ([]netip.Addr, string)
	primaryIface    func() string
	primaryService  func() string
	svcIPv4Ifaces   func() []string
	globalProxies   func() []darwin.GlobalProxyEntry
	utunOwnerPID    func(string) (int, bool)
	utunOwnerPIDIdx func(string, int) (int, bool)
	procIdentity    func(int) (darwin.ProcessIdentity, bool)
	probeProxy      func(uint16) bool
	littleSnitch    func() bool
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
		v4Routes:        fetchIPv4Routes,
		v6Routes:        fetchIPv6Routes,
		proxyScan:       darwin.DiscoverProxyListenersAndPeers,
		listProcs:       darwin.ListProcesses,
		getDNS:          darwin.GetInterfaceDNSServers,
		getSetupDNS:     darwin.GetSetupDNSServers,
		getSetupDNSIF:   darwin.GetSetupDNSServersForInterface,
		getOpenVPNDNS:   darwin.GetOpenVPNSetupDNSServers,
		getGlobalDNS:    darwin.GetGlobalDNSServers,
		primaryIface:    darwin.GetPrimaryInterface,
		primaryService:  darwin.GetPrimaryService,
		svcIPv4Ifaces:   darwin.GetServiceIPv4Interfaces,
		globalProxies:   darwin.GetGlobalProxies,
		utunOwnerPID:    darwin.GetUTUNOwnerPID,
		utunOwnerPIDIdx: darwin.GetUTUNOwnerPIDForIndex,
		procIdentity:    darwin.GetProcessIdentity,
		probeProxy:      probeLocalProxy,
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
		procs        []darwin.ProcessInfo
		procsLoaded  bool
	)
	if !opt.SkipPIDScan && deps.listProcs != nil {
		if list, err := deps.listProcs(); err == nil {
			procs = list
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

	// 2. Deterministically elect active VPN interface (utun*, ipsec*, ppp* excluding ownUTUN):
	//    (1) PrimaryInterface match, (2) active State:/Network/Service/<svc>/IPv4 reference,
	//    (3) dual 0/1 + 128/1 route owner.
	primaryIF := ""
	if deps.primaryIface != nil {
		primaryIF = deps.primaryIface()
	}
	var svcIFSet map[string]struct{}
	if deps.svcIPv4Ifaces != nil {
		if list := deps.svcIPv4Ifaces(); len(list) > 0 {
			svcIFSet = make(map[string]struct{}, len(list))
			for _, s := range list {
				svcIFSet[s] = struct{}{}
			}
		}
	}

	vpnIF, vpnIdx, vpnHasIPv6 := electActiveVPNInterface(ownUTUN, ifaces, v4Routes, v6Routes, primaryIF, svcIFSet)

	if vpnIF != "" {
		// TUN-Mode VPN: strict TUN > Proxy precedence — never scan proxy sockets or scrape /32 routes.
		ownerPID := 0
		ownerOpenVPN := false
		ownerAmnezia := false
		ownerHapp := false
		ownerFound := false
		if strings.HasPrefix(vpnIF, "utun") && (deps.utunOwnerPIDIdx != nil || deps.utunOwnerPID != nil) {
			var pid int
			var ok bool
			if deps.utunOwnerPIDIdx != nil {
				pid, ok = deps.utunOwnerPIDIdx(vpnIF, vpnIdx)
			} else {
				pid, ok = deps.utunOwnerPID(vpnIF)
			}
			if ok && pid > 0 {
				ownerPID = pid
				ownerOpenVPN, ownerAmnezia, ownerHapp, ownerFound = classifyOwnerProcess(ownerPID, procs)
				if !ownerFound && deps.procIdentity != nil {
					if id, idOK := deps.procIdentity(ownerPID); idOK {
						ownerOpenVPN, ownerAmnezia, ownerHapp = classifyProcessNamePath(id.Name, id.Path)
						ownerFound = true
						darwin.RecordUTUNOwnerPath(id.Path)
					}
				} else if ownerFound {
					for _, p := range procs {
						if p.PID == ownerPID {
							darwin.RecordUTUNOwnerPath(p.Path)
							break
						}
					}
				}
			}
		}
		if !procsLoaded && !opt.SkipPIDScan && deps.hasOpenVPN != nil {
			hasOpenVPN = deps.hasOpenVPN()
		}
		// Only override global process classification when ownerPID resolved to a known VPN identity.
		effOpenVPN := hasOpenVPN
		effAmnezia := hasAmnezia
		if ownerFound && (ownerOpenVPN || ownerAmnezia || ownerHapp) {
			effOpenVPN = ownerOpenVPN
			effAmnezia = ownerAmnezia
		}
		kind, name := classifyVPNInterfaceWithSignals(vpnIF, ifByIndex[vpnIdx].Addrs, pfActive, amnAnchorPresent, effOpenVPN, effAmnezia)
		if ownerHapp && kind != ipc.VPNKindHappTun {
			kind = ipc.VPNKindHappTun
			name = "Happ (" + vpnIF + ")"
		}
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
		if ownerPID > 0 {
			snap.VPNUTUNOwnerPID = ownerPID
			snap.VPNPIDs = mergeUniquePIDs(snap.VPNPIDs, []int{ownerPID})
		}
		if deps.getDNS != nil {
			snap.VPNDNS = deps.getDNS(vpnIF)
		}
		var exclude []netip.Addr
		if snap.PhysicalGateway.IsValid() {
			exclude = append(exclude, snap.PhysicalGateway)
		}
		if len(snap.VPNDNS) == 0 && deps.getSetupDNSIF != nil {
			snap.VPNDNS = deps.getSetupDNSIF(vpnIF, exclude...)
		}
		// OpenVPN Connect writes pushed DNS into Setup:/Network/Service/*/DNS with OpenVPNConnectOrig* keys.
		if len(snap.VPNDNS) == 0 && kind == ipc.VPNKindOpenVPN && deps.getOpenVPNDNS != nil {
			snap.VPNDNS = deps.getOpenVPNDNS(exclude...)
		}
		// Fallback to Global/DNS only if it does NOT simply mirror physical en0's DHCP DNS.
		if len(snap.VPNDNS) == 0 && deps.getGlobalDNS != nil {
			globalDNS, cfgID := deps.getGlobalDNS(exclude...)
			primarySvc := ""
			if deps.primaryService != nil {
				primarySvc = deps.primaryService()
			}
			isOpenVPNActive := kind == ipc.VPNKindOpenVPN
			mirrorsPhySvc := primarySvc != "" && strings.Contains(cfgID, primarySvc) && !isOpenVPNActive
			if !mirrorsPhySvc && len(globalDNS) > 0 {
				var cleaned []netip.Addr
				for _, ip := range globalDNS {
					ip = ip.Unmap()
					if ip.IsLoopback() || (kind != ipc.VPNKindHappTun && netip.MustParsePrefix("198.18.0.0/15").Contains(ip)) {
						continue
					}
					cleaned = append(cleaned, ip)
				}
				// Avoid copying ISP-specific public DNS straight from en0 when not OpenVPN-managed.
				if len(cleaned) > 0 && (isOpenVPNActive || !equalAddrSlices(cleaned, snap.PhysicalDNS)) {
					snap.VPNDNS = cleaned
				}
			}
		}
		if len(snap.VPNDNS) == 0 && deps.getSetupDNS != nil && kind == ipc.VPNKindOpenVPN {
			setupEx := append([]netip.Addr(nil), exclude...)
			for _, pd := range snap.PhysicalDNS {
				if pd.IsPrivate() || pd.IsLinkLocalUnicast() {
					setupEx = append(setupEx, pd)
				}
			}
			snap.VPNDNS = deps.getSetupDNS(setupEx...)
		}
	} else if !opt.SkipProxyScan && deps.proxyScan != nil {
		// Phase 2B Proxy-Mode: only elect when State:/Network/Global/Proxies points to loopback
		// OR user configured customProxyPort, AND fast liveness probe succeeds.
		var globalEntries []darwin.GlobalProxyEntry
		if deps.globalProxies != nil {
			globalEntries = deps.globalProxies()
		}
		candPorts := selectProxyCandidatePorts(globalEntries, opt.CustomProxyPort)
		if len(candPorts) > 0 {
			proxyPort, proxyPID, proxyProc, proxyPeers, _ := deps.proxyScan(candPorts)
			if proxyPort > 0 && (deps.probeProxy == nil || deps.probeProxy(proxyPort)) {
				sortAddrs(proxyPeers)
				snap.ProxyPID = proxyPID
				snap.ProxyRemoteIPs = proxyPeers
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

func hasDualSplitV4Routes(ifIdx int, v4Routes []routeEntry) bool {
	hasLow := false
	hasHigh := false
	low := netip.MustParsePrefix("0.0.0.0/1")
	high := netip.MustParsePrefix("128.0.0.0/1")
	for _, r := range v4Routes {
		if r.ifIndex != ifIdx || (r.flags&syscall.RTF_IFSCOPE) != 0 {
			continue
		}
		if r.dst == low {
			hasLow = true
		} else if r.dst == high {
			hasHigh = true
		}
	}
	return hasLow && hasHigh
}

type vpnCandidateScore struct {
	ifc     ifaceSnapshot
	primary bool
	inSvc   bool
	dual01  bool
	hasV6   bool
}

func electActiveVPNInterface(ownUTUN string, ifaces []ifaceSnapshot, v4Routes, v6Routes []routeEntry, primaryIF string, svcIFSet map[string]struct{}) (name string, index int, hasIPv6 bool) {
	var cands []vpnCandidateScore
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
		_, inSvc := svcIFSet[ifc.Name]
		cands = append(cands, vpnCandidateScore{
			ifc:     ifc,
			primary: primaryIF != "" && ifc.Name == primaryIF,
			inSvc:   inSvc,
			dual01:  hasDualSplitV4Routes(ifc.Index, v4Routes),
			hasV6:   hasGlobalIPv6Addrs(ifc.Addrs),
		})
	}
	if len(cands) == 0 {
		return "", 0, false
	}
	sort.Slice(cands, func(i, j int) bool {
		a, b := cands[i], cands[j]
		if a.primary != b.primary {
			return a.primary
		}
		if a.inSvc != b.inSvc {
			return a.inSvc
		}
		if a.dual01 != b.dual01 {
			return a.dual01
		}
		if a.ifc.Index != b.ifc.Index {
			return a.ifc.Index > b.ifc.Index
		}
		return a.ifc.Name < b.ifc.Name
	})
	best := cands[0]
	return best.ifc.Name, best.ifc.Index, best.hasV6
}

func classifyProcessNamePath(name, path string) (isOpenVPN, isAmnezia, isHapp bool) {
	lname := strings.ToLower(strings.TrimSpace(name))
	lpath := strings.ToLower(strings.TrimSpace(path))
	lbase := strings.ToLower(filepath.Base(lpath))
	isOpenVPN = darwin.IsOpenVPNPathOrName(name, path)
	if strings.Contains(lname, "amnezia") || strings.Contains(lbase, "amnezia") || strings.Contains(lpath, "amnezia") {
		isAmnezia = true
	}
	if strings.Contains(lname, "happ") || strings.Contains(lbase, "happ") ||
		strings.Contains(lpath, "happ") || strings.Contains(lpath, "tunnel.appex") {
		isHapp = true
	}
	return
}

func classifyOwnerProcess(pid int, procs []darwin.ProcessInfo) (isOpenVPN, isAmnezia, isHapp, found bool) {
	for _, p := range procs {
		if p.PID != pid {
			continue
		}
		isOpenVPN, isAmnezia, isHapp = classifyProcessNamePath(p.Name, p.Path)
		return isOpenVPN, isAmnezia, isHapp, true
	}
	return false, false, false, false
}

func isLoopbackProxyHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	return h == "127.0.0.1" || h == "::1" || h == "localhost"
}

func selectProxyCandidatePorts(entries []darwin.GlobalProxyEntry, customPort int) []uint16 {
	var out []uint16
	seen := make(map[uint16]struct{})
	add := func(p uint16) {
		if p == 0 {
			return
		}
		if _, dup := seen[p]; dup {
			return
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	if customPort >= 1 && customPort <= 65535 {
		add(uint16(customPort))
	}
	for _, e := range entries {
		if isLoopbackProxyHost(e.Host) {
			add(e.Port)
		}
	}
	return out
}

func probeLocalProxy(port uint16) bool {
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	conn, err := net.DialTimeout("tcp", addr, 250*time.Millisecond)
	if err != nil {
		return false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(250 * time.Millisecond))
	// Fast SOCKS5 greeting probe (0x05, 0x01, 0x00) -> expects 0x05 reply.
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err == nil {
		var rep [2]byte
		if n, rerr := conn.Read(rep[:]); rerr == nil && n >= 2 && rep[0] == 0x05 {
			return true
		}
	}
	// Fallback HTTP proxy liveness check.
	hconn, herr := net.DialTimeout("tcp", addr, 250*time.Millisecond)
	if herr != nil {
		return false
	}
	defer hconn.Close()
	_ = hconn.SetDeadline(time.Now().Add(250 * time.Millisecond))
	if _, err := hconn.Write([]byte("HEAD / HTTP/1.0\r\n\r\n")); err != nil {
		return false
	}
	var buf [16]byte
	n, rerr := hconn.Read(buf[:])
	return rerr == nil && n >= 4 && strings.HasPrefix(string(buf[:n]), "HTTP/")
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
	if ifc.Flags&net.FlagUp == 0 {
		return false
	}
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
