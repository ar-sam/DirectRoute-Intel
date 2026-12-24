package dns

import (
	"encoding/json"
	"net/netip"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"co.directroute/daemon/internal/darwin"
)

const (
	maxVPNConfigBytes   = 256 * 1024 // 256 KiB per file
	maxVPNConfigFiles   = 64
	maxDiscoveredBypass = 128
)

type discoveredVPNDir struct {
	relDir string
	exts   map[string]bool
	kind   string // "openvpn", "wireguard", "json_yaml"
}

var vpnConfigDirs = []discoveredVPNDir{
	{relDir: "Library/Application Support/OpenVPN Connect/profiles", exts: map[string]bool{".ovpn": true, ".conf": true}, kind: "openvpn"},
	{relDir: ".config/openvpn", exts: map[string]bool{".ovpn": true, ".conf": true}, kind: "openvpn"},
	{relDir: "Library/Application Support/AmneziaVPN", exts: map[string]bool{".conf": true, ".vpn": true}, kind: "wireguard"},
	{relDir: "Library/Application Support/AmneziaVPN.ORG", exts: map[string]bool{".conf": true, ".vpn": true}, kind: "wireguard"},
	{relDir: "Library/Application Support/AmneziaVPN.ORG/AmneziaVPN", exts: map[string]bool{".conf": true, ".vpn": true}, kind: "wireguard"},
	{relDir: "Library/Application Support/WireGuard", exts: map[string]bool{".conf": true}, kind: "wireguard"},
	{relDir: ".config/wireguard", exts: map[string]bool{".conf": true}, kind: "wireguard"},
	{relDir: "Library/Application Support/Happ", exts: map[string]bool{".json": true, ".yaml": true, ".yml": true}, kind: "json_yaml"},
	{relDir: "Library/Application Support/Happ/profiles", exts: map[string]bool{".json": true, ".yaml": true, ".yml": true}, kind: "json_yaml"},
	{relDir: "Library/Application Support/io.github.clash-verge-rev.clash-verge-rev", exts: map[string]bool{".yaml": true, ".yml": true}, kind: "json_yaml"},
	{relDir: "Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/profiles", exts: map[string]bool{".yaml": true, ".yml": true}, kind: "json_yaml"},
	{relDir: ".config/clash", exts: map[string]bool{".yaml": true, ".yml": true}, kind: "json_yaml"},
	{relDir: ".config/sing-box", exts: map[string]bool{".json": true}, kind: "json_yaml"},
	{relDir: ".config/xray", exts: map[string]bool{".json": true}, kind: "json_yaml"},
}

var yamlProxyServerRE = regexp.MustCompile(`(?im)^\s*-\s*.*?\bserver\s*:\s*['"]?([A-Za-z0-9.\-:]+)['"]?`)

// DiscoveredVPNEndpoints holds autonomously discovered VPN transport endpoints.
// NEVER includes TLS SNI / fronting Host headers (which can be multi-tenant CDNs).
type DiscoveredVPNEndpoints struct {
	Domains []string
	IPs     []netip.Addr
}

// DiscoverVPNEndpointsForConsoleUser safely reads the active console user's readable
// VPN profile files via hop-by-hop openat(..., O_NOFOLLOW) without dropping euid.
// TCC/permission errors (EPERM/EACCES/ENOENT) are silently skipped.
func DiscoverVPNEndpointsForConsoleUser() DiscoveredVPNEndpoints {
	uid, homeDir, ok := darwin.GetConsoleUserHome()
	if !ok || uid == 0 || homeDir == "" {
		return DiscoveredVPNEndpoints{}
	}
	return discoverVPNEndpointsFromFS(
		func(relDir string) ([]string, bool) {
			return darwin.ListUserDirSafe(uid, homeDir, relDir)
		},
		func(relPath string) ([]byte, bool) {
			return darwin.ReadUserFileSafe(uid, homeDir, relPath, maxVPNConfigBytes)
		},
	)
}

func discoverVPNEndpointsFromFS(
	listDir func(relDir string) ([]string, bool),
	readFile func(relPath string) ([]byte, bool),
) DiscoveredVPNEndpoints {
	domSet := make(map[string]struct{})
	ipSet := make(map[netip.Addr]struct{})
	totalFiles := 0

	addEndpoint := func(raw string) {
		host := stripEndpointPort(raw)
		if host == "" {
			return
		}
		if ip, err := netip.ParseAddr(host); err == nil {
			ip = ip.Unmap()
			if ip.Is4() && !ip.IsLoopback() && !ip.IsPrivate() && !ip.IsUnspecified() && !ip.IsLinkLocalUnicast() && !ip.IsMulticast() && !IsKnownDoHBootstrapIP(ip) {
				if len(ipSet) < maxDiscoveredBypass {
					ipSet[ip] = struct{}{}
				}
			}
			return
		}
		dom := normalizeDomain(host)
		if isValidVPNBypassFQDN(dom) && !IsMultiTenantCDNDomain(dom) {
			if len(domSet) < maxDiscoveredBypass {
				domSet[dom] = struct{}{}
			}
		}
	}

	for _, spec := range vpnConfigDirs {
		if totalFiles >= maxVPNConfigFiles {
			break
		}
		names, ok := listDir(spec.relDir)
		if !ok || len(names) == 0 {
			continue
		}
		for _, name := range names {
			if totalFiles >= maxVPNConfigFiles {
				break
			}
			if !spec.exts[strings.ToLower(filepath.Ext(name))] {
				continue
			}
			data, rok := readFile(filepath.Join(spec.relDir, name))
			if !rok || len(data) == 0 {
				continue
			}
			totalFiles++
			text := string(data)
			switch spec.kind {
			case "openvpn":
				for _, ep := range extractOpenVPNRemotes(text) {
					addEndpoint(ep)
				}
			case "wireguard":
				for _, ep := range extractWireGuardEndpoints(text) {
					addEndpoint(ep)
				}
			case "json_yaml":
				for _, ep := range extractStructuredProxyServers(data, text) {
					addEndpoint(ep)
				}
			}
		}
	}

	out := DiscoveredVPNEndpoints{}
	if len(domSet) > 0 {
		out.Domains = make([]string, 0, len(domSet))
		for d := range domSet {
			out.Domains = append(out.Domains, d)
		}
		sort.Strings(out.Domains)
	}
	if len(ipSet) > 0 {
		out.IPs = make([]netip.Addr, 0, len(ipSet))
		for ip := range ipSet {
			out.IPs = append(out.IPs, ip)
		}
		sort.Slice(out.IPs, func(i, j int) bool { return out.IPs[i].Compare(out.IPs[j]) < 0 })
	}
	return out
}

func extractOpenVPNRemotes(content string) []string {
	var out []string
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && strings.EqualFold(fields[0], "remote") {
			out = append(out, fields[1])
		}
	}
	return out
}

func extractWireGuardEndpoints(content string) []string {
	var out []string
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			continue
		}
		key := strings.TrimSpace(line[:eq])
		if strings.EqualFold(key, "endpoint") {
			out = append(out, strings.TrimSpace(line[eq+1:]))
		}
	}
	return out
}

// extractStructuredProxyServers extracts ONLY transport dial endpoints from JSON outbounds/proxies
// (never tlsSettings.serverName, wsSettings.headers.Host, or routing rules) and Clash YAML proxies[].server.
func extractStructuredProxyServers(raw []byte, text string) []string {
	var out []string
	var doc map[string]any
	if json.Unmarshal(raw, &doc) == nil && doc != nil {
		// sing-box / xray outbounds (skip non-proxy types: dns, direct, block, selector, urltest, freedom, blackhole)
		if obs, ok := doc["outbounds"].([]any); ok {
			for _, item := range obs {
				m, ok := item.(map[string]any)
				if !ok {
					continue
				}
				typ := ""
				if ts, ok := m["type"].(string); ok {
					typ = strings.ToLower(strings.TrimSpace(ts))
				} else if ps, ok := m["protocol"].(string); ok {
					typ = strings.ToLower(strings.TrimSpace(ps))
				}
				switch typ {
				case "dns", "direct", "block", "freedom", "blackhole", "selector", "urltest":
					continue
				}
				if srv, ok := m["server"].(string); ok && srv != "" {
					out = append(out, srv)
				}
				if settings, ok := m["settings"].(map[string]any); ok {
					for _, key := range []string{"vnext", "servers"} {
						if arr, ok := settings[key].([]any); ok {
							for _, entry := range arr {
								if em, ok := entry.(map[string]any); ok {
									if addr, ok := em["address"].(string); ok && addr != "" {
										out = append(out, addr)
									}
								}
							}
						}
					}
				}
			}
		}
		// Clash JSON proxies
		if proxies, ok := doc["proxies"].([]any); ok {
			for _, item := range proxies {
				if m, ok := item.(map[string]any); ok {
					if srv, ok := m["server"].(string); ok && srv != "" {
						out = append(out, srv)
					}
				}
			}
		}
		return out
	}

	// YAML Clash: only scan inside the top-level `proxies:` block.
	inProxies := false
	for _, rawLine := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		isTopLevel := !strings.HasPrefix(rawLine, " ") && !strings.HasPrefix(rawLine, "\t")
		if isTopLevel {
			inProxies = strings.HasPrefix(trimmed, "proxies:")
			continue
		}
		if !inProxies {
			continue
		}
		if m := yamlProxyServerRE.FindStringSubmatch(rawLine); len(m) >= 2 {
			out = append(out, m[1])
		} else if strings.HasPrefix(trimmed, "server:") {
			val := strings.Trim(strings.TrimSpace(strings.TrimPrefix(trimmed, "server:")), `"'`)
			if val != "" {
				out = append(out, val)
			}
		}
	}
	return out
}

func stripEndpointPort(raw string) string {
	s := raw
	if hash := strings.IndexByte(s, '#'); hash >= 0 {
		s = s[:hash]
	}
	s = strings.TrimSpace(s)
	s = strings.Trim(s, `"'`)
	if s == "" || strings.HasPrefix(s, "[") {
		return ""
	}
	if idx := strings.LastIndexByte(s, ':'); idx > 0 {
		portPart := s[idx+1:]
		allDigits := len(portPart) > 0
		for i := 0; i < len(portPart); i++ {
			if portPart[i] < '0' || portPart[i] > '9' {
				allDigits = false
				break
			}
		}
		if allDigits {
			return s[:idx]
		}
	}
	return s
}

func isValidVPNBypassFQDN(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	if s == "localhost" || strings.HasSuffix(s, ".local") || strings.HasSuffix(s, ".localhost") {
		return false
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return false
	}
	labels := strings.Split(s, ".")
	if len(labels) < 2 {
		return false
	}
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return false
		}
		first, last := lbl[0], lbl[len(lbl)-1]
		isAlnum := func(b byte) bool { return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') }
		if !isAlnum(first) || !isAlnum(last) {
			return false
		}
		for i := 0; i < len(lbl); i++ {
			b := lbl[i]
			if !isAlnum(b) && b != '-' {
				return false
			}
		}
	}
	tld := labels[len(labels)-1]
	if len(tld) < 2 {
		return false
	}
	for i := 0; i < len(tld); i++ {
		if tld[i] < 'a' || tld[i] > 'z' {
			return false
		}
	}
	return true
}
