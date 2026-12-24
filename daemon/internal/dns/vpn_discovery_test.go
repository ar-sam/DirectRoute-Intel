package dns

import (
	"net/netip"
	"testing"
)

func TestDiscoverVPNEndpointsStrictTransportOnly(t *testing.T) {
	files := map[string]string{
		"Library/Application Support/OpenVPN Connect/profiles/a.ovpn": "remote us.v2server.arthemis1994.com 1192\nremote 194.39.254.87 1192\n# remote ignored.example.com 443\n",
		"Library/Application Support/WireGuard/wg0.conf":              "[Peer]\nEndpoint = wg.myvpn.example:51820\n",
		".config/xray/config.json": `{
			"outbounds": [
				{
					"protocol": "vless",
					"settings": { "vnext": [{ "address": "edge.privatevpn.org", "port": 443 }] },
					"streamSettings": {
						"tlsSettings": { "serverName": "fronting.cloudflare.com" },
						"wsSettings": { "headers": { "Host": "decoy.example.net" } }
					}
				},
				{ "type": "dns", "server": "1.1.1.1" },
				{ "type": "direct", "server": "evil-direct.example.org" },
				{ "type": "block", "server": "evil-block.example.org" }
			]
		}`,
		".config/clash/config.yaml": "proxies:\n  - name: node1\n    server: clash.privatevpn.org # inline comment\n    servername: www.microsoft.com\nrules:\n  - DOMAIN,shouldnotmatch.example.com,PROXY\n",
	}
	dirs := map[string][]string{
		"Library/Application Support/OpenVPN Connect/profiles": {"a.ovpn"},
		"Library/Application Support/WireGuard":                {"wg0.conf"},
		".config/xray":                                         {"config.json"},
		".config/clash":                                        {"config.yaml"},
	}

	eps := discoverVPNEndpointsFromFS(
		func(relDir string) ([]string, bool) {
			l, ok := dirs[relDir]
			return l, ok
		},
		func(relPath string) ([]byte, bool) {
			c, ok := files[relPath]
			return []byte(c), ok
		},
	)

	wantDom := map[string]bool{
		"us.v2server.arthemis1994.com": true,
		"wg.myvpn.example":             true,
		"edge.privatevpn.org":          true,
		"clash.privatevpn.org":         true,
	}
	for _, d := range eps.Domains {
		if !wantDom[d] {
			t.Fatalf("unexpected/unsafe domain extracted: %q (all=%v)", d, eps.Domains)
		}
		delete(wantDom, d)
	}
	if len(wantDom) > 0 {
		t.Fatalf("missing expected domains: %v (got=%v)", wantDom, eps.Domains)
	}
	if len(eps.IPs) != 1 || eps.IPs[0] != netip.MustParseAddr("194.39.254.87") {
		t.Fatalf("expected [194.39.254.87], got %v", eps.IPs)
	}

	// Verify UI SetVPNBypassDomains(nil) does NOT wipe autonomous endpoints
	srv := NewServer(nil, nil, nil, nil)
	srv.SetAutonomousVPNBypassEndpoints(eps)
	srv.SetVPNBypassDomains(nil)
	if !srv.IsVPNBypassDomain("us.v2server.arthemis1994.com") {
		t.Fatal("autonomous domain must survive UI SetVPNBypassDomains(nil)")
	}
	if !srv.IsVPNBypassIP(netip.MustParseAddr("194.39.254.87")) {
		t.Fatal("autonomous VPN bypass IP must match")
	}
}

func TestDiscoverVPNEndpointsNestedAppSupportDirs(t *testing.T) {
	files := map[string]string{
		"Library/Application Support/AmneziaVPN.ORG/awg0.conf":                 "[Peer]\nEndpoint = awg1.privatevpn.example:44321\n",
		"Library/Application Support/AmneziaVPN.ORG/AmneziaVPN/awg1.vpn":       "[Peer]\nEndpoint = awg2.privatevpn.example:51820\n",
		"Library/Application Support/Happ/profiles/profile.json": `{
			"outbounds": [
				{
					"protocol": "vless",
					"settings": { "vnext": [{ "address": "happ-edge.privatevpn.example", "port": 443 }] },
					"streamSettings": {
						"tlsSettings": { "serverName": "cdn-sni.cloudflare.com" },
						"wsSettings": { "headers": { "Host": "decoy-host.example.org" } }
					}
				},
				{ "type": "dns", "server": "dns-ignored.example.org" },
				{ "type": "direct", "server": "direct-ignored.example.org" },
				{ "type": "block", "server": "block-ignored.example.org" }
			]
		}`,
	}
	dirs := map[string][]string{
		"Library/Application Support/AmneziaVPN.ORG":            {"awg0.conf"},
		"Library/Application Support/AmneziaVPN.ORG/AmneziaVPN": {"awg1.vpn"},
		"Library/Application Support/Happ/profiles":             {"profile.json"},
	}

	eps := discoverVPNEndpointsFromFS(
		func(relDir string) ([]string, bool) {
			l, ok := dirs[relDir]
			return l, ok
		},
		func(relPath string) ([]byte, bool) {
			c, ok := files[relPath]
			return []byte(c), ok
		},
	)

	wantDom := map[string]bool{
		"awg1.privatevpn.example":      true,
		"awg2.privatevpn.example":      true,
		"happ-edge.privatevpn.example": true,
	}
	for _, d := range eps.Domains {
		if !wantDom[d] {
			t.Fatalf("unexpected/unsafe domain extracted from nested dir: %q (all=%v)", d, eps.Domains)
		}
		delete(wantDom, d)
	}
	if len(wantDom) > 0 {
		t.Fatalf("missing expected domains from nested dirs: %v (got=%v)", wantDom, eps.Domains)
	}
}
