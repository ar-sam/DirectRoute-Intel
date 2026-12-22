package policy

import (
	"net/netip"
	"testing"
)

func TestRulePrecedenceAndBoundaries(t *testing.T) {
	rules := []Rule{
		{ID: "1", Target: "example.com", Action: ActionDirect, Kind: KindExact, Enabled: true},
		{ID: "2", Target: "*.example.com", Action: ActionDirect, Kind: KindWildcard, Enabled: true},
		{ID: "3", Target: "ads.example.com", Action: ActionBlock, Kind: KindExact, Enabled: true},
		{ID: "4", Target: "vpn.example.com", Action: ActionVPN, Kind: KindExact, Enabled: true},
		{ID: "5", Target: "1.2.3.0/24", Action: ActionDirect, Kind: KindCIDR, Enabled: true},
		{ID: "6", Target: "1.2.3.4", Action: ActionVPN, Kind: KindIP, Enabled: true},
		{ID: "7", Target: "9.9.9.9", Action: ActionBlock, Kind: KindIP, Enabled: true},
		{ID: "8", Target: "bareonly.ir", Action: ActionDirect, Kind: KindExact, Enabled: true},
		{ID: "9", Target: "*.subonly.ir", Action: ActionDirect, Kind: KindWildcard, Enabled: true},
		{ID: "10", Target: "disabled.ir", Action: ActionDirect, Kind: KindExact, Enabled: false},
	}

	eng, err := NewEngine(rules, false)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	cases := []struct {
		name string
		host string
		ip   string
		want Action
	}{
		{"block beats wildcard & exact", "ads.example.com", "", ActionBlock},
		{"exact vpn beats wildcard direct", "vpn.example.com", "", ActionVPN},
		{"exact direct matches", "example.com", "", ActionDirect},
		{"wildcard direct matches subdomain", "api.example.com", "", ActionDirect},
		{"exact does NOT fold www", "www.bareonly.ir", "", ActionVPN},
		{"wildcard matches subdomains only, NOT bare domain", "subonly.ir", "", ActionVPN},
		{"wildcard matches nested subdomain", "a.b.subonly.ir", "", ActionDirect},
		{"ip /32 beats cidr /24", "", "1.2.3.4", ActionVPN},
		{"cidr /24 matches", "", "1.2.3.5", ActionDirect},
		{"block IP beats anything", "example.com", "9.9.9.9", ActionBlock},
		{"disabled rule ignored", "disabled.ir", "", ActionVPN},
		{"unlisted defaults to vpn", "unknown.org", "8.8.8.8", ActionVPN},
		{"loopback never intercepted", "localhost", "127.0.0.1", ActionDirect},
		{"local mDNS never intercepted", "printer.local", "", ActionDirect},
		{"RFC1918 LAN never intercepted", "", "192.168.1.1", ActionDirect},
		{"RFC1918 10/8 never blackholed", "", "10.0.0.5", ActionDirect},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var ip netip.Addr
			if tc.ip != "" {
				ip = netip.MustParseAddr(tc.ip)
			}
			got := eng.Evaluate(tc.host, ip)
			if got != tc.want {
				t.Fatalf("Evaluate(%q, %q) = %s, want %s", tc.host, tc.ip, got, tc.want)
			}
		})
	}

	// Verify strictUnlisted blocks unlisted public destinations but still preserves LAN/loopback/.local
	if err := eng.Update(rules, true); err != nil {
		t.Fatalf("Update strict: %v", err)
	}
	if got := eng.Evaluate("unknown.org", netip.MustParseAddr("8.8.8.8")); got != ActionBlock {
		t.Fatalf("strictUnlisted unknown = %s, want block", got)
	}
	if got := eng.Evaluate("", netip.MustParseAddr("192.168.1.50")); got != ActionDirect {
		t.Fatalf("strictUnlisted LAN = %s, want direct", got)
	}
	if got := eng.Evaluate("nas.local", netip.Addr{}); got != ActionDirect {
		t.Fatalf("strictUnlisted .local = %s, want direct", got)
	}
}

func TestValidateRejectsUnsafeTargets(t *testing.T) {
	bad := []Rule{
		{Target: "example.com; rm -rf /", Action: ActionDirect, Kind: KindExact, Enabled: true},
		{Target: "192.168.1.1/99", Action: ActionDirect, Kind: KindCIDR, Enabled: true},
		{Target: "not-an-ip", Action: ActionDirect, Kind: KindIP, Enabled: true},
		{Target: "bad.com", Action: Action("proxy"), Kind: KindExact, Enabled: true},
		{Target: "example.com", Action: ActionDirect, Kind: KindWildcard, Enabled: true},
	}
	for _, r := range bad {
		if _, err := ValidateAndNormalizeRule(r); err == nil {
			t.Fatalf("expected error for invalid rule %+v", r)
		}
	}
}

func TestKindDomainPrecedenceAndExplicitIPMatching(t *testing.T) {
	rules := []Rule{
		{ID: "d1", Target: "example.com", Action: ActionDirect, Kind: KindDomain, Enabled: true},
		{ID: "d2", Target: "vpn.example.com", Action: ActionVPN, Kind: KindExact, Enabled: true},
		{ID: "d3", Target: "sub.example.com", Action: ActionVPN, Kind: KindDomain, Enabled: true},
		{ID: "d4", Target: "*.deep.example.com", Action: ActionVPN, Kind: KindWildcard, Enabled: true},
		{ID: "d5", Target: "blocked.org", Action: ActionBlock, Kind: KindDomain, Enabled: true},
		{ID: "d6", Target: "blocked.org", Action: ActionDirect, Kind: KindExact, Enabled: true},
		{ID: "d7", Target: "tie.ir", Action: ActionDirect, Kind: KindDomain, Enabled: true},
		{ID: "d8", Target: "*.tie.ir", Action: ActionVPN, Kind: KindWildcard, Enabled: true},
		{ID: "i1", Target: "5.6.0.0/16", Action: ActionDirect, Kind: KindCIDR, Enabled: true},
		{ID: "i2", Target: "5.6.7.8", Action: ActionVPN, Kind: KindIP, Enabled: true},
		{ID: "i3", Target: "9.9.9.9", Action: ActionBlock, Kind: KindIP, Enabled: true},
	}
	eng, err := NewEngine(rules, true)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	cases := []struct {
		host string
		ip   string
		want Action
	}{
		{"example.com", "", ActionDirect},
		{"www.example.com", "", ActionDirect},
		{"api.v2.example.com", "", ActionDirect},
		{"notexample.com", "", ActionBlock}, // strictUnlisted -> block
		{"vpn.example.com", "", ActionVPN},
		{"sub.example.com", "", ActionVPN},
		{"a.sub.example.com", "", ActionVPN},
		{"a.deep.example.com", "", ActionVPN},
		{"blocked.org", "", ActionBlock},
		{"sub.blocked.org", "", ActionBlock},
		{"tie.ir", "", ActionDirect},
		{"api.tie.ir", "", ActionVPN}, // tie between .tie.ir domain & wildcard fails closed to VPN
	}
	for _, tc := range cases {
		var ip netip.Addr
		if tc.ip != "" {
			ip = netip.MustParseAddr(tc.ip)
		}
		if got := eng.Evaluate(tc.host, ip); got != tc.want {
			t.Fatalf("Evaluate(%q, %q) = %s, want %s", tc.host, tc.ip, got, tc.want)
		}
	}

	if !eng.MatchesExplicitDirectOrBlockIP(netip.MustParseAddr("5.6.7.9")) {
		t.Fatal("expected 5.6.7.9 in Direct /16 CIDR to match")
	}
	if !eng.MatchesExplicitDirectOrBlockIP(netip.MustParseAddr("9.9.9.9")) {
		t.Fatal("expected 9.9.9.9 in Block IP to match")
	}
	if eng.MatchesExplicitDirectOrBlockIP(netip.MustParseAddr("5.6.7.8")) {
		t.Fatal("expected explicit VPN /32 override 5.6.7.8 NOT to match Direct/Block")
	}
	if eng.MatchesExplicitDirectOrBlockIP(netip.MustParseAddr("192.168.1.1")) {
		t.Fatal("expected RFC1918 LAN IP NOT to match explicit Direct/Block")
	}
	if eng.MatchesExplicitDirectOrBlockIP(netip.MustParseAddr("8.8.8.8")) {
		t.Fatal("expected unlisted IP NOT to match explicit Direct/Block even with strictUnlisted=true")
	}
}

func TestDNSModeValidationAndLookup(t *testing.T) {
	norm, err := ValidateAndNormalizeRule(Rule{
		ID: "m0", Target: "example.com", Action: ActionDirect, Kind: KindDomain, Enabled: true,
	})
	if err != nil || norm.DNSMode != DNSModeAuto {
		t.Fatalf("expected empty dnsMode to default to %q, got %q err=%v", DNSModeAuto, norm.DNSMode, err)
	}
	if _, err := ValidateAndNormalizeRule(Rule{
		ID: "mbad", Target: "example.com", Action: ActionDirect, Kind: KindDomain, Enabled: true, DNSMode: "bogus",
	}); err == nil {
		t.Fatal("expected invalid dnsMode to be rejected")
	}

	eng, err := NewEngine([]Rule{
		{ID: "m1", Target: "varzesh3.com", Action: ActionDirect, Kind: KindDomain, Enabled: true, DNSMode: DNSModeEncrypted},
		{ID: "m2", Target: "custom.ir", Action: ActionDirect, Kind: KindDomain, Enabled: true, DNSMode: DNSModeLocalDHCP},
		{ID: "m3", Target: "api.custom.ir", Action: ActionDirect, Kind: KindExact, Enabled: true, DNSMode: DNSModeEncrypted},
		{ID: "m4", Target: "plain.com", Action: ActionDirect, Kind: KindDomain, Enabled: true, DNSMode: DNSModeAuto},
	}, false)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	if got := eng.LookupDNSMode("varzesh3.com"); got != DNSModeEncrypted {
		t.Fatalf("varzesh3.com dnsMode = %q, want %q", got, DNSModeEncrypted)
	}
	if got := eng.LookupDNSMode("www.varzesh3.com"); got != DNSModeEncrypted {
		t.Fatalf("www.varzesh3.com dnsMode = %q, want %q", got, DNSModeEncrypted)
	}
	if got := eng.LookupDNSMode("custom.ir"); got != DNSModeLocalDHCP {
		t.Fatalf("custom.ir dnsMode = %q, want %q", got, DNSModeLocalDHCP)
	}
	if got := eng.LookupDNSMode("api.custom.ir"); got != DNSModeEncrypted {
		t.Fatalf("api.custom.ir dnsMode = %q, want %q", got, DNSModeEncrypted)
	}
	if got := eng.LookupDNSMode("plain.com"); got != "" {
		t.Fatalf("plain.com dnsMode = %q, want empty", got)
	}
	if got := eng.LookupDNSMode("unmatched.org"); got != "" {
		t.Fatalf("unmatched.org dnsMode = %q, want empty", got)
	}
}

