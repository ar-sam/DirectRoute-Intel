package policy

import (
	"fmt"
	"math/rand"
	"net/netip"
	"strings"
	"testing"
	"time"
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

func TestMaxRulesLimit(t *testing.T) {
	rules := make([]Rule, MaxRules)
	for i := range rules {
		rules[i] = Rule{
			ID:      fmt.Sprintf("r%d", i),
			Target:  fmt.Sprintf("s%d.example.com", i),
			Action:  ActionDirect,
			Kind:    KindDomain,
			Enabled: true,
		}
	}
	eng, err := NewEngine(rules, false)
	if err != nil {
		t.Fatalf("expected %d rules to succeed, got %v", MaxRules, err)
	}
	if eng.EnabledRuleCount() != MaxRules {
		t.Fatalf("EnabledRuleCount = %d, want %d", eng.EnabledRuleCount(), MaxRules)
	}

	tooMany := append(rules, Rule{
		ID:      "overflow",
		Target:  "overflow.example.com",
		Action:  ActionDirect,
		Kind:    KindDomain,
		Enabled: true,
	})
	if err := eng.Update(tooMany, false); err == nil {
		t.Fatalf("expected %d rules to be rejected", len(tooMany))
	}
	if eng.EnabledRuleCount() != MaxRules {
		t.Fatalf("failed Update must preserve previous snapshot count %d, got %d", MaxRules, eng.EnabledRuleCount())
	}
}

func TestTempApexDirectOverlay(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	rules := []Rule{
		{ID: "b1", Target: "blocked.ir", Action: ActionBlock, Kind: KindExact, Enabled: true},
		{ID: "v1", Target: "forced-vpn.ir", Action: ActionVPN, Kind: KindExact, Enabled: true},
		{ID: "v2", Target: "vpn-dom.ir", Action: ActionVPN, Kind: KindDomain, Enabled: true},
		{ID: "v3", Target: "*.vpn-wild.ir", Action: ActionVPN, Kind: KindWildcard, Enabled: true},
		{ID: "v4", Target: "203.0.113.55", Action: ActionVPN, Kind: KindIP, Enabled: true},
	}
	eng, err := NewEngine(rules, true)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	eng.SetNowFunc(func() time.Time { return now })

	// Default gate is false -> inactive even if installed.
	if err := eng.SetTempApexDirect("app.ir", now.Add(60*time.Second)); err != nil {
		t.Fatalf("SetTempApexDirect: %v", err)
	}
	if got := eng.Evaluate("app.ir", netip.Addr{}); got != ActionBlock {
		t.Fatalf("expected inactive overlay with gate down (strictUnlisted -> block), got %s", got)
	}

	// Gate on (VPN up, no kill switch) -> matches unlisted apex ONLY.
	eng.SetTempApexGate(true, false)
	if got := eng.Evaluate("app.ir", netip.Addr{}); got != ActionDirect {
		t.Fatalf("expected tempApexDirect -> direct for unlisted apex, got %s", got)
	}
	if got := eng.Evaluate("www.app.ir", netip.Addr{}); got != ActionBlock {
		t.Fatalf("expected subdomain not matched by tempApexDirect (strictUnlisted -> block), got %s", got)
	}

	// Update() must NOT clear tempApexDirect.
	if err := eng.Update(rules, true); err != nil {
		t.Fatalf("Update: %v", err)
	}
	if dom, _, active := eng.TempApexDirect(); !active || dom != "app.ir" {
		t.Fatalf("expected overlay to survive Update, got dom=%q active=%v", dom, active)
	}

	// Tier 2 (block) MUST beat tempApexDirect.
	if err := eng.SetTempApexDirect("blocked.ir", now.Add(60*time.Second)); err != nil {
		t.Fatalf("SetTempApexDirect blocked: %v", err)
	}
	if got := eng.Evaluate("blocked.ir", netip.Addr{}); got != ActionBlock {
		t.Fatalf("expected block to beat tempApexDirect, got %s", got)
	}

	// Explicit ActionVPN rules (exact, domain, wildcard, IP) MUST beat tempApexDirect in BOTH Evaluate and EvaluateExplicit.
	for _, tc := range []struct {
		name string
		host string
		ip   netip.Addr
	}{
		{"exact_vpn", "forced-vpn.ir", netip.Addr{}},
		{"domain_vpn", "vpn-dom.ir", netip.Addr{}},
		{"wildcard_vpn", "sub.vpn-wild.ir", netip.Addr{}},
		{"ip_vpn", "unlisted-apex.ir", netip.MustParseAddr("203.0.113.55")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := eng.SetTempApexDirect(tc.host, now.Add(60*time.Second)); err != nil {
				t.Fatalf("SetTempApexDirect(%s): %v", tc.host, err)
			}
			if got := eng.Evaluate(tc.host, tc.ip); got != ActionVPN {
				t.Fatalf("Evaluate(%q, %v) = %s, want vpn (must not leak direct)", tc.host, tc.ip, got)
			}
			if got, ok := eng.EvaluateExplicit(tc.host, tc.ip); !ok || got != ActionVPN {
				t.Fatalf("EvaluateExplicit(%q, %v) = (%s, %v), want (vpn, true)", tc.host, tc.ip, got, ok)
			}
		})
	}

	// Kill switch disables overlay immediately.
	if err := eng.SetTempApexDirect("app.ir", now.Add(60*time.Second)); err != nil {
		t.Fatalf("SetTempApexDirect: %v", err)
	}
	eng.SetTempApexGate(true, true)
	if got := eng.Evaluate("app.ir", netip.Addr{}); got != ActionBlock {
		t.Fatalf("expected killSwitch to suppress overlay, got %s", got)
	}

	// VPN down disables overlay immediately.
	eng.SetTempApexGate(false, false)
	if got := eng.Evaluate("app.ir", netip.Addr{}); got != ActionBlock {
		t.Fatalf("expected VPN down to suppress overlay, got %s", got)
	}

	// Expiry disables overlay immediately.
	eng.SetTempApexGate(true, false)
	now = now.Add(61 * time.Second)
	if got := eng.Evaluate("app.ir", netip.Addr{}); got != ActionBlock {
		t.Fatalf("expected expired overlay to stop matching, got %s", got)
	}
}

func TestTempApexDirectTokenCAS(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	eng, err := NewEngine(nil, true)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	eng.SetNowFunc(func() time.Time { return now })
	eng.SetTempApexGate(true, false)

	tokA, err := eng.SetTempApexDirectWithToken("session-a.ir", now.Add(60*time.Second))
	if err != nil || tokA == 0 {
		t.Fatalf("SetTempApexDirectWithToken A: tok=%d err=%v", tokA, err)
	}
	tokB, err := eng.SetTempApexDirectWithToken("session-b.ir", now.Add(60*time.Second))
	if err != nil || tokB <= tokA {
		t.Fatalf("SetTempApexDirectWithToken B: tokB=%d tokA=%d err=%v", tokB, tokA, err)
	}

	// Clearing token 0 or stale token A must NOT wipe Session B's overlay.
	eng.ClearTempApexDirectIfToken(0)
	eng.ClearTempApexDirectIfToken(tokA)
	if dom, _, active := eng.TempApexDirect(); !active || dom != "session-b.ir" {
		t.Fatalf("expected session-b.ir intact after stale clear, got dom=%q active=%v", dom, active)
	}

	// Clearing matching token B removes it cleanly.
	eng.ClearTempApexDirectIfToken(tokB)
	if dom, _, active := eng.TempApexDirect(); active || dom != "" {
		t.Fatalf("expected overlay cleared for matching token B, got dom=%q active=%v", dom, active)
	}
}

// referenceLinearEvaluate mirrors the original linear-scan Engine implementation for differential testing.
func referenceLinearEvaluate(rules []Rule, strictUnlisted bool, host string, ip netip.Addr) Action {
	h := normalizeHost(host)
	if ip.IsValid() {
		ip = ip.Unmap()
	}
	if IsProtectedLocalHost(h) || IsProtectedLocalIP(ip) {
		return ActionDirect
	}

	type refW struct {
		host, suffix string
		matchApex    bool
		action       Action
	}
	type refC struct {
		prefix netip.Prefix
		action Action
	}
	blockExact := map[string]struct{}{}
	var blockWild []string
	var blockPfx []netip.Prefix
	exact := map[string]Action{}
	var wild []refW
	var cidrs []refC

	for _, raw := range rules {
		if !raw.Enabled {
			continue
		}
		r, err := ValidateAndNormalizeRule(raw)
		if err != nil {
			continue
		}
		switch r.Kind {
		case KindExact:
			if r.Action == ActionBlock {
				blockExact[r.Target] = struct{}{}
			} else if prev, ok := exact[r.Target]; !ok || (prev == ActionDirect && r.Action == ActionVPN) {
				exact[r.Target] = r.Action
			}
		case KindDomain:
			suf := "." + r.Target
			if r.Action == ActionBlock {
				blockExact[r.Target] = struct{}{}
				blockWild = append(blockWild, suf)
			} else {
				wild = append(wild, refW{host: r.Target, suffix: suf, matchApex: true, action: r.Action})
			}
		case KindWildcard:
			suf := strings.TrimPrefix(r.Target, "*")
			if r.Action == ActionBlock {
				blockWild = append(blockWild, suf)
			} else {
				wild = append(wild, refW{suffix: suf, matchApex: false, action: r.Action})
			}
		case KindIP:
			a := netip.MustParseAddr(r.Target).Unmap()
			p := netip.PrefixFrom(a, a.BitLen()).Masked()
			if r.Action == ActionBlock {
				blockPfx = append(blockPfx, p)
			} else {
				cidrs = append(cidrs, refC{prefix: p, action: r.Action})
			}
		case KindCIDR:
			p := netip.MustParsePrefix(r.Target).Masked()
			if r.Action == ActionBlock {
				blockPfx = append(blockPfx, p)
			} else {
				cidrs = append(cidrs, refC{prefix: p, action: r.Action})
			}
		}
	}

	if h != "" {
		if _, ok := blockExact[h]; ok {
			return ActionBlock
		}
		for _, suf := range blockWild {
			if strings.HasSuffix(h, suf) && len(h) > len(suf) {
				return ActionBlock
			}
		}
	}
	if ip.IsValid() {
		for _, p := range blockPfx {
			if p.Contains(ip) {
				return ActionBlock
			}
		}
	}
	if h != "" {
		if act, ok := exact[h]; ok {
			return act
		}
	}
	if h != "" {
		bestLen := 0
		var bestAct Action
		matched := false
		for _, w := range wild {
			hit := (w.matchApex && h == w.host) || (strings.HasSuffix(h, w.suffix) && len(h) > len(w.suffix))
			if hit {
				if !matched || len(w.suffix) > bestLen {
					bestLen = len(w.suffix)
					bestAct = w.action
					matched = true
				} else if len(w.suffix) == bestLen && bestAct == ActionDirect && w.action == ActionVPN {
					bestAct = ActionVPN
				}
			}
		}
		if matched {
			return bestAct
		}
	}
	if ip.IsValid() {
		bestBits := -1
		var bestAct Action
		matched := false
		for _, c := range cidrs {
			if c.prefix.Contains(ip) {
				bits := c.prefix.Bits()
				if !matched || bits > bestBits {
					bestBits = bits
					bestAct = c.action
					matched = true
				} else if bits == bestBits && bestAct == ActionDirect && c.action == ActionVPN {
					bestAct = ActionVPN
				}
			}
		}
		if matched {
			return bestAct
		}
	}
	if strictUnlisted {
		return ActionBlock
	}
	return ActionVPN
}

func TestDifferentialVsReferenceLinear(t *testing.T) {
	rng := rand.New(rand.NewSource(42))
	actions := []Action{ActionDirect, ActionVPN, ActionBlock}
	baseDomains := []string{"a.ir", "b.a.ir", "c.b.a.ir", "shop.com", "cdn.shop.com", "tie.ir", "x.y.z.org"}
	prefixes := []string{"5.6.0.0/16", "5.6.7.0/24", "5.6.7.8/32", "2001:db8::/32", "2001:db8:1::/48"}

	for trial := 0; trial < 200; trial++ {
		n := rng.Intn(40) + 1
		rules := make([]Rule, 0, n)
		for i := 0; i < n; i++ {
			act := actions[rng.Intn(len(actions))]
			enabled := rng.Intn(10) > 1
			var kind Kind
			var target string
			switch rng.Intn(5) {
			case 0:
				kind = KindExact
				target = baseDomains[rng.Intn(len(baseDomains))]
			case 1:
				kind = KindDomain
				target = baseDomains[rng.Intn(len(baseDomains))]
			case 2:
				kind = KindWildcard
				target = "*." + baseDomains[rng.Intn(len(baseDomains))]
			case 3:
				kind = KindCIDR
				target = prefixes[rng.Intn(len(prefixes))]
			case 4:
				kind = KindIP
				if rng.Intn(2) == 0 {
					target = "5.6.7.8"
				} else {
					target = "2001:db8:1::1"
				}
			}
			rules = append(rules, Rule{
				ID:      fmt.Sprintf("t%d-%d", trial, i),
				Target:  target,
				Action:  act,
				Kind:    kind,
				Enabled: enabled,
			})
		}

		strict := rng.Intn(2) == 0
		eng, err := NewEngine(rules, strict)
		if err != nil {
			t.Fatalf("trial %d NewEngine: %v", trial, err)
		}

		testHosts := append(append([]string(nil), baseDomains...), "sub.c.b.a.ir", "www.shop.com", "notshop.com", "localhost", "printer.local", "")
		testIPs := []netip.Addr{{}, netip.MustParseAddr("5.6.7.8"), netip.MustParseAddr("5.6.7.9"), netip.MustParseAddr("5.6.8.1"), netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("192.168.1.1"), netip.MustParseAddr("2001:db8:1::1"), netip.MustParseAddr("2001:db8:2::1")}

		for _, h := range testHosts {
			for _, ip := range testIPs {
				got := eng.Evaluate(h, ip)
				want := referenceLinearEvaluate(rules, strict, h, ip)
				if got != want {
					t.Fatalf("trial %d Evaluate(%q, %v) = %s, want %s (strict=%v)", trial, h, ip, got, want, strict)
				}
			}
		}
	}
}

func makeBenchRules2048() []Rule {
	rules := make([]Rule, 0, MaxRules)
	for i := 0; i < 1600; i++ {
		rules = append(rules, Rule{
			ID:      fmt.Sprintf("d%d", i),
			Target:  fmt.Sprintf("site%d.example%d.ir", i, i%50),
			Action:  ActionDirect,
			Kind:    KindDomain,
			Enabled: true,
		})
	}
	for i := 0; i < 248; i++ {
		rules = append(rules, Rule{
			ID:      fmt.Sprintf("w%d", i),
			Target:  fmt.Sprintf("*.cdn%d.net", i),
			Action:  ActionDirect,
			Kind:    KindWildcard,
			Enabled: true,
		})
	}
	for i := 0; i < 200; i++ {
		rules = append(rules, Rule{
			ID:      fmt.Sprintf("c%d", i),
			Target:  fmt.Sprintf("185.%d.0.0/16", i%250),
			Action:  ActionDirect,
			Kind:    KindCIDR,
			Enabled: true,
		})
	}
	return rules
}

func BenchmarkEvaluate2048(b *testing.B) {
	rules := makeBenchRules2048()
	eng, err := NewEngine(rules, false)
	if err != nil {
		b.Fatalf("NewEngine: %v", err)
	}
	ip := netip.MustParseAddr("185.42.1.2")
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = eng.Evaluate("api.sub.site1234.example34.ir", ip)
	}
}

func BenchmarkUpdate2048(b *testing.B) {
	rules := makeBenchRules2048()
	eng, err := NewEngine(nil, false)
	if err != nil {
		b.Fatalf("NewEngine: %v", err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := eng.Update(rules, false); err != nil {
			b.Fatalf("Update: %v", err)
		}
	}
}

func TestEvaluateExplicitMatchesTempApexDirectAndRejections(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	rules := []Rule{
		{ID: "b1", Target: "blocked.ir", Action: ActionBlock, Kind: KindExact, Enabled: true},
	}
	eng, err := NewEngine(rules, true)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	eng.SetNowFunc(func() time.Time { return now })
	eng.SetTempApexGate(true, false)

	// DoH hostnames and control chars rejected.
	if err := eng.SetTempApexDirect("dns.google", now.Add(60*time.Second)); err == nil {
		t.Fatal("expected DoH hostname rejected in SetTempApexDirect")
	}
	if err := eng.SetTempApexDirect("example.ir\n", now.Add(60*time.Second)); err == nil {
		t.Fatal("expected control char rejected in SetTempApexDirect")
	}

	// Active tempApexDirect matches Evaluate AND EvaluateExplicit consistently for unlisted apex.
	if err := eng.SetTempApexDirect("apex.ir", now.Add(60*time.Second)); err != nil {
		t.Fatalf("SetTempApexDirect: %v", err)
	}
	if got := eng.Evaluate("apex.ir", netip.Addr{}); got != ActionDirect {
		t.Fatalf("Evaluate(apex.ir) = %s, want direct", got)
	}
	if got, ok := eng.EvaluateExplicit("apex.ir", netip.Addr{}); !ok || got != ActionDirect {
		t.Fatalf("EvaluateExplicit(apex.ir) = (%s, %v), want (direct, true)", got, ok)
	}

	// Block beats tempApexDirect in both Evaluate and EvaluateExplicit.
	if err := eng.SetTempApexDirect("blocked.ir", now.Add(60*time.Second)); err != nil {
		t.Fatalf("SetTempApexDirect blocked: %v", err)
	}
	if got, ok := eng.EvaluateExplicit("blocked.ir", netip.Addr{}); !ok || got != ActionBlock {
		t.Fatalf("EvaluateExplicit(blocked.ir) = (%s, %v), want (block, true)", got, ok)
	}

	// Explicit ActionVPN beats tempApexDirect in both Evaluate and EvaluateExplicit.
	vpnRules := append(rules, Rule{ID: "v1", Target: "vpn-only.ir", Action: ActionVPN, Kind: KindExact, Enabled: true})
	if err := eng.Update(vpnRules, true); err != nil {
		t.Fatalf("Update vpnRules: %v", err)
	}
	if err := eng.SetTempApexDirect("vpn-only.ir", now.Add(60*time.Second)); err != nil {
		t.Fatalf("SetTempApexDirect vpn-only.ir: %v", err)
	}
	if got := eng.Evaluate("vpn-only.ir", netip.Addr{}); got != ActionVPN {
		t.Fatalf("Evaluate(vpn-only.ir) = %s, want vpn", got)
	}
	if got, ok := eng.EvaluateExplicit("vpn-only.ir", netip.Addr{}); !ok || got != ActionVPN {
		t.Fatalf("EvaluateExplicit(vpn-only.ir) = (%s, %v), want (vpn, true)", got, ok)
	}
}

func TestIPv4MappedIPv6CIDRUnmapped(t *testing.T) {
	norm, err := ValidateAndNormalizeRule(Rule{
		ID: "c1", Target: "::ffff:203.0.113.0/120", Action: ActionDirect, Kind: KindCIDR, Enabled: true,
	})
	if err != nil {
		t.Fatalf("ValidateAndNormalizeRule: %v", err)
	}
	if norm.Target != "203.0.113.0/24" {
		t.Fatalf("expected unmapped CIDR 203.0.113.0/24, got %q", norm.Target)
	}

	eng, err := NewEngine([]Rule{
		{ID: "c1", Target: "::ffff:203.0.113.0/120", Action: ActionDirect, Kind: KindCIDR, Enabled: true},
	}, true)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	if got := eng.Evaluate("", netip.MustParseAddr("203.0.113.42")); got != ActionDirect {
		t.Fatalf("expected IPv4 203.0.113.42 to match unmapped CIDR -> direct, got %s", got)
	}
	if got := eng.Evaluate("", netip.MustParseAddr("::ffff:203.0.113.42")); got != ActionDirect {
		t.Fatalf("expected IPv4-mapped 203.0.113.42 to match unmapped CIDR -> direct, got %s", got)
	}
}

