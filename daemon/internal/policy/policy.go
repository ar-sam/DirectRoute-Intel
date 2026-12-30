package policy

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync/atomic"
	"time"
)

const (
	// MaxRules is the maximum number of rules accepted in a single policy Update.
	MaxRules = 2048
	// MaxTargetBytes is the maximum byte length for a rule target (RFC 1035 FQDN max).
	MaxTargetBytes = 253
)

type Action string

const (
	ActionDirect Action = "direct"
	ActionVPN    Action = "vpn"
	ActionBlock  Action = "block"
)

type Kind string

const (
	KindExact    Kind = "exact"
	KindDomain   Kind = "domain"
	KindWildcard Kind = "wildcard"
	KindCIDR     Kind = "cidr"
	KindIP       Kind = "ip"
)

const (
	DNSModeAuto      = "auto"
	DNSModeLocalDHCP = "localDHCP"
	DNSModeEncrypted = "encrypted"
)

type Rule struct {
	ID      string `json:"id"`
	Target  string `json:"target"`
	Action  Action `json:"action"`
	Kind    Kind   `json:"kind"`
	Enabled bool   `json:"enabled"`
	Group   string `json:"group"`
	DNSMode string `json:"dnsMode,omitempty"`
}

var (
	rfc1918Prefixes = []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
	}
	nonInterceptPrefixes = []netip.Prefix{
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("169.254.0.0/16"),
		netip.MustParsePrefix("224.0.0.0/4"),
		netip.MustParsePrefix("255.255.255.255/32"),
		netip.MustParsePrefix("::1/128"),
		netip.MustParsePrefix("fe80::/10"),
		netip.MustParsePrefix("fc00::/7"),
		netip.MustParsePrefix("ff00::/8"),
	}
)

// IsProtectedLocalHost returns true for localhost, *.localhost, and *.local domains
// that must never be intercepted or blackholed.
func IsProtectedLocalHost(host string) bool {
	h := normalizeHost(host)
	if h == "" {
		return false
	}
	return h == "localhost" || strings.HasSuffix(h, ".localhost") || h == "local" || strings.HasSuffix(h, ".local")
}

// IsProtectedLocalIP returns true for loopback, link-local, multicast, and RFC1918 LAN IPs
// that must never be intercepted into VPN or blackholed.
func IsProtectedLocalIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	if addr.IsUnspecified() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() {
		return true
	}
	for _, p := range nonInterceptPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	for _, p := range rfc1918Prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

var knownDoHHostnames = []string{
	"dns.google",
	"dns.quad9.net",
	"cloudflare-dns.com",
	"chrome.cloudflare-dns.com",
	"mozilla.cloudflare-dns.com",
	"doh.opendns.com",
	"dns.adguard-dns.com",
}

// IsKnownDoHHostname returns true if host matches a known public DoH endpoint hostname
// (exact or subdomain).
func IsKnownDoHHostname(host string) bool {
	h := normalizeHost(host)
	if h == "" {
		return false
	}
	for _, dom := range knownDoHHostnames {
		if h == dom || strings.HasSuffix(h, "."+dom) {
			return true
		}
	}
	return false
}

func hasControlChar(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func normalizeHost(raw string) string {
	s := strings.TrimSpace(strings.ToLower(raw))
	s = strings.TrimSuffix(s, ".")
	return s
}

func isValidDNSLabel(label string) bool {
	if len(label) == 0 || len(label) > 63 {
		return false
	}
	if label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	for i := 0; i < len(label); i++ {
		c := label[i]
		isLower := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'
		if !isLower && !isDigit && c != '-' {
			return false
		}
	}
	return true
}

func isValidHostname(host string) bool {
	if len(host) == 0 || len(host) > MaxTargetBytes {
		return false
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return false
	}
	allDigitsOrDot := true
	for _, l := range labels {
		if !isValidDNSLabel(l) {
			return false
		}
		for i := 0; i < len(l); i++ {
			if l[i] < '0' || l[i] > '9' {
				allDigitsOrDot = false
			}
		}
	}
	return !allDigitsOrDot
}

// ValidateAndNormalizeRule validates a RuleDTO from IPC and returns a normalized copy.
func ValidateAndNormalizeRule(r Rule) (Rule, error) {
	switch r.Action {
	case ActionDirect, ActionVPN, ActionBlock:
	default:
		return Rule{}, fmt.Errorf("invalid action %q", r.Action)
	}
	switch r.Kind {
	case KindExact, KindDomain, KindWildcard, KindCIDR, KindIP:
	default:
		return Rule{}, fmt.Errorf("invalid kind %q", r.Kind)
	}

	target := strings.TrimSpace(strings.ToLower(r.Target))
	if target == "" || len(target) > MaxTargetBytes {
		return Rule{}, fmt.Errorf("invalid target length")
	}
	if strings.ContainsAny(target, " \t\r\n\\;\"'`$|&<>()") {
		return Rule{}, fmt.Errorf("disallowed characters in target %q", r.Target)
	}

	switch r.Kind {
	case KindIP:
		target = strings.TrimPrefix(strings.TrimSuffix(target, "]"), "[")
		addr, err := netip.ParseAddr(target)
		if err != nil {
			return Rule{}, fmt.Errorf("invalid ip target %q: %w", r.Target, err)
		}
		r.Target = addr.Unmap().String()
	case KindCIDR:
		pfx, err := netip.ParsePrefix(target)
		if err != nil {
			return Rule{}, fmt.Errorf("invalid cidr target %q: %w", r.Target, err)
		}
		if pfx.Addr().Is4In6() && pfx.Bits() >= 96 {
			pfx = netip.PrefixFrom(pfx.Addr().Unmap(), pfx.Bits()-96)
		}
		r.Target = pfx.Masked().String()
	case KindWildcard:
		if !strings.HasPrefix(target, "*.") {
			return Rule{}, fmt.Errorf("wildcard target %q must start with '*.'", r.Target)
		}
		base := normalizeHost(strings.TrimPrefix(target, "*."))
		if !isValidHostname(base) {
			return Rule{}, fmt.Errorf("invalid wildcard domain %q", r.Target)
		}
		r.Target = "*." + base
	case KindExact, KindDomain:
		host := normalizeHost(target)
		if !isValidHostname(host) {
			return Rule{}, fmt.Errorf("invalid %s domain %q", r.Kind, r.Target)
		}
		r.Target = host
	}

	if strings.TrimSpace(r.Group) == "" {
		r.Group = "General"
	}
	switch strings.TrimSpace(r.DNSMode) {
	case "", DNSModeAuto:
		r.DNSMode = DNSModeAuto
	case DNSModeLocalDHCP:
		r.DNSMode = DNSModeLocalDHCP
	case DNSModeEncrypted:
		r.DNSMode = DNSModeEncrypted
	default:
		return Rule{}, fmt.Errorf("invalid dnsMode %q", r.DNSMode)
	}
	return r, nil
}

type suffixEntry struct {
	action  Action
	dnsMode string // explicit DNSMode ("localDHCP" or "encrypted"), else ""
}

type snapshot struct {
	strictUnlisted bool
	rulesCount     int

	// Tier 2: block rules
	blockExact     map[string]struct{}
	blockSubdomain map[string]struct{} // base host without leading dot, matches strict subdomains
	block4ByBits   [33]map[netip.Prefix]struct{}
	block4Bits     []int // present prefix lengths sorted descending
	block6ByBits   [129]map[netip.Prefix]struct{}
	block6Bits     []int // present prefix lengths sorted descending

	// Tier 3: exact host rules (no www folding)
	exactRules    map[string]Action
	exactDNSModes map[string]string

	// Tier 4: domain (apex + subdomains) and wildcard (subdomains only) suffix maps
	domainRules   map[string]suffixEntry // base host without leading dot
	wildcardRules map[string]suffixEntry // base host without leading dot

	// Tier 5: ip / cidr longest-prefix maps
	cidr4ByBits [33]map[netip.Prefix]Action
	cidr4Bits   []int // present prefix lengths sorted descending
	cidr6ByBits [129]map[netip.Prefix]Action
	cidr6Bits   []int // present prefix lengths sorted descending
}

// tempApexOverlay is an ephemeral RAM-only overlay for Stage 2 live capture.
// It is never persisted and never overwritten by Engine.Update.
type tempApexOverlay struct {
	domain    string
	expiresAt time.Time
	gen       uint64
}

type Engine struct {
	snap atomic.Pointer[snapshot]

	tempApex    atomic.Pointer[tempApexOverlay]
	tempApexGen atomic.Uint64
	vpnUp       atomic.Bool
	killSwitch  atomic.Bool
	nowFuncAtom atomic.Pointer[func() time.Time]
}

func NewEngine(rules []Rule, strictUnlisted bool) (*Engine, error) {
	e := &Engine{}
	// Default gate permits overlay only when explicitly set by runtime; start false for fail-closed safety.
	if err := e.Update(rules, strictUnlisted); err != nil {
		return nil, err
	}
	return e, nil
}

func (e *Engine) now() time.Time {
	if fn := e.nowFuncAtom.Load(); fn != nil && *fn != nil {
		return (*fn)()
	}
	return time.Now()
}

// SetNowFunc overrides the clock used for tempApexDirect TTL checks (primarily for testing).
func (e *Engine) SetNowFunc(fn func() time.Time) {
	if fn == nil {
		e.nowFuncAtom.Store(nil)
		return
	}
	e.nowFuncAtom.Store(&fn)
}

// SetTempApexDirect installs an ephemeral RAM-only Direct override for a single apex domain.
// It is checked strictly AFTER explicit policy rules (Tiers 1-5) and right before the Tier 6
// default, so it can never preempt an explicit ActionBlock or ActionVPN rule. It applies only
// when VPN is up, strict kill-switch is inactive, and expiresAt is in the future.
// Update() never clears or persists this overlay.
func (e *Engine) SetTempApexDirect(domain string, expiresAt time.Time) error {
	_, err := e.SetTempApexDirectWithToken(domain, expiresAt)
	return err
}

// SetTempApexDirectWithToken installs an ephemeral RAM-only Direct override for a single apex
// domain and returns its monotonic generation token for CAS-guarded clearing via
// ClearTempApexDirectIfToken.
func (e *Engine) SetTempApexDirectWithToken(domain string, expiresAt time.Time) (uint64, error) {
	if hasControlChar(domain) {
		return 0, fmt.Errorf("invalid temp apex domain %q: control characters", domain)
	}
	h := normalizeHost(domain)
	if !isValidHostname(h) {
		return 0, fmt.Errorf("invalid temp apex domain %q", domain)
	}
	if IsProtectedLocalHost(h) {
		return 0, fmt.Errorf("temp apex domain %q is a protected local host", domain)
	}
	if IsKnownDoHHostname(h) {
		return 0, fmt.Errorf("temp apex domain %q is a known DoH host", domain)
	}
	if !expiresAt.After(e.now()) {
		return 0, fmt.Errorf("temp apex expiry must be in the future")
	}
	gen := e.tempApexGen.Add(1)
	e.tempApex.Store(&tempApexOverlay{
		domain:    h,
		expiresAt: expiresAt,
		gen:       gen,
	})
	return gen, nil
}

// ClearTempApexDirect removes any active ephemeral RAM-only apex Direct override unconditionally.
func (e *Engine) ClearTempApexDirect() {
	e.tempApex.Store(nil)
}

// ClearTempApexDirectIfToken removes the active ephemeral RAM-only apex Direct override only if
// its generation token matches gen (CAS-guarded against Session A/B teardown races).
func (e *Engine) ClearTempApexDirectIfToken(gen uint64) {
	if gen == 0 {
		return
	}
	for {
		ov := e.tempApex.Load()
		if ov == nil || ov.gen != gen {
			return
		}
		if e.tempApex.CompareAndSwap(ov, nil) {
			return
		}
	}
}

// SetTempApexGate updates the runtime VPN-up and kill-switch gating flags for tempApexDirect.
// When vpnUp is false or killSwitch is true, the overlay immediately stops matching.
func (e *Engine) SetTempApexGate(vpnUp, killSwitch bool) {
	e.vpnUp.Store(vpnUp)
	e.killSwitch.Store(killSwitch)
}

// TempApexDirect returns the active ephemeral apex Direct domain and its expiry time, if active.
func (e *Engine) TempApexDirect() (domain string, expiresAt time.Time, active bool) {
	ov := e.tempApex.Load()
	if ov == nil {
		return "", time.Time{}, false
	}
	if !e.vpnUp.Load() || e.killSwitch.Load() || !e.now().Before(ov.expiresAt) {
		return "", time.Time{}, false
	}
	return ov.domain, ov.expiresAt, true
}

func mergeSuffixEntry(m map[string]suffixEntry, key string, action Action, dnsMode string) {
	prev, exists := m[key]
	if !exists {
		m[key] = suffixEntry{action: action, dnsMode: dnsMode}
		return
	}
	// Fail-closed tie break: vpn > direct
	if prev.action == ActionDirect && action == ActionVPN {
		prev.action = ActionVPN
	}
	if prev.dnsMode != DNSModeEncrypted && dnsMode == DNSModeEncrypted {
		prev.dnsMode = DNSModeEncrypted
	} else if prev.dnsMode == "" && dnsMode == DNSModeLocalDHCP {
		prev.dnsMode = DNSModeLocalDHCP
	}
	m[key] = prev
}

func mergeCIDRAction(m map[netip.Prefix]Action, pfx netip.Prefix, action Action) {
	prev, exists := m[pfx]
	if !exists || (prev == ActionDirect && action == ActionVPN) {
		m[pfx] = action
	}
}

func collectPresentBits4(arr *[33]map[netip.Prefix]Action) []int {
	var bits []int
	for b := 32; b >= 0; b-- {
		if len(arr[b]) > 0 {
			bits = append(bits, b)
		}
	}
	return bits
}

func collectPresentBits6(arr *[129]map[netip.Prefix]Action) []int {
	var bits []int
	for b := 128; b >= 0; b-- {
		if len(arr[b]) > 0 {
			bits = append(bits, b)
		}
	}
	return bits
}

func collectPresentBlockBits4(arr *[33]map[netip.Prefix]struct{}) []int {
	var bits []int
	for b := 32; b >= 0; b-- {
		if len(arr[b]) > 0 {
			bits = append(bits, b)
		}
	}
	return bits
}

func collectPresentBlockBits6(arr *[129]map[netip.Prefix]struct{}) []int {
	var bits []int
	for b := 128; b >= 0; b-- {
		if len(arr[b]) > 0 {
			bits = append(bits, b)
		}
	}
	return bits
}

func (e *Engine) Update(rules []Rule, strictUnlisted bool) error {
	if len(rules) > MaxRules {
		return fmt.Errorf("rule count %d exceeds maximum %d", len(rules), MaxRules)
	}

	s := &snapshot{
		strictUnlisted: strictUnlisted,
		blockExact:     make(map[string]struct{}),
		blockSubdomain: make(map[string]struct{}),
		exactRules:     make(map[string]Action),
		exactDNSModes:  make(map[string]string),
		domainRules:    make(map[string]suffixEntry),
		wildcardRules:  make(map[string]suffixEntry),
	}

	for _, raw := range rules {
		if !raw.Enabled {
			continue
		}
		r, err := ValidateAndNormalizeRule(raw)
		if err != nil {
			return err
		}
		s.rulesCount++

		explicitDNSMode := ""
		if r.DNSMode == DNSModeLocalDHCP || r.DNSMode == DNSModeEncrypted {
			explicitDNSMode = r.DNSMode
		}

		switch r.Kind {
		case KindExact:
			if r.Action == ActionBlock {
				s.blockExact[r.Target] = struct{}{}
			} else {
				prev, exists := s.exactRules[r.Target]
				// Fail-closed tie break: vpn > direct
				if !exists || (prev == ActionDirect && r.Action == ActionVPN) {
					s.exactRules[r.Target] = r.Action
				}
				if explicitDNSMode != "" {
					if prevMode := s.exactDNSModes[r.Target]; prevMode == "" || (prevMode == DNSModeLocalDHCP && explicitDNSMode == DNSModeEncrypted) {
						s.exactDNSModes[r.Target] = explicitDNSMode
					}
				}
			}
		case KindDomain:
			// r.Target is "example.com"; matches both apex "example.com" and subdomains "*.example.com"
			if r.Action == ActionBlock {
				s.blockExact[r.Target] = struct{}{}
				s.blockSubdomain[r.Target] = struct{}{}
			} else {
				mergeSuffixEntry(s.domainRules, r.Target, r.Action, explicitDNSMode)
			}
		case KindWildcard:
			// r.Target is "*.example.com"; base is "example.com" (subdomains only)
			base := strings.TrimPrefix(r.Target, "*.")
			if r.Action == ActionBlock {
				s.blockSubdomain[base] = struct{}{}
			} else {
				mergeSuffixEntry(s.wildcardRules, base, r.Action, explicitDNSMode)
			}
		case KindIP:
			addr := netip.MustParseAddr(r.Target).Unmap()
			pfx := netip.PrefixFrom(addr, addr.BitLen()).Masked()
			addPrefixToSnapshot(s, pfx, r.Action)
		case KindCIDR:
			pfx := netip.MustParsePrefix(r.Target).Masked()
			addPrefixToSnapshot(s, pfx, r.Action)
		}
	}

	s.block4Bits = collectPresentBlockBits4(&s.block4ByBits)
	s.block6Bits = collectPresentBlockBits6(&s.block6ByBits)
	s.cidr4Bits = collectPresentBits4(&s.cidr4ByBits)
	s.cidr6Bits = collectPresentBits6(&s.cidr6ByBits)
	// Ensure descending order (collect loops already iterate descending, kept explicit for clarity).
	sort.Sort(sort.Reverse(sort.IntSlice(s.block4Bits)))
	sort.Sort(sort.Reverse(sort.IntSlice(s.block6Bits)))
	sort.Sort(sort.Reverse(sort.IntSlice(s.cidr4Bits)))
	sort.Sort(sort.Reverse(sort.IntSlice(s.cidr6Bits)))

	e.snap.Store(s)
	return nil
}

func addPrefixToSnapshot(s *snapshot, pfx netip.Prefix, action Action) {
	if pfx.Addr().Is4In6() && pfx.Bits() >= 96 {
		pfx = netip.PrefixFrom(pfx.Addr().Unmap(), pfx.Bits()-96).Masked()
	}
	bits := pfx.Bits()
	if pfx.Addr().Is4() {
		if action == ActionBlock {
			if s.block4ByBits[bits] == nil {
				s.block4ByBits[bits] = make(map[netip.Prefix]struct{})
			}
			s.block4ByBits[bits][pfx] = struct{}{}
		} else {
			if s.cidr4ByBits[bits] == nil {
				s.cidr4ByBits[bits] = make(map[netip.Prefix]Action)
			}
			mergeCIDRAction(s.cidr4ByBits[bits], pfx, action)
		}
		return
	}
	if action == ActionBlock {
		if s.block6ByBits[bits] == nil {
			s.block6ByBits[bits] = make(map[netip.Prefix]struct{})
		}
		s.block6ByBits[bits][pfx] = struct{}{}
	} else {
		if s.cidr6ByBits[bits] == nil {
			s.cidr6ByBits[bits] = make(map[netip.Prefix]Action)
		}
		mergeCIDRAction(s.cidr6ByBits[bits], pfx, action)
	}
}

func (e *Engine) StrictUnlisted() bool {
	s := e.snap.Load()
	if s == nil {
		return false
	}
	return s.strictUnlisted
}

func (e *Engine) EnabledRuleCount() int {
	s := e.snap.Load()
	if s == nil {
		return 0
	}
	return s.rulesCount
}

func matchBlockHost(s *snapshot, h string) bool {
	if _, ok := s.blockExact[h]; ok {
		return true
	}
	if len(s.blockSubdomain) == 0 {
		return false
	}
	for i := 0; i < len(h); i++ {
		if h[i] == '.' {
			parent := h[i+1:]
			if _, ok := s.blockSubdomain[parent]; ok {
				return true
			}
		}
	}
	return false
}

func matchBlockIP(s *snapshot, ip netip.Addr) bool {
	if ip.Is4() {
		for _, bits := range s.block4Bits {
			if _, ok := s.block4ByBits[bits][netip.PrefixFrom(ip, bits).Masked()]; ok {
				return true
			}
		}
		return false
	}
	for _, bits := range s.block6Bits {
		if _, ok := s.block6ByBits[bits][netip.PrefixFrom(ip, bits).Masked()]; ok {
			return true
		}
	}
	return false
}

func matchSuffixHost(s *snapshot, h string) (suffixEntry, bool) {
	if len(s.domainRules) == 0 && len(s.wildcardRules) == 0 {
		return suffixEntry{}, false
	}
	// Apex match: KindDomain matches h == base (strictly longer than any strict parent suffix).
	if ent, ok := s.domainRules[h]; ok {
		return ent, true
	}
	// Walk dot boundaries left-to-right; first matching parent is guaranteed longest suffix.
	for i := 0; i < len(h); i++ {
		if h[i] == '.' {
			parent := h[i+1:]
			dEnt, dOK := s.domainRules[parent]
			wEnt, wOK := s.wildcardRules[parent]
			if dOK && wOK {
				// Fail-closed tie break: vpn > direct; DNSMode: encrypted > localDHCP
				out := dEnt
				if out.action == ActionDirect && wEnt.action == ActionVPN {
					out.action = ActionVPN
				}
				if out.dnsMode != DNSModeEncrypted && wEnt.dnsMode == DNSModeEncrypted {
					out.dnsMode = DNSModeEncrypted
				} else if out.dnsMode == "" && wEnt.dnsMode == DNSModeLocalDHCP {
					out.dnsMode = DNSModeLocalDHCP
				}
				return out, true
			}
			if dOK {
				return dEnt, true
			}
			if wOK {
				return wEnt, true
			}
		}
	}
	return suffixEntry{}, false
}

func matchCIDRIP(s *snapshot, ip netip.Addr) (Action, bool) {
	if ip.Is4() {
		for _, bits := range s.cidr4Bits {
			if act, ok := s.cidr4ByBits[bits][netip.PrefixFrom(ip, bits).Masked()]; ok {
				return act, true
			}
		}
		return "", false
	}
	for _, bits := range s.cidr6Bits {
		if act, ok := s.cidr6ByBits[bits][netip.PrefixFrom(ip, bits).Masked()]; ok {
			return act, true
		}
	}
	return "", false
}

// Evaluate determines the routing action for a destination host and/or IP.
// Precedence:
// 1. Protected local hosts/IPs (loopback, .local, RFC1918 LAN) -> ActionDirect (never blackholed/intercepted)
// 2. block rules (exact, domain, wildcard, ip/cidr) -> ActionBlock
// 3. exact domain (no www folding)
// 4. domain / *.wildcard (longest suffix wins; domain matches apex + subdomains, wildcard matches subdomains only)
// 5. ip/cidr (longest prefix wins)
// (ephemeral RAM-only tempApexDirect overlay when active, VPN up, and !killSwitch -> ActionDirect; never preempts explicit Tier 1-5 rules)
// 6. default: ActionBlock if strictUnlisted, else ActionVPN
func (e *Engine) Evaluate(host string, ip netip.Addr) Action {
	h := normalizeHost(host)
	if ip.IsValid() {
		ip = ip.Unmap()
	}

	if IsProtectedLocalHost(h) || IsProtectedLocalIP(ip) {
		return ActionDirect
	}

	s := e.snap.Load()
	if s == nil {
		return ActionVPN
	}

	// Tier 2: Block precedence across all match types
	if h != "" && matchBlockHost(s, h) {
		return ActionBlock
	}
	if ip.IsValid() && matchBlockIP(s, ip) {
		return ActionBlock
	}

	// Tier 3: Exact host match (no www rewriting)
	if h != "" {
		if act, ok := s.exactRules[h]; ok {
			return act
		}
	}

	// Tier 4: Domain / Wildcard match (longest suffix wins; fail-closed vpn > direct on tie)
	if h != "" {
		if ent, ok := matchSuffixHost(s, h); ok {
			return ent.action
		}
	}

	// Tier 5: IP / CIDR match (longest prefix wins; fail-closed vpn > direct on tie)
	if ip.IsValid() {
		if act, ok := matchCIDRIP(s, ip); ok {
			return act
		}
	}

	// Ephemeral RAM-only tempApexDirect overlay (strictly after explicit Tier 1-5 rules, before Tier 6 default)
	if h != "" {
		if dom, _, active := e.TempApexDirect(); active && h == dom {
			return ActionDirect
		}
	}

	// Tier 6: default
	if s.strictUnlisted {
		return ActionBlock
	}
	return ActionVPN
}

// EvaluateExplicit determines if a destination host and/or IP matches an explicit
// policy rule (block, exact, domain/wildcard, or ip/cidr) or an active tempApexDirect
// overlay (evaluated strictly after explicit Tier 1-5 rules), ignoring protected local
// hosts/IPs and the default/unlisted fallback.
func (e *Engine) EvaluateExplicit(host string, ip netip.Addr) (Action, bool) {
	h := normalizeHost(host)
	if ip.IsValid() {
		ip = ip.Unmap()
	}

	if IsProtectedLocalHost(h) || IsProtectedLocalIP(ip) {
		return "", false
	}

	s := e.snap.Load()
	if s == nil {
		return "", false
	}

	// Tier 2: Block precedence across all match types
	if h != "" && matchBlockHost(s, h) {
		return ActionBlock, true
	}
	if ip.IsValid() && matchBlockIP(s, ip) {
		return ActionBlock, true
	}

	// Tier 3: Exact host match (no www rewriting)
	if h != "" {
		if act, ok := s.exactRules[h]; ok {
			return act, true
		}
	}

	// Tier 4: Domain / Wildcard match
	if h != "" {
		if ent, ok := matchSuffixHost(s, h); ok {
			return ent.action, true
		}
	}

	// Tier 5: IP / CIDR match
	if ip.IsValid() {
		if act, ok := matchCIDRIP(s, ip); ok {
			return act, true
		}
	}

	// Ephemeral RAM-only tempApexDirect overlay (aligned with Evaluate: strictly after explicit Tier 1-5 rules)
	if h != "" {
		if dom, _, active := e.TempApexDirect(); active && h == dom {
			return ActionDirect, true
		}
	}

	return "", false
}

// MatchesExplicitDirectOrBlockIP returns true if ip explicitly matches a Direct or Block
// ip/cidr rule (ignoring protected local IPs and default/unlisted fallback).
func (e *Engine) MatchesExplicitDirectOrBlockIP(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	if IsProtectedLocalIP(ip) {
		return false
	}
	s := e.snap.Load()
	if s == nil {
		return false
	}
	if matchBlockIP(s, ip) {
		return true
	}
	act, ok := matchCIDRIP(s, ip)
	return ok && act == ActionDirect
}

// LookupDNSMode returns the matched rule's explicit DNSMode ("localDHCP" or "encrypted")
// for host, or "" if no rule sets an explicit DNSMode.
func (e *Engine) LookupDNSMode(host string) string {
	h := normalizeHost(host)
	if h == "" || IsProtectedLocalHost(h) {
		return ""
	}
	s := e.snap.Load()
	if s == nil {
		return ""
	}
	if _, ok := s.exactRules[h]; ok {
		if mode, mok := s.exactDNSModes[h]; mok {
			return mode
		}
		return ""
	}
	if ent, ok := matchSuffixHost(s, h); ok {
		return ent.dnsMode
	}
	return ""
}
