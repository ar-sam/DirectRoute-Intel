package policy

import (
	"fmt"
	"net/netip"
	"strings"
	"sync"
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
	if len(host) == 0 || len(host) > 253 {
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
	if target == "" || len(target) > 256 {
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

type compiledWildcard struct {
	host      string // "example.com" (used when matchApex is true)
	suffix    string // ".example.com"
	matchApex bool   // true for KindDomain, false for KindWildcard
	action    Action
	dnsMode   string // explicit DNSMode ("localDHCP" or "encrypted"), else ""
}

type compiledPrefix struct {
	prefix netip.Prefix
	action Action
}

type snapshot struct {
	strictUnlisted bool
	rulesCount     int

	blockExact    map[string]struct{}
	blockWildcard []string // ".example.com"
	blockPrefixes []netip.Prefix

	exactRules    map[string]Action // exact host (no www rewriting)
	exactDNSModes map[string]string // explicit dnsMode for exact rules
	wildcardRules []compiledWildcard
	cidrRules     []compiledPrefix
}

type Engine struct {
	mu   sync.RWMutex
	snap *snapshot
}

func NewEngine(rules []Rule, strictUnlisted bool) (*Engine, error) {
	e := &Engine{}
	if err := e.Update(rules, strictUnlisted); err != nil {
		return nil, err
	}
	return e, nil
}

func (e *Engine) Update(rules []Rule, strictUnlisted bool) error {
	s := &snapshot{
		strictUnlisted: strictUnlisted,
		blockExact:     make(map[string]struct{}),
		exactRules:     make(map[string]Action),
		exactDNSModes:  make(map[string]string),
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
			suffix := "." + r.Target
			if r.Action == ActionBlock {
				s.blockExact[r.Target] = struct{}{}
				s.blockWildcard = append(s.blockWildcard, suffix)
			} else {
				s.wildcardRules = append(s.wildcardRules, compiledWildcard{
					host:      r.Target,
					suffix:    suffix,
					matchApex: true,
					action:    r.Action,
					dnsMode:   explicitDNSMode,
				})
			}
		case KindWildcard:
			// r.Target is "*.example.com"; suffix is ".example.com" (subdomains only)
			suffix := strings.TrimPrefix(r.Target, "*")
			if r.Action == ActionBlock {
				s.blockWildcard = append(s.blockWildcard, suffix)
			} else {
				s.wildcardRules = append(s.wildcardRules, compiledWildcard{
					suffix:    suffix,
					matchApex: false,
					action:    r.Action,
					dnsMode:   explicitDNSMode,
				})
			}
		case KindIP:
			addr := netip.MustParseAddr(r.Target)
			pfx := netip.PrefixFrom(addr, addr.BitLen())
			if r.Action == ActionBlock {
				s.blockPrefixes = append(s.blockPrefixes, pfx)
			} else {
				s.cidrRules = append(s.cidrRules, compiledPrefix{prefix: pfx, action: r.Action})
			}
		case KindCIDR:
			pfx := netip.MustParsePrefix(r.Target)
			if r.Action == ActionBlock {
				s.blockPrefixes = append(s.blockPrefixes, pfx)
			} else {
				s.cidrRules = append(s.cidrRules, compiledPrefix{prefix: pfx, action: r.Action})
			}
		}
	}

	e.mu.Lock()
	e.snap = s
	e.mu.Unlock()
	return nil
}

func (e *Engine) StrictUnlisted() bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.snap == nil {
		return false
	}
	return e.snap.strictUnlisted
}

func (e *Engine) EnabledRuleCount() int {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.snap == nil {
		return 0
	}
	return e.snap.rulesCount
}

// Evaluate determines the routing action for a destination host and/or IP.
// Precedence:
// 1. Protected local hosts/IPs (loopback, .local, RFC1918 LAN) -> ActionDirect (never blackholed/intercepted)
// 2. block rules (exact, domain, wildcard, ip/cidr) -> ActionBlock
// 3. exact domain (no www folding)
// 4. domain / *.wildcard (longest suffix wins; domain matches apex + subdomains, wildcard matches subdomains only)
// 5. ip/cidr (longest prefix wins)
// 6. default: ActionBlock if strictUnlisted, else ActionVPN
func (e *Engine) Evaluate(host string, ip netip.Addr) Action {
	h := normalizeHost(host)
	if ip.IsValid() {
		ip = ip.Unmap()
	}

	if IsProtectedLocalHost(h) || IsProtectedLocalIP(ip) {
		return ActionDirect
	}

	e.mu.RLock()
	s := e.snap
	e.mu.RUnlock()
	if s == nil {
		return ActionVPN
	}

	// 1. Block precedence across all match types
	if h != "" {
		if _, ok := s.blockExact[h]; ok {
			return ActionBlock
		}
		for _, suf := range s.blockWildcard {
			if strings.HasSuffix(h, suf) && len(h) > len(suf) {
				return ActionBlock
			}
		}
	}
	if ip.IsValid() {
		for _, p := range s.blockPrefixes {
			if p.Contains(ip) {
				return ActionBlock
			}
		}
	}

	// 2. Exact host match (no www rewriting)
	if h != "" {
		if act, ok := s.exactRules[h]; ok {
			return act
		}
	}

	// 3. Domain / Wildcard match (longest suffix wins; fail-closed vpn > direct on tie)
	if h != "" {
		bestLen := 0
		var bestAct Action
		matched := false
		for _, w := range s.wildcardRules {
			var hit bool
			if w.matchApex {
				hit = h == w.host || (strings.HasSuffix(h, w.suffix) && len(h) > len(w.suffix))
			} else {
				hit = strings.HasSuffix(h, w.suffix) && len(h) > len(w.suffix)
			}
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

	// 4. IP / CIDR match (longest prefix wins; fail-closed vpn > direct on tie)
	if ip.IsValid() {
		bestBits := -1
		var bestAct Action
		matched := false
		for _, c := range s.cidrRules {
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

	if s.strictUnlisted {
		return ActionBlock
	}
	return ActionVPN
}

// EvaluateExplicit determines if a destination host and/or IP matches an explicit
// policy rule (block, exact, domain/wildcard, or ip/cidr), ignoring protected local
// hosts/IPs and the default/unlisted fallback.
func (e *Engine) EvaluateExplicit(host string, ip netip.Addr) (Action, bool) {
	h := normalizeHost(host)
	if ip.IsValid() {
		ip = ip.Unmap()
	}

	if IsProtectedLocalHost(h) || IsProtectedLocalIP(ip) {
		return "", false
	}

	e.mu.RLock()
	s := e.snap
	e.mu.RUnlock()
	if s == nil {
		return "", false
	}

	// 1. Block precedence across all match types
	if h != "" {
		if _, ok := s.blockExact[h]; ok {
			return ActionBlock, true
		}
		for _, suf := range s.blockWildcard {
			if strings.HasSuffix(h, suf) && len(h) > len(suf) {
				return ActionBlock, true
			}
		}
	}
	if ip.IsValid() {
		for _, p := range s.blockPrefixes {
			if p.Contains(ip) {
				return ActionBlock, true
			}
		}
	}

	// 2. Exact host match (no www rewriting)
	if h != "" {
		if act, ok := s.exactRules[h]; ok {
			return act, true
		}
	}

	// 3. Domain / Wildcard match (longest suffix wins; fail-closed vpn > direct on tie)
	if h != "" {
		bestLen := 0
		var bestAct Action
		matched := false
		for _, w := range s.wildcardRules {
			var hit bool
			if w.matchApex {
				hit = h == w.host || (strings.HasSuffix(h, w.suffix) && len(h) > len(w.suffix))
			} else {
				hit = strings.HasSuffix(h, w.suffix) && len(h) > len(w.suffix)
			}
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
			return bestAct, true
		}
	}

	// 4. IP / CIDR match (longest prefix wins; fail-closed vpn > direct on tie)
	if ip.IsValid() {
		bestBits := -1
		var bestAct Action
		matched := false
		for _, c := range s.cidrRules {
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
			return bestAct, true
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
	e.mu.RLock()
	s := e.snap
	e.mu.RUnlock()
	if s == nil {
		return false
	}
	for _, p := range s.blockPrefixes {
		if p.Contains(ip) {
			return true
		}
	}
	bestBits := -1
	var bestAct Action
	matched := false
	for _, c := range s.cidrRules {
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
	return matched && bestAct == ActionDirect
}

// LookupDNSMode returns the matched rule's explicit DNSMode ("localDHCP" or "encrypted")
// for host, or "" if no rule sets an explicit DNSMode.
func (e *Engine) LookupDNSMode(host string) string {
	h := normalizeHost(host)
	if h == "" || IsProtectedLocalHost(h) {
		return ""
	}
	e.mu.RLock()
	s := e.snap
	e.mu.RUnlock()
	if s == nil {
		return ""
	}
	if _, ok := s.exactRules[h]; ok {
		if mode, mok := s.exactDNSModes[h]; mok {
			return mode
		}
		return ""
	}
	bestLen := 0
	bestMode := ""
	matched := false
	for _, w := range s.wildcardRules {
		var hit bool
		if w.matchApex {
			hit = h == w.host || (strings.HasSuffix(h, w.suffix) && len(h) > len(w.suffix))
		} else {
			hit = strings.HasSuffix(h, w.suffix) && len(h) > len(w.suffix)
		}
		if hit {
			if !matched || len(w.suffix) > bestLen {
				bestLen = len(w.suffix)
				bestMode = w.dnsMode
				matched = true
			} else if len(w.suffix) == bestLen && bestMode != DNSModeEncrypted && w.dnsMode == DNSModeEncrypted {
				bestMode = DNSModeEncrypted
			} else if len(w.suffix) == bestLen && bestMode == "" && w.dnsMode == DNSModeLocalDHCP {
				bestMode = DNSModeLocalDHCP
			}
		}
	}
	return bestMode
}
