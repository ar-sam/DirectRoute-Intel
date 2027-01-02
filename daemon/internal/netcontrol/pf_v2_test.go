package netcontrol

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"co.directroute/daemon/internal/darwin"
)

type recordedPFCall struct {
	args  []string
	stdin string
}

type fakePFCommandRunner struct {
	mu       sync.Mutex
	calls    []recordedPFCall
	handler  func(stdin string, args []string) (PFCommandResult, error)
	queryEn  bool
	queryAnc []string
}

func (f *fakePFCommandRunner) RunPFCTL(_ context.Context, stdin string, args ...string) (PFCommandResult, error) {
	f.mu.Lock()
	f.calls = append(f.calls, recordedPFCall{args: append([]string(nil), args...), stdin: stdin})
	h := f.handler
	f.mu.Unlock()
	if h != nil {
		return h(stdin, args)
	}
	return PFCommandResult{ExitCode: 0, Duration: time.Millisecond}, nil
}

func (f *fakePFCommandRunner) QueryInfo(context.Context) (bool, []string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.queryEn, append([]string(nil), f.queryAnc...), nil
}

func (f *fakePFCommandRunner) InstallBypassAnchor(context.Context, string, string) error {
	return nil
}

func (f *fakePFCommandRunner) RemoveBypassAnchor(context.Context) error {
	return nil
}

func (f *fakePFCommandRunner) snapshotCalls() []recordedPFCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]recordedPFCall, len(f.calls))
	copy(out, f.calls)
	return out
}

func TestPFConstantsAndLegacyName(t *testing.T) {
	if LegacyDirectBypassAnchor != "dr_bypass" || DirectBypassAnchor != "dr_bypass" {
		t.Fatalf("unexpected legacy anchor constants: legacy=%q compat=%q", LegacyDirectBypassAnchor, DirectBypassAnchor)
	}
	if PolicyAnchorName != "co.directroute/policy" {
		t.Fatalf("unexpected PolicyAnchorName: %q", PolicyAnchorName)
	}
}

func TestEnsureAndRemoveRootAnchorInPFConf(t *testing.T) {
	const stockMacOSPFConf = `# Default PF configuration file.
scrub-anchor "com.apple/*"
nat-anchor "com.apple/*"
rdr-anchor "com.apple/*"
dummynet-anchor "com.apple/*"
anchor "com.apple/*"
load anchor "com.apple" from "/etc/pf.anchors/com.apple"
`
	dir := t.TempDir()
	pfConf := filepath.Join(dir, "pf.conf")
	if err := os.WriteFile(pfConf, []byte(stockMacOSPFConf), 0o644); err != nil {
		t.Fatal(err)
	}

	var validated int
	changed, err := EnsureRootAnchorInPFConfWithValidator(pfConf, func(tmpPath string) error {
		validated++
		raw, rErr := os.ReadFile(tmpPath)
		if rErr != nil {
			return rErr
		}
		if strings.Contains(string(raw), `load anchor "co.directroute"`) {
			return errors.New("must never write load anchor path")
		}
		return nil
	})
	if err != nil || !changed || validated != 1 {
		t.Fatalf("EnsureRootAnchor: changed=%v validated=%d err=%v", changed, validated, err)
	}

	gotBytes, err := os.ReadFile(pfConf)
	if err != nil {
		t.Fatal(err)
	}
	got := string(gotBytes)
	dummynetIdx := strings.Index(got, "\ndummynet-anchor \"com.apple/*\"")
	beginIdx := strings.Index(got, "\n"+PFConfBeginMarker)
	anchorIdx := strings.Index(got, "\n"+PFConfAnchorLine)
	endIdx := strings.Index(got, "\n"+PFConfEndMarker)
	appleIdx := strings.Index(got, "\nanchor \"com.apple/*\"")
	if !(dummynetIdx >= 0 && beginIdx > dummynetIdx && anchorIdx > beginIdx && endIdx > anchorIdx && appleIdx > endIdx) {
		t.Fatalf("anchor block in wrong position:\n%s", got)
	}
	if strings.Contains(got, `load anchor "co.directroute"`) {
		t.Fatalf("must not include load anchor:\n%s", got)
	}

	// Idempotent second run: no rewrite, no validator call.
	changed2, err := EnsureRootAnchorInPFConfWithValidator(pfConf, func(string) error {
		t.Fatal("validator must not run when pf.conf is already canonical")
		return nil
	})
	if err != nil || changed2 {
		t.Fatalf("expected idempotent no-op, got changed=%v err=%v", changed2, err)
	}

	// Heal bogus block containing load anchor path.
	bogus := `scrub-anchor "com.apple/*"
nat-anchor "com.apple/*"
rdr-anchor "com.apple/*"
dummynet-anchor "com.apple/*"
# BEGIN co.directroute
anchor "co.directroute/*"
load anchor "co.directroute" from "/tmp/gone.conf"
# END co.directroute
anchor "com.apple/*"
`
	if err := os.WriteFile(pfConf, []byte(bogus), 0o644); err != nil {
		t.Fatal(err)
	}
	healed, err := EnsureRootAnchorInPFConfWithValidator(pfConf, func(string) error { return nil })
	if err != nil || !healed {
		t.Fatalf("expected bogus block heal, got healed=%v err=%v", healed, err)
	}
	healedBytes, _ := os.ReadFile(pfConf)
	if strings.Contains(string(healedBytes), "load anchor") {
		t.Fatalf("expected load anchor stripped:\n%s", string(healedBytes))
	}

	// Validation failure must leave pf.conf untouched and remove temp files.
	beforeFail, _ := os.ReadFile(pfConf)
	_, err = RemoveRootAnchorFromPFConfWithValidator(pfConf, func(string) error {
		return errors.New("syntax error")
	})
	if err == nil {
		t.Fatal("expected error when validator fails")
	}
	afterFail, _ := os.ReadFile(pfConf)
	if string(beforeFail) != string(afterFail) {
		t.Fatal("pf.conf must remain byte-for-byte unchanged on validation failure")
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("expected zero leftover temp files, found %d entries", len(entries))
	}

	// Remove succeeds cleanly and is idempotent.
	removed, err := RemoveRootAnchorFromPFConfWithValidator(pfConf, func(string) error { return nil })
	if err != nil || !removed {
		t.Fatalf("expected removal, got removed=%v err=%v", removed, err)
	}
	afterRem, _ := os.ReadFile(pfConf)
	if strings.Contains(string(afterRem), "co.directroute") {
		t.Fatalf("expected co.directroute fully removed:\n%s", string(afterRem))
	}
	removed2, err := RemoveRootAnchorFromPFConfWithValidator(pfConf, func(string) error { return nil })
	if err != nil || removed2 {
		t.Fatalf("expected idempotent removal no-op, got removed=%v err=%v", removed2, err)
	}
}

func TestEnsureRootAnchorErrorsOnMalformedFiles(t *testing.T) {
	dir := t.TempDir()
	unclosed := filepath.Join(dir, "unclosed.conf")
	_ = os.WriteFile(unclosed, []byte("# BEGIN co.directroute\nanchor \"com.apple/*\"\n"), 0o644)
	if _, err := EnsureRootAnchorInPFConfWithValidator(unclosed, nil); err == nil {
		t.Fatal("expected error on unclosed BEGIN marker")
	}

	conflict := filepath.Join(dir, "conflict.conf")
	_ = os.WriteFile(conflict, []byte("anchor \"com.apple/*\"\ndummynet-anchor \"com.apple/*\"\n"), 0o644)
	if _, err := EnsureRootAnchorInPFConfWithValidator(conflict, nil); err == nil {
		t.Fatal("expected error on ordering conflict")
	}
}

func TestEnsureLiveRootAnchorPreservesAMNAndUsesFilterOnly(t *testing.T) {
	ctx := context.Background()

	// Case 1: already present -> no injection
	already := &fakePFCommandRunner{
		handler: func(_ string, args []string) (PFCommandResult, error) {
			if strings.Join(args, " ") == "-sr" {
				return PFCommandResult{Stdout: "scrub-anchor \"com.apple/*\" all\nanchor \"co.directroute/*\" all\nanchor \"com.apple/*\" all\nanchor \"amn\" all\n"}, nil
			}
			t.Fatalf("unexpected pfctl call when anchor already live: %v", args)
			return PFCommandResult{}, nil
		},
	}
	coord1 := NewPFCoordinator(already)
	inj1, err := coord1.EnsureLiveRootAnchor(ctx)
	if err != nil || inj1 {
		t.Fatalf("expected no injection when live, got inj=%v err=%v", inj1, err)
	}

	// Case 2: missing -> dry-run -Rnf - then -Rf -, preserves amn, never bare -f /etc/pf.conf
	var loadedRules string
	missing := &fakePFCommandRunner{
		handler: func(stdin string, args []string) (PFCommandResult, error) {
			joined := strings.Join(args, " ")
			if joined == "-f /etc/pf.conf" {
				t.Fatal("must NEVER call bare pfctl -f /etc/pf.conf")
			}
			switch joined {
			case "-sr":
				return PFCommandResult{Stdout: "scrub-anchor \"com.apple/*\" all fragment reassemble\nanchor \"com.apple/*\" all\nanchor \"amn\" all\n"}, nil
			case "-Rnf -":
				return PFCommandResult{}, nil
			case "-Rf -":
				loadedRules = stdin
				return PFCommandResult{}, nil
			default:
				t.Fatalf("unexpected pfctl args: %v", args)
			}
			return PFCommandResult{}, nil
		},
	}
	coord2 := NewPFCoordinator(missing)
	inj2, err := coord2.EnsureLiveRootAnchor(ctx)
	if err != nil || !inj2 {
		t.Fatalf("expected injection, got inj=%v err=%v", inj2, err)
	}
	if !strings.Contains(loadedRules, `anchor "amn" all`) || !strings.Contains(loadedRules, PFConfAnchorLine) {
		t.Fatalf("injected rules missing amn or co.directroute:\n%s", loadedRules)
	}
	if strings.Index(loadedRules, "\n"+PFConfAnchorLine) >= strings.Index(loadedRules, "\nanchor \"com.apple/*\"") {
		t.Fatalf("co.directroute must be placed strictly before com.apple:\n%s", loadedRules)
	}
}

func TestTokenLifecycleAdoptReleaseAndLogger(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	tokenPath := filepath.Join(dir, "pf.token")
	lockPath := filepath.Join(dir, "pf.token.lock")

	liveRefs := ""
	enableCount := 0
	var releasedTokens []string
	var disableCalled bool

	runner := &fakePFCommandRunner{
		handler: func(_ string, args []string) (PFCommandResult, error) {
			joined := strings.Join(args, " ")
			switch {
			case joined == "-d":
				disableCalled = true
				return PFCommandResult{}, nil
			case joined == "-s References":
				return PFCommandResult{Stdout: liveRefs}, nil
			case joined == "-E":
				enableCount++
				tok := fmt.Sprintf("1800000000000000000%d", enableCount)
				liveRefs = fmt.Sprintf("No. PID Process Reference\n1 100 pfctl token %s\n", tok)
				return PFCommandResult{Stderr: "pf enabled\nToken : " + tok + "\n"}, nil
			case strings.HasPrefix(joined, "-X "):
				tok := args[1]
				releasedTokens = append(releasedTokens, tok)
				liveRefs = ""
				return PFCommandResult{}, nil
			default:
				return PFCommandResult{}, nil
			}
		},
	}

	coord := NewPFCoordinator(runner)
	coord.SetTokenPaths(tokenPath, lockPath)

	var logMu sync.Mutex
	var loggedArgs []string
	coord.SetLogger(func(args []string, exitCode int, stderr string, dur time.Duration, err error) {
		logMu.Lock()
		loggedArgs = append(loggedArgs, strings.Join(args, " "))
		logMu.Unlock()
	})

	// 1. Fresh acquire runs pfctl -E and writes token atomically.
	tok1, adopted1, err := coord.AcquireToken(ctx)
	if err != nil || adopted1 || tok1 != 18000000000000000001 {
		t.Fatalf("first AcquireToken: tok=%d adopted=%v err=%v", tok1, adopted1, err)
	}
	info, err := os.Stat(tokenPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 token file, info=%v err=%v", info, err)
	}

	// 2. Restart simulation: fresh coordinator adopts live token without calling pfctl -E again!
	coord2 := NewPFCoordinator(runner)
	coord2.SetTokenPaths(tokenPath, lockPath)
	tok2, adopted2, err := coord2.AcquireToken(ctx)
	if err != nil || !adopted2 || tok2 != tok1 || enableCount != 1 {
		t.Fatalf("expected token adoption without extra -E, got tok=%d adopted=%v enableCount=%d err=%v", tok2, adopted2, enableCount, err)
	}

	// 3. Cleanup MUST NOT release token or call pfctl -d.
	coord2.Cleanup(ctx)
	if len(releasedTokens) != 0 || disableCalled {
		t.Fatalf("Cleanup must not release token or call -d: released=%v disable=%v", releasedTokens, disableCalled)
	}

	// 4. Stale token in References triggers fresh acquire.
	liveRefs = ""
	tok3, adopted3, err := coord2.AcquireToken(ctx)
	if err != nil || adopted3 || tok3 == tok1 || enableCount != 2 {
		t.Fatalf("expected fresh token when previous ref expired, got tok=%d adopted=%v enableCount=%d err=%v", tok3, adopted3, enableCount, err)
	}

	// 5. ReleaseToken calls pfctl -X <token> (never -d) and removes token file.
	if err := coord2.ReleaseToken(ctx); err != nil {
		t.Fatalf("ReleaseToken: %v", err)
	}
	if disableCalled || len(releasedTokens) != 1 || releasedTokens[0] != fmt.Sprintf("%d", tok3) {
		t.Fatalf("unexpected release state: released=%v disable=%v", releasedTokens, disableCalled)
	}
	if _, err := os.Stat(tokenPath); !os.IsNotExist(err) {
		t.Fatal("expected token file removed after ReleaseToken")
	}

	logMu.Lock()
	logCount := len(loggedArgs)
	logMu.Unlock()
	if logCount == 0 {
		t.Fatal("expected SetLogger to capture pfctl calls")
	}
}

func assertAllRulesQuickAndNoRoot(t *testing.T, rules string) {
	t.Helper()
	if strings.Contains(rules, "user root") {
		t.Fatalf("rules must NEVER contain user root:\n%s", rules)
	}
	for _, line := range strings.Split(rules, "\n") {
		l := strings.TrimSpace(line)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		if strings.HasPrefix(l, "table ") {
			if strings.Contains(l, "{") || strings.Contains(l, "}") {
				t.Fatalf("table declaration must NOT contain inline {} initializer: %q", l)
			}
			if !strings.Contains(l, "persist") {
				t.Fatalf("table declaration must be persist: %q", l)
			}
			continue
		}
		if !strings.Contains(l, " quick ") {
			t.Fatalf("every rule must be quick: %q", l)
		}
	}
}

func TestRenderPolicyRulesAllModesAndOrdering(t *testing.T) {
	baseSpec := PolicySpec{
		PhysicalIF:      "en0",
		VPNIF:           "utun7",
		UTUNName:        "utun9",
		FakeDNSIP:       netip.MustParseAddr("198.19.0.2"),
		DirectUser:      "root", // must be coerced to _directroute_direct!
		HasPhysicalIPv6: false,
		LANAllowCIDRs:   []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
	}

	// 1. Fail-Closed without IPv6
	fcSpec := baseSpec
	fcSpec.Mode = PolicyModeFailClosed
	fcRules := RenderPolicyRules(fcSpec)
	assertAllRulesQuickAndNoRoot(t, fcRules)

	mustContain := []string{
		"table <vpn_bypass_pinned> persist",
		"table <vpn_bypass_ips> persist",
		"table <vpn_bypass_cdn> persist",
		"table <doh_pinned_ips> persist",
		`pass quick on { lo0, utun9 } proto { udp, tcp } to 198.19.0.2 port 53 keep state label "dr_fake_dns"`,
		"from any port 68 to any port 67",
		"from any port 546 to any port 547",
		"icmp6-type { routersol, routeradv, neighbrsol, neighbradv }",
		"user _directroute_direct",
		"to <doh_pinned_ips> port 443 user _directroute_direct",
		`block drop out quick on ! lo0 proto { udp, tcp } to any port { 53, 853 } label "dr_dns_block"`,
		`block drop out quick on ! lo0 inet6 all label "dr_fail_closed_block"`,
		`pass out quick on en0 to <vpn_bypass_pinned> keep state label "dr_vpn_bootstrap"`,
		`pass out quick on en0 to <vpn_bypass_ips> keep state label "dr_vpn_bootstrap"`,
		`pass out quick on en0 proto tcp to <vpn_bypass_cdn> port 443 keep state label "dr_vpn_cdn"`,
		`pass out quick on en0 proto udp to <vpn_bypass_cdn> port 443 keep state label "dr_vpn_cdn"`,
		`block drop out quick on ! lo0 all label "dr_fail_closed_block"`,
	}
	for _, sub := range mustContain {
		if !strings.Contains(fcRules, sub) {
			t.Fatalf("fail-closed rules missing %q:\n%s", sub, fcRules)
		}
	}
	if strings.Index(fcRules, `label "dr_dns_block"`) >= strings.Index(fcRules, "to 192.168.1.0/24") {
		t.Fatalf("DNS block must be strictly ABOVE LAN rules:\n%s", fcRules)
	}

	// Fail-Closed WITH IPv6 omits early inet6 block.
	fcV6Spec := fcSpec
	fcV6Spec.HasPhysicalIPv6 = true
	fcV6Rules := RenderPolicyRules(fcV6Spec)
	assertAllRulesQuickAndNoRoot(t, fcV6Rules)
	if strings.Contains(fcV6Rules, "on ! lo0 inet6 all") {
		t.Fatalf("must omit early inet6 block when HasPhysicalIPv6=true:\n%s", fcV6Rules)
	}

	// 2. ReconnectPause: bypass tables strictly ABOVE dr_reconnect_pause.
	rpSpec := baseSpec
	rpSpec.Mode = PolicyModeReconnectPause
	rpSpec.BypassCDNPorts = []PortSpec{{Proto: "tcp", Port: 8443}, {Proto: "udp", Port: 443}}
	rpRules := RenderPolicyRules(rpSpec)
	assertAllRulesQuickAndNoRoot(t, rpRules)

	bootIdx := strings.Index(rpRules, `label "dr_vpn_bootstrap"`)
	cdnIdx := strings.Index(rpRules, `label "dr_vpn_cdn"`)
	pauseIdx := strings.Index(rpRules, `label "dr_reconnect_pause"`)
	if !(bootIdx >= 0 && cdnIdx > bootIdx && pauseIdx > cdnIdx) {
		t.Fatalf("bypass rules must appear strictly ABOVE dr_reconnect_pause:\n%s", rpRules)
	}
	if !strings.Contains(rpRules, "proto tcp to <vpn_bypass_cdn> port 8443") ||
		!strings.Contains(rpRules, "proto udp to <vpn_bypass_cdn> port 443") {
		t.Fatalf("expected custom CDN ports in reconnect_pause:\n%s", rpRules)
	}

	// 3. Armed: dr_armed_direct + VPN iface pass + DNS leak block scoped to phyIF only.
	armSpec := baseSpec
	armSpec.Mode = PolicyModeArmed
	armRules := RenderPolicyRules(armSpec)
	assertAllRulesQuickAndNoRoot(t, armRules)
	if !strings.Contains(armRules, `pass out quick on en0 all user _directroute_direct keep state label "dr_armed_direct"`) {
		t.Fatalf("missing dr_armed_direct rule in Armed mode:\n%s", armRules)
	}
	if !strings.Contains(armRules, "pass out quick on utun7 all keep state") {
		t.Fatalf("missing VPNIF pass rule in Armed mode:\n%s", armRules)
	}
	if !strings.Contains(armRules, `block drop out quick on en0 proto { udp, tcp } to any port { 53, 853 } label "dr_dns_block"`) {
		t.Fatalf("expected DNS leak block scoped to en0 in Armed mode:\n%s", armRules)
	}
	if strings.Contains(armRules, `block drop out quick proto { udp, tcp } to any port { 53, 853 }`) {
		t.Fatalf("Armed mode must NOT emit unscoped DNS block that drops VPN DNS on utun:\n%s", armRules)
	}
	if strings.Contains(armRules, `block drop out quick on utun7 proto { udp, tcp } to any port { 53, 853 }`) {
		t.Fatalf("Armed mode must NOT block DNS on vpnIF utun7:\n%s", armRules)
	}

	// Validate all 3 modes against macOS pfctl -n -f - (read-only dry-run).
	if _, err := os.Stat("/sbin/pfctl"); err == nil {
		for name, rules := range map[string]string{
			"armed":           armRules,
			"fail_closed":     fcRules,
			"fail_closed_v6":  fcV6Rules,
			"reconnect_pause": rpRules,
		} {
			cmd := exec.Command("/sbin/pfctl", "-n", "-f", "-")
			cmd.Stdin = strings.NewReader(rules)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("pfctl -n rejected %s ruleset: %v\n%s\n--- rules ---\n%s", name, err, string(out), rules)
			}
		}
	}
}

func TestBypassTableLRUTTLPinningAndIPv6Purge(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	bt := NewBypassTable()
	bt.nowFn = func() time.Time { return now }

	// TTL clamping
	if got := ClampBypassTTL(5*time.Second, false); got != 300*time.Second {
		t.Fatalf("expected 300s floor, got %v", got)
	}
	if got := ClampBypassTTL(5*time.Hour, true); got != 900*time.Second {
		t.Fatalf("expected 900s CDN ceiling, got %v", got)
	}
	if got := ClampBypassTTL(5*time.Hour, false); got != 1800*time.Second {
		t.Fatalf("expected 1800s dedicated ceiling, got %v", got)
	}

	// Per-domain LRU cap = 4
	tbl, changed := bt.Add("vpn.example.com", []netip.Addr{
		netip.MustParseAddr("1.1.1.1"),
		netip.MustParseAddr("1.1.1.2"),
		netip.MustParseAddr("1.1.1.3"),
		netip.MustParseAddr("1.1.1.4"),
		netip.MustParseAddr("1.1.1.5"),
	}, false, 600*time.Second)
	if tbl != TableVPNBypassIPs || !changed {
		t.Fatalf("unexpected Add result: tbl=%q changed=%v", tbl, changed)
	}
	_, dedCount, _ := bt.Counts()
	if dedCount != 4 {
		t.Fatalf("expected per-domain cap 4, got %d", dedCount)
	}
	snap := bt.Snapshot()
	for _, ip := range snap.DedicatedV4 {
		if ip == netip.MustParseAddr("1.1.1.1") {
			t.Fatal("expected oldest IP 1.1.1.1 evicted by per-domain LRU")
		}
	}

	// Pinned VPN endpoints sit OUTSIDE the 32-entry LRU cap.
	pinnedV4 := netip.MustParseAddr("198.51.100.10")
	pinnedV6 := netip.MustParseAddr("2001:db8::10")
	bt.Pin(pinnedV4, pinnedV6)

	for i := 0; i < 40; i++ {
		bt.Add(fmt.Sprintf("d%d.example.com", i), []netip.Addr{
			netip.MustParseAddr(fmt.Sprintf("203.0.113.%d", i+1)),
		}, false, 600*time.Second)
		bt.Add(fmt.Sprintf("c%d.example.com", i), []netip.Addr{
			netip.MustParseAddr(fmt.Sprintf("198.51.100.%d", i+100)),
		}, true, 2000*time.Second)
	}
	pinN, dedN, cdnN := bt.Counts()
	if pinN != 2 || dedN != 32 || cdnN != 32 {
		t.Fatalf("expected pinned=2 dedicated=32 cdn=32, got %d/%d/%d", pinN, dedN, cdnN)
	}

	// Add IPv6 entries and verify /32 vs /128 formatting + PurgeIPv6.
	v6Ded := netip.MustParseAddr("2001:db8::1")
	v6CDN := netip.MustParseAddr("2001:db8::2")
	bt.Add("v6.example.com", []netip.Addr{v6Ded}, false, 600*time.Second)
	bt.Add("v6cdn.example.com", []netip.Addr{v6CDN}, true, 600*time.Second)
	snap = bt.Snapshot()
	if !containsPrefix(snap.PinnedCIDRs(), "198.51.100.10/32") || !containsPrefix(snap.PinnedCIDRs(), "2001:db8::10/128") {
		t.Fatalf("expected /32 and /128 pinned CIDRs, got %v", snap.PinnedCIDRs())
	}

	removed := bt.PurgeIPv6()
	if len(removed) != 3 {
		t.Fatalf("expected 3 purged IPv6 entries, got %v", removed)
	}
	snapAfter := bt.Snapshot()
	if len(snapAfter.PinnedV6) != 0 || len(snapAfter.DedicatedV6) != 0 || len(snapAfter.CDNV6) != 0 {
		t.Fatalf("expected zero IPv6 entries after PurgeIPv6: %+v", snapAfter)
	}
	if len(snapAfter.PinnedV4) != 1 {
		t.Fatalf("expected IPv4 pinned preserved after PurgeIPv6: %+v", snapAfter.PinnedV4)
	}

	// Quarantine precedence: moving dedicated IP into CDN removes it from dedicated.
	sharedIP := netip.MustParseAddr("192.0.2.55")
	bt.Add("a.example.com", []netip.Addr{sharedIP}, false, 600*time.Second)
	bt.Add("b.example.com", []netip.Addr{sharedIP}, true, 600*time.Second)
	snapQ := bt.Snapshot()
	if containsAddr(snapQ.DedicatedV4, sharedIP) || !containsAddr(snapQ.CDNV4, sharedIP) {
		t.Fatalf("expected CDN quarantine to remove IP from dedicated: ded=%v cdn=%v", snapQ.DedicatedV4, snapQ.CDNV4)
	}

	// Expiration checks (CDN capped at 900s, dedicated capped at 1800s).
	now = now.Add(901 * time.Second)
	bt.PruneExpired(now)
	if _, _, cdnAfter := bt.Counts(); cdnAfter != 0 {
		t.Fatalf("expected CDN entries expired at +901s, got %d", cdnAfter)
	}
	bt.Add("long.example.com", []netip.Addr{netip.MustParseAddr("192.0.2.99")}, false, 2*time.Hour)
	now = now.Add(1801 * time.Second)
	bt.PruneExpired(now)
	if p, d, c := bt.Counts(); p != 1 || d != 0 || c != 0 {
		t.Fatalf("expected pinned=1 and all TTL entries expired, got p=%d d=%d c=%d", p, d, c)
	}
}

func TestApplyPolicyKillStatesAndFlush(t *testing.T) {
	ctx := context.Background()
	runner := &fakePFCommandRunner{}
	coord := NewPFCoordinator(runner)

	bt := NewBypassTable()
	bt.Pin(netip.MustParseAddr("198.51.100.7"))
	bt.Add("vpn.example.com", []netip.Addr{netip.MustParseAddr("203.0.113.8")}, false, 600*time.Second)

	spec := PolicySpec{
		Mode:            PolicyModeFailClosed,
		PhysicalIF:      "en0",
		UTUNName:        "utun9",
		FakeDNSIP:       netip.MustParseAddr("198.19.0.2"),
		DoHPinnedIPs:    []netip.Addr{netip.MustParseAddr("1.1.1.1")},
		HasPhysicalIPv6: false,
	}
	if err := coord.ApplyPolicy(ctx, spec, bt); err != nil {
		t.Fatalf("ApplyPolicy: %v", err)
	}
	if err := coord.KillStatesByLabel(ctx, LabelReconnectPause); err != nil {
		t.Fatalf("KillStatesByLabel: %v", err)
	}
	if err := coord.KillStatesByLabel(ctx, "bad label; rm"); err == nil {
		t.Fatal("expected invalid label rejection")
	}
	if err := coord.FlushPolicyAnchor(ctx); err != nil {
		t.Fatalf("FlushPolicyAnchor: %v", err)
	}
	if err := coord.FlushLegacyBypassAnchor(ctx); err != nil {
		t.Fatalf("FlushLegacyBypassAnchor: %v", err)
	}

	calls := runner.snapshotCalls()
	var sawLoad, sawPinned, sawDed, sawCDNFlush, sawDoH, sawKill, sawFlushLegacy bool
	for _, c := range calls {
		joined := strings.Join(c.args, " ")
		switch {
		case joined == "-a co.directroute/policy -f -":
			sawLoad = true
		case joined == "-a co.directroute/policy -t vpn_bypass_pinned -T replace -f -" && strings.Contains(c.stdin, "198.51.100.7/32"):
			sawPinned = true
		case joined == "-a co.directroute/policy -t vpn_bypass_ips -T replace -f -" && strings.Contains(c.stdin, "203.0.113.8/32"):
			sawDed = true
		case joined == "-a co.directroute/policy -t vpn_bypass_cdn -T flush":
			sawCDNFlush = true
		case joined == "-a co.directroute/policy -t doh_pinned_ips -T replace -f -" && strings.Contains(c.stdin, "1.1.1.1/32"):
			sawDoH = true
		case joined == "-k label -k dr_reconnect_pause":
			sawKill = true
		case joined == "-a dr_bypass -F all":
			sawFlushLegacy = true
		}
	}
	if !sawLoad || !sawPinned || !sawDed || !sawCDNFlush || !sawDoH || !sawKill || !sawFlushLegacy {
		t.Fatalf("missing expected pfctl calls (load=%v pinned=%v ded=%v cdnFlush=%v doh=%v kill=%v legacy=%v): %+v",
			sawLoad, sawPinned, sawDed, sawCDNFlush, sawDoH, sawKill, sawFlushLegacy, calls)
	}

	// Concurrent race check across BypassTable + PFCoordinator
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				ip := netip.MustParseAddr(fmt.Sprintf("203.0.113.%d", (id*20+j)%250+1))
				bt.Add(fmt.Sprintf("d%d.example.com", id), []netip.Addr{ip}, j%2 == 0, 400*time.Second)
				bt.Pin(ip)
				_ = bt.PurgeIPv6()
				_ = coord.SyncBypassTables(ctx, bt)
			}
		}(i)
	}
	wg.Wait()
}

func containsPrefix(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}

func containsAddr(list []netip.Addr, target netip.Addr) bool {
	for _, a := range list {
		if a == target {
			return true
		}
	}
	return false
}

func TestCleanupFlushesPolicyAndLegacyWithoutReleasingToken(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	tokenPath := filepath.Join(dir, "pf.token")
	lockPath := filepath.Join(dir, "pf.token.lock")

	const liveTok = "18000000000000000099"
	if err := os.WriteFile(tokenPath, []byte(liveTok+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	runner := &fakePFCommandRunner{
		handler: func(_ string, args []string) (PFCommandResult, error) {
			joined := strings.Join(args, " ")
			if joined == "-s References" {
				return PFCommandResult{Stdout: "1 100 pfctl token " + liveTok + "\n"}, nil
			}
			if strings.HasPrefix(joined, "-X ") || joined == "-d" {
				t.Fatalf("Cleanup must NEVER call %q", joined)
			}
			return PFCommandResult{}, nil
		},
	}

	coord := NewPFCoordinator(runner)
	coord.SetTokenPaths(tokenPath, lockPath)
	tok, adopted, err := coord.AcquireToken(ctx)
	if err != nil || !adopted || fmt.Sprintf("%d", tok) != liveTok {
		t.Fatalf("AcquireToken adopt failed: tok=%d adopted=%v err=%v", tok, adopted, err)
	}

	if err := coord.ApplyPolicy(ctx, PolicySpec{
		Mode:       PolicyModeFailClosed,
		PhysicalIF: "en0",
		UTUNName:   "utun9",
		FakeDNSIP:  netip.MustParseAddr("198.19.0.2"),
	}, NewBypassTable()); err != nil {
		t.Fatalf("ApplyPolicy: %v", err)
	}

	// Clear recorded calls before Cleanup so we inspect strictly what Cleanup emits.
	runner.mu.Lock()
	runner.calls = nil
	runner.mu.Unlock()

	var statusNotified bool
	coord.SetOnStatusChange(func(_, _, inst bool) {
		if !inst {
			statusNotified = true
		}
	})

	coord.Cleanup(ctx)

	if !statusNotified {
		t.Fatal("expected status change notification clearing anchorInstalled")
	}
	if _, _, inst := coord.Snapshot(); inst {
		t.Fatal("expected anchorInstalled=false after Cleanup")
	}
	if _, err := os.Stat(tokenPath); err != nil {
		t.Fatalf("expected pf.token preserved across Cleanup, got err=%v", err)
	}
	rawTok, err := os.ReadFile(tokenPath)
	if err != nil || strings.TrimSpace(string(rawTok)) != liveTok {
		t.Fatalf("expected token file intact (%s), got %q err=%v", liveTok, string(rawTok), err)
	}

	calls := runner.snapshotCalls()
	var sawPolicyFlush, sawLegacyFlush bool
	for _, c := range calls {
		joined := strings.Join(c.args, " ")
		switch joined {
		case "-a co.directroute/policy -F all":
			sawPolicyFlush = true
		case "-a dr_bypass -F all":
			sawLegacyFlush = true
		default:
			if strings.Contains(joined, "-T flush") {
				t.Fatalf("Cleanup must NOT emit redundant -T flush call: %q", joined)
			}
		}
	}
	if !sawPolicyFlush || !sawLegacyFlush {
		t.Fatalf("Cleanup missing expected flushes (policy=%v legacy=%v): %+v",
			sawPolicyFlush, sawLegacyFlush, calls)
	}
}

func TestSyncBypassTablesDoesNotShortCircuit(t *testing.T) {
	ctx := context.Background()
	var attempted []string
	runner := &fakePFCommandRunner{
		handler: func(_ string, args []string) (PFCommandResult, error) {
			joined := strings.Join(args, " ")
			attempted = append(attempted, joined)
			if strings.Contains(joined, TableVPNBypassPinned) {
				return PFCommandResult{ExitCode: 255, Stderr: "pfctl: Table does not exist."}, errors.New("exit status 255")
			}
			if strings.Contains(joined, TableVPNBypassCDN) {
				return PFCommandResult{ExitCode: 1, Stderr: "cdn err"}, errors.New("exit status 1")
			}
			return PFCommandResult{}, nil
		},
	}
	coord := NewPFCoordinator(runner)
	bt := NewBypassTable()
	bt.Pin(netip.MustParseAddr("194.39.254.87"))
	bt.Add("ded.example.com", []netip.Addr{netip.MustParseAddr("203.0.113.10")}, false, 600*time.Second)
	bt.Add("cdn.example.com", []netip.Addr{netip.MustParseAddr("198.51.100.10")}, true, 600*time.Second)

	err := coord.SyncBypassTables(ctx, bt)
	if err == nil {
		t.Fatal("expected joined error from SyncBypassTables")
	}
	if !strings.Contains(err.Error(), TableVPNBypassPinned) || !strings.Contains(err.Error(), TableVPNBypassCDN) {
		t.Fatalf("expected errors from both failing tables, got %v", err)
	}
	if len(attempted) != 3 {
		t.Fatalf("expected all 3 tables attempted without short-circuit, got %d: %v", len(attempted), attempted)
	}
}

func TestFlushPolicyAnchorIgnoresMissingTableOrAnchor(t *testing.T) {
	ctx := context.Background()
	runner := &fakePFCommandRunner{
		handler: func(_ string, args []string) (PFCommandResult, error) {
			joined := strings.Join(args, " ")
			if strings.Contains(joined, "-T flush") {
				return PFCommandResult{ExitCode: 255, Stderr: "pfctl: Table does not exist."}, errors.New("exit status 255")
			}
			if strings.Contains(joined, "-F all") {
				return PFCommandResult{ExitCode: 255, Stderr: "pfctl: Anchor does not exist."}, errors.New("exit status 255")
			}
			return PFCommandResult{}, nil
		},
	}
	coord := NewPFCoordinator(runner)
	var warnCount int
	coord.SetLogger(func(args []string, exitCode int, stderr string, dur time.Duration, err error) {
		if err != nil {
			warnCount++
		}
	})

	if err := coord.FlushPolicyAnchor(ctx); err != nil {
		t.Fatalf("FlushPolicyAnchor must treat missing table/anchor as benign, got %v", err)
	}
	if err := coord.FlushLegacyBypassAnchor(ctx); err != nil {
		t.Fatalf("FlushLegacyBypassAnchor must treat missing anchor as benign, got %v", err)
	}
	coord.Cleanup(ctx)
	if warnCount != 0 {
		t.Fatalf("expected zero WARN logs during missing-table/anchor flushes, got %d", warnCount)
	}

	// Post-Cleanup SyncSingleBypassTable must be rejected as stale (no WARN pfctl call).
	if err := coord.SyncSingleBypassTable(ctx, TableVPNBypassPinned, nil); err == nil {
		t.Fatal("expected SyncSingleBypassTable post-Cleanup to be rejected as stale")
	}
	if warnCount != 0 {
		t.Fatalf("expected zero WARN logs during missing-table/anchor flushes and stale post-Cleanup reject, got %d", warnCount)
	}

	// Non-cleanup SyncSingleBypassTable on a live coordinator must still surface Table does not exist loudly.
	coord2 := NewPFCoordinator(runner)
	coord2.SetLogger(func(args []string, exitCode int, stderr string, dur time.Duration, err error) {
		if err != nil {
			warnCount++
		}
	})
	if err := coord2.SyncSingleBypassTable(ctx, TableVPNBypassPinned, nil); err == nil {
		t.Fatal("expected SyncSingleBypassTable to return error on missing table")
	}
	if warnCount == 0 {
		t.Fatal("expected SyncSingleBypassTable missing table to emit WARN error to logger")
	}
}

type failingQueryPFRunner struct {
	err error
}

func (f failingQueryPFRunner) QueryInfo(context.Context) (bool, []string, error) {
	return false, nil, f.err
}
func (f failingQueryPFRunner) InstallBypassAnchor(context.Context, string, string) error { return nil }
func (f failingQueryPFRunner) RemoveBypassAnchor(context.Context) error                  { return nil }

func TestRefreshPreservesStateOnTimeoutError(t *testing.T) {
	if defaultPFCTLTimeout != 5*time.Second {
		t.Fatalf("expected defaultPFCTLTimeout=5s, got %v", defaultPFCTLTimeout)
	}
	ctx := context.Background()
	coord := NewPFCoordinator(failingQueryPFRunner{err: context.DeadlineExceeded})
	coord.mu.Lock()
	coord.active = true
	coord.amnAnchor = true
	coord.anchorInstalled = true
	coord.mu.Unlock()

	var notified bool
	coord.SetOnStatusChange(func(bool, bool, bool) { notified = true })

	active, amn, inst := coord.Refresh(ctx)
	if !active || !amn || !inst || notified {
		t.Fatalf("expected prior PF state preserved without notification on timeout: active=%v amn=%v inst=%v notified=%v",
			active, amn, inst, notified)
	}
}

func TestKillStatesByLabelRetriesOnceOnError(t *testing.T) {
	ctx := context.Background()

	// Succeeds on retry (attempt 2).
	var attempts int
	runner1 := &fakePFCommandRunner{
		handler: func(_ string, args []string) (PFCommandResult, error) {
			attempts++
			if attempts == 1 {
				return PFCommandResult{ExitCode: -1, Stderr: "timeout"}, context.DeadlineExceeded
			}
			return PFCommandResult{}, nil
		},
	}
	coord1 := NewPFCoordinator(runner1)
	if err := coord1.KillStatesByLabel(ctx, LabelReconnectPause); err != nil {
		t.Fatalf("expected retry to succeed, got %v", err)
	}
	if attempts != 2 {
		t.Fatalf("expected exactly 2 attempts, got %d", attempts)
	}

	// Fails both attempts -> returns error after 2 attempts.
	attempts = 0
	runner2 := &fakePFCommandRunner{
		handler: func(_ string, args []string) (PFCommandResult, error) {
			attempts++
			return PFCommandResult{ExitCode: 1, Stderr: "boom"}, errors.New("exit status 1")
		},
	}
	coord2 := NewPFCoordinator(runner2)
	if err := coord2.KillStatesByLabel(ctx, LabelReconnectPause); err == nil {
		t.Fatal("expected error when both attempts fail")
	}
	if attempts != 2 {
		t.Fatalf("expected exactly 2 attempts before failing, got %d", attempts)
	}
}

type ctxPFCommandRunner struct {
	handler func(ctx context.Context, stdin string, args []string) (PFCommandResult, error)
}

func (r *ctxPFCommandRunner) RunPFCTL(ctx context.Context, stdin string, args ...string) (PFCommandResult, error) {
	return r.handler(ctx, stdin, args)
}

func (r *ctxPFCommandRunner) QueryInfo(context.Context) (bool, []string, error) {
	return true, nil, nil
}
func (r *ctxPFCommandRunner) InstallBypassAnchor(context.Context, string, string) error { return nil }
func (r *ctxPFCommandRunner) RemoveBypassAnchor(context.Context) error                  { return nil }

func TestReleaseTokenIdempotencyAndNoLeak(t *testing.T) {
	const liveTok uint64 = 18000000000000000777
	tokStr := fmt.Sprintf("%d", liveTok)

	t.Run("retained when -X fails and References still lists token", func(t *testing.T) {
		dir := t.TempDir()
		tokPath := filepath.Join(dir, "pf.token")
		lockPath := filepath.Join(dir, "pf.token.lock")
		if err := os.WriteFile(tokPath, []byte(tokStr+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		var sawRefWithFreshBudget bool
		runner := &ctxPFCommandRunner{
			handler: func(ctx context.Context, _ string, args []string) (PFCommandResult, error) {
				joined := strings.Join(args, " ")
				switch joined {
				case "-X " + tokStr:
					return PFCommandResult{ExitCode: -1, Stderr: "timeout"}, context.DeadlineExceeded
				case "-s References":
					dl, ok := ctx.Deadline()
					if ok && time.Until(dl) >= 4*time.Second && ctx.Err() == nil {
						sawRefWithFreshBudget = true
					}
					return PFCommandResult{Stdout: "1 100 pfctl token " + tokStr + "\n"}, nil
				default:
					return PFCommandResult{}, nil
				}
			},
		}
		coord := NewPFCoordinator(runner)
		coord.SetTokenPaths(tokPath, lockPath)
		coord.mu.Lock()
		coord.token = liveTok
		coord.mu.Unlock()

		// Pass an already-canceled caller ctx to confirm independent 5s child budgets.
		cctx, ccancel := context.WithCancel(context.Background())
		ccancel()

		if err := coord.ReleaseToken(cctx); err == nil {
			t.Fatal("expected error when -X fails and token remains in References")
		}
		if !sawRefWithFreshBudget {
			t.Fatal("expected -s References to receive an independent 5s non-canceled context")
		}
		if _, err := os.Stat(tokPath); err != nil {
			t.Fatalf("expected token file retained when token still live, got %v", err)
		}
		coord.mu.Lock()
		memTok := coord.token
		coord.mu.Unlock()
		if memTok != liveTok {
			t.Fatalf("expected in-memory token retained (%d), got %d", liveTok, memTok)
		}
	})

	t.Run("cleared when -X fails and References omits token", func(t *testing.T) {
		dir := t.TempDir()
		tokPath := filepath.Join(dir, "pf.token")
		lockPath := filepath.Join(dir, "pf.token.lock")
		if err := os.WriteFile(tokPath, []byte(tokStr+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		runner := &ctxPFCommandRunner{
			handler: func(_ context.Context, _ string, args []string) (PFCommandResult, error) {
				joined := strings.Join(args, " ")
				switch joined {
				case "-X " + tokStr:
					return PFCommandResult{ExitCode: 1, Stderr: "pfctl: Invalid argument"}, errors.New("exit status 1")
				case "-s References":
					return PFCommandResult{Stdout: "No ALTQ support in kernel\n"}, nil
				default:
					return PFCommandResult{}, nil
				}
			},
		}
		coord := NewPFCoordinator(runner)
		coord.SetTokenPaths(tokPath, lockPath)
		coord.mu.Lock()
		coord.token = liveTok
		coord.mu.Unlock()

		if err := coord.ReleaseToken(context.Background()); err != nil {
			t.Fatalf("expected nil error when token absent from References, got %v", err)
		}
		if _, err := os.Stat(tokPath); !os.IsNotExist(err) {
			t.Fatalf("expected token file removed, got err=%v", err)
		}
		coord.mu.Lock()
		memTok := coord.token
		coord.mu.Unlock()
		if memTok != 0 {
			t.Fatalf("expected in-memory token cleared, got %d", memTok)
		}
	})
}

func TestDisableCancelsInFlightSyncBypassTables(t *testing.T) {
	started := make(chan struct{})
	var mu sync.Mutex
	var blockReplace bool
	var cleanupDone bool
	var postCleanupWrites int

	runner := &ctxPFCommandRunner{
		handler: func(ctx context.Context, _ string, args []string) (PFCommandResult, error) {
			joined := strings.Join(args, " ")
			if strings.Contains(joined, "-T replace") {
				mu.Lock()
				block := blockReplace
				after := cleanupDone
				if after {
					postCleanupWrites++
				}
				mu.Unlock()
				if block && !after {
					select {
					case <-started:
					default:
						close(started)
					}
					<-ctx.Done()
					return PFCommandResult{ExitCode: -1, Stderr: "canceled"}, ctx.Err()
				}
				return PFCommandResult{}, nil
			}
			if joined == "-a co.directroute/policy -F all" {
				mu.Lock()
				cleanupDone = true
				mu.Unlock()
			}
			return PFCommandResult{}, nil
		},
	}

	coord := NewPFCoordinator(runner)
	bt := NewBypassTable()
	bt.Pin(netip.MustParseAddr("198.51.100.42"))

	if err := coord.ApplyPolicy(context.Background(), PolicySpec{
		Mode:       PolicyModeFailClosed,
		PhysicalIF: "en0",
		UTUNName:   "utun9",
		FakeDNSIP:  netip.MustParseAddr("198.19.0.2"),
	}, bt); err != nil {
		t.Fatalf("ApplyPolicy: %v", err)
	}

	// Arm blocking only after ApplyPolicy succeeds so the in-flight SyncBypassTables blocks.
	mu.Lock()
	blockReplace = true
	mu.Unlock()

	// Mutate pinned table so SyncBypassTables issues a dirty replace that blocks.
	bt.Pin(netip.MustParseAddr("198.51.100.43"))

	syncErrCh := make(chan error, 1)
	go func() {
		syncErrCh <- coord.SyncBypassTables(context.Background(), bt)
	}()

	<-started
	start := time.Now()
	if err := coord.CleanupWithError(context.Background()); err != nil {
		t.Fatalf("CleanupWithError: %v", err)
	}
	elapsed := time.Since(start)
	if elapsed >= 250*time.Millisecond {
		t.Fatalf("expected CleanupWithError to cancel in-flight SyncBypassTables < 250ms, took %v", elapsed)
	}

	if err := <-syncErrCh; err == nil {
		t.Fatal("expected canceled error from aborted SyncBypassTables")
	}

	// Any stale write attempted post-Cleanup must be rejected without calling pfctl.
	bt.Pin(netip.MustParseAddr("198.51.100.44"))
	if err := coord.SyncBypassTables(context.Background(), bt); err == nil {
		t.Fatal("expected post-Cleanup SyncBypassTables to be rejected")
	}

	mu.Lock()
	pcw := postCleanupWrites
	mu.Unlock()
	if pcw != 0 {
		t.Fatalf("expected 0 post-Cleanup pfctl writes, got %d", pcw)
	}
}

func TestSyncBypassTablesDirtyTableDiffAndCacheHit(t *testing.T) {
	ctx := context.Background()
	runner := &fakePFCommandRunner{}
	coord := NewPFCoordinator(runner)

	bt := NewBypassTable()
	bt.Pin(netip.MustParseAddr("198.51.100.7"))
	bt.Add("vpn.example.com", []netip.Addr{netip.MustParseAddr("203.0.113.8")}, false, 600*time.Second)

	if err := coord.ApplyPolicy(ctx, PolicySpec{
		Mode:       PolicyModeFailClosed,
		PhysicalIF: "en0",
		UTUNName:   "utun9",
		FakeDNSIP:  netip.MustParseAddr("198.19.0.2"),
	}, bt); err != nil {
		t.Fatalf("ApplyPolicy: %v", err)
	}

	// Clear calls after ApplyPolicy.
	runner.mu.Lock()
	runner.calls = nil
	runner.mu.Unlock()

	// Cache hit: identical snapshot must send 0 pfctl calls.
	if err := coord.SyncBypassTables(ctx, bt); err != nil {
		t.Fatalf("SyncBypassTables cache hit: %v", err)
	}
	if got := len(runner.snapshotCalls()); got != 0 {
		t.Fatalf("expected 0 pfctl calls on cache hit, got %d: %+v", got, runner.snapshotCalls())
	}

	// Mutate ONLY dedicated table -> must emit exactly 1 pfctl call (for vpn_bypass_ips).
	bt.Add("vpn2.example.com", []netip.Addr{netip.MustParseAddr("203.0.113.9")}, false, 600*time.Second)
	if err := coord.SyncBypassTables(ctx, bt); err != nil {
		t.Fatalf("SyncBypassTables dirty 1 table: %v", err)
	}
	calls := runner.snapshotCalls()
	if len(calls) != 1 {
		t.Fatalf("expected 1 pfctl call for single dirty table, got %d: %+v", len(calls), calls)
	}
	if !strings.Contains(strings.Join(calls[0].args, " "), TableVPNBypassIPs) {
		t.Fatalf("expected update for %s, got %v", TableVPNBypassIPs, calls[0].args)
	}

	// Repeat identical snapshot -> 0 calls again.
	runner.mu.Lock()
	runner.calls = nil
	runner.mu.Unlock()
	if err := coord.SyncBypassTables(ctx, bt); err != nil {
		t.Fatalf("SyncBypassTables repeat: %v", err)
	}
	if got := len(runner.snapshotCalls()); got != 0 {
		t.Fatalf("expected 0 pfctl calls on repeated snapshot, got %d", got)
	}

	// FlushPolicyAnchor clears cache so next sync writes all 3 tables.
	if err := coord.FlushPolicyAnchor(ctx); err != nil {
		t.Fatalf("FlushPolicyAnchor: %v", err)
	}
	runner.mu.Lock()
	runner.calls = nil
	runner.mu.Unlock()
	if err := coord.SyncBypassTables(ctx, bt); err != nil {
		t.Fatalf("SyncBypassTables post-flush: %v", err)
	}
	if got := len(runner.snapshotCalls()); got != 3 {
		t.Fatalf("expected 3 pfctl calls after FlushPolicyAnchor cleared cache, got %d", got)
	}
}

func TestRenderPolicyRulesPinnedEndpointsScopedAndOrdered(t *testing.T) {
	endpoints := []darwin.PeerEndpoint{
		{Proto: "TCP", IP: netip.MustParseAddr("94.184.10.211"), Port: 2086},
		{Proto: "tcp", IP: netip.MustParseAddr("::ffff:94.184.10.211"), Port: 2086}, // duplicate
		{Proto: "udp", IP: netip.MustParseAddr("198.51.100.7"), Port: 51820},
		// Invalid entries must be rejected:
		{Proto: "icmp", IP: netip.MustParseAddr("198.51.100.8"), Port: 443},
		{Proto: "", IP: netip.MustParseAddr("198.51.100.9"), Port: 443},
		{Proto: "tcp", IP: netip.Addr{}, Port: 443},
		{Proto: "tcp", IP: netip.MustParseAddr("198.51.100.10"), Port: 0},
	}

	wantTCP := `pass out quick on en0 proto tcp to 94.184.10.211 port 2086 keep state label "dr_vpn_bootstrap"`
	wantUDP := `pass out quick on en0 proto udp to 198.51.100.7 port 51820 keep state label "dr_vpn_bootstrap"`

	for _, tc := range []struct {
		mode      PolicyMode
		stopLabel string
	}{
		{mode: PolicyModeFailClosed, stopLabel: `block drop out quick on ! lo0 all label "dr_fail_closed_block"`},
		{mode: PolicyModeReconnectPause, stopLabel: `label "dr_reconnect_pause"`},
	} {
		rules := RenderPolicyRules(PolicySpec{
			Mode:            tc.mode,
			PhysicalIF:      "en0",
			UTUNName:        "utun9",
			FakeDNSIP:       netip.MustParseAddr("198.19.0.2"),
			PinnedEndpoints: endpoints,
		})
		assertAllRulesQuickAndNoRoot(t, rules)

		if got := strings.Count(rules, wantTCP); got != 1 {
			t.Fatalf("%s: expected exact scoped TCP rule once (got %d):\n%s", tc.mode, got, rules)
		}
		if !strings.Contains(rules, wantUDP) {
			t.Fatalf("%s: missing scoped UDP rule:\n%s", tc.mode, rules)
		}
		for _, bad := range []string{"198.51.100.8", "198.51.100.9", "198.51.100.10"} {
			if strings.Contains(rules, bad) {
				t.Fatalf("%s: invalid endpoint %s must be rejected:\n%s", tc.mode, bad, rules)
			}
		}

		dnsIdx := strings.Index(rules, `label "dr_dns_block"`)
		tcpIdx := strings.Index(rules, wantTCP)
		udpIdx := strings.Index(rules, wantUDP)
		stopIdx := strings.Index(rules, tc.stopLabel)
		if !(dnsIdx >= 0 && tcpIdx > dnsIdx && udpIdx > dnsIdx && stopIdx > tcpIdx && stopIdx > udpIdx) {
			t.Fatalf("%s: wrong ordering dns=%d tcp=%d udp=%d stop=%d:\n%s", tc.mode, dnsIdx, tcpIdx, udpIdx, stopIdx, rules)
		}

		if _, err := os.Stat("/sbin/pfctl"); err == nil {
			cmd := exec.Command("/sbin/pfctl", "-n", "-f", "-")
			cmd.Stdin = strings.NewReader(rules)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("pfctl -n rejected %s pinned endpoint rules: %v\n%s\n--- rules ---\n%s", tc.mode, err, string(out), rules)
			}
		}
	}

	// Armed mode must not emit pinned endpoint bypass rules.
	armedRules := RenderPolicyRules(PolicySpec{
		Mode:            PolicyModeArmed,
		PhysicalIF:      "en0",
		VPNIF:           "utun11",
		UTUNName:        "utun9",
		FakeDNSIP:       netip.MustParseAddr("198.19.0.2"),
		PinnedEndpoints: endpoints,
	})
	if strings.Contains(armedRules, "94.184.10.211") {
		t.Fatalf("Armed mode should not emit pinned endpoint bypass rules:\n%s", armedRules)
	}
}

