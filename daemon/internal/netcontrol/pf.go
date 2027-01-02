package netcontrol

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"co.directroute/daemon/internal/darwin"
)

const (
	// DirectBypassAnchor is kept for backward compatibility with existing v1.4 callers/tests.
	DirectBypassAnchor = "dr_bypass"
	// LegacyDirectBypassAnchor names the deprecated v1.4 anchor flushed on disable/uninstall/postinstall.
	LegacyDirectBypassAnchor = "dr_bypass"

	RootAnchorName   = "co.directroute"
	PolicyAnchorName = "co.directroute/policy"
	DirectUserName   = "_directroute_direct"

	DefaultPFConfPath      = "/etc/pf.conf"
	DefaultPFTokenDir      = "/var/run/co.directroute"
	DefaultPFTokenPath     = "/var/run/co.directroute/pf.token"
	DefaultPFTokenLockPath = "/var/run/co.directroute/pf.token.lock"

	PFConfBeginMarker = "# BEGIN co.directroute"
	PFConfEndMarker   = "# END co.directroute"
	PFConfAnchorLine  = `anchor "co.directroute/*"`

	TableVPNBypassPinned = "vpn_bypass_pinned"
	TableVPNBypassIPs    = "vpn_bypass_ips"
	TableVPNBypassCDN    = "vpn_bypass_cdn"
	TableDoHPinnedIPs    = "doh_pinned_ips"

	LabelFakeDNS         = "dr_fake_dns"
	LabelDirectDNS       = "dr_direct_dns"
	LabelDNSBlock        = "dr_dns_block"
	LabelArmedDirect     = "dr_armed_direct"
	LabelVPNBootstrap    = "dr_vpn_bootstrap"
	LabelVPNCDN          = "dr_vpn_cdn"
	LabelReconnectPause  = "dr_reconnect_pause"
	LabelFailClosedBlock = "dr_fail_closed_block"

	BypassPerDomainCap = 4
	BypassGlobalCap    = 32
	BypassTTLFloor     = 300 * time.Second
	BypassTTLMaxCDN    = 900 * time.Second
	BypassTTLMaxDed    = 1800 * time.Second

	defaultPFCTLTimeout     = 5 * time.Second
	killStatesRetryDelay    = 150 * time.Millisecond
	policyFlushMaxAttempts  = 2
	policyFlushRetryBackoff = 200 * time.Millisecond
)

type benignMissingFlushKey struct{}

func withBenignMissingFlush(ctx context.Context) context.Context {
	return context.WithValue(ctx, benignMissingFlushKey{}, true)
}

func isPFMissingTableOrAnchor(stderr string) bool {
	return strings.Contains(stderr, "Table does not exist") ||
		strings.Contains(stderr, "Anchor does not exist")
}

var (
	pfTokenLineRe = regexp.MustCompile(`(?m)^\s*Token\s*:\s*(\d+)\s*$`)
	pfLabelRe     = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

	globalPFLogMu sync.RWMutex
	globalPFLogFn PFLogFn
)

// PFLogFn receives structured telemetry for every pfctl invocation.
type PFLogFn func(args []string, exitCode int, stderr string, duration time.Duration, err error)

// SetPFLogger registers a package-level fallback structured logger for pfctl calls.
func SetPFLogger(fn PFLogFn) {
	globalPFLogMu.Lock()
	globalPFLogFn = fn
	globalPFLogMu.Unlock()
}

func emitPFLog(local PFLogFn, args []string, exitCode int, stderr string, dur time.Duration, err error) {
	fn := local
	if fn == nil {
		globalPFLogMu.RLock()
		fn = globalPFLogFn
		globalPFLogMu.RUnlock()
	}
	if fn != nil {
		argsCopy := append([]string(nil), args...)
		fn(argsCopy, exitCode, strings.TrimSpace(stderr), dur, err)
	}
}

// PFCommandResult captures the outcome of a single pfctl invocation.
type PFCommandResult struct {
	Stdout   string
	Stderr   string
	ExitCode int
	Duration time.Duration
}

// PFCommandRunner executes raw pfctl commands for atomic anchor, token, table,
// syntax validation, and state-kill operations.
type PFCommandRunner interface {
	RunPFCTL(ctx context.Context, stdin string, args ...string) (PFCommandResult, error)
}

// PFRunner is the legacy v1.4 PF interface kept intact for backward compatibility.
type PFRunner interface {
	QueryInfo(ctx context.Context) (enabled bool, anchors []string, err error)
	InstallBypassAnchor(ctx context.Context, phyIF string, directUser string) error
	RemoveBypassAnchor(ctx context.Context) error
}

// SystemPFRunner executes /sbin/pfctl directly and emits structured logs on every call.
type SystemPFRunner struct {
	logger PFLogFn
}

func runSystemPFCTL(ctx context.Context, logger PFLogFn, stdin string, args ...string) (PFCommandResult, error) {
	cctx, cancel := context.WithTimeout(ctx, defaultPFCTLTimeout)
	defer cancel()

	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(cctx, "/sbin/pfctl", args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	start := time.Now()
	err := cmd.Run()
	dur := time.Since(start)

	exitCode := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			exitCode = -1
		}
	}

	res := PFCommandResult{
		Stdout:   stdout.String(),
		Stderr:   stderr.String(),
		ExitCode: exitCode,
		Duration: dur,
	}
	logErr := err
	if err != nil && ctx.Value(benignMissingFlushKey{}) != nil && isPFMissingTableOrAnchor(res.Stderr) {
		logErr = nil
	}
	emitPFLog(logger, args, exitCode, res.Stderr, dur, logErr)
	return res, err
}

func (s SystemPFRunner) RunPFCTL(ctx context.Context, stdin string, args ...string) (PFCommandResult, error) {
	return runSystemPFCTL(ctx, s.logger, stdin, args...)
}

func (s SystemPFRunner) QueryInfo(ctx context.Context) (bool, []string, error) {
	res, err := s.RunPFCTL(ctx, "", "-s", "info")
	if err != nil {
		return false, nil, fmt.Errorf("pfctl -s info: %w", err)
	}
	enabled := strings.Contains(res.Stdout, "Status: Enabled") || strings.Contains(res.Stderr, "Status: Enabled")
	// Gate -s Anchors behind Status: Enabled to avoid a wasted fork when PF is disabled.
	if !enabled {
		return false, nil, nil
	}

	aRes, _ := s.RunPFCTL(ctx, "", "-s", "Anchors")
	var anchors []string
	for _, line := range strings.Split(aRes.Stdout, "\n") {
		l := strings.TrimSpace(line)
		if l != "" {
			anchors = append(anchors, l)
		}
	}
	return enabled, anchors, nil
}

func (s SystemPFRunner) InstallBypassAnchor(ctx context.Context, phyIF string, directUser string) error {
	if phyIF == "" {
		return fmt.Errorf("empty physical interface")
	}
	user := sanitizeDirectUser(directUser)
	rule := fmt.Sprintf("pass out quick on %s all user %s keep state\n", phyIF, user)
	res, err := s.RunPFCTL(ctx, rule, "-a", LegacyDirectBypassAnchor, "-f", "-")
	if err != nil {
		return fmt.Errorf("pfctl load %s: %w (%s)", LegacyDirectBypassAnchor, err, strings.TrimSpace(res.Stderr))
	}
	return nil
}

func (s SystemPFRunner) RemoveBypassAnchor(ctx context.Context) error {
	fctx := withBenignMissingFlush(ctx)
	_, _ = s.RunPFCTL(fctx, "", "-a", PolicyAnchorName, "-F", "all")
	_, _ = s.RunPFCTL(fctx, "", "-a", LegacyDirectBypassAnchor, "-F", "all")
	return nil
}

func sanitizeDirectUser(u string) string {
	trimmed := strings.TrimSpace(u)
	if trimmed == "" || trimmed == "root" {
		return DirectUserName
	}
	return trimmed
}

// ============================================================================
// /etc/pf.conf self-heal helpers (Option B: anchor only, no load anchor path)
// ============================================================================

var translationAnchorPrefixes = []string{
	"scrub-anchor",
	"nat-anchor",
	"rdr-anchor",
	"dummynet-anchor",
}

func hasKeywordPrefix(line, keyword string) bool {
	if !strings.HasPrefix(line, keyword) {
		return false
	}
	if len(line) == len(keyword) {
		return true
	}
	next := line[len(keyword)]
	return next == ' ' || next == '\t'
}

func isTranslationAnchorLine(trimmed string) bool {
	if trimmed == "" || strings.HasPrefix(trimmed, "#") {
		return false
	}
	for _, kw := range translationAnchorPrefixes {
		if hasKeywordPrefix(trimmed, kw) {
			return true
		}
	}
	return false
}

func isAppleFilterAnchorLine(trimmed string) bool {
	if trimmed == "" || strings.HasPrefix(trimmed, "#") {
		return false
	}
	return hasKeywordPrefix(trimmed, "anchor") &&
		(strings.Contains(trimmed, `"com.apple/*"`) || strings.Contains(trimmed, `"com.apple/`))
}

func isDirectRouteAnchorLine(trimmed string) bool {
	if trimmed == "" || strings.HasPrefix(trimmed, "#") {
		return false
	}
	return hasKeywordPrefix(trimmed, "anchor") &&
		(strings.Contains(trimmed, `"co.directroute/*"`) || strings.Contains(trimmed, `"co.directroute"`))
}

func isDirectRouteLoadAnchorLine(trimmed string) bool {
	return hasKeywordPrefix(trimmed, "load") && strings.Contains(trimmed, `"co.directroute"`)
}

// stripDirectRouteBlocks removes any delimited `# BEGIN/END co.directroute` blocks
// and any stray bare `anchor "co.directroute/*"` or `load anchor "co.directroute"` lines.
func stripDirectRouteBlocks(lines []string) (cleaned []string, hadExactCanonical bool, blockStart int, err error) {
	blockStart = -1
	inBlock := false
	var blockBody []string
	blockCount := 0
	foundStray := false

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == PFConfBeginMarker {
			if inBlock {
				return nil, false, -1, fmt.Errorf("nested %s in pf.conf", PFConfBeginMarker)
			}
			inBlock = true
			blockCount++
			if blockStart == -1 {
				blockStart = len(cleaned)
			}
			blockBody = nil
			continue
		}
		if inBlock {
			if trimmed == PFConfEndMarker {
				inBlock = false
				if blockCount == 1 && len(blockBody) == 1 && strings.TrimSpace(blockBody[0]) == PFConfAnchorLine {
					hadExactCanonical = true
				}
				continue
			}
			blockBody = append(blockBody, line)
			continue
		}
		if trimmed == PFConfEndMarker {
			foundStray = true
			continue
		}
		if isDirectRouteAnchorLine(trimmed) || isDirectRouteLoadAnchorLine(trimmed) {
			foundStray = true
			continue
		}
		cleaned = append(cleaned, line)
	}

	if inBlock {
		// Unclosed marker — refuse to silently discard the rest of pf.conf.
		return nil, false, -1, fmt.Errorf("unclosed %s block in pf.conf", PFConfBeginMarker)
	}
	if foundStray || blockCount != 1 {
		hadExactCanonical = false
	}
	return cleaned, hadExactCanonical, blockStart, nil
}

func computeAnchorInsertIndex(lines []string) (int, error) {
	lastTranslationIdx := -1
	firstAppleAnchorIdx := -1

	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if isTranslationAnchorLine(trimmed) {
			lastTranslationIdx = i
		}
		if firstAppleAnchorIdx == -1 && isAppleFilterAnchorLine(trimmed) {
			firstAppleAnchorIdx = i
		}
	}

	if firstAppleAnchorIdx != -1 && lastTranslationIdx != -1 && lastTranslationIdx > firstAppleAnchorIdx {
		return -1, fmt.Errorf("pf.conf ordering conflict: translation anchor appears after anchor \"com.apple/*\"")
	}
	if firstAppleAnchorIdx != -1 {
		return firstAppleAnchorIdx, nil
	}
	if lastTranslationIdx != -1 {
		return lastTranslationIdx + 1, nil
	}
	return len(lines), nil
}

func splitPreservingLines(content string) (lines []string, trailingNewline bool) {
	if content == "" {
		return nil, true
	}
	trailingNewline = strings.HasSuffix(content, "\n")
	trimmed := strings.TrimSuffix(content, "\n")
	lines = strings.Split(trimmed, "\n")
	return lines, trailingNewline
}

func joinLines(lines []string, trailingNewline bool) string {
	if len(lines) == 0 {
		return ""
	}
	out := strings.Join(lines, "\n")
	if trailingNewline {
		out += "\n"
	}
	return out
}

func buildRootAnchorPFConf(original string) (updated string, changed bool, err error) {
	lines, _ := splitPreservingLines(original)
	cleaned, hadExactCanonical, prevStart, err := stripDirectRouteBlocks(lines)
	if err != nil {
		return "", false, err
	}

	insertIdx, err := computeAnchorInsertIndex(cleaned)
	if err != nil {
		return "", false, err
	}

	if hadExactCanonical && prevStart == insertIdx {
		return original, false, nil
	}

	block := []string{PFConfBeginMarker, PFConfAnchorLine, PFConfEndMarker}
	out := make([]string, 0, len(cleaned)+len(block))
	out = append(out, cleaned[:insertIdx]...)
	out = append(out, block...)
	out = append(out, cleaned[insertIdx:]...)

	updated = joinLines(out, true)
	return updated, updated != original, nil
}

func stripRootAnchorPFConf(original string) (updated string, changed bool, err error) {
	lines, trailingNL := splitPreservingLines(original)
	hadAny := false
	for _, l := range lines {
		t := strings.TrimSpace(l)
		if t == PFConfBeginMarker || t == PFConfEndMarker || isDirectRouteAnchorLine(t) || isDirectRouteLoadAnchorLine(t) {
			hadAny = true
			break
		}
	}
	if !hadAny {
		return original, false, nil
	}

	cleaned, _, _, err := stripDirectRouteBlocks(lines)
	if err != nil {
		return "", false, err
	}
	updated = joinLines(cleaned, trailingNL)
	return updated, updated != original, nil
}

func atomicWriteValidatedPFConf(pfConfPath, content string, validate func(tmpPath string) error) error {
	info, err := os.Stat(pfConfPath)
	if err != nil {
		return err
	}
	mode := info.Mode().Perm()
	if mode == 0 {
		mode = 0o644
	}

	dir := filepath.Dir(pfConfPath)
	tmp, err := os.CreateTemp(dir, ".pf.conf.directroute.*")
	if err != nil {
		return fmt.Errorf("create temp pf.conf: %w", err)
	}
	tmpPath := tmp.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp pf.conf: %w", err)
	}
	if _, err := tmp.WriteString(content); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp pf.conf: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("fsync temp pf.conf: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp pf.conf: %w", err)
	}

	if validate != nil {
		if err := validate(tmpPath); err != nil {
			return fmt.Errorf("pfctl validate %s: %w", tmpPath, err)
		}
	}

	if err := os.Rename(tmpPath, pfConfPath); err != nil {
		return fmt.Errorf("atomic rename pf.conf: %w", err)
	}
	cleanupTmp = false
	return nil
}

func defaultPFConfValidator(ctx context.Context, runner PFCommandRunner) func(tmpPath string) error {
	if runner == nil {
		runner = SystemPFRunner{}
	}
	return func(tmpPath string) error {
		res, err := runner.RunPFCTL(ctx, "", "-nf", tmpPath)
		if err != nil {
			return fmt.Errorf("%w (%s)", err, strings.TrimSpace(res.Stderr))
		}
		return nil
	}
}

// EnsureRootAnchorInPFConf ensures `# BEGIN co.directroute` / `anchor "co.directroute/*"` /
// `# END co.directroute` (with NO `load anchor` file path) is present in pfConfPath, placed
// strictly after scrub/nat/rdr/dummynet anchors and strictly before `anchor "com.apple/*"`.
// It stages to a temp file, validates with `pfctl -nf <tmp>`, then atomically renames into place.
func EnsureRootAnchorInPFConf(pfConfPath string) (changed bool, err error) {
	return EnsureRootAnchorInPFConfWithValidator(pfConfPath, defaultPFConfValidator(context.Background(), SystemPFRunner{}))
}

// EnsureRootAnchorInPFConfWithValidator is the testable variant of EnsureRootAnchorInPFConf.
func EnsureRootAnchorInPFConfWithValidator(pfConfPath string, validate func(tmpPath string) error) (changed bool, err error) {
	raw, err := os.ReadFile(pfConfPath)
	if err != nil {
		return false, fmt.Errorf("read %s: %w", pfConfPath, err)
	}
	updated, changed, err := buildRootAnchorPFConf(string(raw))
	if err != nil {
		return false, err
	}
	if !changed {
		return false, nil
	}
	if err := atomicWriteValidatedPFConf(pfConfPath, updated, validate); err != nil {
		return false, err
	}
	return true, nil
}

// RemoveRootAnchorFromPFConf strips the `# BEGIN/END co.directroute` block from pfConfPath,
// validates the resulting file with `pfctl -nf <tmp>`, and atomically renames into place.
func RemoveRootAnchorFromPFConf(pfConfPath string) (changed bool, err error) {
	return RemoveRootAnchorFromPFConfWithValidator(pfConfPath, defaultPFConfValidator(context.Background(), SystemPFRunner{}))
}

// RemoveRootAnchorFromPFConfWithValidator is the testable variant of RemoveRootAnchorFromPFConf.
func RemoveRootAnchorFromPFConfWithValidator(pfConfPath string, validate func(tmpPath string) error) (changed bool, err error) {
	raw, err := os.ReadFile(pfConfPath)
	if err != nil {
		return false, fmt.Errorf("read %s: %w", pfConfPath, err)
	}
	updated, changed, err := stripRootAnchorPFConf(string(raw))
	if err != nil {
		return false, err
	}
	if !changed {
		return false, nil
	}
	if err := atomicWriteValidatedPFConf(pfConfPath, updated, validate); err != nil {
		return false, err
	}
	return true, nil
}

func hasLiveRootAnchor(srOutput string) bool {
	for _, line := range strings.Split(srOutput, "\n") {
		if isDirectRouteAnchorLine(strings.TrimSpace(line)) {
			return true
		}
	}
	return false
}

func injectRootAnchorIntoFilterRules(liveRules string) (string, error) {
	lines, _ := splitPreservingLines(liveRules)
	cleaned, _, _, err := stripDirectRouteBlocks(lines)
	if err != nil {
		return "", err
	}
	insertIdx, err := computeAnchorInsertIndex(cleaned)
	if err != nil {
		return "", err
	}
	out := make([]string, 0, len(cleaned)+1)
	out = append(out, cleaned[:insertIdx]...)
	out = append(out, PFConfAnchorLine)
	out = append(out, cleaned[insertIdx:]...)
	return joinLines(out, true), nil
}

// ============================================================================
// Persistent pfctl -E token lifecycle (flock + atomic tmp -> fsync -> rename)
// ============================================================================

func parsePFEnableToken(output string) (uint64, error) {
	m := pfTokenLineRe.FindStringSubmatch(output)
	if len(m) != 2 {
		return 0, fmt.Errorf("pfctl -E output missing Token line: %q", strings.TrimSpace(output))
	}
	tok, err := strconv.ParseUint(m[1], 10, 64)
	if err != nil || tok == 0 {
		return 0, fmt.Errorf("invalid pfctl -E token %q: %w", m[1], err)
	}
	return tok, nil
}

func tokenInReferences(refsOutput string, token uint64) bool {
	want := strconv.FormatUint(token, 10)
	for _, field := range strings.Fields(refsOutput) {
		cleaned := strings.Trim(field, ":,;")
		if cleaned == want {
			return true
		}
	}
	return false
}

func readTokenFile(path string) (uint64, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	s := strings.TrimSpace(string(raw))
	if s == "" {
		return 0, fmt.Errorf("empty token file")
	}
	tok, err := strconv.ParseUint(s, 10, 64)
	if err != nil || tok == 0 {
		return 0, fmt.Errorf("invalid token value %q", s)
	}
	return tok, nil
}

func writeTokenFileAtomic(path string, token uint64) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("mkdir %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".pf.token.*")
	if err != nil {
		return fmt.Errorf("create temp token file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp token file: %w", err)
	}
	if _, err := tmp.WriteString(strconv.FormatUint(token, 10) + "\n"); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp token file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("fsync temp token file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp token file: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("rename token file: %w", err)
	}
	cleanupTmp = false
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

func withFlock(lockPath string, fn func() error) error {
	dir := filepath.Dir(lockPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("mkdir lock dir %s: %w", dir, err)
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("open lock %s: %w", lockPath, err)
	}
	defer func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		return fmt.Errorf("flock %s: %w", lockPath, err)
	}
	return fn()
}

// ============================================================================
// PolicySpec & Atomic co.directroute/policy ruleset renderer
// ============================================================================

type PolicyMode string

const (
	PolicyModeArmed          PolicyMode = "armed"
	PolicyModeFailClosed     PolicyMode = "fail_closed"
	PolicyModeReconnectPause PolicyMode = "reconnect_pause"
)

type PortSpec struct {
	Proto string // "tcp" or "udp"
	Port  uint16 // 1..65535
}

type PolicySpec struct {
	Mode            PolicyMode
	PhysicalIF      string
	PhysicalIFs     []string
	VPNIF           string
	UTUNName        string
	FakeDNSIP       netip.Addr
	DirectUser      string
	DoHPinnedIPs    []netip.Addr
	PinnedEndpoints []darwin.PeerEndpoint
	BypassCDNPorts  []PortSpec
	HasPhysicalIPv6 bool
	LANAllowCIDRs   []netip.Prefix
}

func normalizeInterfaces(single string, list []string) []string {
	seen := make(map[string]struct{}, len(list)+1)
	var out []string
	add := func(name string) {
		n := strings.TrimSpace(name)
		if n == "" {
			return
		}
		if _, ok := seen[n]; ok {
			return
		}
		seen[n] = struct{}{}
		out = append(out, n)
	}
	for _, n := range list {
		add(n)
	}
	add(single)
	return out
}

func formatIFExpr(ifs []string) string {
	switch len(ifs) {
	case 0:
		return ""
	case 1:
		return ifs[0]
	default:
		return "{ " + strings.Join(ifs, ", ") + " }"
	}
}

func normalizeCDNPorts(ports []PortSpec) []PortSpec {
	if len(ports) == 0 {
		return []PortSpec{
			{Proto: "tcp", Port: 443},
			{Proto: "udp", Port: 443},
		}
	}
	seen := make(map[PortSpec]struct{}, len(ports))
	var out []PortSpec
	for _, p := range ports {
		proto := strings.ToLower(strings.TrimSpace(p.Proto))
		if (proto != "tcp" && proto != "udp") || p.Port == 0 {
			continue
		}
		ps := PortSpec{Proto: proto, Port: p.Port}
		if _, ok := seen[ps]; ok {
			continue
		}
		seen[ps] = struct{}{}
		out = append(out, ps)
	}
	if len(out) == 0 {
		return []PortSpec{
			{Proto: "tcp", Port: 443},
			{Proto: "udp", Port: 443},
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Proto != out[j].Proto {
			return out[i].Proto < out[j].Proto
		}
		return out[i].Port < out[j].Port
	})
	return out
}

// RenderPolicyRules generates the atomic `co.directroute/policy` PF ruleset.
// Every emitted rule is `quick`, all dynamic tables are declared `persist` with
// no inline `{}` initializer, and `user root` is never permitted.
func RenderPolicyRules(spec PolicySpec) string {
	var b strings.Builder

	mode := spec.Mode
	if mode == "" {
		mode = PolicyModeArmed
	}
	directUser := sanitizeDirectUser(spec.DirectUser)
	phyIFs := normalizeInterfaces(spec.PhysicalIF, spec.PhysicalIFs)
	phyExpr := formatIFExpr(phyIFs)
	vpnIF := strings.TrimSpace(spec.VPNIF)
	utunName := strings.TrimSpace(spec.UTUNName)
	cdnPorts := normalizeCDNPorts(spec.BypassCDNPorts)

	// Persistent tables with NO inline {} initializer so anchor reloads never wipe dynamic entries.
	fmt.Fprintf(&b, "table <%s> persist\n", TableVPNBypassPinned)
	fmt.Fprintf(&b, "table <%s> persist\n", TableVPNBypassIPs)
	fmt.Fprintf(&b, "table <%s> persist\n", TableVPNBypassCDN)
	fmt.Fprintf(&b, "table <%s> persist\n", TableDoHPinnedIPs)

	// 1. FakeDNSIP exemption so DirectRoute never self-blocks local DNS queries.
	if spec.FakeDNSIP.IsValid() {
		fakeIFs := normalizeInterfaces("", []string{"lo0", utunName})
		fmt.Fprintf(&b, "pass quick on %s proto { udp, tcp } to %s port 53 keep state label %q\n",
			formatIFExpr(fakeIFs), spec.FakeDNSIP.Unmap().String(), LabelFakeDNS)
	}

	// 2. DHCPv4, DHCPv6, and ICMPv6 NDP on physical interface(s).
	if phyExpr != "" {
		fmt.Fprintf(&b, "pass out quick on %s inet proto udp from any port 68 to any port 67 keep state\n", phyExpr)
		fmt.Fprintf(&b, "pass in quick on %s inet proto udp from any port 67 to any port 68 keep state\n", phyExpr)
		fmt.Fprintf(&b, "pass out quick on %s inet6 proto udp from any port 546 to any port 547 keep state\n", phyExpr)
		fmt.Fprintf(&b, "pass in quick on %s inet6 proto udp from any port 547 to any port 546 keep state\n", phyExpr)
		fmt.Fprintf(&b, "pass out quick on %s inet6 proto ipv6-icmp to { fe80::/10, ff02::/16 } icmp6-type { routersol, routeradv, neighbrsol, neighbradv } keep state\n", phyExpr)
		fmt.Fprintf(&b, "pass in quick on %s inet6 proto ipv6-icmp from { fe80::/10, ff02::/16 } icmp6-type { routersol, routeradv, neighbrsol, neighbradv } keep state\n", phyExpr)
	}

	// 3. _directroute_direct DNS & pinned DoH exemption (never user root).
	fmt.Fprintf(&b, "pass out quick proto { udp, tcp } to any port { 53, 853 } user %s keep state label %q\n",
		directUser, LabelDirectDNS)
	fmt.Fprintf(&b, "pass out quick proto tcp to <%s> port 443 user %s keep state label %q\n",
		TableDoHPinnedIPs, directUser, LabelDirectDNS)

	// 4. Explicit DNS leak block strictly ABOVE any LAN, bypass, or reconnect_pause rules.
	// Scope to physical interface(s) in Armed mode (and ReconnectPause when vpnIF is active)
	// so VPN DNS queries over utun (ports 53/853) are never dropped. In FailClosed mode,
	// always block on ! lo0 even if a stale utun interface remains present.
	if (mode == PolicyModeArmed || (mode == PolicyModeReconnectPause && vpnIF != "")) && phyExpr != "" {
		fmt.Fprintf(&b, "block drop out quick on %s proto { udp, tcp } to any port { 53, 853 } label %q\n", phyExpr, LabelDNSBlock)
	} else {
		fmt.Fprintf(&b, "block drop out quick on ! lo0 proto { udp, tcp } to any port { 53, 853 } label %q\n", LabelDNSBlock)
	}

	// 5. inet6 fail-closed symmetry when physical IPv6 is absent.
	if mode == PolicyModeFailClosed && !spec.HasPhysicalIPv6 {
		fmt.Fprintf(&b, "block drop out quick on ! lo0 inet6 all label %q\n", LabelFailClosedBlock)
	}

	// 6. Optional LAN allow rules (strictly BELOW the explicit DNS leak block).
	if phyExpr != "" {
		for _, pfx := range spec.LANAllowCIDRs {
			if pfx.IsValid() {
				fmt.Fprintf(&b, "pass out quick on %s to %s keep state\n", phyExpr, pfx.Masked().String())
			}
		}
	}

	switch mode {
	case PolicyModeArmed:
		if phyExpr != "" {
			fmt.Fprintf(&b, "pass out quick on %s all user %s keep state label %q\n",
				phyExpr, directUser, LabelArmedDirect)
		}
		if vpnIF != "" {
			fmt.Fprintf(&b, "pass out quick on %s all keep state\n", vpnIF)
		}

	case PolicyModeReconnectPause:
		// Bypass tables MUST sit strictly ABOVE dr_reconnect_pause so auto-cancel
		// `pfctl -k label -k dr_reconnect_pause` never kills the new VPN tunnel.
		writeBypassPassRules(&b, phyExpr, cdnPorts, spec.PinnedEndpoints)
		if vpnIF != "" {
			fmt.Fprintf(&b, "pass out quick on %s all keep state label %q\n", vpnIF, LabelReconnectPause)
		}
		if phyExpr != "" {
			fmt.Fprintf(&b, "pass out quick on %s all keep state label %q\n", phyExpr, LabelReconnectPause)
		}

	case PolicyModeFailClosed:
		writeBypassPassRules(&b, phyExpr, cdnPorts, spec.PinnedEndpoints)
		if vpnIF != "" {
			fmt.Fprintf(&b, "pass out quick on %s all keep state\n", vpnIF)
		}
		fmt.Fprintf(&b, "block drop out quick on ! lo0 all label %q\n", LabelFailClosedBlock)
	}

	return b.String()
}

func writeBypassPassRules(b *strings.Builder, phyExpr string, cdnPorts []PortSpec, pinnedEndpoints []darwin.PeerEndpoint) {
	onClause := ""
	if phyExpr != "" {
		onClause = "on " + phyExpr + " "
	}
	fmt.Fprintf(b, "pass out quick %sto <%s> keep state label %q\n", onClause, TableVPNBypassPinned, LabelVPNBootstrap)
	fmt.Fprintf(b, "pass out quick %sto <%s> keep state label %q\n", onClause, TableVPNBypassIPs, LabelVPNBootstrap)
	seen := make(map[darwin.PeerEndpoint]struct{}, len(pinnedEndpoints))
	for _, ep := range pinnedEndpoints {
		proto := strings.ToLower(strings.TrimSpace(ep.Proto))
		if (proto != "tcp" && proto != "udp") || !ep.IP.IsValid() || ep.Port == 0 {
			continue
		}
		norm := darwin.PeerEndpoint{Proto: proto, IP: ep.IP.Unmap(), Port: ep.Port}
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}
		fmt.Fprintf(b, "pass out quick %sproto %s to %s port %d keep state label %q\n",
			onClause, norm.Proto, norm.IP.String(), norm.Port, LabelVPNBootstrap)
	}
	for _, ps := range cdnPorts {
		fmt.Fprintf(b, "pass out quick %sproto %s to <%s> port %d keep state label %q\n",
			onClause, ps.Proto, TableVPNBypassCDN, ps.Port, LabelVPNCDN)
	}
}

// ============================================================================
// Bounded Bypass Table Manager (LRU per-domain=4, global=32, TTL clamp, pinning)
// ============================================================================

type bypassEntry struct {
	ip        netip.Addr
	domain    string
	isCDN     bool
	isIPv6    bool
	expiresAt time.Time
	lastUsed  time.Time
	seq       uint64
}

// BypassTableSnapshot is a consistent copy of bypass table entries separated by family.
type BypassTableSnapshot struct {
	PinnedV4    []netip.Addr
	PinnedV6    []netip.Addr
	DedicatedV4 []netip.Addr
	DedicatedV6 []netip.Addr
	CDNV4       []netip.Addr
	CDNV6       []netip.Addr
}

func (s BypassTableSnapshot) PinnedCIDRs() []string {
	return formatBypassCIDRs(s.PinnedV4, s.PinnedV6)
}

func (s BypassTableSnapshot) DedicatedCIDRs() []string {
	return formatBypassCIDRs(s.DedicatedV4, s.DedicatedV6)
}

func (s BypassTableSnapshot) CDNCIDRs() []string {
	return formatBypassCIDRs(s.CDNV4, s.CDNV6)
}

func formatBypassCIDRs(v4, v6 []netip.Addr) []string {
	out := make([]string, 0, len(v4)+len(v6))
	for _, ip := range v4 {
		out = append(out, ip.Unmap().String()+"/32")
	}
	for _, ip := range v6 {
		out = append(out, ip.String()+"/128")
	}
	return out
}

// ClampBypassTTL clamps a bypass TTL to [300s, 900s] for CDN or [300s, 1800s] for dedicated.
func ClampBypassTTL(ttl time.Duration, isCDN bool) time.Duration {
	if ttl < BypassTTLFloor {
		return BypassTTLFloor
	}
	maxTTL := BypassTTLMaxDed
	if isCDN {
		maxTTL = BypassTTLMaxCDN
	}
	if ttl > maxTTL {
		return maxTTL
	}
	return ttl
}

// BypassTable tracks dynamic VPN bypass IPs with per-domain LRU cap 4, global cap 32
// (independently for dedicated & CDN), active endpoint pinning outside the 32 cap,
// clamped TTLs, and separate IPv4 /32 and IPv6 /128 tracking.
// It never performs network/DNS I/O or pfctl calls while holding its internal lock.
type BypassTable struct {
	mu           sync.Mutex
	perDomainCap int
	globalCap    int
	nowFn        func() time.Time
	seq          uint64

	pinned    map[netip.Addr]struct{}
	dedicated map[netip.Addr]*bypassEntry
	cdn       map[netip.Addr]*bypassEntry
}

func NewBypassTable() *BypassTable {
	return &BypassTable{
		perDomainCap: BypassPerDomainCap,
		globalCap:    BypassGlobalCap,
		nowFn:        time.Now,
		pinned:       make(map[netip.Addr]struct{}),
		dedicated:    make(map[netip.Addr]*bypassEntry),
		cdn:          make(map[netip.Addr]*bypassEntry),
	}
}

func (bt *BypassTable) now() time.Time {
	if bt.nowFn != nil {
		return bt.nowFn()
	}
	return time.Now()
}

func normalizeBypassIP(ip netip.Addr) (netip.Addr, bool) {
	if !ip.IsValid() {
		return netip.Addr{}, false
	}
	return ip.Unmap(), true
}

func (bt *BypassTable) nextSeq() uint64 {
	bt.seq++
	return bt.seq
}

func (bt *BypassTable) pruneExpiredLocked(m map[netip.Addr]*bypassEntry, now time.Time) bool {
	changed := false
	for ip, e := range m {
		if !now.Before(e.expiresAt) {
			delete(m, ip)
			changed = true
		}
	}
	return changed
}

func evictLRULocked(m map[netip.Addr]*bypassEntry, domain string, perDomainCap, globalCap int) {
	if domain != "" && perDomainCap > 0 {
		for {
			count := 0
			var oldest *bypassEntry
			for _, e := range m {
				if e.domain != domain {
					continue
				}
				count++
				if oldest == nil || e.lastUsed.Before(oldest.lastUsed) || (e.lastUsed.Equal(oldest.lastUsed) && e.seq < oldest.seq) {
					oldest = e
				}
			}
			if count <= perDomainCap || oldest == nil {
				break
			}
			delete(m, oldest.ip)
		}
	}
	if globalCap > 0 {
		for len(m) > globalCap {
			var oldest *bypassEntry
			for _, e := range m {
				if oldest == nil || e.lastUsed.Before(oldest.lastUsed) || (e.lastUsed.Equal(oldest.lastUsed) && e.seq < oldest.seq) {
					oldest = e
				}
			}
			if oldest == nil {
				break
			}
			delete(m, oldest.ip)
		}
	}
}

// Add inserts or refreshes IPs for domain in either the dedicated or quarantined CDN table,
// enforcing TTL clamping, per-domain LRU cap (4), and global LRU cap (32).
func (bt *BypassTable) Add(domain string, ips []netip.Addr, isCDN bool, ttl time.Duration) (tableName string, changed bool) {
	dom := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	clampedTTL := ClampBypassTTL(ttl, isCDN)
	if isCDN {
		tableName = TableVPNBypassCDN
	} else {
		tableName = TableVPNBypassIPs
	}

	bt.mu.Lock()
	defer bt.mu.Unlock()

	now := bt.now()
	if bt.pruneExpiredLocked(bt.dedicated, now) {
		changed = true
	}
	if bt.pruneExpiredLocked(bt.cdn, now) {
		changed = true
	}

	target := bt.dedicated
	other := bt.cdn
	if isCDN {
		target = bt.cdn
		other = bt.dedicated
	}

	expiresAt := now.Add(clampedTTL)
	for _, rawIP := range ips {
		ip, ok := normalizeBypassIP(rawIP)
		if !ok {
			continue
		}
		if _, wasOther := other[ip]; wasOther {
			delete(other, ip)
			changed = true
		}
		if existing, exists := target[ip]; exists {
			existing.domain = dom
			existing.isCDN = isCDN
			existing.isIPv6 = ip.Is6()
			existing.expiresAt = expiresAt
			existing.lastUsed = now
			existing.seq = bt.nextSeq()
		} else {
			target[ip] = &bypassEntry{
				ip:        ip,
				domain:    dom,
				isCDN:     isCDN,
				isIPv6:    ip.Is6(),
				expiresAt: expiresAt,
				lastUsed:  now,
				seq:       bt.nextSeq(),
			}
			changed = true
		}
	}

	beforeLen := len(target)
	evictLRULocked(target, dom, bt.perDomainCap, bt.globalCap)
	if len(target) != beforeLen {
		changed = true
	}
	return tableName, changed
}

// Pin pins active connected VPN endpoint IP(s) outside the 32-entry LRU cap.
func (bt *BypassTable) Pin(ips ...netip.Addr) bool {
	bt.mu.Lock()
	defer bt.mu.Unlock()
	changed := false
	for _, rawIP := range ips {
		ip, ok := normalizeBypassIP(rawIP)
		if !ok {
			continue
		}
		if _, exists := bt.pinned[ip]; !exists {
			bt.pinned[ip] = struct{}{}
			changed = true
		}
	}
	return changed
}

// Unpin removes pinned VPN endpoint IP(s).
func (bt *BypassTable) Unpin(ips ...netip.Addr) bool {
	bt.mu.Lock()
	defer bt.mu.Unlock()
	changed := false
	for _, rawIP := range ips {
		ip, ok := normalizeBypassIP(rawIP)
		if !ok {
			continue
		}
		if _, exists := bt.pinned[ip]; exists {
			delete(bt.pinned, ip)
			changed = true
		}
	}
	return changed
}

// SetPinned replaces the entire pinned set (outside the 32-entry LRU cap).
func (bt *BypassTable) SetPinned(ips ...netip.Addr) bool {
	next := make(map[netip.Addr]struct{}, len(ips))
	for _, rawIP := range ips {
		if ip, ok := normalizeBypassIP(rawIP); ok {
			next[ip] = struct{}{}
		}
	}
	bt.mu.Lock()
	defer bt.mu.Unlock()
	changed := len(next) != len(bt.pinned)
	if !changed {
		for ip := range next {
			if _, ok := bt.pinned[ip]; !ok {
				changed = true
				break
			}
		}
	}
	bt.pinned = next
	return changed
}

// PruneExpired removes expired entries from dedicated and CDN tables (pinned never expires).
func (bt *BypassTable) PruneExpired(now time.Time) bool {
	bt.mu.Lock()
	defer bt.mu.Unlock()
	if now.IsZero() {
		now = bt.now()
	}
	c1 := bt.pruneExpiredLocked(bt.dedicated, now)
	c2 := bt.pruneExpiredLocked(bt.cdn, now)
	return c1 || c2
}

// PurgeIPv6 immediately removes all IPv6 /128 entries from dedicated, CDN, and pinned tables.
func (bt *BypassTable) PurgeIPv6() []netip.Addr {
	bt.mu.Lock()
	defer bt.mu.Unlock()
	var removed []netip.Addr
	for ip := range bt.pinned {
		if ip.Is6() {
			delete(bt.pinned, ip)
			removed = append(removed, ip)
		}
	}
	for ip, e := range bt.dedicated {
		if e.isIPv6 {
			delete(bt.dedicated, ip)
			removed = append(removed, ip)
		}
	}
	for ip, e := range bt.cdn {
		if e.isIPv6 {
			delete(bt.cdn, ip)
			removed = append(removed, ip)
		}
	}
	sortAddrs(removed)
	return removed
}

// Snapshot returns a consistent sorted snapshot separated by IPv4 and IPv6.
func (bt *BypassTable) Snapshot() BypassTableSnapshot {
	bt.mu.Lock()
	defer bt.mu.Unlock()

	now := bt.now()
	bt.pruneExpiredLocked(bt.dedicated, now)
	bt.pruneExpiredLocked(bt.cdn, now)

	var snap BypassTableSnapshot
	for ip := range bt.pinned {
		if ip.Is6() {
			snap.PinnedV6 = append(snap.PinnedV6, ip)
		} else {
			snap.PinnedV4 = append(snap.PinnedV4, ip)
		}
	}
	for ip, e := range bt.dedicated {
		if e.isIPv6 {
			snap.DedicatedV6 = append(snap.DedicatedV6, ip)
		} else {
			snap.DedicatedV4 = append(snap.DedicatedV4, ip)
		}
	}
	for ip, e := range bt.cdn {
		if e.isIPv6 {
			snap.CDNV6 = append(snap.CDNV6, ip)
		} else {
			snap.CDNV4 = append(snap.CDNV4, ip)
		}
	}
	sortAddrs(snap.PinnedV4)
	sortAddrs(snap.PinnedV6)
	sortAddrs(snap.DedicatedV4)
	sortAddrs(snap.DedicatedV6)
	sortAddrs(snap.CDNV4)
	sortAddrs(snap.CDNV6)
	return snap
}

// Counts returns (pinned, dedicated, cdn) counts after pruning expired entries.
func (bt *BypassTable) Counts() (pinned, dedicated, cdn int) {
	bt.mu.Lock()
	defer bt.mu.Unlock()
	now := bt.now()
	bt.pruneExpiredLocked(bt.dedicated, now)
	bt.pruneExpiredLocked(bt.cdn, now)
	return len(bt.pinned), len(bt.dedicated), len(bt.cdn)
}

// ============================================================================
// PFCoordinator
// ============================================================================

var epermBackoffSchedule = []time.Duration{
	5 * time.Second,
	15 * time.Second,
	60 * time.Second,
}

type epermFlight struct {
	done      chan struct{}
	installed bool
	pfEnabled bool
	err       error
}

type PFCoordinator struct {
	runner          PFRunner
	cmdRunner       PFCommandRunner
	mu              sync.Mutex
	active          bool
	amnAnchor       bool
	anchorInstalled bool
	installedPhyIF  string
	activeMode      PolicyMode
	onStatusChange  func(pfActive bool, amnPresent bool, anchorInstalled bool)

	// Serializes pfctl -T / ApplyPolicy / -Rf / -k operations (never held during DNS/net I/O).
	pfMu          sync.Mutex
	lastSynced    map[string][]string // guarded by pfMu
	token         uint64
	tokenPath     string
	tokenLockPath string
	logger        PFLogFn

	// Operational cancellation context & anchor generation for immediate teardown preemption.
	opMu      sync.Mutex
	opCtx     context.Context
	opCancel  context.CancelFunc
	anchorGen uint64

	// Serialization & exponential backoff for HandleDirectEPERM (5s -> 15s -> 60s)
	epermMu          sync.Mutex
	epermFlight      *epermFlight
	epermBackoffIdx  int
	epermNextAllowed time.Time
	nowFn            func() time.Time
}

func NewPFCoordinator(runner PFRunner) *PFCoordinator {
	if runner == nil {
		runner = SystemPFRunner{}
	}
	var cmdRunner PFCommandRunner
	if cr, ok := runner.(PFCommandRunner); ok {
		cmdRunner = cr
	} else {
		cmdRunner = SystemPFRunner{}
	}
	opCtx, opCancel := context.WithCancel(context.Background())
	return &PFCoordinator{
		runner:        runner,
		cmdRunner:     cmdRunner,
		lastSynced:    make(map[string][]string),
		tokenPath:     DefaultPFTokenPath,
		tokenLockPath: DefaultPFTokenLockPath,
		opCtx:         opCtx,
		opCancel:      opCancel,
		nowFn:         time.Now,
	}
}

func (p *PFCoordinator) snapshotOp() (uint64, context.Context) {
	p.opMu.Lock()
	if p.opCtx == nil {
		p.opCtx, p.opCancel = context.WithCancel(context.Background())
	}
	gen := p.anchorGen
	ctx := p.opCtx
	p.opMu.Unlock()
	return gen, ctx
}

func (p *PFCoordinator) ensureOpCtxLocked() {
	if p.opCtx == nil || p.opCtx.Err() != nil {
		p.opCtx, p.opCancel = context.WithCancel(context.Background())
	}
}

func (p *PFCoordinator) cancelOpAndBumpGen() uint64 {
	p.opMu.Lock()
	if p.opCancel != nil {
		p.opCancel()
	}
	p.anchorGen++
	gen := p.anchorGen
	p.opMu.Unlock()
	return gen
}

func deriveOpContext(callerCtx, opCtx context.Context) (context.Context, context.CancelFunc) {
	if opCtx == nil {
		return callerCtx, func() {}
	}
	ctx, cancel := context.WithCancel(callerCtx)
	stop := context.AfterFunc(opCtx, cancel)
	return ctx, func() {
		stop()
		cancel()
	}
}

func canonicalizeCIDRs(cidrs []string) []string {
	if len(cidrs) == 0 {
		return []string{}
	}
	out := slices.Clone(cidrs)
	slices.Sort(out)
	return out
}

// AnchorInstalled reports whether co.directroute/policy (or legacy bypass anchor) is currently installed.
func (p *PFCoordinator) AnchorInstalled() bool {
	p.mu.Lock()
	v := p.anchorInstalled
	p.mu.Unlock()
	return v
}

// SetCommandRunner overrides the raw pfctl command runner (useful in unit tests).
func (p *PFCoordinator) SetCommandRunner(cr PFCommandRunner) {
	p.mu.Lock()
	if cr == nil {
		cr = SystemPFRunner{logger: p.logger}
	}
	p.cmdRunner = cr
	p.mu.Unlock()
}

// SetTokenPaths overrides persistent token and flock paths (useful in unit tests).
func (p *PFCoordinator) SetTokenPaths(tokenPath, lockPath string) {
	p.mu.Lock()
	if tokenPath != "" {
		p.tokenPath = tokenPath
	}
	if lockPath != "" {
		p.tokenLockPath = lockPath
	}
	p.mu.Unlock()
}

// SetLogger installs a structured logging hook called on every pfctl invocation.
func (p *PFCoordinator) SetLogger(fn PFLogFn) {
	p.mu.Lock()
	p.logger = fn
	if _, ok := p.runner.(SystemPFRunner); ok {
		p.runner = SystemPFRunner{logger: fn}
	}
	if _, ok := p.cmdRunner.(SystemPFRunner); ok {
		p.cmdRunner = SystemPFRunner{logger: fn}
	}
	p.mu.Unlock()
}

func (p *PFCoordinator) runPFCTL(ctx context.Context, stdin string, args ...string) (PFCommandResult, error) {
	p.mu.Lock()
	cr := p.cmdRunner
	logger := p.logger
	_, isSys := cr.(SystemPFRunner)
	p.mu.Unlock()

	if cr == nil {
		cr = SystemPFRunner{logger: logger}
		isSys = true
	}
	res, err := cr.RunPFCTL(ctx, stdin, args...)
	if !isSys {
		// SystemPFRunner already logs inside RunPFCTL; avoid double logging.
		logErr := err
		if err != nil && ctx.Value(benignMissingFlushKey{}) != nil && isPFMissingTableOrAnchor(res.Stderr) {
			logErr = nil
		}
		emitPFLog(logger, args, res.ExitCode, res.Stderr, res.Duration, logErr)
	}
	return res, err
}

func (p *PFCoordinator) now() time.Time {
	if p.nowFn != nil {
		return p.nowFn()
	}
	return time.Now()
}

// SetOnStatusChange registers a callback invoked outside internal locks whenever
// PF active, amn anchor, or bypass anchor installation state changes.
func (p *PFCoordinator) SetOnStatusChange(fn func(pfActive bool, amnPresent bool, anchorInstalled bool)) {
	p.mu.Lock()
	p.onStatusChange = fn
	p.mu.Unlock()
}

// Snapshot returns cached PF status without invoking pfctl.
func (p *PFCoordinator) Snapshot() (pfActive bool, amnPresent bool, anchorInstalled bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.active, p.amnAnchor, p.anchorInstalled
}

// EnsureRootAnchorInPFConf validates and heals pfConfPath using this coordinator's pfctl runner.
func (p *PFCoordinator) EnsureRootAnchorInPFConf(ctx context.Context, pfConfPath string) (bool, error) {
	if pfConfPath == "" {
		pfConfPath = DefaultPFConfPath
	}
	p.pfMu.Lock()
	defer p.pfMu.Unlock()
	return EnsureRootAnchorInPFConfWithValidator(pfConfPath, func(tmpPath string) error {
		res, err := p.runPFCTL(ctx, "", "-nf", tmpPath)
		if err != nil {
			return fmt.Errorf("%w (%s)", err, strings.TrimSpace(res.Stderr))
		}
		return nil
	})
}

// EnsureLiveRootAnchor checks live `pfctl -sr` and, ONLY when `co.directroute/*`
// is missing, performs a filter-only injection via `pfctl -Rf -` preserving live
// `amn/*` rules and NAT/RDR state (never calls bare `pfctl -f /etc/pf.conf`).
func (p *PFCoordinator) EnsureLiveRootAnchor(ctx context.Context) (injected bool, err error) {
	p.pfMu.Lock()
	defer p.pfMu.Unlock()

	res, err := p.runPFCTL(ctx, "", "-sr")
	if err != nil {
		return false, fmt.Errorf("pfctl -sr: %w (%s)", err, strings.TrimSpace(res.Stderr))
	}
	if hasLiveRootAnchor(res.Stdout) {
		return false, nil
	}

	updated, err := injectRootAnchorIntoFilterRules(res.Stdout)
	if err != nil {
		return false, err
	}

	if vRes, vErr := p.runPFCTL(ctx, updated, "-Rnf", "-"); vErr != nil {
		return false, fmt.Errorf("pfctl -Rnf -: %w (%s)", vErr, strings.TrimSpace(vRes.Stderr))
	}
	if lRes, lErr := p.runPFCTL(ctx, updated, "-Rf", "-"); lErr != nil {
		return false, fmt.Errorf("pfctl -Rf -: %w (%s)", lErr, strings.TrimSpace(lRes.Stderr))
	}
	return true, nil
}

// AcquireToken acquires or adopts a persistent `pfctl -E` reference token guarded
// by `flock(2)` and atomic `tmp -> fsync -> rename`. Zero refcount leak on crash/restart.
func (p *PFCoordinator) AcquireToken(ctx context.Context) (token uint64, adopted bool, err error) {
	p.mu.Lock()
	tokenPath := p.tokenPath
	lockPath := p.tokenLockPath
	p.mu.Unlock()

	err = withFlock(lockPath, func() error {
		if existing, rErr := readTokenFile(tokenPath); rErr == nil {
			refRes, refErr := p.runPFCTL(ctx, "", "-s", "References")
			if refErr == nil && tokenInReferences(refRes.Stdout+"\n"+refRes.Stderr, existing) {
				token = existing
				adopted = true
				p.mu.Lock()
				p.token = existing
				p.mu.Unlock()
				return nil
			}
		}

		eRes, eErr := p.runPFCTL(ctx, "", "-E")
		if eErr != nil {
			return fmt.Errorf("pfctl -E: %w (%s)", eErr, strings.TrimSpace(eRes.Stderr))
		}
		tok, pErr := parsePFEnableToken(eRes.Stdout + "\n" + eRes.Stderr)
		if pErr != nil {
			return pErr
		}
		if wErr := writeTokenFileAtomic(tokenPath, tok); wErr != nil {
			return wErr
		}
		token = tok
		adopted = false
		p.mu.Lock()
		p.token = tok
		p.mu.Unlock()
		return nil
	})
	return token, adopted, err
}

// ReleaseToken explicitly releases the persisted PF reference via `pfctl -X <token>`
// (NEVER `pfctl -d`). Call ONLY on explicit disable or uninstall, NOT daemon restart.
func (p *PFCoordinator) ReleaseToken(ctx context.Context) error {
	p.mu.Lock()
	tokenPath := p.tokenPath
	lockPath := p.tokenLockPath
	memTok := p.token
	p.mu.Unlock()

	return withFlock(lockPath, func() error {
		tok := memTok
		if fTok, err := readTokenFile(tokenPath); err == nil {
			tok = fTok
		}
		if tok == 0 {
			_ = os.Remove(tokenPath)
			return nil
		}

		tokStr := strconv.FormatUint(tok, 10)
		baseCtx := context.WithoutCancel(ctx)
		xCtx, xCancel := context.WithTimeout(baseCtx, defaultPFCTLTimeout)
		xRes, xErr := p.runPFCTL(xCtx, "", "-X", tokStr)
		xCancel()
		if xErr != nil {
			refCtx, refCancel := context.WithTimeout(baseCtx, defaultPFCTLTimeout)
			refRes, refErr := p.runPFCTL(refCtx, "", "-s", "References")
			refCancel()
			if refErr != nil || tokenInReferences(refRes.Stdout+"\n"+refRes.Stderr, tok) {
				return fmt.Errorf("pfctl -X %s: %w (%s)", tokStr, xErr, strings.TrimSpace(xRes.Stderr))
			}
		}

		if err := os.Remove(tokenPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove token file: %w", err)
		}
		p.mu.Lock()
		p.token = 0
		p.mu.Unlock()
		return nil
	})
}

// ApplyPolicy atomically replaces `co.directroute/policy` rules and explicitly syncs
// all persistent tables (`vpn_bypass_pinned`, `vpn_bypass_ips`, `vpn_bypass_cdn`, `doh_pinned_ips`).
func (p *PFCoordinator) ApplyPolicy(ctx context.Context, spec PolicySpec, bt *BypassTable) error {
	rules := RenderPolicyRules(spec)

	var snap BypassTableSnapshot
	if bt != nil {
		snap = bt.Snapshot()
	}
	dohCIDRs := formatDoHCIDRs(spec.DoHPinnedIPs)

	p.pfMu.Lock()
	defer p.pfMu.Unlock()

	res, err := p.runPFCTL(ctx, rules, "-a", PolicyAnchorName, "-f", "-")
	if err != nil {
		return fmt.Errorf("pfctl load %s: %w (%s)", PolicyAnchorName, err, strings.TrimSpace(res.Stderr))
	}

	if err := p.replaceTableLocked(ctx, TableVPNBypassPinned, snap.PinnedCIDRs()); err != nil {
		return err
	}
	if err := p.replaceTableLocked(ctx, TableVPNBypassIPs, snap.DedicatedCIDRs()); err != nil {
		return err
	}
	if err := p.replaceTableLocked(ctx, TableVPNBypassCDN, snap.CDNCIDRs()); err != nil {
		return err
	}
	if err := p.replaceTableLocked(ctx, TableDoHPinnedIPs, dohCIDRs); err != nil {
		return err
	}

	p.opMu.Lock()
	p.anchorGen++
	p.ensureOpCtxLocked()
	p.opMu.Unlock()

	p.mu.Lock()
	prevActive, prevAmn, prevInst := p.active, p.amnAnchor, p.anchorInstalled
	p.anchorInstalled = true
	p.activeMode = spec.Mode
	if spec.PhysicalIF != "" {
		p.installedPhyIF = spec.PhysicalIF
	} else if len(spec.PhysicalIFs) > 0 {
		p.installedPhyIF = spec.PhysicalIFs[0]
	}
	changed := p.active != prevActive || p.amnAnchor != prevAmn || p.anchorInstalled != prevInst
	active, amn, inst := p.active, p.amnAnchor, p.anchorInstalled
	cb := p.onStatusChange
	p.mu.Unlock()
	if changed {
		p.notifyStatusChange(cb, active, amn, inst)
	}
	return nil
}

func formatDoHCIDRs(ips []netip.Addr) []string {
	var v4, v6 []netip.Addr
	seen := make(map[netip.Addr]struct{}, len(ips))
	for _, raw := range ips {
		ip, ok := normalizeBypassIP(raw)
		if !ok {
			continue
		}
		if _, dup := seen[ip]; dup {
			continue
		}
		seen[ip] = struct{}{}
		if ip.Is6() {
			v6 = append(v6, ip)
		} else {
			v4 = append(v4, ip)
		}
	}
	sortAddrs(v4)
	sortAddrs(v6)
	return formatBypassCIDRs(v4, v6)
}

func (p *PFCoordinator) replaceTableLocked(ctx context.Context, tableName string, cidrs []string) error {
	canon := canonicalizeCIDRs(cidrs)
	if len(canon) == 0 {
		res, err := p.runPFCTL(ctx, "", "-a", PolicyAnchorName, "-t", tableName, "-T", "flush")
		if err != nil {
			delete(p.lastSynced, tableName)
			return fmt.Errorf("pfctl flush table %s: %w (%s)", tableName, err, strings.TrimSpace(res.Stderr))
		}
		if p.lastSynced == nil {
			p.lastSynced = make(map[string][]string)
		}
		p.lastSynced[tableName] = canon
		return nil
	}
	payload := strings.Join(canon, "\n") + "\n"
	res, err := p.runPFCTL(ctx, payload, "-a", PolicyAnchorName, "-t", tableName, "-T", "replace", "-f", "-")
	if err != nil {
		delete(p.lastSynced, tableName)
		return fmt.Errorf("pfctl replace table %s: %w (%s)", tableName, err, strings.TrimSpace(res.Stderr))
	}
	if p.lastSynced == nil {
		p.lastSynced = make(map[string][]string)
	}
	p.lastSynced[tableName] = canon
	return nil
}

func (p *PFCoordinator) syncTableIfDirtyLocked(ctx context.Context, tableName string, cidrs []string) error {
	canon := canonicalizeCIDRs(cidrs)
	if cached, ok := p.lastSynced[tableName]; ok && slices.Equal(cached, canon) {
		return nil
	}
	return p.replaceTableLocked(ctx, tableName, canon)
}

func (p *PFCoordinator) verifyOpActive(syncCtx context.Context, expectedGen uint64) error {
	if err := syncCtx.Err(); err != nil {
		return err
	}
	if curGen, curOpCtx := p.snapshotOp(); curGen != expectedGen || curOpCtx.Err() != nil {
		return context.Canceled
	}
	return nil
}

// SyncBypassTables explicitly replaces all three VPN bypass tables in `co.directroute/policy`.
// Snapshots `bt` before acquiring `pfMu` so no network/DNS I/O or table lock inversion occurs.
// Skips unchanged tables via per-table dirty diff cache and aborts immediately when Cleanup cancels opCtx.
// Attempts all dirty tables without short-circuiting on the first table error.
func (p *PFCoordinator) SyncBypassTables(ctx context.Context, bt *BypassTable) error {
	if bt == nil {
		return nil
	}
	gen, opCtx := p.snapshotOp()
	syncCtx, cancel := deriveOpContext(ctx, opCtx)
	defer cancel()

	snap := bt.Snapshot()
	p.pfMu.Lock()
	defer p.pfMu.Unlock()

	if err := p.verifyOpActive(syncCtx, gen); err != nil {
		return err
	}

	tables := []struct {
		name  string
		cidrs []string
	}{
		{TableVPNBypassPinned, snap.PinnedCIDRs()},
		{TableVPNBypassIPs, snap.DedicatedCIDRs()},
		{TableVPNBypassCDN, snap.CDNCIDRs()},
	}
	var errs []error
	for _, tbl := range tables {
		if err := p.verifyOpActive(syncCtx, gen); err != nil {
			errs = append(errs, err)
			break
		}
		if err := p.syncTableIfDirtyLocked(syncCtx, tbl.name, tbl.cidrs); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// SyncSingleBypassTable replaces one table (`vpn_bypass_pinned`, `vpn_bypass_ips`, `vpn_bypass_cdn`, or `doh_pinned_ips`).
func (p *PFCoordinator) SyncSingleBypassTable(ctx context.Context, tableName string, cidrs []string) error {
	gen, opCtx := p.snapshotOp()
	syncCtx, cancel := deriveOpContext(ctx, opCtx)
	defer cancel()

	p.pfMu.Lock()
	defer p.pfMu.Unlock()
	if err := p.verifyOpActive(syncCtx, gen); err != nil {
		return err
	}
	return p.syncTableIfDirtyLocked(syncCtx, tableName, cidrs)
}

// PurgeIPv6AndSync immediately purges all IPv6 entries from bt and updates PF tables.
func (p *PFCoordinator) PurgeIPv6AndSync(ctx context.Context, bt *BypassTable) ([]netip.Addr, error) {
	if bt == nil {
		return nil, nil
	}
	removed := bt.PurgeIPv6()
	if err := p.SyncBypassTables(ctx, bt); err != nil {
		return removed, err
	}
	return removed, nil
}

// KillStatesByLabel kills all PF states matching the given label (`pfctl -k label -k <label>`).
// Retries once after a short delay on transient timeout/error so pause-era states aren't left alive.
func (p *PFCoordinator) KillStatesByLabel(ctx context.Context, label string) error {
	lbl := strings.TrimSpace(label)
	if !pfLabelRe.MatchString(lbl) {
		return fmt.Errorf("invalid pf label %q", label)
	}
	p.pfMu.Lock()
	defer p.pfMu.Unlock()
	res, err := p.runPFCTL(ctx, "", "-k", "label", "-k", lbl)
	if err == nil {
		return nil
	}
	if ctx.Err() == nil {
		timer := time.NewTimer(killStatesRetryDelay)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return fmt.Errorf("pfctl -k label -k %s: %w (%s)", lbl, err, strings.TrimSpace(res.Stderr))
		}
		res2, err2 := p.runPFCTL(ctx, "", "-k", "label", "-k", lbl)
		if err2 == nil {
			return nil
		}
		res, err = res2, err2
	}
	return fmt.Errorf("pfctl -k label -k %s: %w (%s)", lbl, err, strings.TrimSpace(res.Stderr))
}

func (p *PFCoordinator) flushQuietLocked(ctx context.Context, args ...string) error {
	fctx := withBenignMissingFlush(ctx)
	res, err := p.runPFCTL(fctx, "", args...)
	if err != nil && isPFMissingTableOrAnchor(res.Stderr) {
		return nil
	}
	return err
}

// FlushPolicyAnchor flushes all rules and persistent tables inside `co.directroute/policy`.
// Missing table/anchor errors are treated as benign no-ops (without WARN logs).
func (p *PFCoordinator) FlushPolicyAnchor(ctx context.Context) error {
	p.pfMu.Lock()
	defer p.pfMu.Unlock()
	clear(p.lastSynced)
	return p.flushQuietLocked(ctx, "-a", PolicyAnchorName, "-F", "all")
}

// FlushLegacyBypassAnchor flushes the legacy v1.4 `dr_bypass` anchor.
func (p *PFCoordinator) FlushLegacyBypassAnchor(ctx context.Context) error {
	p.pfMu.Lock()
	defer p.pfMu.Unlock()
	return p.flushQuietLocked(ctx, "-a", LegacyDirectBypassAnchor, "-F", "all")
}

func hasAmnAnchor(anchors []string) bool {
	for _, a := range anchors {
		if strings.Contains(a, "amn") {
			return true
		}
	}
	return false
}

func hasBypassAnchor(anchors []string) bool {
	for _, a := range anchors {
		if a == PolicyAnchorName || a == DirectBypassAnchor ||
			strings.HasSuffix(a, "/"+DirectBypassAnchor) || strings.HasSuffix(a, "/policy") {
			return true
		}
	}
	return false
}

func (p *PFCoordinator) notifyStatusChange(cb func(bool, bool, bool), active, amn, installed bool) {
	if cb != nil {
		cb(active, amn, installed)
	}
}

func (p *PFCoordinator) advanceEPERMBackoffLocked() {
	idx := p.epermBackoffIdx
	if idx < 0 {
		idx = 0
	}
	if idx >= len(epermBackoffSchedule) {
		idx = len(epermBackoffSchedule) - 1
	}
	dur := epermBackoffSchedule[idx]
	if p.epermBackoffIdx < len(epermBackoffSchedule)-1 {
		p.epermBackoffIdx++
	}
	p.epermNextAllowed = p.now().Add(dur)
}

// ResetEPERMBackoff clears HandleDirectEPERM exponential backoff (call on AF_ROUTE, Wake, or VPN change).
func (p *PFCoordinator) ResetEPERMBackoff() {
	p.mu.Lock()
	p.epermBackoffIdx = 0
	p.epermNextAllowed = time.Time{}
	p.mu.Unlock()
}

func (p *PFCoordinator) Refresh(ctx context.Context) (pfActive bool, amnPresent bool, anchorInstalled bool) {
	enabled, anchors, err := p.runner.QueryInfo(ctx)
	var (
		changed bool
		cb      func(bool, bool, bool)
	)
	p.mu.Lock()
	if err == nil {
		prevActive, prevAmn, prevInstalled := p.active, p.amnAnchor, p.anchorInstalled
		p.active = enabled
		if !enabled {
			p.amnAnchor = false
			p.anchorInstalled = false
			p.installedPhyIF = ""
		} else {
			p.amnAnchor = hasAmnAnchor(anchors)
			if p.anchorInstalled && !hasBypassAnchor(anchors) {
				// External PF reload (e.g. AmneziaVPN) removed our anchor.
				p.anchorInstalled = false
				p.installedPhyIF = ""
			}
		}
		changed = p.active != prevActive || p.amnAnchor != prevAmn || p.anchorInstalled != prevInstalled
		cb = p.onStatusChange
	}
	pfActive, amnPresent, anchorInstalled = p.active, p.amnAnchor, p.anchorInstalled
	p.mu.Unlock()

	if changed {
		p.notifyStatusChange(cb, pfActive, amnPresent, anchorInstalled)
	}
	return pfActive, amnPresent, anchorInstalled
}

// HandleDirectEPERM serializes PF checks/installs via singleflight + mutex, invalidates
// cached anchorInstalled on real syscall.EPERM, applies exponential backoff (5s -> 15s -> 60s)
// when PF is disabled or the bypass anchor is already verified present, and refreshes amnAnchor after install.
func (p *PFCoordinator) HandleDirectEPERM(ctx context.Context, phyIF string) (installed bool, pfEnabled bool, err error) {
	p.epermMu.Lock()
	if p.epermFlight != nil {
		f := p.epermFlight
		p.epermMu.Unlock()
		<-f.done
		return f.installed, f.pfEnabled, f.err
	}

	// Check exponential backoff before launching a new pfctl probe.
	p.mu.Lock()
	now := p.now()
	if !p.epermNextAllowed.IsZero() && now.Before(p.epermNextAllowed) {
		active := p.active
		p.mu.Unlock()
		p.epermMu.Unlock()
		return false, active, nil
	}
	// Real EPERM invalidates any cached anchorInstalled assumption.
	prevActive, prevAmn, prevInstalled := p.active, p.amnAnchor, p.anchorInstalled
	prevPhyIF := p.installedPhyIF
	p.anchorInstalled = false
	p.installedPhyIF = ""
	p.mu.Unlock()

	f := &epermFlight{done: make(chan struct{})}
	p.epermFlight = f
	p.epermMu.Unlock()

	var (
		cb      func(bool, bool, bool)
		changed bool
		newAct  bool
		newAmn  bool
		newInst bool
	)

	defer func() {
		p.epermMu.Lock()
		p.epermFlight = nil
		p.epermMu.Unlock()
		close(f.done)
		if changed {
			p.notifyStatusChange(cb, newAct, newAmn, newInst)
		}
	}()

	enabled, anchors, qerr := p.runner.QueryInfo(ctx)
	if qerr != nil {
		p.mu.Lock()
		p.advanceEPERMBackoffLocked()
		p.mu.Unlock()
		f.err = qerr
		return false, false, qerr
	}

	if !enabled {
		p.mu.Lock()
		p.active = false
		p.amnAnchor = false
		p.anchorInstalled = false
		p.installedPhyIF = ""
		p.advanceEPERMBackoffLocked()
		newAct, newAmn, newInst = p.active, p.amnAnchor, p.anchorInstalled
		changed = newAct != prevActive || newAmn != prevAmn || newInst != prevInstalled
		cb = p.onStatusChange
		p.mu.Unlock()
		f.installed, f.pfEnabled, f.err = false, false, nil
		return false, false, nil
	}

	amnNow := hasAmnAnchor(anchors)
	phyChanged := phyIF != "" && prevPhyIF != "" && prevPhyIF != phyIF
	if hasBypassAnchor(anchors) && !phyChanged {
		// Bypass anchor is already verified present in kernel PF: EPERM is likely non-PF
		// (TCC / Local Network Privacy / Little Snitch). Back off to avoid fork storms.
		p.mu.Lock()
		p.active = true
		p.amnAnchor = amnNow
		p.anchorInstalled = true
		if phyIF != "" {
			p.installedPhyIF = phyIF
		}
		p.advanceEPERMBackoffLocked()
		newAct, newAmn, newInst = p.active, p.amnAnchor, p.anchorInstalled
		changed = newAct != prevActive || newAmn != prevAmn || newInst != prevInstalled
		cb = p.onStatusChange
		p.mu.Unlock()
		f.installed, f.pfEnabled, f.err = false, true, nil
		return false, true, nil
	}

	if err := p.runner.InstallBypassAnchor(ctx, phyIF, DirectUserName); err != nil {
		p.mu.Lock()
		p.active = true
		p.amnAnchor = amnNow
		p.anchorInstalled = false
		p.installedPhyIF = ""
		p.advanceEPERMBackoffLocked()
		newAct, newAmn, newInst = p.active, p.amnAnchor, p.anchorInstalled
		changed = newAct != prevActive || newAmn != prevAmn || newInst != prevInstalled
		cb = p.onStatusChange
		p.mu.Unlock()
		f.installed, f.pfEnabled, f.err = false, true, err
		return false, true, err
	}

	// Immediately refresh amnAnchor after install so UI KillSwitchActive stays accurate.
	if en2, anc2, err2 := p.runner.QueryInfo(ctx); err2 == nil {
		enabled = en2
		if en2 {
			amnNow = hasAmnAnchor(anc2)
		} else {
			amnNow = false
		}
	}

	p.mu.Lock()
	p.active = enabled
	p.amnAnchor = amnNow
	p.anchorInstalled = enabled
	if enabled {
		p.installedPhyIF = phyIF
		p.epermBackoffIdx = 0
		p.epermNextAllowed = time.Time{}
	} else {
		p.installedPhyIF = ""
	}
	newAct, newAmn, newInst = p.active, p.amnAnchor, p.anchorInstalled
	changed = newAct != prevActive || newAmn != prevAmn || newInst != prevInstalled
	cb = p.onStatusChange
	p.mu.Unlock()

	f.installed, f.pfEnabled, f.err = enabled, enabled, nil
	return enabled, enabled, nil
}

// SyncBypassAnchorIfInstalled proactively re-syncs the bypass anchor when PhyIFName changes
// while installed (never calls pfctl -E or -d).
func (p *PFCoordinator) SyncBypassAnchorIfInstalled(ctx context.Context, phyIF string) (synced bool, err error) {
	if phyIF == "" {
		return false, nil
	}
	p.mu.Lock()
	if !p.anchorInstalled || !p.active || p.installedPhyIF == phyIF {
		p.mu.Unlock()
		return false, nil
	}
	prevActive, prevAmn, prevInstalled := p.active, p.amnAnchor, p.anchorInstalled
	p.mu.Unlock()

	p.epermMu.Lock()
	defer p.epermMu.Unlock()

	// Re-check after acquiring serialization lock.
	p.mu.Lock()
	if !p.anchorInstalled || !p.active || p.installedPhyIF == phyIF {
		p.mu.Unlock()
		return false, nil
	}
	p.mu.Unlock()

	enabled, anchors, qerr := p.runner.QueryInfo(ctx)
	if qerr != nil {
		return false, qerr
	}
	if !enabled {
		p.mu.Lock()
		p.active = false
		p.amnAnchor = false
		p.anchorInstalled = false
		p.installedPhyIF = ""
		cb := p.onStatusChange
		changed := prevActive != false || prevAmn != false || prevInstalled != false
		p.mu.Unlock()
		if changed {
			p.notifyStatusChange(cb, false, false, false)
		}
		return false, nil
	}

	if err := p.runner.InstallBypassAnchor(ctx, phyIF, DirectUserName); err != nil {
		return false, err
	}

	amnNow := hasAmnAnchor(anchors)
	p.mu.Lock()
	p.active = true
	p.amnAnchor = amnNow
	p.anchorInstalled = true
	p.installedPhyIF = phyIF
	cb := p.onStatusChange
	changed := prevActive != true || prevAmn != amnNow || prevInstalled != true
	p.mu.Unlock()
	if changed {
		p.notifyStatusChange(cb, true, amnNow, true)
	}
	return true, nil
}

func (p *PFCoordinator) flushPolicyAndLegacyLocked(ctx context.Context) error {
	clear(p.lastSynced)
	baseCtx := context.WithoutCancel(ctx)
	var lastErr error
	for attempt := 1; attempt <= policyFlushMaxAttempts; attempt++ {
		actx, acancel := context.WithTimeout(baseCtx, defaultPFCTLTimeout)
		err := p.flushQuietLocked(actx, "-a", PolicyAnchorName, "-F", "all")
		acancel()
		if err == nil {
			lastErr = nil
			break
		}
		lastErr = err
		if attempt < policyFlushMaxAttempts {
			timer := time.NewTimer(policyFlushRetryBackoff)
			<-timer.C
		}
	}
	if lastErr != nil {
		return fmt.Errorf("flush %s: %w", PolicyAnchorName, lastErr)
	}
	// Run legacy dr_bypass flush best-effort AFTER primary flush succeeds.
	lctx, lcancel := context.WithTimeout(baseCtx, defaultPFCTLTimeout)
	_ = p.flushQuietLocked(lctx, "-a", LegacyDirectBypassAnchor, "-F", "all")
	lcancel()
	return nil
}

// Cleanup flushes both `co.directroute/policy` (tables + rules) and legacy `dr_bypass`
// on shutdown/startup sweep. It intentionally does NOT call ReleaseToken or `pfctl -X` /
// `pfctl -d` so persistent PF enable tokens survive daemon restarts and upgrades without
// refcount leaks or orphaned Fail-Closed block rules.
func (p *PFCoordinator) Cleanup(ctx context.Context) {
	_ = p.CleanupWithError(ctx)
}

// CleanupWithError cancels in-flight sync operations, bumps anchorGen before acquiring pfMu,
// flushes `co.directroute/policy` with retry, and best-effort flushes legacy `dr_bypass`.
// Returns a non-nil error if flushing `co.directroute/policy` fails after all retries.
func (p *PFCoordinator) CleanupWithError(ctx context.Context) error {
	// Cancel any in-flight SyncBypassTables / SyncSingleBypassTable BEFORE acquiring pfMu.
	p.cancelOpAndBumpGen()

	p.mu.Lock()
	r := p.runner
	cr := p.cmdRunner
	_, isSysRun := r.(SystemPFRunner)
	_, isSysCmd := cr.(SystemPFRunner)
	p.mu.Unlock()

	var flushErr error
	switch {
	case cr != nil && !isSysCmd:
		if !isSysRun {
			_ = r.RemoveBypassAnchor(ctx)
		}
		p.pfMu.Lock()
		flushErr = p.flushPolicyAndLegacyLocked(ctx)
		p.pfMu.Unlock()
	case isSysRun:
		p.pfMu.Lock()
		flushErr = p.flushPolicyAndLegacyLocked(ctx)
		p.pfMu.Unlock()
	default:
		p.pfMu.Lock()
		clear(p.lastSynced)
		p.pfMu.Unlock()
		flushErr = r.RemoveBypassAnchor(ctx)
	}
	if flushErr != nil {
		return flushErr
	}
	p.mu.Lock()
	changed := p.anchorInstalled
	p.anchorInstalled = false
	p.installedPhyIF = ""
	p.activeMode = ""
	p.epermBackoffIdx = 0
	p.epermNextAllowed = time.Time{}
	active, amn := p.active, p.amnAnchor
	cb := p.onStatusChange
	p.mu.Unlock()
	if changed {
		p.notifyStatusChange(cb, active, amn, false)
	}
	return nil
}
