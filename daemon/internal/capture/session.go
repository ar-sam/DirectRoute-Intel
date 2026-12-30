package capture

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

const (
	MinBaselineSec = 5
	MaxBaselineSec = 8
	DefBaselineSec = 6

	MinDurationSec = 15
	MaxDurationSec = 120
	DefDurationSec = 60

	MaxObservations    = 512
	PollSilenceTimeout = 12 * time.Second
	HardTTL            = 120 * time.Second
	SleepJumpThreshold = 5 * time.Second
	WatchdogInterval   = 1 * time.Second
)

const (
	PhaseIdle      = "idle"
	PhaseBaseline  = "baseline"
	PhaseCapturing = "capturing"
	PhaseStopped   = "stopped"
)

const (
	SourceDNS  = "dns"
	SourceTLS  = "tls_sni"
	SourceQUIC = "quic_sni"
)

var (
	ErrSessionActive   = errors.New("a capture session is already active")
	ErrNoSession       = errors.New("no active capture session")
	ErrInvalidHost     = errors.New("invalid target host")
	ErrSessionMismatch = errors.New("session_id does not match active capture session")
)

// FlowEvent is a non-blocking observation reported by router/DNS hooks.
type FlowEvent struct {
	Domain       string
	Source       string // dns | tls_sni | quic_sni
	Action       string // direct | vpn | block
	FailureKind  string // optional: dns_error | tcp_error | tls_error | timeout | etc.
	HasECH       bool
	DoHSuspected bool
}

// Observation is the aggregated per-domain record returned by poll_capture.
type Observation struct {
	Domain          string   `json:"domain"`
	Count           int      `json:"count"`
	Sources         []string `json:"sources"`
	LastAction      string   `json:"last_action"`
	FailureCount    int      `json:"failure_count"`
	LastFailureKind string   `json:"last_failure_kind,omitempty"`
	HasECH          bool     `json:"has_ech,omitempty"`
	DoHSuspected    bool     `json:"doh_suspected,omitempty"`
}

// StartConfig holds validated parameters for start_capture.
type StartConfig struct {
	TargetHost     string
	DurationSec    int
	BaselineSec    int
	TempApexDirect bool
}

// StartResult is returned by Start.
type StartResult struct {
	SessionID      string `json:"session_id"`
	Phase          string `json:"phase"`
	ExpiresAtUnix  int64  `json:"expires_at_unix"`
	TempApexActive bool   `json:"temp_apex_active"`
	TempApexDomain string `json:"temp_apex_domain,omitempty"`
}

// PollResult is returned by Poll.
type PollResult struct {
	SessionID            string        `json:"session_id"`
	Phase                string        `json:"phase"`
	BaselineRemainingSec int           `json:"baseline_remaining_sec"`
	CaptureRemainingSec  int           `json:"capture_remaining_sec"`
	TempApexActive       bool          `json:"temp_apex_active"`
	TempApexRevertReason string        `json:"temp_apex_revert_reason,omitempty"`
	ECHWarning           bool          `json:"ech_warning"`
	DoHWarning           bool          `json:"doh_warning"`
	DroppedOverflowCount uint64        `json:"dropped_overflow_count"`
	Observations         []Observation `json:"observations"`
}

// TempApexController is implemented by policy.Engine (or test fakes) to apply/revert
// the ephemeral RAM-only apex Direct override.
type TempApexController interface {
	SetTempApexDirect(domain string, expiresAt time.Time) error
	ClearTempApexDirect()
}

// TokenedTempApexController is an extension of TempApexController providing
// CAS-guarded overlay clearing so delayed teardown or watchdog calls from an
// older session can never wipe a newer session's overlay.
type TokenedTempApexController interface {
	SetTempApexDirectWithToken(domain string, expiresAt time.Time) (uint64, error)
	ClearTempApexDirectIfToken(gen uint64)
}

// StateProvider reports current VPN-up and strictKillSwitch flags for the watchdog.
type StateProvider func() (vpnUp bool, killSwitch bool)

type aggEntry struct {
	domain          string
	count           int
	sources         uint8 // bitmask: 1=dns, 2=tls, 4=quic
	lastAction      string
	failureCount    int
	lastFailureKind string
	hasECH          bool
	dohSuspected    bool
}

const (
	srcBitDNS  uint8 = 1 << 0
	srcBitTLS  uint8 = 1 << 1
	srcBitQUIC uint8 = 1 << 2
)

func sourceBit(src string) uint8 {
	switch src {
	case SourceDNS:
		return srcBitDNS
	case SourceTLS:
		return srcBitTLS
	case SourceQUIC:
		return srcBitQUIC
	default:
		return 0
	}
}

func sourceSlice(bits uint8) []string {
	out := make([]string, 0, 3)
	if bits&srcBitDNS != 0 {
		out = append(out, SourceDNS)
	}
	if bits&srcBitTLS != 0 {
		out = append(out, SourceTLS)
	}
	if bits&srcBitQUIC != 0 {
		out = append(out, SourceQUIC)
	}
	return out
}

type sessionState struct {
	id             string
	targetHost     string
	phase          string
	startedWall    time.Time
	startedMono    time.Time
	baselineDur    time.Duration
	captureDur     time.Duration
	hardExpiresAt  time.Time
	lastPollMono   time.Time
	lastTickWall   time.Time
	lastTickMono   time.Time
	tempApexActive bool
	tempApexDomain string
	tempApexToken  uint64
	revertReason   string
	echWarning     bool
	dohWarning     bool
	droppedCount   uint64

	baselineSet map[string]struct{}
	obsMap      map[string]*aggEntry
}

// Manager owns at most one active Stage 2 passive capture session.
type Manager struct {
	mu       sync.Mutex
	sess     *sessionState
	tempApex TempApexController
	stateFn  StateProvider
	nowWall  func() time.Time
	nowMono  func() time.Time

	stopWatch chan struct{}
	watchDone chan struct{}
	closed    bool
}

// NewManager creates a single-session capture Manager.
func NewManager(tempApex TempApexController, stateFn StateProvider) *Manager {
	return &Manager{
		tempApex: tempApex,
		stateFn:  stateFn,
		nowWall:  time.Now,
		nowMono:  time.Now,
	}
}

// SetClocks overrides wall and monotonic clocks (for deterministic unit tests).
func (m *Manager) SetClocks(wall, mono func() time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if wall != nil {
		m.nowWall = wall
	}
	if mono != nil {
		m.nowMono = mono
	}
}

func normalizeDomain(s string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
}

func randomSessionID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "cap-" + hex.EncodeToString(b[:])
}

func hasControlChar(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func isStrictHostname(host string) bool {
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return false
	}
	allDigits := true
	for _, l := range labels {
		if len(l) == 0 || len(l) > 63 {
			return false
		}
		if l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			isLower := c >= 'a' && c <= 'z'
			isDigit := c >= '0' && c <= '9'
			if !isLower && !isDigit && c != '-' {
				return false
			}
			if !isDigit {
				allDigits = false
			}
		}
	}
	return !allDigits
}

// Start begins a new capture session if none is currently active.
func (m *Manager) Start(cfg StartConfig) (StartResult, error) {
	if hasControlChar(cfg.TargetHost) {
		return StartResult{}, fmt.Errorf("%w: control characters", ErrInvalidHost)
	}
	host := normalizeDomain(cfg.TargetHost)
	if !isStrictHostname(host) {
		return StartResult{}, fmt.Errorf("%w: %q", ErrInvalidHost, cfg.TargetHost)
	}

	baselineSec := cfg.BaselineSec
	if baselineSec == 0 {
		baselineSec = DefBaselineSec
	}
	if baselineSec < MinBaselineSec {
		baselineSec = MinBaselineSec
	}
	if baselineSec > MaxBaselineSec {
		baselineSec = MaxBaselineSec
	}

	durationSec := cfg.DurationSec
	if durationSec == 0 {
		durationSec = DefDurationSec
	}
	if durationSec < MinDurationSec {
		durationSec = MinDurationSec
	}
	if durationSec > MaxDurationSec {
		durationSec = MaxDurationSec
	}

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return StartResult{}, errors.New("capture manager closed")
	}
	if m.sess != nil && (m.sess.phase == PhaseBaseline || m.sess.phase == PhaseCapturing) {
		m.mu.Unlock()
		return StartResult{}, ErrSessionActive
	}

	nowW := m.nowWall()
	nowM := m.nowMono()
	totalDur := time.Duration(baselineSec+durationSec) * time.Second
	if totalDur > HardTTL {
		totalDur = HardTTL
	}
	hardExp := nowW.Add(totalDur)

	ss := &sessionState{
		id:            randomSessionID(),
		targetHost:    host,
		phase:         PhaseBaseline,
		startedWall:   nowW,
		startedMono:   nowM,
		baselineDur:   time.Duration(baselineSec) * time.Second,
		captureDur:    time.Duration(durationSec) * time.Second,
		hardExpiresAt: hardExp,
		lastPollMono:  nowM,
		lastTickWall:  nowW,
		lastTickMono:  nowM,
		baselineSet:   make(map[string]struct{}),
		obsMap:        make(map[string]*aggEntry),
	}

	if cfg.TempApexDirect && m.tempApex != nil {
		vpnUp, killSwitch := true, false
		if m.stateFn != nil {
			vpnUp, killSwitch = m.stateFn()
		}
		if vpnUp && !killSwitch {
			if tc, ok := m.tempApex.(TokenedTempApexController); ok {
				if tok, err := tc.SetTempApexDirectWithToken(host, hardExp); err == nil {
					ss.tempApexActive = true
					ss.tempApexDomain = host
					ss.tempApexToken = tok
				} else {
					ss.revertReason = "overlay_rejected"
				}
			} else if err := m.tempApex.SetTempApexDirect(host, hardExp); err == nil {
				ss.tempApexActive = true
				ss.tempApexDomain = host
			} else {
				ss.revertReason = "overlay_rejected"
			}
		} else if !vpnUp {
			ss.revertReason = "vpn_disconnected"
		} else {
			ss.revertReason = "strict_kill_switch"
		}
	}

	m.sess = ss
	m.stopWatch = make(chan struct{})
	m.watchDone = make(chan struct{})
	sw := m.stopWatch
	wd := m.watchDone
	m.mu.Unlock()

	go m.watchdogLoop(sw, wd)

	return StartResult{
		SessionID:      ss.id,
		Phase:          ss.phase,
		ExpiresAtUnix:  ss.hardExpiresAt.Unix(),
		TempApexActive: ss.tempApexActive,
		TempApexDomain: ss.tempApexDomain,
	}, nil
}

func (m *Manager) watchdogLoop(stopCh, doneCh chan struct{}) {
	defer close(doneCh)
	ticker := time.NewTicker(WatchdogInterval)
	defer ticker.Stop()

	for {
		select {
		case <-stopCh:
			return
		case <-ticker.C:
			if m.tick() {
				m.mu.Lock()
				if m.stopWatch == stopCh {
					m.stopWatch = nil
					m.watchDone = nil
				}
				m.mu.Unlock()
				return
			}
		}
	}
}

// Tick evaluates watchdog conditions (phase transitions, poll silence, hard TTL,
// sleep jump, VPN disconnect, strictKillSwitch). Exported for deterministic tests.
func (m *Manager) Tick() {
	_ = m.tick()
}

func (m *Manager) clearTempApex(tok uint64) {
	if m.tempApex == nil {
		return
	}
	if tc, ok := m.tempApex.(TokenedTempApexController); ok {
		tc.ClearTempApexDirectIfToken(tok)
		return
	}
	m.tempApex.ClearTempApexDirect()
}

func (m *Manager) tick() bool {
	var clearOverlay bool
	var clearTok uint64

	m.mu.Lock()
	ss := m.sess
	if ss == nil || ss.phase == PhaseStopped {
		m.mu.Unlock()
		return true
	}

	nowW := m.nowWall()
	nowM := m.nowMono()

	// Detect system sleep / clock jump > 5s (wall clock advanced significantly ahead of monotonic or tick delta > 5s).
	wallDelta := nowW.Sub(ss.lastTickWall)
	monoDelta := nowM.Sub(ss.lastTickMono)
	ss.lastTickWall = nowW
	ss.lastTickMono = nowM
	if wallDelta-monoDelta > SleepJumpThreshold || monoDelta > SleepJumpThreshold {
		clearTok, clearOverlay = m.stopLocked(ss, "sleep_detected")
		m.mu.Unlock()
		if clearOverlay {
			m.clearTempApex(clearTok)
		}
		return true
	}

	if m.stateFn != nil {
		vpnUp, killSwitch := m.stateFn()
		// Only abort on vpn_disconnected / strict_kill_switch when tempApexDirect is active;
		// purely passive capture continues when VPN is healthy even if strictKillSwitch pref is true.
		if ss.tempApexActive {
			if !vpnUp {
				clearTok, clearOverlay = m.stopLocked(ss, "vpn_disconnected")
				m.mu.Unlock()
				if clearOverlay {
					m.clearTempApex(clearTok)
				}
				return true
			}
			if killSwitch {
				clearTok, clearOverlay = m.stopLocked(ss, "strict_kill_switch")
				m.mu.Unlock()
				if clearOverlay {
					m.clearTempApex(clearTok)
				}
				return true
			}
		}
	}

	if nowM.Sub(ss.lastPollMono) >= PollSilenceTimeout {
		clearTok, clearOverlay = m.stopLocked(ss, "poll_timeout")
		m.mu.Unlock()
		if clearOverlay {
			m.clearTempApex(clearTok)
		}
		return true
	}

	elapsed := nowM.Sub(ss.startedMono)
	if elapsed >= HardTTL || elapsed >= ss.baselineDur+ss.captureDur {
		clearTok, clearOverlay = m.stopLocked(ss, "ttl_expired")
		m.mu.Unlock()
		if clearOverlay {
			m.clearTempApex(clearTok)
		}
		return true
	}

	if ss.phase == PhaseBaseline && elapsed >= ss.baselineDur {
		ss.phase = PhaseCapturing
	}
	m.mu.Unlock()
	return false
}

func (m *Manager) stopLocked(ss *sessionState, reason string) (tok uint64, cleared bool) {
	ss.phase = PhaseStopped
	if ss.tempApexActive {
		ss.tempApexActive = false
		tok = ss.tempApexToken
		ss.tempApexToken = 0
		cleared = true
	}
	if ss.revertReason == "" {
		ss.revertReason = reason
	}
	return tok, cleared
}

// Stop terminates the active session immediately and reverts tempApexDirect.
func (m *Manager) Stop(reason string) PollResult {
	res, _ := m.StopSession("", reason)
	return res
}

// StopSession terminates the active session only if sessionID is empty or matches
// the active session ID. Returns ErrSessionMismatch without modifying state otherwise.
func (m *Manager) StopSession(sessionID, reason string) (PollResult, error) {
	if reason == "" {
		reason = "stopped_by_user"
	}

	m.mu.Lock()
	ss := m.sess
	if ss == nil {
		m.mu.Unlock()
		if sessionID != "" {
			return PollResult{Phase: PhaseIdle, Observations: []Observation{}}, ErrSessionMismatch
		}
		return PollResult{Phase: PhaseIdle, Observations: []Observation{}}, nil
	}
	if sessionID != "" && ss.id != sessionID {
		m.mu.Unlock()
		return PollResult{Phase: PhaseStopped, TempApexRevertReason: "session_mismatch", Observations: []Observation{}}, ErrSessionMismatch
	}
	clearTok, clearOverlay := m.stopLocked(ss, reason)
	sw := m.stopWatch
	wd := m.watchDone
	m.stopWatch = nil
	m.watchDone = nil
	res := m.buildPollLocked(ss)
	m.mu.Unlock()

	if sw != nil {
		close(sw)
	}
	if clearOverlay {
		m.clearTempApex(clearTok)
	}
	if wd != nil {
		<-wd
	}
	return res, nil
}

// Close stops any active session and shuts down the watchdog.
func (m *Manager) Close() {
	m.mu.Lock()
	m.closed = true
	m.mu.Unlock()
	_ = m.Stop("daemon_shutdown")
}

// Poll refreshes the heartbeat timestamp and returns the current aggregated observations.
func (m *Manager) Poll() PollResult {
	res, _ := m.PollSession("")
	return res
}

// PollSession refreshes the heartbeat timestamp only if sessionID is empty or matches
// the active session ID. Returns ErrSessionMismatch without modifying state otherwise.
func (m *Manager) PollSession(sessionID string) (PollResult, error) {
	var clearOverlay bool
	var clearTok uint64

	m.mu.Lock()
	ss := m.sess
	if ss == nil {
		m.mu.Unlock()
		if sessionID != "" {
			return PollResult{Phase: PhaseIdle, Observations: []Observation{}}, ErrSessionMismatch
		}
		return PollResult{Phase: PhaseIdle, Observations: []Observation{}}, nil
	}
	if sessionID != "" && ss.id != sessionID {
		m.mu.Unlock()
		return PollResult{Phase: PhaseStopped, TempApexRevertReason: "session_mismatch", Observations: []Observation{}}, ErrSessionMismatch
	}
	nowM := m.nowMono()
	if ss.phase == PhaseBaseline || ss.phase == PhaseCapturing {
		ss.lastPollMono = nowM
		elapsed := nowM.Sub(ss.startedMono)
		if ss.phase == PhaseBaseline && elapsed >= ss.baselineDur {
			ss.phase = PhaseCapturing
		}
		if elapsed >= HardTTL || elapsed >= ss.baselineDur+ss.captureDur {
			clearTok, clearOverlay = m.stopLocked(ss, "ttl_expired")
		}
	}
	res := m.buildPollLocked(ss)
	m.mu.Unlock()

	if clearOverlay {
		m.clearTempApex(clearTok)
	}
	return res, nil
}

func (m *Manager) buildPollLocked(ss *sessionState) PollResult {
	elapsed := m.nowMono().Sub(ss.startedMono)
	baseRem := 0
	capRem := 0
	if ss.phase == PhaseBaseline {
		if r := ss.baselineDur - elapsed; r > 0 {
			baseRem = int((r + time.Second - 1) / time.Second)
		}
		capRem = int(ss.captureDur / time.Second)
	} else if ss.phase == PhaseCapturing {
		if r := (ss.baselineDur + ss.captureDur) - elapsed; r > 0 {
			capRem = int((r + time.Second - 1) / time.Second)
		}
	}

	obs := make([]Observation, 0, len(ss.obsMap))
	for _, ent := range ss.obsMap {
		obs = append(obs, Observation{
			Domain:          ent.domain,
			Count:           ent.count,
			Sources:         sourceSlice(ent.sources),
			LastAction:      ent.lastAction,
			FailureCount:    ent.failureCount,
			LastFailureKind: ent.lastFailureKind,
			HasECH:          ent.hasECH,
			DoHSuspected:    ent.dohSuspected,
		})
	}

	return PollResult{
		SessionID:            ss.id,
		Phase:                ss.phase,
		BaselineRemainingSec: baseRem,
		CaptureRemainingSec:  capRem,
		TempApexActive:       ss.tempApexActive,
		TempApexRevertReason: ss.revertReason,
		ECHWarning:           ss.echWarning,
		DoHWarning:           ss.dohWarning,
		DroppedOverflowCount: ss.droppedCount,
		Observations:         obs,
	}
}

// IsActive returns true when a session is in baseline or capturing phase.
func (m *Manager) IsActive() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.sess != nil && (m.sess.phase == PhaseBaseline || m.sess.phase == PhaseCapturing)
}

// Record ingests a single flow observation in a non-blocking, bounded manner.
// It is safe to call from hot router paths at high packet rates.
func (m *Manager) Record(ev FlowEvent) {
	dom := normalizeDomain(ev.Domain)
	if dom == "" && !ev.HasECH && !ev.DoHSuspected {
		return
	}

	m.mu.Lock()
	ss := m.sess
	if ss == nil || (ss.phase != PhaseBaseline && ss.phase != PhaseCapturing) {
		m.mu.Unlock()
		return
	}

	if ev.HasECH {
		ss.echWarning = true
	}
	if ev.DoHSuspected {
		ss.dohWarning = true
	}

	if dom == "" {
		m.mu.Unlock()
		return
	}

	if ss.phase == PhaseBaseline {
		if len(ss.baselineSet) < MaxObservations*2 {
			ss.baselineSet[dom] = struct{}{}
		}
		m.mu.Unlock()
		return
	}

	// Subtract background baseline noise.
	if _, inBase := ss.baselineSet[dom]; inBase {
		m.mu.Unlock()
		return
	}

	ent, exists := ss.obsMap[dom]
	if !exists {
		if len(ss.obsMap) >= MaxObservations {
			ss.droppedCount++
			m.mu.Unlock()
			return
		}
		ent = &aggEntry{domain: dom}
		ss.obsMap[dom] = ent
	}

	ent.count++
	ent.sources |= sourceBit(ev.Source)
	if ev.Action != "" {
		ent.lastAction = ev.Action
	}
	if ev.FailureKind != "" {
		ent.failureCount++
		ent.lastFailureKind = ev.FailureKind
	}
	if ev.HasECH {
		ent.hasECH = true
	}
	if ev.DoHSuspected {
		ent.dohSuspected = true
	}
	m.mu.Unlock()
}
