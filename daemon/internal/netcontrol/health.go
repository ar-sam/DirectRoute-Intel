package netcontrol

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"

	"co.directroute/daemon/internal/darwin"
)

const (
	healthIdleProbeAfter    = 15 * time.Second
	healthCheckTick         = 3 * time.Second
	healthProbeTimeout      = 2500 * time.Millisecond
	healthFailThreshold     = 3
	healthSelfHealCooldown  = 30 * time.Second
	healthPostWakeGrace     = 6 * time.Second
	healthPassiveFailWindow = 15 * time.Second
	healthPassiveFailThresh = 4

	healthStallWarmup   = 30 * time.Second
	healthStallDuration = 25 * time.Second
	healthStallMaxTXGap = 10 * time.Second
)

var healthDegradedBackoff = []time.Duration{
	2 * time.Second,
	3 * time.Second,
	5 * time.Second,
	10 * time.Second,
}

type TunnelProbeFunc func(ctx context.Context, vpnIfIdx uint32, vpnDNS []netip.Addr) bool

type TunnelHealth struct {
	mu sync.Mutex

	advisoryMode bool
	probeFn      TunnelProbeFunc
	rxBytesFn    func(string) (uint64, bool)
	txBytesFn    func(string) (uint64, bool)
	nowFn        func() time.Time

	vpnIF       string
	vpnIfIdx    uint32
	vpnDNS      []netip.Addr
	connectedAt time.Time
	lastRXBytes uint64
	hasRXBytes  bool
	lastRXAt    time.Time
	lastTXBytes     uint64
	hasTXBytes      bool
	lastTXAdvanceAt time.Time
	stallSince      time.Time
	stalled         bool

	wakeGraceUntil   time.Time
	passiveFails     []time.Time
	consecProbeFails int
	probeInFlight    bool
	degraded         bool
	degradedStep     int
	nextProbeAt      time.Time
	lastHealKey      string
	lastHealAt       time.Time
}

func NewTunnelHealth() *TunnelHealth {
	return &TunnelHealth{
		probeFn:   defaultTunnelProbe,
		rxBytesFn: darwin.GetInterfaceRXBytes,
		nowFn:     time.Now,
	}
}

// NewAdvisoryTunnelHealth creates a TunnelHealth instance in advisory-only mode
// (passive byte-counter stall detection; never returns HealthActionSelfHeal or
// HealthActionMarkDegraded).
func NewAdvisoryTunnelHealth() *TunnelHealth {
	h := NewTunnelHealth()
	h.advisoryMode = true
	return h
}

// SetAdvisoryMode toggles advisory-only mode. When enabled, RecordProbeResult
// never returns HealthActionSelfHeal or HealthActionMarkDegraded and never marks
// the tunnel degraded.
func (h *TunnelHealth) SetAdvisoryMode(enabled bool) {
	h.mu.Lock()
	if h.advisoryMode != enabled {
		h.advisoryMode = enabled
		h.consecProbeFails = 0
		h.degradedStep = 0
	}
	h.mu.Unlock()
}

// IsAdvisoryMode reports whether advisory-only mode is enabled.
func (h *TunnelHealth) IsAdvisoryMode() bool {
	h.mu.Lock()
	v := h.advisoryMode
	h.mu.Unlock()
	return v
}

// SetTXBytesFn installs the interface TX byte counter reader used by CheckStall.
func (h *TunnelHealth) SetTXBytesFn(fn func(string) (uint64, bool)) {
	h.mu.Lock()
	h.txBytesFn = fn
	h.mu.Unlock()
}

// IsStalled reports whether the passive TX-advancing / RX-unchanged stall detector
// has tripped for the active tunnel.
func (h *TunnelHealth) IsStalled() bool {
	h.mu.Lock()
	v := h.stalled
	h.mu.Unlock()
	return v
}

func (h *TunnelHealth) now() time.Time {
	if h.nowFn != nil {
		return h.nowFn()
	}
	return time.Now()
}

func (h *TunnelHealth) Reset() {
	h.mu.Lock()
	h.vpnIF = ""
	h.vpnIfIdx = 0
	h.vpnDNS = nil
	h.connectedAt = time.Time{}
	h.lastRXBytes = 0
	h.hasRXBytes = false
	h.lastRXAt = time.Time{}
	h.lastTXBytes = 0
	h.hasTXBytes = false
	h.lastTXAdvanceAt = time.Time{}
	h.stallSince = time.Time{}
	h.stalled = false
	h.passiveFails = nil
	h.consecProbeFails = 0
	h.probeInFlight = false
	h.degraded = false
	h.degradedStep = 0
	h.nextProbeAt = time.Time{}
	h.mu.Unlock()
}

func (h *TunnelHealth) SetWakeGrace(d time.Duration) {
	if d <= 0 {
		d = healthPostWakeGrace
	}
	h.mu.Lock()
	h.wakeGraceUntil = h.now().Add(d)
	h.passiveFails = nil
	h.consecProbeFails = 0
	h.mu.Unlock()
}

func (h *TunnelHealth) UpdateTunnel(vpnIF string, vpnIfIdx uint32, vpnDNS []netip.Addr) (clearedDegraded bool) {
	now := h.now()
	h.mu.Lock()
	changed := h.vpnIF != vpnIF || h.vpnIfIdx != vpnIfIdx
	h.vpnIF = vpnIF
	h.vpnIfIdx = vpnIfIdx
	h.vpnDNS = append([]netip.Addr(nil), vpnDNS...)
	rxFn := h.rxBytesFn
	txFn := h.txBytesFn
	if changed {
		clearedDegraded = h.degraded
		h.degraded = false
		h.degradedStep = 0
		h.consecProbeFails = 0
		h.passiveFails = nil
		h.nextProbeAt = now.Add(healthIdleProbeAfter)
		h.connectedAt = now
		h.hasRXBytes = false
		h.lastRXBytes = 0
		h.lastRXAt = now
		h.hasTXBytes = false
		h.lastTXBytes = 0
		h.lastTXAdvanceAt = time.Time{}
		h.stallSince = time.Time{}
		h.stalled = false
	}
	h.mu.Unlock()

	if changed && vpnIF != "" {
		var (
			rxCur uint64
			rxOK  bool
			txCur uint64
			txOK  bool
		)
		if rxFn != nil {
			rxCur, rxOK = rxFn(vpnIF)
		}
		if txFn != nil {
			txCur, txOK = txFn(vpnIF)
		}
		h.mu.Lock()
		if h.vpnIF == vpnIF && h.vpnIfIdx == vpnIfIdx {
			if rxOK && !h.hasRXBytes {
				h.lastRXBytes = rxCur
				h.hasRXBytes = true
			}
			if txOK && !h.hasTXBytes {
				h.lastTXBytes = txCur
				h.hasTXBytes = true
			}
		}
		h.mu.Unlock()
	}
	return clearedDegraded
}

func (h *TunnelHealth) IsDegraded() bool {
	h.mu.Lock()
	v := h.degraded
	h.mu.Unlock()
	return v
}

func (h *TunnelHealth) RecordRXSuccess() (recovered bool) {
	now := h.now()
	h.mu.Lock()
	h.lastRXAt = now
	h.passiveFails = nil
	h.consecProbeFails = 0
	h.lastTXAdvanceAt = time.Time{}
	h.stallSince = time.Time{}
	h.stalled = false
	if h.degraded {
		h.degraded = false
		h.degradedStep = 0
		h.nextProbeAt = now.Add(healthIdleProbeAfter)
		recovered = true
	}
	h.mu.Unlock()
	return recovered
}

func (h *TunnelHealth) RecordPassiveError(err error) (shouldProbeNow bool) {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, syscall.ECONNREFUSED) {
		return false
	}
	now := h.now()
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.vpnIfIdx == 0 || now.Before(h.wakeGraceUntil) {
		return false
	}
	cutoff := now.Add(-healthPassiveFailWindow)
	keep := h.passiveFails[:0]
	for _, t := range h.passiveFails {
		if !t.Before(cutoff) {
			keep = append(keep, t)
		}
	}
	h.passiveFails = append(keep, now)
	if len(h.passiveFails) >= healthPassiveFailThresh {
		h.nextProbeAt = now
		return true
	}
	return false
}

// CheckRXProgress inspects kernel if_data.ifi_ibytes; if bytes increased, marks tunnel active.
func (h *TunnelHealth) CheckRXProgress() (advanced bool, recovered bool) {
	h.mu.Lock()
	vpnIF := h.vpnIF
	prev := h.lastRXBytes
	had := h.hasRXBytes
	rxFn := h.rxBytesFn
	h.mu.Unlock()

	if vpnIF == "" || rxFn == nil {
		return false, false
	}
	cur, ok := rxFn(vpnIF)
	if !ok {
		return false, false
	}
	now := h.now()
	h.mu.Lock()
	if h.vpnIF != vpnIF {
		h.mu.Unlock()
		return false, false
	}
	if had && cur > prev {
		h.lastRXBytes = cur
		h.lastRXAt = now
		h.passiveFails = nil
		h.lastTXAdvanceAt = time.Time{}
		h.stallSince = time.Time{}
		h.stalled = false
		advanced = true
		if h.degraded {
			// Wait for confirmation probe on degraded recovery (schedule immediately).
			h.nextProbeAt = now
		}
	} else if !had {
		h.lastRXBytes = cur
		h.hasRXBytes = true
		h.lastRXAt = now
	}
	h.mu.Unlock()
	return advanced, recovered
}

// CheckStall inspects passive TX and RX byte counters to detect a one-way tunnel stall.
// Requires 30s post-connect warmup and >= 25s of continuous TX advancing (gap between
// TX advances <= healthStallMaxTXGap) with RX unchanged. Isolated TX packets or idle
// periods reset the stall window; any RX byte increase clears stall state immediately.
func (h *TunnelHealth) CheckStall(now time.Time) bool {
	h.mu.Lock()
	vpnIF := h.vpnIF
	vpnIfIdx := h.vpnIfIdx
	rxFn := h.rxBytesFn
	txFn := h.txBytesFn
	h.mu.Unlock()

	if vpnIF == "" {
		return false
	}

	var (
		rxCur uint64
		rxOK  bool
		txCur uint64
		txOK  bool
	)
	if rxFn != nil {
		rxCur, rxOK = rxFn(vpnIF)
	}
	if txFn != nil {
		txCur, txOK = txFn(vpnIF)
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	if h.vpnIF != vpnIF || h.vpnIfIdx != vpnIfIdx {
		return h.stalled
	}

	if rxOK {
		if !h.hasRXBytes {
			h.lastRXBytes = rxCur
			h.hasRXBytes = true
		} else if rxCur > h.lastRXBytes {
			h.lastRXBytes = rxCur
			h.lastRXAt = now
			h.passiveFails = nil
			h.lastTXAdvanceAt = time.Time{}
			h.stallSince = time.Time{}
			h.stalled = false
			if txOK {
				h.lastTXBytes = txCur
				h.hasTXBytes = true
			}
			return false
		}
	}

	if txOK && !h.hasTXBytes {
		h.lastTXBytes = txCur
		h.hasTXBytes = true
	}

	if h.connectedAt.IsZero() || now.Sub(h.connectedAt) < healthStallWarmup {
		if txOK {
			h.lastTXBytes = txCur
			h.hasTXBytes = true
		}
		h.lastTXAdvanceAt = time.Time{}
		h.stallSince = time.Time{}
		h.stalled = false
		return false
	}

	if !h.wakeGraceUntil.IsZero() && now.Before(h.wakeGraceUntil) {
		return h.stalled
	}

	if txOK && txCur > h.lastTXBytes && (!rxOK || rxCur == h.lastRXBytes) {
		h.lastTXBytes = txCur
		if h.stallSince.IsZero() || (!h.lastTXAdvanceAt.IsZero() && now.Sub(h.lastTXAdvanceAt) > healthStallMaxTXGap) {
			h.stallSince = now
		} else if now.Sub(h.stallSince) >= healthStallDuration {
			h.stalled = true
		}
		h.lastTXAdvanceAt = now
	} else if !h.stalled && !h.lastTXAdvanceAt.IsZero() && now.Sub(h.lastTXAdvanceAt) > healthStallMaxTXGap {
		h.stallSince = time.Time{}
		h.lastTXAdvanceAt = time.Time{}
	}

	return h.stalled
}

func (h *TunnelHealth) ShouldProbe(now time.Time) (ok bool, vpnIF string, vpnIfIdx uint32, vpnDNS []netip.Addr) {
	h.CheckRXProgress()

	h.mu.Lock()
	defer h.mu.Unlock()
	if h.vpnIfIdx == 0 || h.vpnIF == "" || h.probeInFlight || now.Before(h.wakeGraceUntil) {
		return false, "", 0, nil
	}
	if h.degraded {
		if !h.nextProbeAt.IsZero() && now.Before(h.nextProbeAt) {
			return false, "", 0, nil
		}
		h.probeInFlight = true
		return true, h.vpnIF, h.vpnIfIdx, append([]netip.Addr(nil), h.vpnDNS...)
	}
	// Suppress idle probes while real VPN RX traffic is advancing (unless passive errors demanded a probe).
	if len(h.passiveFails) < healthPassiveFailThresh && !h.lastRXAt.IsZero() && now.Sub(h.lastRXAt) < healthIdleProbeAfter {
		return false, "", 0, nil
	}
	if !h.nextProbeAt.IsZero() && now.Before(h.nextProbeAt) {
		return false, "", 0, nil
	}
	h.probeInFlight = true
	return true, h.vpnIF, h.vpnIfIdx, append([]netip.Addr(nil), h.vpnDNS...)
}

type HealthAction uint8

const (
	HealthActionNone HealthAction = iota
	HealthActionSelfHeal
	HealthActionMarkDegraded
	HealthActionRecovered
)

func (h *TunnelHealth) RecordProbeResult(vpnIF string, vpnIfIdx uint32, alive bool) HealthAction {
	now := h.now()
	h.mu.Lock()
	defer h.mu.Unlock()
	h.probeInFlight = false
	if h.vpnIF != vpnIF || h.vpnIfIdx != vpnIfIdx {
		return HealthActionNone
	}
	if alive {
		h.consecProbeFails = 0
		h.passiveFails = nil
		h.lastRXAt = now
		h.lastTXAdvanceAt = time.Time{}
		h.stallSince = time.Time{}
		h.stalled = false
		h.nextProbeAt = now.Add(healthIdleProbeAfter)
		if h.degraded {
			h.degraded = false
			h.degradedStep = 0
			return HealthActionRecovered
		}
		return HealthActionNone
	}

	h.consecProbeFails++
	if h.advisoryMode {
		idx := h.degradedStep
		if idx >= len(healthDegradedBackoff) {
			idx = len(healthDegradedBackoff) - 1
		}
		h.nextProbeAt = now.Add(healthDegradedBackoff[idx])
		if h.degradedStep < len(healthDegradedBackoff)-1 {
			h.degradedStep++
		}
		return HealthActionNone
	}
	if h.degraded {
		idx := h.degradedStep
		if idx >= len(healthDegradedBackoff) {
			idx = len(healthDegradedBackoff) - 1
		}
		h.nextProbeAt = now.Add(healthDegradedBackoff[idx])
		if h.degradedStep < len(healthDegradedBackoff)-1 {
			h.degradedStep++
		}
		return HealthActionNone
	}

	if h.consecProbeFails < healthFailThreshold {
		h.nextProbeAt = now.Add(1 * time.Second)
		return HealthActionNone
	}

	// Confirmed 3 consecutive failures -> self-heal once per 30s cooldown, else mark degraded.
	key := vpnIF + "#" + itoaUint32(vpnIfIdx)
	if h.lastHealKey != key || h.lastHealAt.IsZero() || now.Sub(h.lastHealAt) >= healthSelfHealCooldown {
		h.lastHealKey = key
		h.lastHealAt = now
		h.consecProbeFails = 0
		h.nextProbeAt = now.Add(2 * time.Second)
		return HealthActionSelfHeal
	}

	h.degraded = true
	h.degradedStep = 0
	h.nextProbeAt = now.Add(healthDegradedBackoff[0])
	return HealthActionMarkDegraded
}

func itoaUint32(v uint32) string {
	if v == 0 {
		return "0"
	}
	var buf [12]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	return string(buf[i:])
}

// defaultTunnelProbe verifies dataplane liveness over IP_BOUND_IF(vpnIfIdx):
//  1. Tries all vpnDNS:53 servers in parallel under a 1000ms budget (TXID-verified).
//  2. Falls back to TCP/443 connect to 1.1.1.1, 8.8.8.8, 9.9.9.9 (SYN-ACK OR remote RST proves liveness).
func defaultTunnelProbe(ctx context.Context, vpnIfIdx uint32, vpnDNS []netip.Addr) bool {
	if vpnIfIdx == 0 {
		return false
	}
	pctx, cancel := context.WithTimeout(ctx, healthProbeTimeout)
	defer cancel()

	var v4DNS []netip.Addr
	for _, srv := range vpnDNS {
		s := srv.Unmap()
		if s.Is4() && !s.IsLoopback() && !s.IsUnspecified() {
			v4DNS = append(v4DNS, s)
		}
	}
	if len(v4DNS) > 0 {
		dnsCtx, dnsCancel := context.WithTimeout(pctx, 1000*time.Millisecond)
		dch := make(chan bool, len(v4DNS))
		for _, s := range v4DNS {
			go func(addr netip.Addr) {
				dch <- probeDNSUDPBound(dnsCtx, vpnIfIdx, netip.AddrPortFrom(addr, 53))
			}(s)
		}
		for i := 0; i < len(v4DNS); i++ {
			select {
			case ok := <-dch:
				if ok {
					dnsCancel()
					return true
				}
			case <-dnsCtx.Done():
				i = len(v4DNS)
			}
		}
		dnsCancel()
	}

	// Fallback: TCP/443 is rarely blocked by VPN providers.
	targets := []string{"1.1.1.1:443", "8.8.8.8:443", "9.9.9.9:443"}
	resCh := make(chan bool, len(targets))
	subCtx, subCancel := context.WithCancel(pctx)
	defer subCancel()
	for _, addr := range targets {
		go func(target string) {
			resCh <- probeTCPBound(subCtx, vpnIfIdx, target)
		}(addr)
	}
	for i := 0; i < len(targets); i++ {
		select {
		case ok := <-resCh:
			if ok {
				subCancel()
				return true
			}
		case <-pctx.Done():
			return false
		}
	}
	return false
}

func probeDNSUDPBound(ctx context.Context, ifIdx uint32, dst netip.AddrPort) bool {
	d := net.Dialer{
		Timeout: 1000 * time.Millisecond,
		Control: func(_, _ string, c syscall.RawConn) error {
			var setErr error
			if err := c.Control(func(fd uintptr) {
				setErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_BOUND_IF, int(ifIdx))
			}); err != nil {
				return err
			}
			return setErr
		},
	}
	conn, err := d.DialContext(ctx, "udp4", dst.String())
	if err != nil {
		return false
	}
	defer conn.Close()
	dl := time.Now().Add(1000 * time.Millisecond)
	if cdl, ok := ctx.Deadline(); ok && cdl.Before(dl) {
		dl = cdl
	}
	_ = conn.SetDeadline(dl)

	// Minimal DNS query for "." NS IN (17 bytes)
	var q [17]byte
	_, _ = rand.Read(q[0:2])
	binary.BigEndian.PutUint16(q[2:4], 0x0100) // RD=1
	binary.BigEndian.PutUint16(q[4:6], 1)      // QDCOUNT=1
	q[12] = 0                                  // root label
	binary.BigEndian.PutUint16(q[13:15], 2)    // NS
	binary.BigEndian.PutUint16(q[15:17], 1)    // IN
	if _, err := conn.Write(q[:]); err != nil {
		return false
	}
	var resp [512]byte
	n, err := conn.Read(resp[:])
	return err == nil && n >= 12 && resp[0] == q[0] && resp[1] == q[1] && (resp[2]&0x80) != 0
}

func probeTCPBound(ctx context.Context, ifIdx uint32, target string) bool {
	d := net.Dialer{
		Timeout: healthProbeTimeout,
		Control: func(_, _ string, c syscall.RawConn) error {
			var setErr error
			if err := c.Control(func(fd uintptr) {
				setErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_BOUND_IF, int(ifIdx))
			}); err != nil {
				return err
			}
			return setErr
		},
	}
	conn, err := d.DialContext(ctx, "tcp4", target)
	if err == nil {
		_ = conn.Close()
		return true
	}
	// Remote TCP RST (ECONNREFUSED) proves round-trip tunnel connectivity.
	return errors.Is(err, syscall.ECONNREFUSED)
}
