package darwin

/*
#include "shim.h"
*/
import "C"
import (
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"syscall"
	"testing"
	"unsafe"
)

const CDHashLen = 20

var (
	ErrUnpinnedProduction = errors.New("pinned app CDHash is missing or DEV_UNPINNED in production")
	ErrPeerAuthFailed     = errors.New("peer authentication failed")
)

type PeerAuthConfig struct {
	PinnedCDHash           [CDHashLen]byte
	HasPinnedCDHash        bool
	AllowDevUnpinnedInTest bool
}

type PeerIdentity struct {
	PID     int
	EUID    uint32
	CSFlags uint32
	CDHash  [CDHashLen]byte
}

// ParsePinnedCDHash parses a 40-hex-character SHA-256 truncated CDHash.
// "DEV_UNPINNED" or empty strings fail closed in production; only unit tests
// (testing.Testing() == true) may opt in via allowDevInTests.
func ParsePinnedCDHash(raw string, allowDevInTests bool) (PeerAuthConfig, error) {
	if raw == "" || raw == "DEV_UNPINNED" {
		if allowDevInTests && testing.Testing() {
			return PeerAuthConfig{AllowDevUnpinnedInTest: true}, nil
		}
		return PeerAuthConfig{}, ErrUnpinnedProduction
	}
	b, err := hex.DecodeString(raw)
	if err != nil || len(b) != CDHashLen {
		return PeerAuthConfig{}, fmt.Errorf("%w: invalid cdhash hex length=%d", ErrUnpinnedProduction, len(b))
	}
	var cfg PeerAuthConfig
	copy(cfg.PinnedCDHash[:], b)
	cfg.HasPinnedCDHash = true
	return cfg, nil
}

// VerifyPeerConn validates a Unix domain socket client using LOCAL_PEERTOKEN +
// csops_audittoken (CS_VALID | CS_RUNTIME, !CS_DEBUGGED, EUID root/console, and CDHash pin).
func VerifyPeerConn(conn net.Conn, cfg PeerAuthConfig) (PeerIdentity, error) {
	if !cfg.HasPinnedCDHash {
		if !(cfg.AllowDevUnpinnedInTest && testing.Testing()) {
			return PeerIdentity{}, ErrUnpinnedProduction
		}
	}

	sc, ok := conn.(syscall.Conn)
	if !ok {
		return PeerIdentity{}, fmt.Errorf("%w: connection does not expose syscall.RawConn", ErrPeerAuthFailed)
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return PeerIdentity{}, fmt.Errorf("%w: %v", ErrPeerAuthFailed, err)
	}

	var info C.dr_peer_info_t
	var consoleUID C.uid_t
	var hasConsole C.int32_t

	ctlErr := raw.Control(func(fd uintptr) {
		info = C.dr_inspect_peer_fd(C.int(fd))
		hasConsole = C.dr_get_console_uid(&consoleUID)
	})
	if ctlErr != nil {
		return PeerIdentity{}, fmt.Errorf("%w: raw control: %v", ErrPeerAuthFailed, ctlErr)
	}
	if info.ok == 0 {
		return PeerIdentity{}, fmt.Errorf("%w: peer inspection errno=%d", ErrPeerAuthFailed, int(info.err_no))
	}

	id := PeerIdentity{
		PID:     int(info.pid),
		EUID:    uint32(info.euid),
		CSFlags: uint32(info.cs_flags),
	}
	copy(id.CDHash[:], (*[CDHashLen]byte)(unsafe.Pointer(&info.cdhash[0]))[:])

	// EUID check: allow root (0) or active GUI console user.
	euidAllowed := id.EUID == 0 || (hasConsole > 0 && id.EUID == uint32(consoleUID))
	if !euidAllowed {
		return PeerIdentity{}, fmt.Errorf("%w: unauthorized euid=%d", ErrPeerAuthFailed, id.EUID)
	}

	if cfg.HasPinnedCDHash {
		if info.cs_status_err != 0 {
			return PeerIdentity{}, fmt.Errorf("%w: csops status errno=%d", ErrPeerAuthFailed, int(info.cs_status_err))
		}
		if info.cdhash_err != 0 {
			return PeerIdentity{}, fmt.Errorf("%w: csops cdhash errno=%d", ErrPeerAuthFailed, int(info.cdhash_err))
		}
		required := uint32(info.cs_valid_mask | info.cs_runtime_mask)
		if (id.CSFlags & required) != required {
			return PeerIdentity{}, fmt.Errorf("%w: missing CS_VALID|CS_RUNTIME flags=0x%x", ErrPeerAuthFailed, id.CSFlags)
		}
		if (id.CSFlags & uint32(info.cs_debugged_mask)) != 0 {
			return PeerIdentity{}, fmt.Errorf("%w: peer is CS_DEBUGGED", ErrPeerAuthFailed)
		}
		if subtle.ConstantTimeCompare(id.CDHash[:], cfg.PinnedCDHash[:]) != 1 {
			return PeerIdentity{}, fmt.Errorf("%w: cdhash mismatch", ErrPeerAuthFailed)
		}
	}

	return id, nil
}
