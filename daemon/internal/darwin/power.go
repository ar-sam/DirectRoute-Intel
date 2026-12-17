package darwin

/*
#include "shim.h"
*/
import "C"
import (
	"errors"
	"sync"
)

type PowerEvent int

const (
	PowerWillSleep PowerEvent = C.DR_POWER_WILL_SLEEP
	PowerDidWake   PowerEvent = C.DR_POWER_DID_WAKE
)

var (
	powerMu      sync.RWMutex
	powerHandler func(PowerEvent)
)

//export drGoPowerEvent
func drGoPowerEvent(ev C.int) {
	powerMu.RLock()
	h := powerHandler
	powerMu.RUnlock()
	if h != nil {
		h(PowerEvent(ev))
	}
}

type PowerMonitor struct {
	started bool
	mu      sync.Mutex
}

func NewPowerMonitor(handler func(PowerEvent)) *PowerMonitor {
	powerMu.Lock()
	powerHandler = handler
	powerMu.Unlock()
	return &PowerMonitor{}
}

func (pm *PowerMonitor) Start() error {
	pm.mu.Lock()
	defer pm.mu.Unlock()
	if pm.started {
		return nil
	}
	if C.dr_power_start() != 0 {
		return errors.New("IORegisterForSystemPower failed")
	}
	pm.started = true
	return nil
}

func (pm *PowerMonitor) Stop() {
	pm.mu.Lock()
	defer pm.mu.Unlock()
	if !pm.started {
		return
	}
	C.dr_power_stop()
	pm.started = false
	powerMu.Lock()
	powerHandler = nil
	powerMu.Unlock()
}
