package darwin

/*
#include "shim.h"
*/
import "C"
import (
	"errors"
	"sync"
)

var (
	netwatchMu      sync.RWMutex
	netwatchHandler func()
)

//export drGoNetConfigChanged
func drGoNetConfigChanged() {
	netwatchMu.RLock()
	h := netwatchHandler
	netwatchMu.RUnlock()
	if h != nil {
		h()
	}
}

type NetConfigMonitor struct {
	mu      sync.Mutex
	started bool
}

func NewNetConfigMonitor(handler func()) *NetConfigMonitor {
	netwatchMu.Lock()
	netwatchHandler = handler
	netwatchMu.Unlock()
	return &NetConfigMonitor{}
}

func (m *NetConfigMonitor) Start() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.started {
		return nil
	}
	if C.dr_netwatch_start() != 0 {
		return errors.New("SCDynamicStore netwatch start failed")
	}
	m.started = true
	return nil
}

func (m *NetConfigMonitor) Stop() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.started {
		return
	}
	C.dr_netwatch_stop()
	m.started = false
	netwatchMu.Lock()
	netwatchHandler = nil
	netwatchMu.Unlock()
}
