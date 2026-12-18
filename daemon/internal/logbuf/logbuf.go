package logbuf

import (
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

type Entry struct {
	ID        string `json:"id"`
	Timestamp string `json:"timestamp"`
	Level     string `json:"level"`
	Component string `json:"component"`
	Message   string `json:"message"`
}

type Buffer struct {
	mu      sync.Mutex
	entries []Entry
	cap     int
	seq     atomic.Uint64
}

func New(capacity int) *Buffer {
	if capacity <= 0 {
		capacity = 1000
	}
	return &Buffer{
		entries: make([]Entry, 0, capacity),
		cap:     capacity,
	}
}

func (b *Buffer) Logf(level, component, format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	id := b.seq.Add(1)
	e := Entry{
		ID:        fmt.Sprintf("%d", id),
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		Level:     level,
		Component: component,
		Message:   msg,
	}
	b.mu.Lock()
	if len(b.entries) >= b.cap {
		copy(b.entries, b.entries[1:])
		b.entries[len(b.entries)-1] = e
	} else {
		b.entries = append(b.entries, e)
	}
	b.mu.Unlock()
	if level == "WARN" || level == "ERROR" || component == "daemon" || component == "ipc" || component == "netcontrol" || component == "power" || component == "uninstall" {
		fmt.Fprintf(os.Stderr, "%s [%s] %s: %s\n", e.Timestamp, e.Level, e.Component, e.Message)
	}
}

func (b *Buffer) Info(component, format string, args ...any) {
	b.Logf("INFO", component, format, args...)
}

func (b *Buffer) Warn(component, format string, args ...any) {
	b.Logf("WARN", component, format, args...)
}

func (b *Buffer) Error(component, format string, args ...any) {
	b.Logf("ERROR", component, format, args...)
}

func (b *Buffer) Tail(limit int) []Entry {
	b.mu.Lock()
	defer b.mu.Unlock()
	if limit <= 0 || limit > len(b.entries) {
		limit = len(b.entries)
	}
	start := len(b.entries) - limit
	out := make([]Entry, limit)
	copy(out, b.entries[start:])
	return out
}
