package tx

import (
	"context"

	"github.com/google/uuid"

	"github.com/fheinonen/substate/v2/internal/store"
)

// EmitEvent persists a sensitive-masked AuditEvent to GraphStore and broadcasts it immediately
// to any in-process live SSE / terminal watch subscribers.
func (e *Engine) EmitEvent(ctx context.Context, ev store.AuditEvent) {
	if e == nil || e.Store == nil {
		return
	}
	if ev.EventID == "" {
		ev.EventID = "ev_" + uuid.NewString()[:10]
	}
	if ev.Timestamp == 0 {
		ev.Timestamp = e.now()
	}
	if ev.Severity == "" {
		ev.Severity = "info"
	}
	_ = e.Store.AppendAuditEvent(ctx, &ev)

	e.eventsMu.Lock()
	for ch := range e.subscribers {
		select {
		case ch <- ev:
		default:
			// Drop if subscriber buffer is full; SSE/watch also tails DB by seq so nothing is lost.
		}
	}
	e.eventsMu.Unlock()
}

// Subscribe registers an in-process real-time channel for zero-latency event delivery.
// Call the returned unsubscribe function when the client disconnects.
func (e *Engine) Subscribe() (<-chan store.AuditEvent, func()) {
	ch := make(chan store.AuditEvent, 128)
	e.eventsMu.Lock()
	if e.subscribers == nil {
		e.subscribers = make(map[chan store.AuditEvent]struct{})
	}
	e.subscribers[ch] = struct{}{}
	e.eventsMu.Unlock()

	return ch, func() {
		e.eventsMu.Lock()
		delete(e.subscribers, ch)
		e.eventsMu.Unlock()
	}
}

func shortDigest(d string) string {
	if len(d) <= 18 {
		return d
	}
	return d[:18] + "…"
}
