package live

import (
	"fmt"
	"net/http"
	"time"
)

// ServeHTTP streams the hub as Server-Sent Events. It answers 429 when
// MaxSubscribers viewers are already connected.
func (h *Hub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	ch, cancel, ok := h.Subscribe()
	if !ok {
		w.Header().Set("Retry-After", "30")
		http.Error(w, fmt.Sprintf("the Live page already has %d viewers", MaxSubscribers), http.StatusTooManyRequests)
		return
	}
	defer cancel()

	hd := w.Header()
	hd.Set("Content-Type", "text/event-stream")
	hd.Set("Cache-Control", "no-store")
	hd.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	fl.Flush()

	beat := time.NewTicker(15 * time.Second)
	defer beat.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case m, open := <-ch:
			if !open {
				// Dropped for falling behind; the browser reconnects by itself.
				return
			}
			if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", m.Event, m.Data); err != nil {
				return
			}
			// Drain what is already queued before flushing once.
			for n := len(ch); n > 0; n-- {
				m, open = <-ch
				if !open {
					fl.Flush()
					return
				}
				fmt.Fprintf(w, "event: %s\ndata: %s\n\n", m.Event, m.Data)
			}
			fl.Flush()
		case <-beat.C:
			if _, err := fmt.Fprint(w, ": keep-alive\n\n"); err != nil {
				return
			}
			fl.Flush()
		}
	}
}
