// Package live feeds the dashboard's Live page: a sampled view of the event
// stream as it arrives, plus every detection and incident the pipeline fires.
//
// It stores nothing beyond a small in-memory ring, and it never forwards log
// content. A message carries only the entities a wall screen may show: time,
// source name, source type, source address, destination port, auth outcome and
// action. The log message, the raw line, user names, host names and evidence
// stay on the server (see the tests, which feed marker strings through every
// such field and scan the stream for them).
package live

import (
	"encoding/json"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/nizartuanku/loglight/correlate"
	"github.com/nizartuanku/loglight/detect"
	"github.com/nizartuanku/loglight/logingest"
)

const (
	// DefaultCap is how many events per second are forwarded to viewers.
	DefaultCap = 30
	// MaxCap is the highest cap a caller may configure.
	MaxCap = 60
	// MaxSubscribers bounds concurrent viewers.
	MaxSubscribers = 4

	ringSize   = 64 // sampled events replayed to a new viewer
	keepSize   = 32 // detections and incidents replayed to a new viewer
	subBuffer  = 128
	maxSources = 256 // per-source counters kept; further sources count under "other"
	otherKey   = "other"
)

// Msg is one Server-Sent Event: a name and a JSON payload.
type Msg struct {
	Event string
	Data  []byte
}

type window struct {
	buckets [60]int32
}

func (w *window) sum() int {
	n := 0
	for _, b := range w.buckets {
		n += int(b)
	}
	return n
}

// Hub fans sampled events out to subscribers. All methods are safe for
// concurrent use. Tap is called from the ingest engine's delivery goroutine and
// never blocks: a subscriber that cannot keep up is dropped.
type Hub struct {
	mu      sync.Mutex
	now     func() time.Time
	cap     int
	tokens  float64
	lastTok time.Time

	sec     int64 // unix second the current bucket belongs to
	total   window
	drawn   window
	dets    window
	sources map[string]*window

	ring []Msg // recent sampled events
	keep []Msg // recent detections and incidents, kept apart so events cannot push them out
	subs map[chan Msg]struct{}
}

// New returns a hub that forwards at most perSecond events per second
// (DefaultCap when perSecond <= 0, clamped to MaxCap).
func New(perSecond int) *Hub {
	if perSecond <= 0 {
		perSecond = DefaultCap
	}
	if perSecond > MaxCap {
		perSecond = MaxCap
	}
	return &Hub{
		now:     time.Now,
		cap:     perSecond,
		tokens:  float64(perSecond),
		sources: map[string]*window{},
		subs:    map[chan Msg]struct{}{},
	}
}

// SetClock replaces the time source (tests).
func (h *Hub) SetClock(now func() time.Time) {
	h.mu.Lock()
	h.now = now
	h.lastTok = time.Time{}
	h.mu.Unlock()
}

// advance rolls the per-second buckets forward to t. Caller holds mu.
func (h *Hub) advance(t time.Time) int {
	s := t.Unix()
	if h.sec == 0 {
		h.sec = s
	}
	gap := s - h.sec
	if gap > 60 {
		gap = 60
	}
	for i := int64(1); i <= gap; i++ {
		idx := int((h.sec + i) % 60)
		h.total.buckets[idx] = 0
		h.drawn.buckets[idx] = 0
		h.dets.buckets[idx] = 0
		for _, w := range h.sources {
			w.buckets[idx] = 0
		}
	}
	if s > h.sec {
		h.sec = s
	}
	return int(h.sec % 60)
}

// T on every message is the arrival time on this server, not the time written
// in the log line: a syslog line carries no time zone, and the page only needs
// to know how long ago the hub saw it.
type evMsg struct {
	T      int64  `json:"t"`
	Src    string `json:"src"`
	Kind   string `json:"kind"`
	IP     string `json:"ip,omitempty"`
	Port   int    `json:"port,omitempty"`
	Auth   string `json:"auth,omitempty"`
	Action string `json:"action,omitempty"`
}

// Tap counts one normalised event and, within the per-second cap, forwards it.
func (h *Hub) Tap(e logingest.Event) {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.now()
	idx := h.advance(now)
	h.total.buckets[idx]++
	key := e.SourceID
	w, ok := h.sources[key]
	if !ok {
		if len(h.sources) >= maxSources {
			key = otherKey
			w = h.sources[key]
		}
		if w == nil {
			w = &window{}
			h.sources[key] = w
		}
	}
	w.buckets[idx]++

	if len(h.subs) == 0 {
		return
	}
	// Token bucket: refill by elapsed time, spend one per forwarded event.
	if !h.lastTok.IsZero() {
		h.tokens += now.Sub(h.lastTok).Seconds() * float64(h.cap)
		if h.tokens > float64(h.cap) {
			h.tokens = float64(h.cap)
		}
	}
	h.lastTok = now
	if h.tokens < 1 {
		return
	}
	h.tokens--
	h.drawn.buckets[idx]++
	h.send("ev", evMsg{
		T: now.UnixMilli(), Src: e.SourceID, Kind: string(e.Source),
		IP: e.SrcIP, Port: e.DstPort, Auth: string(e.Auth), Action: e.Action,
	})
}

type detMsg struct {
	T     int64  `json:"t"`
	Src   string `json:"src"`
	Rule  string `json:"rule"`
	Sev   string `json:"sev"`
	Actor string `json:"actor"`
	Count int    `json:"count,omitempty"`
}

// Detection forwards a fired detection. Never sampled.
func (h *Hub) Detection(sourceID string, d detect.Detection) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.dets.buckets[h.advance(h.now())]++
	h.send("det", detMsg{
		T: h.now().UnixMilli(), Src: sourceID, Rule: string(d.Kind),
		Sev: string(d.Severity), Actor: publicActor(d.Actor), Count: d.Count,
	})
}

type incMsg struct {
	T      int64    `json:"t"`
	Src    string   `json:"src"`
	Sev    string   `json:"sev"`
	Actor  string   `json:"actor"`
	Stages []string `json:"stages"`
}

// Incident forwards a correlated incident. Never sampled.
func (h *Hub) Incident(sourceID string, inc correlate.Incident) {
	h.mu.Lock()
	defer h.mu.Unlock()
	stages := make([]string, 0, len(inc.Members))
	for _, m := range inc.Members {
		stages = append(stages, m.Stage)
	}
	if len(stages) == 0 {
		stages = append(stages, inc.Stages...)
	}
	h.send("inc", incMsg{
		T: h.now().UnixMilli(), Src: sourceID, Sev: inc.Severity,
		Actor: publicActor(inc.Actor), Stages: stages,
	})
}

// publicActor keeps an address as it is and hides anything else: the pipeline
// keys an actor on "user:<name>" or a host name when a line has no address.
func publicActor(a string) string {
	switch {
	case a == "":
		return "unknown"
	case strings.HasPrefix(a, "user:"):
		return "a user account"
	case net.ParseIP(a) == nil:
		return "a host"
	}
	return a
}

type statsMsg struct {
	PerMin    int            `json:"per_min"`
	DetPerMin int            `json:"det_per_min"`
	Sampled   int            `json:"sampled_1_in"`
	Cap       int            `json:"cap"`
	Sources   map[string]int `json:"sources"`
	Viewers   int            `json:"viewers"`
	ServerNow int64          `json:"now"`
}

// Stats builds the once-a-second summary. Exposed for tests and for Run.
func (h *Hub) Stats() Msg {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.statsLocked()
}

func (h *Hub) statsLocked() Msg {
	now := h.now()
	h.advance(now)
	src := make(map[string]int, len(h.sources))
	for k, w := range h.sources {
		src[k] = w.sum()
	}
	// Ratio over the last full second, so the label follows the current rate.
	prev := int((h.sec + 59) % 60)
	seen, drawn := int(h.total.buckets[prev]), int(h.drawn.buckets[prev])
	ratio := 1
	if drawn > 0 && seen > drawn {
		ratio = (seen + drawn/2) / drawn
	}
	b, _ := json.Marshal(statsMsg{
		PerMin: h.total.sum(), DetPerMin: h.dets.sum(), Sampled: ratio, Cap: h.cap, Sources: src,
		Viewers: len(h.subs), ServerNow: now.UnixMilli(),
	})
	return Msg{Event: "stats", Data: b}
}

// Run emits a stats message every second while there are viewers, until stop
// is closed.
func (h *Hub) Run(stop <-chan struct{}) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			h.mu.Lock()
			if len(h.subs) > 0 {
				h.broadcast(h.statsLocked(), false)
			}
			h.mu.Unlock()
		}
	}
}

// send marshals and broadcasts, keeping the message in the replay ring.
// Caller holds mu.
func (h *Hub) send(event string, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		return
	}
	h.broadcast(Msg{Event: event, Data: b}, true)
}

func (h *Hub) broadcast(m Msg, keep bool) {
	if keep {
		if m.Event == "ev" {
			h.ring = pushBounded(h.ring, m, ringSize)
		} else {
			h.keep = pushBounded(h.keep, m, keepSize)
		}
	}
	for ch := range h.subs {
		select {
		case ch <- m:
		default:
			// A viewer that cannot keep up is dropped, never waited for.
			delete(h.subs, ch)
			close(ch)
		}
	}
}

func pushBounded(r []Msg, m Msg, max int) []Msg {
	if len(r) >= max {
		copy(r, r[1:])
		r = r[:max-1]
	}
	return append(r, m)
}

// Subscribe registers a viewer. It returns the channel to read from, already
// holding the current stats and the replay ring, and a function that
// unregisters. ok is false when MaxSubscribers viewers are connected.
func (h *Hub) Subscribe() (ch <-chan Msg, cancel func(), ok bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.subs) >= MaxSubscribers {
		return nil, func() {}, false
	}
	c := make(chan Msg, subBuffer+ringSize+keepSize+1)
	c <- h.statsLocked()
	for _, m := range h.keep {
		c <- m
	}
	for _, m := range h.ring {
		c <- m
	}
	h.subs[c] = struct{}{}
	return c, func() {
		h.mu.Lock()
		if _, live := h.subs[c]; live {
			delete(h.subs, c)
			close(c)
		}
		h.mu.Unlock()
	}, true
}

// Subscribers reports how many viewers are connected.
func (h *Hub) Subscribers() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.subs)
}
