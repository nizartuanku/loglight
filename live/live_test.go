package live

import (
	"bufio"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/nizartuanku/loglight/correlate"
	"github.com/nizartuanku/loglight/detect"
	"github.com/nizartuanku/loglight/logingest"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func newHub(perSec int) (*Hub, *clock) {
	c := &clock{t: time.Unix(1_800_000_000, 0)}
	h := New(perSec)
	h.SetClock(c.now)
	return h, c
}

func ev(src string) logingest.Event {
	return logingest.Event{Timestamp: time.Unix(1_800_000_000, 0), Source: logingest.SourceSyslog, SourceID: src, SrcIP: "198.51.100.23", DstPort: 22, Auth: logingest.AuthFailure, Parsed: true}
}

func drain(ch <-chan Msg) []Msg {
	var out []Msg
	for {
		select {
		case m, ok := <-ch:
			if !ok {
				return out
			}
			out = append(out, m)
		default:
			return out
		}
	}
}

func count(ms []Msg, event string) int {
	n := 0
	for _, m := range ms {
		if m.Event == event {
			n++
		}
	}
	return n
}

func TestSamplerNeverExceedsCap(t *testing.T) {
	h, c := newHub(30)
	ch, cancel, ok := h.Subscribe()
	if !ok {
		t.Fatal("subscribe refused")
	}
	defer cancel()
	drain(ch)
	// Ten seconds at 2,000 events/s, spread evenly inside each second.
	for s := 0; s < 10; s++ {
		for i := 0; i < 2000; i++ {
			c.t = c.t.Add(500 * time.Microsecond)
			h.Tap(ev("fw"))
		}
		got := count(drain(ch), "ev")
		// One second of refill plus, in the first second only, the initial burst.
		limit := 30
		if s == 0 {
			limit = 60
		}
		if got > limit+1 {
			t.Fatalf("second %d: %d events forwarded, cap is %d", s, got, limit)
		}
		if got == 0 {
			t.Fatalf("second %d: nothing forwarded", s)
		}
	}
}

func TestCountersAreExactWhileSampling(t *testing.T) {
	h, c := newHub(30)
	_, cancel, _ := h.Subscribe()
	defer cancel()
	for i := 0; i < 5000; i++ {
		c.t = c.t.Add(time.Millisecond)
		h.Tap(ev("fw"))
	}
	st := string(h.Stats().Data)
	if !strings.Contains(st, `"per_min":5000`) || !strings.Contains(st, `"fw":5000`) {
		t.Fatalf("counters are not exact: %s", st)
	}
	if strings.Contains(st, `"sampled_1_in":1,`) {
		t.Fatalf("sampling ratio should be above 1 at 1,000 events/s: %s", st)
	}
}

func TestCountersWorkWithNoViewer(t *testing.T) {
	h, c := newHub(30)
	for i := 0; i < 120; i++ {
		c.t = c.t.Add(10 * time.Millisecond)
		h.Tap(ev("fw"))
	}
	if st := string(h.Stats().Data); !strings.Contains(st, `"per_min":120`) {
		t.Fatalf("events arriving with no viewer were not counted: %s", st)
	}
}

func TestWindowForgetsAfterAMinute(t *testing.T) {
	h, c := newHub(30)
	h.Tap(ev("fw"))
	c.t = c.t.Add(61 * time.Second)
	if st := string(h.Stats().Data); !strings.Contains(st, `"per_min":0`) {
		t.Fatalf("an event older than a minute is still counted: %s", st)
	}
}

func TestDetectionsAndIncidentsAreNeverSampled(t *testing.T) {
	h, c := newHub(1)
	ch, cancel, _ := h.Subscribe()
	defer cancel()
	drain(ch)
	for i := 0; i < 50; i++ {
		c.t = c.t.Add(time.Millisecond)
		h.Tap(ev("fw")) // exhausts the event budget
		h.Detection("fw", detect.Detection{Kind: detect.KindBruteForce, Severity: detect.SevHigh, Actor: "198.51.100.23", LastAt: c.t})
	}
	h.Incident("fw", correlate.Incident{Severity: "critical", Actor: "198.51.100.23", Members: []correlate.Member{{Stage: "scan"}, {Stage: "brute_force"}, {Stage: "success"}}, LastAt: c.t})
	ms := drain(ch)
	if got := count(ms, "det"); got != 50 {
		t.Fatalf("%d of 50 detections forwarded", got)
	}
	if st := string(h.Stats().Data); !strings.Contains(st, `"det_per_min":50`) {
		t.Fatalf("detection counter is not exact: %s", st)
	}
	if got := count(ms, "inc"); got != 1 {
		t.Fatalf("%d of 1 incidents forwarded", got)
	}
	if got := count(ms, "ev"); got > 2 {
		t.Fatalf("event cap of 1/s not applied: %d forwarded", got)
	}
}

// A viewer that never reads must not stall the pipeline, and is dropped.
func TestStalledViewerIsDroppedAndTapDoesNotBlock(t *testing.T) {
	h, c := newHub(60)
	ch, cancel, _ := h.Subscribe()
	defer cancel()
	done := make(chan struct{})
	go func() {
		for i := 0; i < 5000; i++ {
			c.t = c.t.Add(20 * time.Millisecond)
			h.Tap(ev("fw"))
			h.Detection("fw", detect.Detection{Kind: detect.KindScan, Actor: "198.51.100.23", LastAt: c.t})
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Tap blocked on a viewer that does not read")
	}
	if h.Subscribers() != 0 {
		t.Fatal("stalled viewer was not dropped")
	}
	for range ch { // closed after the buffered messages
	}
}

func TestViewerLimit(t *testing.T) {
	h, _ := newHub(30)
	for i := 0; i < MaxSubscribers; i++ {
		if _, _, ok := h.Subscribe(); !ok {
			t.Fatalf("viewer %d refused", i+1)
		}
	}
	if _, _, ok := h.Subscribe(); ok {
		t.Fatalf("viewer %d accepted, limit is %d", MaxSubscribers+1, MaxSubscribers)
	}
}

func TestNewViewerGetsReplay(t *testing.T) {
	h, c := newHub(30)
	first, cancel, _ := h.Subscribe()
	h.Detection("fw", detect.Detection{Kind: detect.KindBeacon, Actor: "10.20.4.17", LastAt: c.t})
	// A busy minute of events must not push the detection out of the replay.
	for i := 0; i < 2000; i++ {
		c.t = c.t.Add(30 * time.Millisecond)
		h.Tap(ev("fw"))
		if i%50 == 0 {
			for len(first) > 0 {
				<-first
			}
		}
	}
	cancel()
	for range first {
	}
	ch, cancel2, _ := h.Subscribe()
	defer cancel2()
	ms := drain(ch)
	if count(ms, "stats") != 1 || count(ms, "det") != 1 {
		t.Fatalf("a new viewer should get stats and the earlier detection, got %d stats and %d detections", count(ms, "stats"), count(ms, "det"))
	}
	if n := count(ms, "ev"); n == 0 || n > ringSize {
		t.Fatalf("replay should hold up to %d recent events, got %d", ringSize, n)
	}
}

// Log content must never reach the stream. Every field that can hold it is
// filled with a marker; the whole stream is then scanned.
func TestNoLogContentInStream(t *testing.T) {
	const mark = "SECRET-MARKER"
	h, c := newHub(60)
	ch, cancel, _ := h.Subscribe()
	defer cancel()
	e := ev("fw")
	e.Message, e.Raw, e.User, e.Host, e.App = mark+"-msg", mark+"-raw", mark+"-user", mark+"-host", mark+"-app"
	e.VendorRule, e.BytesOut = mark+"-rule", 987654321
	h.Tap(e)
	for _, actor := range []string{"198.51.100.23", "user:" + mark, mark + "-hostname", ""} {
		h.Detection("fw", detect.Detection{
			Kind: detect.KindNewAdmin, Severity: detect.SevHigh, Actor: actor, Target: mark + "-target",
			User: mark + "-user", Title: mark + "-title", Detail: mark + "-detail",
			Evidence: []string{mark + "-evidence"}, Key: mark + "-key", LastAt: c.t,
		})
		h.Incident("fw", correlate.Incident{
			Severity: "critical", Actor: actor, Target: mark + "-target", Title: mark + "-title", Detail: mark + "-detail",
			Members: []correlate.Member{{Stage: "success", Note: mark + "-note"}}, Key: mark + "-key", LastAt: c.t,
		})
	}
	ms := append(drain(ch), h.Stats())
	if len(ms) < 9 {
		t.Fatalf("expected the event, 4 detections and 4 incidents, got %d messages", len(ms))
	}
	for _, m := range ms {
		if strings.Contains(string(m.Data), mark) || strings.Contains(string(m.Data), "987654321") {
			t.Fatalf("log content leaked into a %q message: %s", m.Event, m.Data)
		}
	}
}

// Messages carry the arrival time, so a log line stamped in another time zone
// (or with a wrong clock) is still drawn as "just now".
func TestMessagesCarryArrivalTime(t *testing.T) {
	h, c := newHub(30)
	ch, cancel, _ := h.Subscribe()
	defer cancel()
	drain(ch)
	e := ev("fw")
	e.Timestamp = c.t.Add(-7 * time.Hour)
	h.Tap(e)
	h.Detection("fw", detect.Detection{Kind: detect.KindScan, Actor: "198.51.100.23", LastAt: c.t.Add(9 * time.Hour)})
	for _, m := range drain(ch) {
		if !strings.Contains(string(m.Data), `"t":1800000000000`) {
			t.Fatalf("%s message does not carry the arrival time: %s", m.Event, m.Data)
		}
	}
}

func TestPublicActor(t *testing.T) {
	for in, want := range map[string]string{
		"198.51.100.23": "198.51.100.23", "2001:db8::1": "2001:db8::1",
		"user:alice": "a user account", "srv-db01": "a host", "cafe": "a host", "": "unknown",
	} {
		if got := publicActor(in); got != want {
			t.Errorf("publicActor(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSourceCountersAreBounded(t *testing.T) {
	h, c := newHub(30)
	for i := 0; i < maxSources+50; i++ {
		c.t = c.t.Add(time.Millisecond)
		h.Tap(ev("src-" + strings.Repeat("x", i%7) + string(rune('a'+i%26)) + time.Duration(i).String()))
	}
	h.mu.Lock()
	n := len(h.sources)
	h.mu.Unlock()
	if n > maxSources+1 {
		t.Fatalf("%d source counters kept, bound is %d plus %q", n, maxSources, otherKey)
	}
}

func TestSSE(t *testing.T) {
	h, c := newHub(30)
	srv := httptest.NewServer(h)
	defer srv.Close()
	ctx, stop := context.WithTimeout(context.Background(), 5*time.Second)
	defer stop()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if ct := res.Header.Get("Content-Type"); ct != "text/event-stream" {
		t.Fatalf("Content-Type %q", ct)
	}
	h.Detection("fw", detect.Detection{Kind: detect.KindScan, Severity: detect.SevMedium, Actor: "198.51.100.23", LastAt: c.t})
	sc := bufio.NewScanner(res.Body)
	var sawStats, sawDet bool
	for sc.Scan() && !(sawStats && sawDet) {
		switch sc.Text() {
		case "event: stats":
			sawStats = true
		case "event: det":
			sawDet = true
		}
	}
	if !sawStats || !sawDet {
		t.Fatalf("stream missing messages: stats=%v det=%v", sawStats, sawDet)
	}
}

func TestSSERefusesFifthViewer(t *testing.T) {
	h, _ := newHub(30)
	for i := 0; i < MaxSubscribers; i++ {
		h.Subscribe()
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/loglight/live", nil))
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("status %d, want 429", rec.Code)
	}
}

func BenchmarkTapNoViewer(b *testing.B) {
	h := New(30)
	e := ev("fw")
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		h.Tap(e)
	}
}

func BenchmarkTapOneViewer(b *testing.B) {
	h := New(30)
	ch, cancel, _ := h.Subscribe()
	defer cancel()
	go func() {
		for range ch {
		}
	}()
	e := ev("fw")
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		h.Tap(e)
	}
}
