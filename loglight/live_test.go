package loglight

import (
	"strings"
	"testing"
	"time"

	"github.com/nizartuanku/loglight/correlate"
	"github.com/nizartuanku/loglight/detect"
	"github.com/nizartuanku/loglight/live"
	"github.com/nizartuanku/loglight/logingest"
	"github.com/nizartuanku/loglight/store"
)

// The Live page must see what the pipeline does: every event tapped, each
// detection, and the incident once the chain closes.
func TestPipelineFeedsLiveHub(t *testing.T) {
	ls, fs := NewMemStore(), store.NewMemStore()
	ls.PutSource(SourceConfig{Name: "fw", Type: "syslog", Enabled: true})
	hub := live.New(60)
	ch, cancel, ok := hub.Subscribe()
	if !ok {
		t.Fatal("subscribe refused")
	}
	defer cancel()
	p := &Pipeline{
		Detect: detect.NewEngine(detect.Config{BruteFailures: 3, BruteWindow: time.Minute, ScanPorts: 3, ScanWindow: time.Minute}),
		Corr:   correlate.New(10*time.Minute, 15*time.Minute),
		Log:    ls, Store: fs, Live: hub,
	}
	for port := 20; port < 23; port++ {
		p.Handle(logingest.Event{Timestamp: t0, SourceID: "fw", SrcIP: "203.0.113.9", DstPort: port, Host: "web01", Raw: "deny"})
	}
	for i := 0; i < 3; i++ {
		p.Handle(logingest.Event{Timestamp: t0.Add(time.Duration(30+i) * time.Second), SourceID: "fw",
			Auth: logingest.AuthFailure, SrcIP: "203.0.113.9", Host: "web01", App: "sshd", Raw: "Failed password"})
	}
	p.Handle(logingest.Event{Timestamp: t0.Add(40 * time.Second), SourceID: "fw", Auth: logingest.AuthSuccess,
		SrcIP: "203.0.113.9", Host: "web01", User: "root", App: "sshd", Raw: "Accepted password for root"})

	got := map[string]int{}
	var all strings.Builder
	for {
		select {
		case m := <-ch:
			got[m.Event]++
			all.WriteString(m.Event + " " + string(m.Data) + "\n")
			continue
		default:
		}
		break
	}
	if got["ev"] != 7 {
		t.Errorf("%d of 7 events reached the hub", got["ev"])
	}
	if got["det"] < 2 {
		t.Errorf("expected the scan and brute-force detections, got %d", got["det"])
	}
	if got["inc"] != 1 {
		t.Errorf("expected one incident, got %d", got["inc"])
	}
	s := all.String()
	for _, want := range []string{`"rule":"scan"`, `"rule":"brute_force"`, `"success"`, `"actor":"203.0.113.9"`} {
		if !strings.Contains(s, want) {
			t.Errorf("stream is missing %s:\n%s", want, s)
		}
	}
	for _, leak := range []string{"root", "web01", "Accepted password", "Failed password"} {
		if strings.Contains(s, leak) {
			t.Errorf("log content %q leaked into the stream:\n%s", leak, s)
		}
	}
}
