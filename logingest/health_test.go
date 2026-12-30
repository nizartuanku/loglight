package logingest

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func until(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(9 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("timed out waiting for: %s", what)
}

type collected struct {
	mu sync.Mutex
	ev []Event
}

func (c *collected) add(e Event) { c.mu.Lock(); c.ev = append(c.ev, e); c.mu.Unlock() }
func (c *collected) n() int      { c.mu.Lock(); defer c.mu.Unlock(); return len(c.ev) }

func startEngine(t *testing.T) (*Engine, *collected, func() int) {
	t.Helper()
	var got collected
	var mu sync.Mutex
	calls := 0
	e := NewEngine(got.add)
	e.Grace = 50 * time.Millisecond
	e.OnHealth = func(string) { mu.Lock(); calls++; mu.Unlock() }
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	e.Start(ctx)
	return e, &got, func() int { mu.Lock(); defer mu.Unlock(); return calls }
}

// Up to 0.3.1 a missing log file was indistinguishable from a quiet one.
func TestHealth_MissingFileIsSaidAndClears(t *testing.T) {
	path := filepath.Join(t.TempDir(), "auth.log")
	e, got, calls := startEngine(t)
	e.Add(&FileSource{SourceID: "auth", Path: path, Poll: 10 * time.Millisecond})
	until(t, "a reason", func() bool { return strings.Contains(e.Problem("auth"), "no such file") })
	if calls() != 1 {
		t.Fatalf("OnHealth called %d times, want 1", calls())
	}
	// The file appears with a line already in it: that line is new to us.
	if err := os.WriteFile(path, []byte("Failed password for admin from 203.0.113.9 port 1 ssh2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	until(t, "recovery", func() bool { return e.Problem("auth") == "" && calls() == 2 })
	until(t, "the first line of the new file", func() bool { return got.n() == 1 })
}

// A rotation leaves the path empty for a moment. That is not worth an alert.
func TestHealth_ShortGapStaysQuiet(t *testing.T) {
	path := filepath.Join(t.TempDir(), "auth.log")
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	e, got, calls := startEngine(t)
	e.Grace = 2 * time.Second
	e.Add(&FileSource{SourceID: "auth", Path: path, Poll: 10 * time.Millisecond})
	time.Sleep(50 * time.Millisecond)
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(60 * time.Millisecond)
	if err := os.WriteFile(path, []byte("one\ntwo\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Lines written before the reader noticed the new file were lost up to 0.3.1.
	until(t, "both lines of the rotated-in file", func() bool { return got.n() == 2 })
	if calls() != 0 || e.Problem("auth") != "" {
		t.Fatalf("a rotation raised an alarm: %d calls, %q", calls(), e.Problem("auth"))
	}
}

func TestHealth_TakenPortIsSaidAndUDPKeepsWorking(t *testing.T) {
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	udp := pc.LocalAddr().String()
	pc.Close()

	e, got, _ := startEngine(t)
	e.Add(&SyslogSource{SourceID: "net", UDPAddr: udp, TCPAddr: busy.Addr().String()})
	until(t, "a reason", func() bool { return strings.Contains(e.Problem("net"), "address already in use") })
	c, err := net.Dial("udp", udp)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	until(t, "a UDP event", func() bool { c.Write([]byte("<38>hello")); return got.n() > 0 })
	busy.Close()
	until(t, "the TCP port to be picked up", func() bool { return e.Problem("net") == "" })
}

// A reader that ends (docker logs -f after a container restart) used to stay
// dead until Loglight itself was restarted.
func TestHealth_EndedCommandIsStartedAgain(t *testing.T) {
	e, got, _ := startEngine(t)
	e.Add(&CommandSource{SourceID: "c", Kind: SourceDocker, Name: "echo", Args: []string{"line"}})
	until(t, "a second run", func() bool { return got.n() >= 2 })
	e.Add(&CommandSource{SourceID: "x", Kind: SourceDocker, Name: "no-such-binary-here"})
	until(t, "a reason", func() bool { return strings.Contains(e.Problem("x"), "no-such-binary-here") })
	e.Remove("x")
	if e.Problem("x") != "" {
		t.Fatal("a removed source keeps a problem")
	}
}
