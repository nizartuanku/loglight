package logingest

import (
	"context"
	"sort"
	"strings"
	"sync"
	"time"
)

// A source nobody can read looks exactly like a quiet one: no events, no
// findings. This file keeps the difference. Every source is either being read
// or has a reason why not, and a source that stops is started again.

const (
	// defaultGrace is how long a source may be unreadable before it is said:
	// long enough for a log rotation or a service restart, short enough that
	// nobody waits a minute for the answer.
	defaultGrace = 10 * time.Second
	// settle is how long a source without its own health signal must keep
	// running to count as working.
	settle       = 2 * time.Second
	restartFirst = 5 * time.Second
	restartMax   = time.Minute
)

// healthSetter is a source that reports its own health while Run keeps going
// (a file that is missing right now, a port that is taken right now). "" means
// it is being read.
type healthSetter interface{ setHealth(func(problem string)) }

type problem struct {
	reason string
	since  time.Time
	told   bool
}

// Problem returns why a source is not being read, or "" when it is. A problem
// younger than the grace period is not mentioned.
func (e *Engine) Problem(id string) string {
	e.mu.Lock()
	defer e.mu.Unlock()
	if p := e.problems[id]; p != nil && p.told {
		return p.reason
	}
	return ""
}

func (e *Engine) grace() time.Duration {
	if e.Grace > 0 {
		return e.Grace
	}
	return defaultGrace
}

// setProblem records a source's health and calls OnHealth when what Problem
// answers has changed.
func (e *Engine) setProblem(ctx context.Context, id, reason string) {
	e.mu.Lock()
	if ctx.Err() != nil {
		e.mu.Unlock()
		return // removed or replaced; its last words are not news
	}
	p := e.problems[id]
	switch {
	case reason == "" && p == nil:
		e.mu.Unlock()
		return
	case reason == "":
		delete(e.problems, id)
		e.mu.Unlock()
		if p.told {
			e.healthChanged(id)
		}
		return
	case p != nil:
		p.reason = reason
		e.mu.Unlock()
		return
	}
	p = &problem{reason: reason, since: time.Now()}
	e.problems[id] = p
	e.mu.Unlock()

	go func() {
		select {
		case <-ctx.Done():
			return
		case <-time.After(e.grace()):
		}
		e.mu.Lock()
		still := e.problems[id] == p
		if still {
			p.told = true
		}
		e.mu.Unlock()
		if still {
			e.healthChanged(id)
		}
	}()
}

func (e *Engine) healthChanged(id string) {
	if e.OnHealth != nil {
		e.OnHealth(id)
	}
}

// supervise keeps one source running until ctx ends: a reader that stops (a
// container that restarts, a journal that rotates away) is started again
// instead of staying silent for good.
func (e *Engine) supervise(ctx context.Context, s Source, emit func(Event)) {
	hs, reports := s.(healthSetter)
	if reports {
		hs.setHealth(func(reason string) { e.setProblem(ctx, s.ID(), reason) })
	}
	wait := restartFirst
	for {
		started := time.Now()
		done := make(chan error, 1)
		go func() { done <- s.Run(ctx, emit) }()
		var err error
		if reports {
			err = <-done
		} else {
			select {
			case err = <-done:
			case <-time.After(settle):
				e.setProblem(ctx, s.ID(), "")
				err = <-done
			}
		}
		if ctx.Err() != nil {
			return
		}
		reason := "the source ended; it is started again"
		if err != nil {
			reason = err.Error()
		}
		e.setProblem(ctx, s.ID(), reason)
		if time.Since(started) > restartMax {
			wait = restartFirst
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		if wait *= 2; wait > restartMax {
			wait = restartMax
		}
	}
}

// parts joins the health of the listeners behind one source, so a syslog
// source whose TCP port is taken still reads UDP and still says so.
type parts struct {
	mu     sync.Mutex
	bad    map[string]string
	report func(string)
}

func (p *parts) set(name string, err error) {
	if p.report == nil {
		return
	}
	p.mu.Lock()
	if p.bad == nil {
		p.bad = map[string]string{}
	}
	if err == nil {
		delete(p.bad, name)
	} else {
		p.bad[name] = err.Error()
	}
	all := make([]string, 0, len(p.bad))
	for _, r := range p.bad {
		all = append(all, r)
	}
	p.mu.Unlock()
	sort.Strings(all)
	p.report(strings.Join(all, "; "))
}
