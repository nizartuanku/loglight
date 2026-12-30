package logingest

import (
	"context"
	"sync"
	"time"
)

// Engine runs a set of Sources concurrently and delivers every normalized Event
// to a single handler, in order per source. It tracks a per-source parse-rate so
// the dashboard can show ingest coverage honestly (like RuleHawk's unparsed
// finding). Sources can be added/removed while running — the pipeline
// reconfigures live.
type Engine struct {
	state   *engineState
	handler func(Event)

	// OnHealth, when set, is called after a source became unreadable for longer
	// than the grace period, and again when it is read once more. Ask Problem
	// for the reason. Set it before adding sources.
	OnHealth func(sourceID string)
	// Grace overrides how long a problem may last before it counts (tests).
	Grace time.Duration

	mu       sync.Mutex
	running  map[string]context.CancelFunc // sourceID → cancel
	problems map[string]*problem           // sourceID → why it is not being read
	baseCtx  context.Context
}

// NewEngine builds an engine that calls handler for every Event. handler must be
// fast and safe for concurrent calls (events arrive from many source goroutines).
func NewEngine(handler func(Event)) *Engine {
	return &Engine{
		state:    newEngineState(),
		handler:  handler,
		running:  map[string]context.CancelFunc{},
		problems: map[string]*problem{},
	}
}

// Start binds a base context; sources added later inherit cancellation from it.
func (e *Engine) Start(ctx context.Context) {
	e.mu.Lock()
	e.baseCtx = ctx
	e.mu.Unlock()
	go func() {
		<-ctx.Done()
		e.mu.Lock()
		for id, cancel := range e.running {
			cancel()
			delete(e.running, id)
		}
		e.mu.Unlock()
	}()
}

// Add registers and runs a source. Re-adding the same ID replaces the old one.
func (e *Engine) Add(s Source) {
	e.mu.Lock()
	base := e.baseCtx
	if base == nil {
		base = context.Background()
	}
	if cancel, ok := e.running[s.ID()]; ok {
		cancel() // replace an existing source of the same id
		delete(e.problems, s.ID())
	}
	ctx, cancel := context.WithCancel(base)
	e.running[s.ID()] = cancel
	e.mu.Unlock()

	go func() {
		emit := func(ev Event) {
			if ev.SourceID == "" {
				ev.SourceID = s.ID()
			}
			e.state.record(ev)
			e.handler(ev)
		}
		e.supervise(ctx, s, emit) // each source fails and recovers on its own
	}()
}

// Remove stops a source by id.
func (e *Engine) Remove(id string) {
	e.mu.Lock()
	if cancel, ok := e.running[id]; ok {
		cancel()
		delete(e.running, id)
	}
	delete(e.problems, id)
	e.mu.Unlock()
}

// ParseRate returns the parsed/total ratio for a source (1.0 if none seen).
func (e *Engine) ParseRate(id string) float64 { return e.state.ParseRate(id) }
