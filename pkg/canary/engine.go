package canary

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"sync"
	"time"

	"internal/sync-mesh/pkg/evasion"
)

// Resolver is the minimal DoH lookup the self-check needs, injected so pkg/canary
// stays decoupled from pkg/resolver (and testable with a fake). *resolver.DoHResolver
// satisfies it. nil disables the DoH interception check.
type Resolver interface {
	LookupHost(ctx context.Context, host string) ([]string, error)
}

// AlarmFunc raises a trip on the mesh alarm plane. The rascal wires
// node.AlarmGossip.Raise here. A non-nil error means the alarm could not be sent
// (link down) — logged, non-fatal: a canary that can't phone home is still worth
// reacting to locally.
type AlarmFunc func(TripEvent) error

// ReactFunc applies the LOCAL side of a reaction. Only self-scrub has a local
// rascal action (notify is the alarm itself; morph is operator-driven via the
// controller's burn handler), so the Engine invokes it only when the reaction
// includes Scrub. The rascal wires its shutdown/scrub here.
type ReactFunc func(TripEvent)

// Engine runs the mesh-native self-defense loop (variants V3 + V4) inside the
// agent: it evaluates the enabled tripwires, and on a NEW trip raises a sealed
// alarm on the mesh and applies the configured local reaction. It fires each
// distinct trip once (a burned environment stays burned — no alarm spam).
type Engine struct {
	cfg   Config
	alarm AlarmFunc
	react ReactFunc
	doh   Resolver
	now   func() time.Time

	mu      sync.Mutex
	tripped map[string]bool       // reason:token → already fired
	baseln  map[string]honeyState // honeyfile token id → planted baseline
	planted []string              // honeyfile paths we created (for cleanup)
}

// NewEngine builds an Engine. alarm/react/doh may be nil (nil alarm → local-only;
// nil react → no local reaction; nil doh → skip the DoH check).
func NewEngine(cfg Config, alarm AlarmFunc, react ReactFunc, doh Resolver) *Engine {
	return &Engine{
		cfg:     cfg,
		alarm:   alarm,
		react:   react,
		doh:     doh,
		now:     time.Now,
		tripped: map[string]bool{},
		baseln:  map[string]honeyState{},
	}
}

// Armed reports whether this Engine has any self-check work to do.
func (e *Engine) Armed() bool { return e.cfg.SelfCheck.Enabled && e.cfg.Enabled() }

// Run blocks, running the self-check loop until ctx is cancelled. It plants any
// honeyfiles, runs an immediate first pass (a sandbox/analyst box should trip
// promptly, before the operator ever interacts), then re-checks every
// SelfCheck.Interval() seconds. No-op if self-check is disabled.
func (e *Engine) Run(ctx context.Context) {
	if !e.Armed() {
		return
	}
	if e.cfg.SelfCheck.Honeyfiles {
		e.plantHoneyfiles()
	}
	e.CheckOnce(ctx)
	t := time.NewTicker(time.Duration(e.cfg.SelfCheck.Interval()) * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			e.CheckOnce(ctx)
		}
	}
}

// CheckOnce runs one pass of the enabled tripwires and fires any NEW trips.
// Returns the trips it fired this pass (empty on a clean pass). Safe to call
// directly in tests.
func (e *Engine) CheckOnce(ctx context.Context) []TripEvent {
	if !e.Armed() {
		return nil
	}
	var fired []TripEvent
	add := func(t *TripEvent) {
		if t == nil {
			return
		}
		if e.fire(*t) {
			fired = append(fired, *t)
		}
	}

	// Out-of-scope: the host fails the baked keying rules → not the target.
	add(e.cfg.EvaluateKeying(e.now()))

	// Debugger attached.
	if e.cfg.SelfCheck.Debugger {
		if dbg, ok := evasion.DebuggerPresent(); ok && dbg {
			t := NewTrip(e.cfg.BuildID, SourceSelf, ReasonDebugger, "", "debugger/tracer attached", e.now())
			add(&t)
		}
	}

	// Sandbox/VM heuristics.
	if e.cfg.SelfCheck.Sandbox {
		if hit, detail := sandboxIndicators(); hit {
			t := NewTrip(e.cfg.BuildID, SourceSelf, ReasonSandbox, "", detail, e.now())
			add(&t)
		}
	}

	// DoH interception: a fake sandbox resolver answers a guaranteed-NXDOMAIN name.
	if e.cfg.SelfCheck.DoHSelfCheck && e.doh != nil {
		if hit, detail := e.dohInterception(ctx); hit {
			t := NewTrip(e.cfg.BuildID, SourceSelf, ReasonDoH, "", detail, e.now())
			add(&t)
		}
	}

	// Honeyfiles tampered/accessed.
	if e.cfg.SelfCheck.Honeyfiles {
		for _, tr := range e.honeyTrips() {
			t := tr
			add(&t)
		}
	}
	return fired
}

// fire dedupes, stamps the reaction, raises the alarm and applies the local
// reaction. It returns true if this trip was newly fired (false if a duplicate).
func (e *Engine) fire(t TripEvent) bool {
	key := t.Reason
	if t.TokenID != "" {
		key = t.Reason + ":" + t.TokenID
	}
	e.mu.Lock()
	if e.tripped[key] {
		e.mu.Unlock()
		return false
	}
	e.tripped[key] = true
	e.mu.Unlock()

	react := e.cfg.Reaction.Normalize()
	t.Reaction = react.String()

	if e.alarm != nil {
		_ = e.alarm(t) // best-effort; a link-down alarm is logged by the caller
	}
	if react.Scrub && e.react != nil {
		e.react(t)
	}
	return true
}

// dohInterception resolves a guaranteed-nonexistent name (RFC 2606 .invalid, which
// must NXDOMAIN everywhere). A positive answer means the environment's resolver is
// fabricating responses — a classic analysis-sandbox tell. It deliberately does
// NOT probe the canary's own zone (that would burn the real token and self-trip).
func (e *Engine) dohInterception(ctx context.Context) (bool, string) {
	label := randomHex(10)
	probe := label + ".invalid"
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	addrs, err := e.doh.LookupHost(cctx, probe)
	if err == nil && len(addrs) > 0 {
		return true, "nonexistent name resolved (dns interception)"
	}
	return false, ""
}

// randomHex returns n hex chars; on the (astronomically unlikely) rand failure it
// still returns a usable, non-empty label.
func randomHex(n int) string {
	b := make([]byte, (n+1)/2)
	if _, err := rand.Read(b); err != nil {
		return "aaaaaaaaaa"[:n]
	}
	return hex.EncodeToString(b)[:n]
}
