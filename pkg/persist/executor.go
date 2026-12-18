package persist

import (
	"context"
	"fmt"

	"internal/sync-mesh/pkg/persistwire"
)

// Executor is the console-side handle to one mechanism FAMILY — systemd-unit,
// shell-profile, and so on. The peer-command transport that actually drives
// the implant's verbs (pkg/command/persist_apply*.go) sits behind an
// implementation of this; lifecycle.go dispatches to it by Technique.Executor
// alone and otherwise touches no family-specific detail.
type Executor interface {
	// Install carries out resolved on the host behind ctx and returns what
	// it left there.
	//
	// It can return BOTH a non-empty Artefacts and a non-nil error: the
	// write half of a two-step apply can land before a later step (an
	// activation, an enable) fails, and the artefact for what actually made
	// it onto disk must still come back so Install (lifecycle.go) can
	// record it rather than lose the only handle on it (R29). An executor
	// that discards a partial artefact on error reintroduces exactly the
	// defect R29 exists to close.
	Install(ctx context.Context, r Resolved) (persistwire.Artefacts, error)

	// Remove undoes exactly what the artefacts describe.
	Remove(ctx context.Context, a persistwire.Artefacts) error

	// Verify reports whether the artefacts are still present. Unknown is a
	// real answer, not an error: a probe that could not look must not be
	// read as "it is gone" (persistwire.Verdict).
	Verify(ctx context.Context, a persistwire.Artefacts) (persistwire.Verdict, error)

	// Probe answers, without installing anything, whether r could be
	// installed on the host AND whether the locator it would use is already
	// taken. See ProbeVerdict for why those are two separate facts.
	Probe(ctx context.Context, r Resolved) (ProbeVerdict, error)
}

// ProbeVerdict is Probe's answer. Feasible and Occupied are independent
// facts about the SAME prospective locator, never collapsed into one: a
// mechanism can be perfectly available (Feasible) at a name that is already
// taken by something else (Occupied), and Install must see both to refuse
// safely. Installing over a legitimate service and then deleting it on
// remove is the worst outcome this tool can produce, so Occupied is a
// refusal, not a warning, whatever Feasible says.
type ProbeVerdict struct {
	Feasible bool
	Occupied bool

	// Reason explains Feasible and/or Occupied in a form Install can put
	// straight into an operator-facing refusal (lifecycle.go interpolates
	// it verbatim). ProbeVerdict carries no separate locator field by
	// design (Review Focus 1 / F6 kept the type to two booleans and a
	// string), so this sentence is the only place a collision — or the
	// inability to check for one — can be written down.
	//
	// Occupied=true now carries two distinct meanings (R71), and Reason
	// MUST make clear which one applies, because the operator's next move
	// differs by which it is:
	//   - A collision was actually found: Reason MUST name the colliding
	//     locator. Without it, "refusing — the locator for <technique> is
	//     already occupied: <Reason>" tells the operator nothing about
	//     what is actually in the way, and an Executor whose Reason omits
	//     it has produced a refusal Install cannot make useful. The
	//     operator's move here is to pick a different, genuinely free
	//     name.
	//   - Occupancy could not be determined at all (the search that would
	//     have found a collision could not run — no reachable manager, no
	//     session bus, an old tool missing the subcommand that would have
	//     answered it): there is no locator to name, because none was
	//     found; Occupied is still reported true here rather than false,
	//     because a false "occupied" costs the operator a rename
	//     (recoverable) while a false "free" risks installing over a real
	//     service and then deleting it on remove (Review Focus 1's named
	//     outcome, not recoverable). Reason MUST say plainly that the
	//     check could not run and why, so the operator's move is to find
	//     out why the check failed, not to go looking for a locator that
	//     was never found.
	Reason string
}

// executors is the console's table of registered Executors, one per
// Technique.Executor key the catalogue can name — the console-side mirror of
// pkg/command's execFamilies table, kept in a separate package because this
// one is where the catalogue itself lives (pkg/persist must never be
// imported from pkg/command).
var executors = map[string]Executor{}

// Register adds (or replaces) the Executor serving key. The real families
// register themselves once at console start-up; tests register fakes under a
// key of their own choosing.
func Register(key string, e Executor) {
	executors[key] = e
}

func lookupExecutor(key string) (Executor, error) {
	e, ok := executors[key]
	if !ok {
		return nil, fmt.Errorf("persist: no executor registered for %q", key)
	}
	return e, nil
}
