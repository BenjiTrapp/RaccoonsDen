package command

import (
	"context"
	"errors"
	"fmt"

	"internal/sync-mesh/pkg/capmod"
)

// This file turns the capStubs of deliverable capability groups into commands
// that fetch a signed module and run it as a child process (pkg/capmod).
//
// IMPLANT-SAFE: it imports pkg/capmod only. pkg/capset and pkg/capmod/plan are
// build-host packages whose strings must not ship in an agent, and a guard test
// fails the build if pkg/command reaches either.

// runModuleFn is capmod.RunModule, as a variable only so a test can observe
// exactly what the command hands the runner on platforms that have no runner.
var runModuleFn = capmod.RunModule

// moduleExcluded names, per deliverable group, the whole commands that stay
// baked-only. The baked form deliberately carries no command names, so
// GroupPlan.Commands is empty by the time an implant reads it and cannot say
// which commands to leave alone; this is that knowledge, held where the stubs
// are. pkg/capmod/plan's tests compare it with the manifest in both directions,
// so a command added to or removed from the manifest's exclusions without
// touching this list fails the build rather than being delivered to a process
// that cannot run it.
//
//	smb        a stateful smbclient session; a session does not survive a process.
//	rly        configures a long-lived transport on the core's own libp2p
//	           identity, which a child process does not have.
//	bloodhound streams its collection to the operator through the core's
//	           FileHandler instead of making discrete calls; no host service
//	           carries a stream.
var moduleExcluded = map[string][]string{
	"lateral": {"smb", "rly"},
	"recon":   {"bloodhound"},
}

// ModuleExcludedCommands returns a copy of the whole commands that stay
// baked-only inside a deliverable group, keyed by group. Exported for the
// build-host test that checks it against the manifest.
func ModuleExcludedCommands() map[string][]string {
	out := make(map[string][]string, len(moduleExcluded))
	for g, names := range moduleExcluded {
		out[g] = append([]string(nil), names...)
	}
	return out
}

func moduleIsExcluded(group, name string) bool {
	for _, n := range moduleExcluded[group] {
		if n == name {
			return true
		}
	}
	return false
}

// RegisterModuleCommands rewires the registered capStubs according to the baked
// capability table. Call it AFTER registerOptional: it relies on Register's map
// assignment, and on the stubs already being there.
//
// The command names come from the stubs themselves, never from the table (which
// carries none) and never from a list here: in a plugin-core build the
// deliverable groups are exactly the ones excluded at build time, so their
// stubs exist, and caps_<group>_off.go stays the single place that names them.
// Consequences, all intended:
//   - a command with no stub is left alone, so a compiled-in command is never
//     replaced by a fetch of the same capability;
//   - a table entry cannot make the executor invent a command;
//   - a group the table does not mention keeps its stub as it was.
//
// What each stub becomes:
//
//	baked-only group, or a whole command in moduleExcluded
//	    stays a capStub, re-stamped CauseBakedOnly so the refusal says so. It
//	    NEVER consults c: such a command would run in the wrong session or
//	    without the handles it needs, however available a module might be.
//	deliverable group, c != nil
//	    a moduleCommand that fetches and runs the group's module.
//	deliverable group, c == nil
//	    untouched: with nowhere to fetch from the default cause is the accurate one.
//	class-i-plane group (bof)
//	    untouched: the plane is not delivered through itself.
//
// An unparseable table changes nothing. The stubs already refuse honestly, and
// an implant must not act on a table it cannot read. The signature has no error
// return, so that failure is silent here; the caller that baked the table owns
// catching it.
func RegisterModuleCommands(e *Executor, baked []byte, c *capmod.Cache, h capmod.Host, o capmod.RunOptions) {
	plans, err := capmod.ParseBakedForm(baked)
	if err != nil {
		return
	}

	var rewrite []Command
	for _, cmd := range e.commands {
		stub, ok := cmd.(capStub)
		if !ok || stub.cause != "" {
			continue
		}
		p, ok := plans[stub.group]
		if !ok {
			continue
		}
		switch p.Verdict {
		case capmod.VerdictBakedOnly:
			stub.cause = CauseBakedOnly
			rewrite = append(rewrite, stub)
		case capmod.VerdictDeliverable:
			if moduleIsExcluded(stub.group, stub.name) {
				stub.cause = CauseBakedOnly
				rewrite = append(rewrite, stub)
				continue
			}
			if c == nil || p.Class != capmod.ClassII {
				continue
			}
			rewrite = append(rewrite, &moduleCommand{
				name: stub.name, group: stub.group,
				id: p.ModuleID, signerKID: p.SignerKID,
				cache: c, host: h, opts: o,
			})
		}
	}
	// Collected first so the map is not written to while it is being ranged.
	for _, cmd := range rewrite {
		e.Register(cmd)
	}
}

// moduleCommand runs one command of a deliverable group out of a fetched module.
type moduleCommand struct {
	name, group string
	id          capmod.ModuleID
	signerKID   string
	cache       *capmod.Cache
	host        capmod.Host
	opts        capmod.RunOptions
}

func (m *moduleCommand) Name() string { return m.name }

func (m *moduleCommand) Description() string {
	return fmt.Sprintf("runs from a delivered capability module (capability %q)", m.group)
}

// Execute fetches the module, verifies it against the operator this build pins,
// runs it, and returns its answer.
//
// Every failure is a refusal that starts with CapUnavailablePrefix and carries
// ONE cause token, chosen in refuseModule. The detailed error stays inside the
// returned error (errors.Is reaches it on this host) and does not appear in its
// text. Every failure is returned as an error and none is "command not found",
// so the executor never falls through to the shell with the operator's text.
func (m *moduleCommand) Execute(ctx context.Context, rawArgs string) (string, error) {
	// GetSignedBy and never Get: pkg/signing accepts ANY trusted operator key,
	// and this project runs several operators. Unpinned, a module signed by one
	// would run on another's agents. An empty KID is refused (ErrNoSigner).
	exe, err := m.cache.GetSignedBy(ctx, m.id, m.signerKID)
	if err != nil {
		return "", m.refuseModule(err)
	}

	res, err := runModuleFn(ctx, exe, capmod.Task{Command: m.name, Args: rawArgs}, m.host, m.opts)
	var note string
	if err != nil {
		// Two errors accompany a result that is genuine. Dropping it would throw
		// the work away; swallowing the error would hide a file on the target or
		// host code still running. A zero Result with ErrHostAbandoned cannot be
		// told from a failure that the error was joined to, so it is refused.
		switch {
		case errors.Is(err, capmod.ErrArtifactLeft):
			note = "\n[warning] " + err.Error()
		case errors.Is(err, capmod.ErrHostAbandoned) && (res.Output != "" || res.Err != ""):
			note = "\n[warning] a host-service call outlived the module and is still running"
		default:
			return "", refusal(CauseModuleUnavailable, m.name, m.group, err)
		}
	}
	if res.Err != "" {
		// The module ran and reported its own failure. That is its answer, not a
		// missing capability, so it does not wear the capability prefix (the
		// operator REPL would offer --via for a command that ran).
		return res.Output + note, errors.New(res.Err)
	}
	return res.Output + note, nil
}

// refuseModule collapses the fetch/verify errors into one outward cause.
//
// pkg/capmod keeps ErrSealOpen, ErrBadSignature, ErrNotEnveloped, ErrWrongSigner
// and ErrEmptyModule distinct because ErrBadSignature is a burn-detection signal
// worth having locally. Outward they are one token, because the difference
// between them says which half of a seal+signature an attacker got right: a PSK
// guess can be confirmed without any operator key. ErrWrongSigner is in the set
// too, since it discloses that a blob verifies under SOME trusted key.
// ErrEmptyModule is in it because it is only reachable after a valid seal and
// signature.
//
// ErrNoSource is a fact about the build, not about any blob, so it keeps its own
// cause. Anything else (a failed fetch, a cancelled context, a missing signer
// KID, which is a build misconfiguration) is a module that is simply
// unavailable; it says nothing about any bytes.
func (m *moduleCommand) refuseModule(err error) error {
	cause := CauseModuleUnavailable
	switch {
	case errors.Is(err, capmod.ErrSealOpen),
		errors.Is(err, capmod.ErrBadSignature),
		errors.Is(err, capmod.ErrNotEnveloped),
		errors.Is(err, capmod.ErrWrongSigner),
		errors.Is(err, capmod.ErrEmptyModule):
		cause = CauseSignatureInvalid
	case errors.Is(err, capmod.ErrNoSource):
		cause = CauseNotBakedNoSource
	}
	return refusal(cause, m.name, m.group, err)
}
