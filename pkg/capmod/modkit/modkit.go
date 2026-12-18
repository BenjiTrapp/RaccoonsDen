// Package modkit is the part of a Class II module that is the same for every
// module: read the task, refuse what must be refused, ask the agent about scope,
// run the command, send exactly one result.
//
// It exists so a module's main() is a table of commands and nothing else. Every
// rule that makes a delivered capability safe to run as a child process lives
// here once, rather than being re-derived (and drifting) in each module:
//
//   - the refuse list: subcommands that cannot survive a process boundary;
//   - the scope gate: P5 is enforced by the agent, never re-implemented here;
//   - the frame discipline: one result, last, and nothing else on stdout.
//
// IMPLANT-SAFE in the sense that matters for a plugin: it imports pkg/capmod and
// the standard library, so a module that links it pays for nothing else. The
// import guard in pkg/capmod pins that. It must never import pkg/capmod/plan
// (build-host only, drags pkg/capset): the manifest is checked against this
// package by a test in plan, not by code here.
package modkit

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"

	"internal/sync-mesh/pkg/capmod"
)

// Command is the part of pkg/command.Command a module needs. The agent's own
// commands satisfy it unchanged, which is what lets a command be moved into a
// module without being rewritten.
type Command interface {
	Execute(ctx context.Context, args string) (string, error)
}

// Spec is what a module serves.
type Spec struct {
	// Group is the capability group this module delivers (a pkg/capmod/plan key).
	Group string
	// Commands are the commands the module answers, by the name the agent sends
	// as Task.Command.
	Commands map[string]Command
	// Unserved are commands the group's manifest assigns to this module that it
	// does not yet answer, each with the reason. They fail with that reason
	// rather than as unknown commands: a gap is not a typo. A test pins
	// Commands ∪ Unserved to the manifest, so a gap cannot be silent.
	Unserved map[string]string
	// Refused are subcommands this module must not run. Build a Spec with
	// RefusedFor(group) rather than writing the list out: it is pinned to the
	// manifest, a copy typed into a module is not.
	Refused []string
}

// refusedByGroup is the one hard-coded copy of GroupPlan.BakedOnlySubcommands
// that modules draw on. pkg/capmod/plan's tests compare it with the manifest in
// both directions, so editing the manifest without this (or this without the
// manifest) fails the build rather than shipping a module that runs a path the
// manifest says it must not.
//
// The reason is an operating-system fact and not a policy. harvest's sam, lsa
// and dcc2 paths need an impersonated access token; a child process inherits
// the agent's primary token instead, so in a module they would fail, or worse
// succeed on the wrong identity. `secrets` is shorthand for sam+lsa+dcc2.
var refusedByGroup = map[string][]string{
	"creds": {"sam", "lsa", "dcc2", "secrets"},
}

// RefusedFor returns the group's refuse list (a copy), or nil if it has none.
func RefusedFor(group string) []string {
	return append([]string(nil), refusedByGroup[group]...)
}

// RefusedGroups returns every group that has a refuse list, with a copy of the
// list. It exists for the manifest pin and nothing else.
func RefusedGroups() map[string][]string {
	out := make(map[string][]string, len(refusedByGroup))
	for g, l := range refusedByGroup {
		out[g] = append([]string(nil), l...)
	}
	return out
}

// FlagIs matches a bare flag ("browser") or its "browser=true"/"=1"/"=yes"/"=on"
// form, case-insensitively. It is a copy of pkg/command's unexported flagIs and
// must stay one: a refuse list is only as good as its agreement with the
// parser it protects, and pkg/command has a test that holds the two together.
func FlagIs(tok, name string) bool {
	tok = strings.ToLower(strings.TrimSpace(tok))
	switch tok {
	case name, name + "=true", name + "=1", name + "=yes", name + "=on":
		return true
	}
	return false
}

// Refused reports whether args select a refused subcommand, and which.
//
// It looks at EVERY whitespace-separated token with FlagIs, because that is how
// harvest reads its arguments: `harvest full sam=true` enables SAM from the
// second token in a different spelling. A check on the first word, or on the
// bare spelling, would be a bypass the operator could not see.
//
// It errs towards refusing: a token that is merely a value (`files sam`) is
// refused too. That is a false positive only for a task that could equally be
// run on an agent with the capability compiled in.
func Refused(args string, refused []string) (string, bool) {
	if len(refused) == 0 {
		return "", false
	}
	for _, tok := range strings.Fields(args) {
		for _, name := range refused {
			if FlagIs(tok, name) {
				return name, true
			}
		}
	}
	return "", false
}

// Dispatch runs one task against the spec and always returns a Result: every
// failure a module can name is a Result with Err set, never a crash, so the
// agent can show it. The order is fixed — refuse, look up, run — and the
// refusal is first so that nothing about a refused task is ever started.
func (s Spec) Dispatch(ctx context.Context, t capmod.Task) capmod.Result {
	if name, ok := Refused(t.Args, s.Refused); ok {
		return capmod.Result{Err: fmt.Sprintf(
			"%s: %q is baked-only and cannot run in a delivered module: it needs an impersonated access token, "+
				"and a child process inherits the agent's primary token instead. "+
				"Run it from an agent that has the %s capability compiled in.", t.Command, name, s.Group)}
	}
	if why, ok := s.Unserved[t.Command]; ok {
		return capmod.Result{Err: fmt.Sprintf("%s: not served by the %s module: %s", t.Command, s.Group, why)}
	}
	cmd, ok := s.Commands[t.Command]
	if !ok {
		return capmod.Result{Err: fmt.Sprintf("the %s module does not serve a command named %q", s.Group, t.Command)}
	}
	out, err := cmd.Execute(ctx, t.Args)
	res := capmod.Result{Output: out}
	if err != nil {
		res.Err = err.Error()
	}
	if b, merr := json.Marshal(res); merr != nil {
		return capmod.Result{Err: fmt.Sprintf("%s: cannot encode the result: %v", t.Command, merr)}
	} else if len(b) > capmod.MaxFrame {
		// WriteResult would refuse this and the agent would see no result at all.
		// Say so, and do not clip: a silently truncated listing reads as complete.
		return capmod.Result{Err: fmt.Sprintf(
			"%s: the output (%d bytes encoded) does not fit one %d-byte result frame; narrow the query",
			t.Command, len(b), capmod.MaxFrame)}
	}
	return res
}

// Serve is a module's whole conversation minus the process: read the task from
// in, answer it, write the one result to out.
//
// The result is the last frame, so Serve returns as soon as it is written. A
// command that needs the agent (ScopeGate) talks on the same two streams
// before that; Serve does not read in again once the task is consumed.
func Serve(s Spec, in io.Reader, out io.Writer) error {
	t, err := capmod.ReadTask(in)
	if err != nil {
		return err
	}
	return capmod.WriteResult(out, s.Dispatch(context.Background(), t))
}

// ScopeGate returns a function that asks the agent whether each target is in
// the engagement scope (the scope.check host service) and fails if any is not.
//
// The agent owns the allowlist; a module only asks. It fails closed on every
// way the question can go wrong — a denial, a refusal, a vanished agent, no
// targets to ask about — because a module that could not get an answer and ran
// anyway would turn "the scope service is down" into "everything is in scope".
// It stops at the first denied target and names it.
//
// rw is the module's stream to the agent. The returned function is safe to call
// from several goroutines; calls are serialised, because one request and its
// answer must not interleave with another.
func ScopeGate(rw io.ReadWriter) func(targets ...string) error {
	return gateOver(func(target string) (bool, error) {
		var in bool
		err := capmod.CallHost(rw, capmod.SvcScopeCheck, target, &in)
		return in, err
	})
}

// AgentGate is ScopeGate for a module that also dials through the mesh. A
// dial and a scope question share the one pipe, and only capmod.Agent keeps
// them from reading each other's frames; ScopeGate would talk to the pipe behind
// its back.
func AgentGate(a *capmod.Agent) func(targets ...string) error {
	return gateOver(a.ScopeCheck)
}

func gateOver(check func(target string) (bool, error)) func(targets ...string) error {
	var mu sync.Mutex
	return func(targets ...string) error {
		if len(targets) == 0 {
			return fmt.Errorf("scope: nothing to check: refusing to proceed as if a check had been made")
		}
		mu.Lock()
		defer mu.Unlock()
		for _, tg := range targets {
			in, err := check(tg)
			if err != nil {
				return fmt.Errorf("scope: could not check %q, refusing: %w", tg, err)
			}
			if !in {
				return fmt.Errorf("scope: target %q is outside the engagement scope", tg)
			}
		}
		return nil
	}
}

// Main is a module's main(). build receives the scope gate and the Agent (both
// bound to the one agent stream) so commands that touch the network can be given
// the gate, and those that dial through the mesh the Agent, and returns the
// spec. Main exits 0 once a result was sent — including a result that
// carries an error, which is the module reporting its own failure — and
// non-zero only when the conversation itself broke.
//
// stdout IS the protocol. A command that prints to it would corrupt a frame, so
// os.Stdout is pointed at stderr for the command's lifetime and the real stdout
// is used only to send the result. Stderr is not protocol; the agent keeps it to
// explain a failure.
func Main(name string, build func(gate func(targets ...string) error, agent *capmod.Agent) Spec) {
	proto := os.Stdout
	os.Stdout = os.Stderr
	stream := struct {
		io.Reader
		io.Writer
	}{os.Stdin, proto}
	agent := capmod.NewAgent(stream)

	if err := Serve(build(AgentGate(agent), agent), os.Stdin, proto); err != nil {
		fmt.Fprintf(os.Stderr, "%s: %v\n", name, err)
		os.Exit(1)
	}
}
