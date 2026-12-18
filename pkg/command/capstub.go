package command

import (
	"context"
	"fmt"

	"internal/sync-mesh/pkg/buildtag"
)

// capStub stands in for a peer command whose capability group was NOT compiled
// into this build (see docs/BUILD_PROFILES_BLUEPRINT.md).
//
// It is deliberately REGISTERED rather than omitted. An omitted command would
// surface to the operator as the generic "unknown command", which is
// indistinguishable from a typo, an unsupported OS (the `*_other.go` platform
// stubs) or a controller/implant version mismatch. A registered stub states the
// cause and the two ways out: run it from a peer that has the capability
// (`--via`), or deploy a wider profile.
//
// The error text starts with a stable, machine-matchable prefix so the
// controller can detect it without parsing free text.
type capStub struct {
	name  string
	group string
	// cause says why the command is refused (the Cause* constants). Empty means
	// the default, CauseNotBakedNoSource: the capability is not compiled in and
	// nothing has been wired to supply it. RegisterModuleCommands re-stamps a
	// stub with CauseBakedOnly where it knows the command can never be delivered.
	cause string
}

// CapUnavailablePrefix is the stable prefix every capability-stub error carries.
//
// DO NOT REWORD IT. What holds it is testdata/refusal-vectors.json, which both
// this core and the Rust one replay byte for byte, and
// scripts/full-live-demo.sh, which asserts six separate patterns against the
// text on a live mesh. An older comment here said "the controller matches on it
// to offer the --via fallback"; MEASURED 2026-12-08, a grep over controller/
// finds no reader of this prefix at all, so that was the right conclusion with
// a mechanism that does not exist. The same sentence is in
// core-rs/src/refusal.rs and is corrected there too.
const CapUnavailablePrefix = "capability-unavailable:"

// ErrorReplyPrefix is what a FAILED command's reply carries on the wire.
//
// handler.go sends "error: " + err.Error() for every command whose handler
// returned an error — including a capability refusal, which is an error here
// (capRefusal). It is not decoration: controller/graph.go:1007, :1122, :1338
// and :1652, adapi.go:415, intercept.go:78 and :248, logexplorer.go:518 and
// engagement.go:277 all branch on `strings.HasPrefix(resp, "error:")`, so a
// peer that omits it has its FAILURES read as DATA — parsed as JSON, or shown
// to the operator as a result.
//
// MEASURED LIVE on mesh A 2026-12-08, one controller session, fld-a-rust
// against fld-a-r1 and fld-a-min:
//
//	go   retime   error: retime unavailable: this rascal has no HTTPS-polling beacon …
//	rust retime          retime unavailable: this rascal has no HTTPS-polling beacon …
//	go   harvest  error: capability-unavailable: not-baked-no-source: "harvest" needs …
//	rust bof-list        capability-unavailable: not-baked-no-source: "bof-list" needs …
//
// It is named here, carried in refusal-vectors.json, and read by both cores,
// because a prefix that exists as a literal inside one function call in
// handler.go is a contract nothing could see.
const ErrorReplyPrefix = "error: "

// The cause token that follows CapUnavailablePrefix. It is appended AFTER the
// prefix, never in place of it, so a matcher that only knows the prefix keeps
// working. There are deliberately four and they are coarse: a command result
// travels to a peer, and anything finer than "the signature did not verify"
// would hand that peer a PSK-correctness oracle (see capmod.ErrSealOpen).
const (
	// CauseNotBakedNoSource: not compiled in, and no module source is wired.
	CauseNotBakedNoSource = "not-baked-no-source"
	// CauseModuleUnavailable: a module exists in principle but could not be
	// fetched or run. Nothing about the module's contents is implied.
	CauseModuleUnavailable = "module-unavailable"
	// CauseSignatureInvalid: a module arrived and did not pass verification. It
	// is the ONE cause for every way that can happen: wrong seal key, not an
	// envelope, untrusted signer, trusted but wrong signer, empty payload.
	CauseSignatureInvalid = "signature-invalid"
	// CauseBakedOnly: the command needs the core's own session, handles or
	// network identity and can never run as a child process.
	CauseBakedOnly = "baked-only"
)

func (c capStub) Name() string { return c.name }

func (c capStub) Description() string {
	return fmt.Sprintf("unavailable in this build (capability %q not compiled in)", c.group)
}

func (c capStub) Execute(context.Context, string) (string, error) {
	cause := c.cause
	if cause == "" {
		cause = CauseNotBakedNoSource
	}
	return "", refusal(cause, c.name, c.group, nil)
}

// capRefusal is the error a refused command returns. Its text is everything a
// peer may see; the local field is the detail only the host may see, reachable
// through errors.Is/As. Keeping the two apart is the point: the text is
// identical for every cause that must not be told apart.
type capRefusal struct {
	msg   string
	local error
}

func (r *capRefusal) Error() string { return r.msg }
func (r *capRefusal) Unwrap() error { return r.local }

// refusal builds the one refusal text. local may be nil.
func refusal(cause, name, group string, local error) error {
	return &capRefusal{
		msg: fmt.Sprintf("%s %s: %q needs capability %q, which is not compiled into this build "+
			"(profile=%s build=%s) — run it from a peer that has it (--via), or deploy a wider profile",
			CapUnavailablePrefix, cause, name, group, buildtag.ProfileName(), shortBuildID()),
		local: local,
	}
}

// NotCarriedRefusal is the text for a command this core does not carry at all,
// as distinct from refusal's, where the capability was compiled out of a build
// that could have had it.
//
// THE GO CORE NEVER CALLS THIS: it carries every command it registers. It exists
// for a second-language core built against pkg/command/testdata/refusal-vectors.json,
// which does not carry the ungated Tier C commands (socks, forward, exfil, ...).
// Those belong to no capability group, so refusal's `needs capability "<group>"`
// has nothing true to say: a sentence naming a `core` capability would contradict
// the peer's own `info` answer (it reports `Caps: core,...`). This text names the
// tier instead. Writing it here, beside refusal, pins the words in Go so the
// second core reproduces them rather than inventing its own.
//
// It keeps the stable prefix and the not-baked-no-source cause so a prefix
// matcher treats it as one more capability refusal, and it carries the same
// profile/build tail as refusal. Like refusal, it carries no host detail.
func NotCarriedRefusal(name string, tier Tier) string {
	return fmt.Sprintf("%s %s: %q is a Tier %s command that this core does not carry "+
		"(profile=%s build=%s) — run it from a peer that has it (--via)",
		CapUnavailablePrefix, CauseNotBakedNoSource, name, string(tier),
		buildtag.ProfileName(), shortBuildID())
}

// shortBuildID renders the per-build id for the stub error, or "-" when the
// builder did not stamp one (a plain `go build`).
func shortBuildID() string {
	id := buildtag.BuildID
	if id == "" {
		return "-"
	}
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

// registerStubs registers one capStub per command name of a gated-out group. The
// `caps_<group>_off.go` files are its only callers.
func registerStubs(e *Executor, group string, names ...string) {
	for _, n := range names {
		e.Register(capStub{name: n, group: group})
	}
}
