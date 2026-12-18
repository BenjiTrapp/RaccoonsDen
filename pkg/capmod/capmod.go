// Package capmod is the capability contract shared by the controller, the build
// host and the implant: what a capability module is, which side of the
// deliver-or-bake line a group falls on, and the short table an implant carries
// to know the difference.
//
// IMPLANT-SAFE — this package is imported by pkg/command and so by rascal/. It
// must never import pkg/capset (or anything that does): capset's one-line
// operator descriptions have no business in an implant's .rodata. The manifest
// that DERIVES the verdicts from capset therefore lives one package over, in
// pkg/capmod/plan, which only the controller and kitgen import. Go resolves
// imports per package, not per file, so a build-host-only file in THIS package
// would still drag capset into every implant.
//
// What crosses over is deliberately small: GroupPlan describes a group on the
// build host; BakedEntry is the subset an implant is allowed to hold (group,
// verdict, class, module id, expected signer KID) and ParseBakedForm reads it.
// A Reason or a capset description cannot reach an implant because BakedEntry
// has nowhere to put one.
package capmod

import (
	"encoding/json"
	"fmt"
)

// Class says how a capability is delivered, not how risky it is.
type Class uint8

const (
	// ClassNone: not delivered at all — baked into the core or absent.
	ClassNone Class = iota
	// ClassI: an in-memory object run in an execution slot (the BOF path).
	ClassI
	// ClassII: a signed sidecar executable that speaks the host-service protocol.
	ClassII
)

// Verdict is the three-way answer for a capability group (design §3a).
type Verdict string

const (
	// VerdictDeliverable: string-in/string-out, or satisfiable with the host
	// services — safe to fetch at runtime as a Class II module.
	VerdictDeliverable Verdict = "deliverable"
	// VerdictBakedOnly: a property of the capability, not a shortfall of effort —
	// it needs the core's session, handles or stream. It must never consult the
	// module plane.
	VerdictBakedOnly Verdict = "baked-only"
	// VerdictPlane: the group that IS the module plane (bof, the Class I loader).
	VerdictPlane Verdict = "class-i-plane"
)

func (v Verdict) valid() bool {
	return v == VerdictDeliverable || v == VerdictBakedOnly || v == VerdictPlane
}

// ModuleID names one deliverable module.
type ModuleID string

// Task is what the core hands a module: the command and its raw argument string.
type Task struct {
	Command string `json:"command"`
	Args    string `json:"args"`
}

// Result is what a module hands back.
type Result struct {
	Output string `json:"output"`
	Err    string `json:"err,omitempty"`
}

// GroupPlan is one capability group's place in the module plane. It is the
// build-host view and may carry operator-facing prose (Reason); an implant only
// ever sees the BakedEntry subset.
type GroupPlan struct {
	Group    string   `json:"group"`
	Verdict  Verdict  `json:"verdict"`
	Class    Class    `json:"class"`
	ModuleID ModuleID `json:"module_id,omitempty"`
	Commands []string `json:"commands"`
	Reason   string   `json:"reason,omitempty"` // required when BakedOnly
	// BakedOnlySubcommands are subcommands a delivered module must REFUSE, because
	// they cannot survive a process boundary. harvest's sam/lsa/dcc2 paths need an
	// impersonated token, and a child process inherits the primary token instead.
	BakedOnlySubcommands []string `json:"baked_only_subcommands,omitempty"`
	// SignerKID is the operator KID a delivered module must verify against. It is
	// per build, not per group, so the manifest leaves it empty and only a baked
	// form fills it in.
	SignerKID string `json:"signer_kid,omitempty"`
}

// BakedEntry is the wire form of one group in the table an implant carries. It is
// a separate type, rather than a trimmed GroupPlan, so that a field added to
// GroupPlan later cannot leak into an implant by default.
type BakedEntry struct {
	Group     string   `json:"group"`
	Verdict   Verdict  `json:"verdict"`
	Class     Class    `json:"class"`
	ModuleID  ModuleID `json:"module_id,omitempty"`
	SignerKID string   `json:"signer_kid,omitempty"`
}

// ParseBakedForm reads the table BakedForm (pkg/capmod/plan) emitted. Entries
// come back as GroupPlans with only the baked fields set; Commands and Reason are
// empty by design. It is strict — an implant acts on this table to decide what it
// may fetch, so a malformed or ambiguous one is an error, never a best effort.
func ParseBakedForm(b []byte) (map[string]GroupPlan, error) {
	var entries []BakedEntry
	if err := json.Unmarshal(b, &entries); err != nil {
		return nil, fmt.Errorf("capmod: baked form: %w", err)
	}
	out := make(map[string]GroupPlan, len(entries))
	for _, e := range entries {
		if e.Group == "" {
			return nil, fmt.Errorf("capmod: baked form has an entry with no group name")
		}
		if !e.Verdict.valid() {
			return nil, fmt.Errorf("capmod: baked form group %q has unknown verdict %q", e.Group, e.Verdict)
		}
		if e.Verdict == VerdictDeliverable && e.ModuleID == "" {
			return nil, fmt.Errorf("capmod: baked form group %q is deliverable but names no module", e.Group)
		}
		if _, dup := out[e.Group]; dup {
			return nil, fmt.Errorf("capmod: baked form lists group %q twice", e.Group)
		}
		out[e.Group] = GroupPlan{
			Group: e.Group, Verdict: e.Verdict, Class: e.Class,
			ModuleID: e.ModuleID, SignerKID: e.SignerKID,
		}
	}
	return out, nil
}
