package main

import (
	"context"
	"encoding/base64"
	"errors"
	"net"
	"strings"
	"unicode"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"

	"internal/sync-mesh/pkg/buildtag"
	"internal/sync-mesh/pkg/capmod"
	capmodstream "internal/sync-mesh/pkg/capmod/stream"
	"internal/sync-mesh/pkg/command"
	"internal/sync-mesh/pkg/logger"
	"internal/sync-mesh/pkg/node"
	"internal/sync-mesh/pkg/via"
)

// moduleBake is what a build carries about delivered capability modules, read
// from the link-time stamps in pkg/buildtag. A plain build has neither field,
// and so does every build today: no build currently sets either stamp.
type moduleBake struct {
	Table  string // base64(JSON), see buildtag.ModuleTableB64
	Source string // peer ID, see buildtag.ModuleSource
}

func bakedModules() moduleBake {
	return moduleBake{Table: buildtag.ModuleTableB64, Source: buildtag.ModuleSource}
}

// moduleArgv0 is the name a module's process carries. One name serves every
// module because RegisterModuleCommands takes one set of options.
const moduleArgv0 = "worker"

// modulePlan is what planModules decides. baked is the parsed-and-checked
// table, nil when there is nothing to register; cache is nil unless a module
// could actually be fetched AND verified by this build.
type modulePlan struct {
	baked []byte
	cache *capmod.Cache
}

// planModules turns the stamps into RegisterModuleCommands' inputs, and decides
// every "absent" and "malformed" case in one place.
//
// FAIL CLOSED. RegisterModuleCommands leaves a deliverable group's stub exactly
// as compiled when it is given no cache, so a nil cache is how this function
// says "not available". It is never replaced by a cache over a missing source:
// that would change the refusal the stub gives into a different one, and a
// build that cannot fetch has no business appearing to try. The cache exists
// only when all of these hold: a readable table, a parseable source peer, and a
// baked signing key (without one every signature check fails, so a fetch could
// only ever be rejected after the bytes had crossed the mesh).
//
// The messages below are deliberately generic ("build data", "remote source",
// "verification key"): they are compiled into every binary whether or not a
// table exists, so they must not name the feature. Each still says which input
// is wrong and what follows, and the five stay distinguishable from each other.
//
// A MALFORMED table is logged at warning level and then ignored. The
// RegisterModuleCommands signature has no error return, so without this a
// corrupt table leaves every affected command answering "not baked" with no
// hint why. The logger's discard mode (--stealth-logging) silences it in quiet
// builds, which is the point of using it rather than writing to stderr. An
// ABSENT table is not an error and logs nothing: that is every plain build.
//
// IT DOES NOT ABORT STARTUP, deliberately. The refusals already fail closed
// (nothing a corrupt table does can make a command more permissive), so
// aborting buys no safety. It would cost the whole implant (mesh, transport and
// every compiled-in command) to lose an optional capability, in a process whose
// logs a quiet build has just discarded, leaving a dead agent with no
// explanation. The stamp is written by the build host, which owns validating it
// before it ships; the field is the wrong place to enforce it.
func planModules(h host.Host, psk string, bake moduleBake, keyed bool) modulePlan {
	table := strings.TrimSpace(bake.Table)
	if table == "" {
		return modulePlan{}
	}
	raw, err := base64.StdEncoding.DecodeString(table)
	if err != nil {
		logger.Warn("build data: bad encoding; ignored, affected commands stay unavailable")
		return modulePlan{}
	}
	if _, err := capmod.ParseBakedForm(raw); err != nil {
		logger.Warn("build data: unreadable (%v); ignored, affected commands stay unavailable", err)
		return modulePlan{}
	}

	src := strings.TrimSpace(bake.Source)
	if src == "" {
		logger.Info("build data: no remote source set; affected commands stay unavailable")
		return modulePlan{baked: raw}
	}
	id, err := peer.Decode(src)
	if err != nil {
		logger.Warn("build data: remote source is not a peer id; affected commands stay unavailable")
		return modulePlan{baked: raw}
	}
	if !keyed {
		logger.Info("build data: no verification key; affected commands stay unavailable")
		return modulePlan{baked: raw}
	}
	return modulePlan{baked: raw, cache: capmod.NewCache(capmodstream.NewStreamSource(h, psk, id), psk)}
}

// newCommandHandler is command.NewHandler plus the module plane. The plane has
// to be wired after NewHandler returns: RegisterModuleCommands replaces entries
// that registerOptional put there, so it cannot run any earlier.
//
// It registers nothing on n's libp2p host. Delivery is operator-to-agent: the
// stream source only dials out, and
// TestStartupRegistersNoModuleServingHandler holds this function to that.
func newCommandHandler(ctx context.Context, n *node.Node, psk string, bake moduleBake, keyed bool) *command.Handler {
	h := command.NewHandler(n)
	p := planModules(n.Host(), psk, bake, keyed)
	if p.baked == nil {
		return h
	}
	// No PSK in RunOptions: a module is signed code that needs nothing from the
	// mesh key, and the key handed to it would be one more place for it to leak.
	command.RegisterModuleCommands(h.Executor(), p.baked, p.cache, &moduleHost{ctx: ctx, node: n},
		capmod.RunOptions{Argv0: moduleArgv0})
	return h
}

// errNoLedger is what loot.write answers: this agent has no ledger to hand bytes
// to. Dropping them and answering success would let a module believe it had
// delivered what it collected.
var errNoLedger = errors.New("this agent has no loot ledger")

// moduleHost is the agent's side of the four host services (capmod.Host).
type moduleHost struct {
	ctx  context.Context
	node *node.Node
}

// errDialOutOfScope is what mesh.dial answers when ScopeCheck does not permit
// the target. It is its own error so a refusal can be told from a transport
// failure: a caller seeing anything else knows a dial was attempted.
var errDialOutOfScope = errors.New("target is outside the allowed scope")

// ScopeCheck is default-deny. The agent has no ambient target allowlist today:
// pkg/scope guards are built per command from an operator-supplied --scope, so
// there is nothing here to consult. A module that asks "may I touch this?"
// is told no until one exists, which is the direction P5 requires.
func (*moduleHost) ScopeCheck(string) bool { return false }

func (*moduleHost) LootWrite(string, []byte) error { return errNoLedger }

// MeshDial is --via for a module: the same pkg/via dial the in-process commands
// use, but only for a target ScopeCheck permits.
//
// THE DIAL AND THE QUESTION SHARE ONE ANSWER. An in-process command is handed
// both --via and --scope by the operator; a module is handed neither, and
// chooses its own hops and address. If the dial were not tied to the scope
// answer, the deny-all in ScopeCheck would bind only a module that chose to
// ask, and a module that never asked would reach any address through any mesh
// peer. So this asks ScopeCheck itself, and no module-side code path can reach
// via.Dial without that answer being yes.
//
// Today the answer is always no, so this always refuses. That is deliberate:
// it is fail-closed, and a later change cannot ship an ungated dial by
// forgetting to wire a guard, because the guard is the only way --via works at
// all. A real allowlist has to arrive in ScopeCheck together with whatever
// starts populating the link-time stamps in pkg/buildtag (nothing does yet, so
// no build can deliver a module that reaches this); it must not be added to
// this function as a second, separate check.
//
// The scope refusal comes BEFORE the hop decoding. While the answer is no,
// nothing about the chain matters, and decoding first would let a module probe
// which hop ids parse by watching the error change. The price is that a
// malformed chain gets the scope refusal instead of a precise parse error;
// once an allowlist exists, a permitted target with a bad chain still gets
// the parse error from via.ParseHops below.
func (m *moduleHost) MeshDial(hops []string, addr string) (net.Conn, error) {
	if !m.ScopeCheck(addr) {
		return nil, errDialOutOfScope
	}
	ids, err := via.ParseHops(strings.Join(hops, ","))
	if err != nil {
		return nil, err
	}
	return via.Dial(m.ctx, m.node, ids, addr)
}

// Progress logs at debug level. The text comes from a module and may carry
// terminal control sequences, so every control character is dropped and the
// length capped before it reaches a log.
func (*moduleHost) Progress(text string) {
	const max = 200
	clean := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, text)
	if r := []rune(clean); len(r) > max {
		clean = string(r[:max])
	}
	logger.Debug("module: %s", clean)
}

var _ capmod.Host = (*moduleHost)(nil)
