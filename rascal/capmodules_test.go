package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/protocol"

	"internal/sync-mesh/pkg/capmod"
	capmodstream "internal/sync-mesh/pkg/capmod/stream"
	"internal/sync-mesh/pkg/command"
	"internal/sync-mesh/pkg/logger"
	"internal/sync-mesh/pkg/node"
)

const modulesPSK = "rascal-modules-test-psk"

func modulesTestNode(t *testing.T, psk string) *node.Node {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	n, err := node.NewNode(ctx, node.NodeConfig{PSK: psk})
	if err != nil {
		cancel()
		t.Fatalf("NewNode: %v", err)
	}
	t.Cleanup(func() {
		_ = n.Host().Close()
		cancel()
	})
	return n
}

func protocolsOn(h host.Host) []string {
	var out []string
	for _, p := range h.Mux().Protocols() {
		out = append(out, string(p))
	}
	sort.Strings(out)
	return out
}

func serves(h host.Host, id string) bool {
	for _, p := range h.Mux().Protocols() {
		if p == protocol.ID(id) {
			return true
		}
	}
	return false
}

func validTable(t *testing.T) string {
	t.Helper()
	raw, err := json.Marshal([]capmod.BakedEntry{{
		Group: "recon", Verdict: capmod.VerdictDeliverable, Class: capmod.ClassII,
		ModuleID: "capmod-recon", SignerKID: "0123456789abcdef",
	}})
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(raw)
}

// THE ANTI-GOAL, asserted against the host the program builds. pkg/capmod/stream
// proved that package registers no handler for its protocol id, using a
// throwaway host; that cannot show the program's own startup registers none.
// Delivery is operator-to-agent only: an agent that also served this id would
// let one compromised agent push code at its neighbours, a second control plane.
//
// The node is given the whole configuration (table, a source, the signing key)
// because the wiring that could leak a handler is the wiring that is switched
// on. It is compared with a node built by the plain constructor so that the
// handlers the core registers anyway are not mistaken for this one.
func TestStartupRegistersNoModuleServingHandler(t *testing.T) {
	op := modulesTestNode(t, modulesPSK)
	pid := capmodstream.ProtocolID(modulesPSK)

	plain := modulesTestNode(t, modulesPSK)
	_ = command.NewHandler(plain)

	wired := modulesTestNode(t, modulesPSK)
	bake := moduleBake{Table: validTable(t), Source: op.Host().ID().String()}
	_ = newCommandHandler(context.Background(), wired, modulesPSK, bake, true)

	if serves(wired.Host(), pid) {
		t.Fatalf("the program's startup registered a stream handler for %s — "+
			"this agent would serve modules to any peer that asks, so one compromised "+
			"agent could push code at its neighbours", pid)
	}
	got, want := protocolsOn(wired.Host()), protocolsOn(plain.Host())
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("wiring the module plane changed the host's protocol table\n got: %v\nwant: %v\n"+
			"— something the wiring added is now answering peers", got, want)
	}
}

// The assertion above is only worth having if it can fail: a helper that always
// said "not served" would keep it green whatever the startup did.
func TestServesSeesAHandlerForTheDeliveryProtocol(t *testing.T) {
	n := modulesTestNode(t, modulesPSK)
	pid := capmodstream.ProtocolID(modulesPSK)
	if serves(n.Host(), pid) {
		t.Fatalf("a fresh node already serves %s", pid)
	}
	n.Host().SetStreamHandler(protocol.ID(pid), func(network.Stream) {})
	if !serves(n.Host(), pid) {
		t.Fatal("serves() did not see a registered handler — the no-handler assertion above can never fail")
	}
}

// --- the table, the source and the key: each one absent is the stub, as today.

func TestModulePlanFailsClosedWhenAnyInputIsAbsent(t *testing.T) {
	n := modulesTestNode(t, modulesPSK)
	op := modulesTestNode(t, modulesPSK)
	good := moduleBake{Table: validTable(t), Source: op.Host().ID().String()}

	if p := planModules(n.Host(), modulesPSK, good, true); p.baked == nil || p.cache == nil {
		t.Fatalf("with everything present the plan is %+v, want a table and a cache", p)
	}

	cases := []struct {
		name   string
		bake   moduleBake
		signed bool
	}{
		{"no table", moduleBake{Source: good.Source}, true},
		{"blank table", moduleBake{Table: "  ", Source: good.Source}, true},
		{"no source", moduleBake{Table: good.Table}, true},
		{"an operator id that is not a peer id", moduleBake{Table: good.Table, Source: "not-a-peer"}, true},
		{"no signing key", good, false},
	}
	for _, c := range cases {
		p := planModules(n.Host(), modulesPSK, c.bake, c.signed)
		if p.cache != nil {
			t.Errorf("%s: a cache was built — deliverable commands would fetch and run code that this build cannot verify or has nowhere to fetch from", c.name)
		}
	}
	if p := planModules(n.Host(), modulesPSK, moduleBake{Source: good.Source}, true); p.baked != nil {
		t.Errorf("no table: baked = %q, want nothing to register", p.baked)
	}
}

// --- a corrupt table is visible (requirement A) -------------------------------

func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	logger.SetOutput(&buf)
	t.Cleanup(func() { logger.SetOutput(os.Stderr) })
	return &buf
}

func TestCorruptTableIsLoggedAndGivesNoPlan(t *testing.T) {
	n := modulesTestNode(t, modulesPSK)
	op := modulesTestNode(t, modulesPSK)
	notJSON := base64.StdEncoding.EncodeToString([]byte("{not json"))
	dupe, _ := json.Marshal([]capmod.BakedEntry{
		{Group: "recon", Verdict: capmod.VerdictBakedOnly}, {Group: "recon", Verdict: capmod.VerdictBakedOnly},
	})
	for name, table := range map[string]string{
		"not base64":     "%%%not base64%%%",
		"not json":       notJSON,
		"duplicate rows": base64.StdEncoding.EncodeToString(dupe),
	} {
		buf := captureLog(t)
		p := planModules(n.Host(), modulesPSK, moduleBake{Table: table, Source: op.Host().ID().String()}, true)
		if p.baked != nil || p.cache != nil {
			t.Errorf("%s: plan %+v, want none — an implant must not act on a table it cannot read", name, p)
		}
		if !strings.Contains(buf.String(), "WARN") {
			t.Errorf("%s: nothing was logged at warning level — every affected command would answer \"not baked\" with no clue why (log: %q)", name, buf.String())
		}
	}
}

func TestAbsentTableLogsNothingAtWarning(t *testing.T) {
	n := modulesTestNode(t, modulesPSK)
	buf := captureLog(t)
	_ = planModules(n.Host(), modulesPSK, moduleBake{}, true)
	if strings.Contains(buf.String(), "WARN") {
		t.Errorf("a build with no table warned (%q) — that is every plain build, and a warning there trains the operator to ignore it", buf.String())
	}
}

func TestStealthLoggingSilencesTheCorruptTableWarning(t *testing.T) {
	n := modulesTestNode(t, modulesPSK)
	var buf bytes.Buffer
	logger.SetOutput(&buf)
	logger.Discard()
	t.Cleanup(func() { logger.SetOutput(os.Stderr) })
	_ = planModules(n.Host(), modulesPSK, moduleBake{Table: "%%%"}, true)
	if buf.Len() != 0 {
		t.Errorf("a quiet build wrote %q — the discard mode exists so that nothing reaches stderr", buf.String())
	}
}

// --- mesh.dial and scope.check share one answer --------------------------------

// A module-side dial is refused, and the refusal is the scope refusal. The hop
// chain is a real, well-formed peer so that, without the gate, this call would
// reach via.Dial and fail with a transport error: the assertion is about which
// error came back, not merely that one did. A module that never asks
// scope.check is the case being closed.
func TestMeshDialIsRefusedByScopeNotByTheTransport(t *testing.T) {
	n := modulesTestNode(t, modulesPSK)
	hop := modulesTestNode(t, modulesPSK).Host().ID().String()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	m := &moduleHost{ctx: ctx, node: n}

	if m.ScopeCheck("10.0.0.1:445") {
		t.Fatal("ScopeCheck allows a target; this test expects the default-deny and would prove nothing")
	}
	for name, hops := range map[string][]string{
		"one valid hop":   {hop},
		"two valid hops":  {hop, hop},
		"a malformed hop": {"not-a-peer-id"},
		"an empty chain":  {},
	} {
		conn, err := m.MeshDial(hops, "10.0.0.1:445")
		if conn != nil {
			_ = conn.Close()
			t.Errorf("%s: MeshDial returned a connection while ScopeCheck denies the target", name)
		}
		if !errors.Is(err, errDialOutOfScope) {
			t.Errorf("%s: MeshDial error = %v, want errDialOutOfScope — a refusal from anywhere else means the dial was attempted", name, err)
		}
	}
}
