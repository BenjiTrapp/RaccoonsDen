//go:build !nocap_lateral

package command

import (
	"context"
	"strings"
	"testing"
)

// The `rly` peer command's own tests. They carry the capability tag, like the
// implementation: gating only the registration would leave the import and the
// package would stay linked, which is CLAUDE.md pitfall 12 and makes the whole
// exercise cosmetic.

// TestRlyDeliverRefusesWithoutAScopeGate is the P5 posture, identical to
// `deploy`'s: an operator-supplied allowlist is MANDATORY and default-deny.
//
// FALSIFICATION: make --scope optional (warn-and-proceed, the way `bootstage`
// treats it) and the first two cases below go green while an active technique
// runs unguarded.
func TestRlyDeliverRefusesWithoutAScopeGate(t *testing.T) {
	c := NewRlyCommand(nil, nil)
	for _, args := range []string{
		"deliver --kit /tmp/kit",
		"deliver --from /tmp/kit --as a.out",
		"deliver",
	} {
		out, err := c.Execute(context.Background(), args)
		if err == nil {
			t.Errorf("rly %s succeeded (%q); delivery is an active technique and needs an "+
				"explicit allowlist", args, out)
			continue
		}
		if !strings.Contains(err.Error(), "--scope") {
			t.Errorf("rly %s failed with %q, which does not name --scope", args, err)
		}
	}
}

// A scope that cannot contain THIS host is refused too: the gate is about where
// the sibling lands, and the sibling lands here.
func TestRlyDeliverRefusesAHostOutsideItsOwnScope(t *testing.T) {
	c := NewRlyCommand(nil, nil)
	_, err := c.Execute(context.Background(),
		"deliver --kit /nonexistent --scope 203.0.113.7")
	if err == nil {
		t.Fatal("rly deliver succeeded with a scope that does not contain this host")
	}
	if !strings.Contains(err.Error(), "scope") {
		t.Errorf("error %q does not explain that this host is out of scope", err)
	}
}

// A wildcard is not a scope. pkg/scope refuses it; this holds that the refusal
// reaches the operator rather than being swallowed into a generic parse error.
func TestRlyDeliverRefusesAWildcardScope(t *testing.T) {
	c := NewRlyCommand(nil, nil)
	if _, err := c.Execute(context.Background(), "deliver --kit /nonexistent --scope *"); err == nil {
		t.Fatal("rly deliver accepted a wildcard scope")
	}
}

// TestRlyDeliverNeedsOneSource: --from and --kit are two different delivery
// routes with different disk consequences, so asking for both or neither is a
// decision the operator has not made.
func TestRlyDeliverNeedsExactlyOneSource(t *testing.T) {
	c := NewRlyCommand(nil, nil)
	for _, args := range []string{
		"deliver --scope 127.0.0.1",
		"deliver --scope 127.0.0.1 --from /a --kit /b",
	} {
		if _, err := c.Execute(context.Background(), args); err == nil {
			t.Errorf("rly %s succeeded; exactly one of --from/--kit is required", args)
		}
	}
}

// TestRlyDeliverRefusesAnArgThatBreachesItsOwnRules. `--arg` is the only
// operator-controlled part of the child's argv, and it lands AFTER the flags
// rlysibling.SiblingArgs forces — so a blind passthrough hands an operator two
// ways to break this command's own rules.
//
// FALSIFICATION: take the rlysibling.RejectExtraArg call out of
// rlyExtraArgs.Set and SiblingArgs and both halves below go green while
// (a) the mesh PSK reaches a child's argv, where `ps` shows it to every user on
// the host and the controller's audit log records the command line — a
// persisted artefact, which the brief puts off limits — and (b) a second
// -transport wins on Go's last-occurrence rule and produces a sibling with no
// relay leg that still reports as delivered.
//
// It goes through Execute rather than calling Set directly, because the flag
// parser is the surface an operator actually types at, and a refusal that never
// escapes flag.Parse would be no refusal at all.
func TestRlyDeliverRefusesAnArgThatBreachesItsOwnRules(t *testing.T) {
	// The flag parser's own answer, which is the half that flips cleanly from
	// green to red: with the filter removed Set returns nil and appends.
	for _, tc := range []struct{ tok, name string }{
		{"-psk", "psk"},
		{"-psk=hunter2", "psk"},
		{"--psk", "psk"},
		{"-lots-token", "lots-token"},
		{"-transport", "transport"},
		{"--transport=tcp", "transport"},
		{"-bootstrap", "bootstrap"},
	} {
		var extra rlyExtraArgs
		err := extra.Set(tc.tok)
		if err == nil {
			t.Errorf("--arg %s was accepted and appended (%v); it must not reach a child's argv",
				tc.tok, extra.args)
			continue
		}
		if !strings.Contains(err.Error(), tc.name) {
			t.Errorf("the refusal for --arg %s does not name the flag %q: %v", tc.tok, tc.name, err)
		}
		if strings.Contains(err.Error(), "hunter2") || strings.Contains(err.Error(), "=tcp") {
			t.Errorf("the refusal for --arg %s quotes the operator's token back, and this string "+
				"is what the controller prints and STORES as the command result: %v", tc.tok, err)
		}
		if len(extra.args) != 0 {
			t.Errorf("--arg %s was refused and still collected: %v", tc.tok, extra.args)
		}
	}

	// And end to end through Execute, which is the surface an operator types
	// at: a refusal that never escaped flag.Parse would be no refusal at all.
	// HONEST NOTE on the strength of this half: with the filter removed these
	// do not SUCCEED, they fall through to the next refusal (the scope gate),
	// so it fires on its message-content assertion rather than on a
	// green-to-red flip — the happy path of `rly deliver` needs a live mesh
	// node and an operator stream and is not reachable from a unit test. The
	// loop above is the clean flip.
	c := NewRlyCommand(nil, nil)
	for _, tc := range []struct{ args, names string }{
		// (a) the credential half.
		{"deliver --kit /nonexistent --scope 127.0.0.1 --arg -psk --arg hunter2", "psk"},
		{"deliver --kit /nonexistent --scope 127.0.0.1 --arg -psk=hunter2", "psk"},
		{"deliver --kit /nonexistent --scope 127.0.0.1 --arg -lots-token --arg abc", "lots-token"},
		// (b) the silently-broken-sibling half.
		{"deliver --kit /nonexistent --scope 127.0.0.1 --arg -transport --arg tcp", "transport"},
		{"deliver --kit /nonexistent --scope 127.0.0.1 --arg -bootstrap --arg /ip4/203.0.113.7/tcp/1/p2p/x", "bootstrap"},
	} {
		_, err := c.Execute(context.Background(), tc.args)
		if err == nil {
			t.Errorf("rly %s succeeded; --arg must not be a blind passthrough", tc.args)
			continue
		}
		if !strings.Contains(err.Error(), tc.names) {
			t.Errorf("rly %s failed with %q, which does not name the refused flag %q",
				tc.args, err, tc.names)
		}
		// The refusal must not echo the secret back, since this string is what
		// the controller prints and stores as the command's result.
		if strings.Contains(err.Error(), "hunter2") {
			t.Errorf("the refusal for %s echoes the secret back into the command result: %q",
				tc.args, err)
		}
	}

	// A flag this command knows nothing about is still the operator's business:
	// that is what --arg is for, and over-refusing would push operators back to
	// building a second kit for every knob.
	var extra rlyExtraArgs
	for _, ok := range []string{"-debug", "-rly-anytime", "-rly-signal", "site", "-poll-min=5000"} {
		if err := extra.Set(ok); err != nil {
			t.Errorf("--arg %s was refused (%v); the filter must name specific flags, not "+
				"second-guess the whole rascal flag set", ok, err)
		}
	}
}

// TestRlyStatusAndCloseAnswerWithNoSibling. `rly status` on a host with no
// sibling must say so rather than error, and `rly close` must be harmless —
// both are read by an operator who does not yet know what is running.
func TestRlyStatusAndCloseAnswerWithNoSibling(t *testing.T) {
	c := NewRlyCommand(nil, nil)
	out, err := c.Execute(context.Background(), "status")
	if err != nil {
		t.Fatalf("rly status: %v", err)
	}
	if !strings.Contains(strings.ToLower(out), "no sibling") {
		t.Errorf("rly status = %q, want it to say there is no sibling", out)
	}
	if _, err := c.Execute(context.Background(), "close"); err != nil {
		t.Errorf("rly close with nothing running: %v", err)
	}
}

func TestRlyRejectsAnUnknownSubcommand(t *testing.T) {
	c := NewRlyCommand(nil, nil)
	_, err := c.Execute(context.Background(), "detonate")
	if err == nil {
		t.Fatal("rly detonate succeeded")
	}
	for _, must := range []string{"deliver", "status", "close"} {
		if !strings.Contains(err.Error(), must) {
			t.Errorf("the refusal %q does not list the %q subcommand", err, must)
		}
	}
}

// TestRlyIsRegisteredInTheFullBuild. The command has to be in the executor, or
// every surface above it (repl, console card, completion) points at nothing.
func TestRlyIsRegisteredInTheFullBuild(t *testing.T) {
	e := NewExecutor()
	registerOptional(e, nil, nil)
	cmd, ok := e.commands["rly"]
	if !ok {
		t.Fatal("registerOptional did not register \"rly\"")
	}
	if _, isStub := cmd.(capStub); isStub {
		t.Error("\"rly\" is a capability stub in an untagged build")
	}
}

// TestLoopbackMeshAddrPrefersLoopback is the pairing rendezvous, as a pure
// function over what the node reports. The sibling is on the SAME host, so
// handing it a routable address would put a connection between two local
// processes on the segment — visible to the host's NIC and to whatever watches
// the segment — for no reason at all.
func TestLoopbackMeshAddrPrefersLoopback(t *testing.T) {
	const id = "12D3KooWfake"
	got, err := pickLoopbackAddr([]string{
		"/ip4/192.168.1.20/tcp/4001/p2p/" + id,
		"/ip4/127.0.0.1/tcp/4001/p2p/" + id,
		"/ip6/::1/tcp/4001/p2p/" + id,
	})
	if err != nil {
		t.Fatalf("pickLoopbackAddr: %v", err)
	}
	if got != "/ip4/127.0.0.1/tcp/4001/p2p/"+id {
		t.Errorf("pickLoopbackAddr = %q, want the IPv4 loopback address", got)
	}

	// IPv6-only loopback is still loopback.
	got, err = pickLoopbackAddr([]string{"/ip6/::1/tcp/4001/p2p/" + id})
	if err != nil || got != "/ip6/::1/tcp/4001/p2p/"+id {
		t.Errorf("pickLoopbackAddr(ipv6) = (%q, %v)", got, err)
	}

	// A WebSocket loopback address is not a plain TCP one, and the sibling's
	// -bootstrap dials TCP. Taking it would produce a rendezvous that never
	// connects, with no error anywhere.
	if _, err := pickLoopbackAddr([]string{"/ip4/127.0.0.1/tcp/443/ws/p2p/" + id}); err == nil {
		t.Error("pickLoopbackAddr accepted a /ws address; the sibling's -bootstrap dials TCP")
	}

	// No loopback at all must be a named refusal, not a silently routable
	// address.
	if _, err := pickLoopbackAddr([]string{"/ip4/10.0.0.5/tcp/4001/p2p/" + id}); err == nil {
		t.Error("pickLoopbackAddr fell back to a routable address")
	}
	if _, err := pickLoopbackAddr(nil); err == nil {
		t.Error("pickLoopbackAddr accepted an empty address list")
	}
}
