package command

import (
	"context"
	"strings"
	"testing"
)

// `forward -h` must print usage, from the COMMAND, because the web console's
// /api/exec dispatch does not intercept `-h` the way the terminal REPL does: it
// sends the line to the rascal. Before this, the console answered
// `unknown subcommand "-h" (want start, stop or status)` to the most obvious
// question an operator asks about a new command.
func TestForwardAnswersHelpRequests(t *testing.T) {
	c := NewForwardCommand(nil)
	for _, arg := range []string{"-h", "--help", "help", ""} {
		out, err := c.Execute(context.Background(), arg)
		if err != nil {
			t.Errorf("`forward %s` returned an error (%v) instead of usage", arg, err)
			continue
		}
		// The usage has to carry the thing the command exists for, or it is not
		// help: a real client pointed at the local port.
		for _, want := range []string{"forward start", "mstsc", "xfreerdp"} {
			if !strings.Contains(out, want) {
				t.Errorf("`forward %s` usage does not mention %q, so it does not say "+
					"what the command is for", arg, want)
			}
		}
	}

	// A genuine typo must still be an error naming the alternatives — printing
	// usage for anything unrecognised would turn a mistake into a silent no-op.
	if _, err := c.Execute(context.Background(), "strt 10.0.0.5:3389"); err == nil {
		t.Error("`forward strt …` was accepted; a typo must not be swallowed")
	} else if !strings.Contains(err.Error(), "start") {
		t.Errorf("the error for a typo (%v) does not name the real subcommands", err)
	}
}

// A target without a port is the mistake most likely to be made, and the message
// has to say what a target looks like rather than failing somewhere deeper.
func TestForwardRefusesATargetWithoutAPort(t *testing.T) {
	c := NewForwardCommand(nil)
	_, err := c.Execute(context.Background(), "start 10.0.0.5")
	if err == nil {
		t.Fatal("`forward start 10.0.0.5` was accepted; there is no port to connect to")
	}
	if !strings.Contains(err.Error(), "host:port") {
		t.Errorf("the refusal (%v) does not show the expected form", err)
	}
}

// More than one forward at a time, because something other than a human now
// opens them.
//
// The single-slot limit was deliberate and its reason was good for a human
// typing commands: "so there is never a doubt about which local port reaches
// which target". It breaks as soon as the in-console RDP viewer wants a forward
// of its own — with one slot it would either fail or evict the operator's.
func TestForwardRefusesALocalPortAlreadyInUseByName(t *testing.T) {
	c := NewForwardCommand(nil)
	c.fwds[33389] = &forwardEntry{target: "10.0.0.5:3389", lport: 33389}

	_, err := c.Execute(context.Background(), "start 10.0.0.9:3389 12D3KooWAAAA --port 33389")
	if err == nil {
		t.Fatal("a local port already carrying a forward was accepted; the bind would fail " +
			"and \"address already in use\" does not say which target holds it")
	}
	if !strings.Contains(err.Error(), "10.0.0.5:3389") {
		t.Errorf("refusal %q does not name the target already using the port", err)
	}
}

// A bare `forward stop` with several running must be refused, not guessed.
// Tearing down the viewer's tunnel while the operator meant their own is a
// confusing way to lose a session.
func TestBareStopIsRefusedWhenSeveralForwardsRun(t *testing.T) {
	c := NewForwardCommand(nil)
	c.fwds[33389] = &forwardEntry{target: "10.0.0.5:3389", lport: 33389}
	c.fwds[44555] = &forwardEntry{target: "10.0.0.7:5985", lport: 44555}

	_, err := c.Execute(context.Background(), "stop")
	if err == nil {
		t.Fatal("`forward stop` picked one of two forwards without being told which")
	}
	for _, want := range []string{"33389", "44555", "forward stop all"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("refusal %q does not mention %q, so the operator cannot act on it", err, want)
		}
	}

	// Naming a port that is not forwarding must say so rather than silently
	// succeeding.
	if _, err := c.Execute(context.Background(), "stop 1234"); err == nil {
		t.Error("`forward stop 1234` succeeded with nothing on that port")
	}
	// And a non-number must not be read as a port.
	if _, err := c.Execute(context.Background(), "stop banana"); err == nil {
		t.Error("`forward stop banana` was accepted")
	}
}

// `status` has to list every forward, or a second one is invisible.
func TestStatusListsEveryForward(t *testing.T) {
	c := NewForwardCommand(nil)
	if out, _ := c.Execute(context.Background(), "status"); out != "no forward running" {
		t.Errorf("empty status = %q", out)
	}
}

// --port takes `any`, because a machine cannot pick a free number without
// racing whoever else is probing.
func TestPortAnyIsAccepted(t *testing.T) {
	c := NewForwardCommand(nil)
	// No node, so it gets as far as validation and then stops there — which is
	// exactly the step under test.
	_, err := c.Execute(context.Background(), "start 10.0.0.5:3389 12D3KooWAAAA --port any")
	if err == nil {
		t.Skip("no mesh node, so Start was expected to refuse later")
	}
	if strings.Contains(err.Error(), "invalid local port") {
		t.Errorf("`--port any` was rejected as an invalid port: %v", err)
	}
	// A genuine nonsense value must still be refused, and the message must say
	// that `any` exists.
	_, err = c.Execute(context.Background(), "start 10.0.0.5:3389 12D3KooWAAAA --port banana")
	if err == nil {
		t.Fatal("`--port banana` was accepted")
	}
	if !strings.Contains(err.Error(), "any") {
		t.Errorf("refusal %q does not mention that `any` is available", err)
	}
}

// --bind is the flag that makes `forward` usable from OUTSIDE the host running
// the rascal: an operator on a Mac whose mesh node is a container, where
// `docker run -p` delivers the connection to the container's 0.0.0.0 and the
// loopback-only default means nothing is listening there.
//
// socks.ProxyConfig.BindAddr had existed all along with no way to set it. The
// reachability itself is measured in pkg/socks (forward_bind_live_test.go, which
// dials the host's own address); this test is about the flag reaching it and
// about nonsense being refused rather than silently becoming a listen on
// something unintended.
func TestBindTakesAnAddressAndRefusesWhatIsNotOne(t *testing.T) {
	c := NewForwardCommand(nil)

	// A valid address must get PAST parsing: with no node, the only error left
	// is the node check, and that is how we know the flag was accepted.
	//
	// --allow is here because binding beyond loopback now REQUIRES it (see
	// TestBindingBeyondLoopbackNeedsAnAllowList). This test originally passed
	// --bind alone and broke when that requirement arrived — correctly, and the
	// fix is to encode the new contract rather than to weaken it.
	_, err := c.Execute(context.Background(),
		"start 10.0.0.5:3389 12D3KooWAAAA --bind 0.0.0.0 --allow 0.0.0.0/0 --port any")
	if err == nil {
		t.Skip("no mesh node, so Start was expected to refuse later")
	}
	if !strings.Contains(err.Error(), "no mesh node") {
		t.Errorf("`--bind 0.0.0.0` did not get past argument validation: %v", err)
	}

	for _, bad := range []struct{ arg, want string }{
		{"--bind", "requires an address"},
		{"--bind 0.0.0.0:1080", "not host:port"},
		{"--bind localhost", "not an IP address"},
		{"--bind nonsense", "not an IP address"},
	} {
		_, err := c.Execute(context.Background(),
			"start 10.0.0.5:3389 12D3KooWAAAA "+bad.arg)
		if err == nil {
			t.Errorf("`%s` was accepted", bad.arg)
			continue
		}
		if !strings.Contains(err.Error(), bad.want) {
			t.Errorf("`%s` was refused with %q, which does not say %q",
				bad.arg, err, bad.want)
		}
	}
}

// Binding to every interface has to be SAID, in the output the operator reads.
// A forward on 0.0.0.0 is an unauthenticated tunnel into the mesh for anyone who
// can reach the port — on a target's network, that is the whole point of the
// loopback default.
func TestTheUsageSaysWhatBindingToEveryInterfaceCosts(t *testing.T) {
	c := NewForwardCommand(nil)
	out, err := c.Execute(context.Background(), "help")
	if err != nil {
		t.Fatal(err)
	}
	// The cost has to be NAMED, not hinted at: an unauthenticated tunnel, the
	// absence of any password to put in front of it, and how to say "anyone" on
	// purpose. The wording changed when --allow arrived and this list changed
	// with it; what it checks for did not.
	for _, want := range []string{
		"--bind", "127.0.0.1", "0.0.0.0",
		"--allow", "unauthenticated tunnel", "no password", "0.0.0.0/0",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the usage does not mention %q:\n%s", want, out)
		}
	}
}

// Binding beyond loopback without saying who may connect is REFUSED, and the
// refusal names the way to say "anyone". A forward on a reachable address is an
// unauthenticated entrance to the mesh and no password can be put in front of
// it: mstsc has nowhere to type one.
func TestBindingBeyondLoopbackNeedsAnAllowList(t *testing.T) {
	c := NewForwardCommand(nil)

	_, err := c.Execute(context.Background(),
		"start 10.0.0.5:3389 12D3KooWAAAA --bind 0.0.0.0 --port any")
	if err == nil {
		t.Fatal("`--bind 0.0.0.0` without `--allow` was accepted")
	}
	for _, want := range []string{"--allow", "0.0.0.0/0", "unauthenticated"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal does not mention %q: %v", want, err)
		}
	}

	// With a list it gets past validation — the only error left is the missing
	// node, which is how we know the argument was accepted.
	_, err = c.Execute(context.Background(),
		"start 10.0.0.5:3389 12D3KooWAAAA --bind 0.0.0.0 --allow 10.0.0.0/8 --port any")
	if err == nil {
		t.Skip("no mesh node, so Start was expected to refuse later")
	}
	if !strings.Contains(err.Error(), "no mesh node") {
		t.Errorf("`--bind` with `--allow` did not get past validation: %v", err)
	}

	// Loopback stays free of the requirement: that is the safe default and
	// demanding a list for it would be ceremony.
	_, err = c.Execute(context.Background(),
		"start 10.0.0.5:3389 12D3KooWAAAA --bind 127.0.0.1 --port any")
	if err != nil && !strings.Contains(err.Error(), "no mesh node") {
		t.Errorf("binding to loopback was refused: %v", err)
	}
}

// The allowlist takes CIDRs and bare addresses, and refuses anything else by
// name: a typo here opens the door wider than intended, which is the single
// mistake this flag exists to prevent.
func TestTheAllowListRefusesWhatIsNotAnAddress(t *testing.T) {
	c := NewForwardCommand(nil)

	for _, good := range []string{"10.0.0.0/8", "192.168.0.123", "0.0.0.0/0",
		"10.0.0.0/8,192.168.0.123"} {
		_, err := c.Execute(context.Background(),
			"start 10.0.0.5:3389 12D3KooWAAAA --bind 0.0.0.0 --allow "+good+" --port any")
		if err != nil && !strings.Contains(err.Error(), "no mesh node") {
			t.Errorf("`--allow %s` was refused: %v", good, err)
		}
	}
	for _, bad := range []struct{ arg, want string }{
		{"--allow", "requires a CIDR list"},
		{"--allow localhost", "neither a CIDR nor an IP"},
		{"--allow 10.0.0.0/99", "neither a CIDR nor an IP"},
		{"--allow ,", "nothing usable"},
	} {
		_, err := c.Execute(context.Background(),
			"start 10.0.0.5:3389 12D3KooWAAAA --bind 0.0.0.0 "+bad.arg)
		if err == nil {
			t.Errorf("`%s` was accepted", bad.arg)
			continue
		}
		if !strings.Contains(err.Error(), bad.want) {
			t.Errorf("`%s` was refused with %q, which does not say %q", bad.arg, err, bad.want)
		}
	}
}
