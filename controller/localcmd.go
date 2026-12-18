package main

import (
	"fmt"
	"strings"
	"time"

	"internal/sync-mesh/pkg/audit"
)

// Commands that run on the OPERATOR's own rascal, never on a selected peer.
//
// WHY THIS IS A LIST AND NOT A JUDGEMENT CALL. `socks` and `forward` open a
// listener for the operator's own tooling: a SOCKS5 port for a browser, or a
// plain TCP port for mstsc/xfreerdp. The listener is only useful on the machine
// the operator's client runs on.
//
// Every rascal registers both commands, so sending one to a peer SUCCEEDS and
// reports a listener — on the far side, bound to that peer's 127.0.0.1, where
// nothing of the operator's can reach it. That is the worst shape of failure:
// a confident success message and a dead port. The web console's /api/exec
// dispatch did exactly this whenever a peer tab was open, because it had no
// notion of a local command.
var localOnlyCommands = map[string]struct{}{
	"socks":   {},
	"forward": {},
}

// exitPeerIndex is where the exit peer sits in each command's `start` form:
//
//	socks   start <exitPeer>
//	forward start <host:port> <exitPeer>
//
// Getting this wrong would put a peer ID where the target belongs, so it is
// stated once rather than recomputed at each call site.
var exitPeerIndex = map[string]int{
	"socks":   2,
	"forward": 3,
}

// isLocalOnlyCommand reports whether cmd must run on the operator's own rascal.
func isLocalOnlyCommand(cmd string) bool {
	f := strings.Fields(cmd)
	if len(f) == 0 {
		return false
	}
	_, ok := localOnlyCommands[f[0]]
	return ok
}

// runOperatorLocal sends an operator-local command line to the operator's OWN
// rascal and returns its output.
//
// WHY IT IS A FUNCTION AND NOT INLINE IN /api/exec ANY MORE. It has a second
// caller: the in-console RDP viewer opens a mesh forward of its own to reach a
// host only a peer can see. Two copies of this exchange would drift, and the
// one in the viewer would be the copy nobody audited — note the audit entry
// below, which a second copy would quietly omit.
func runOperatorLocal(cmd string, timeout time.Duration) (string, error) {
	if client == nil {
		return "", fmt.Errorf("no controller client")
	}
	localID, _ := client.Send("id")
	if localID == "" {
		return "", fmt.Errorf("cannot reach the local rascal, which is where %s has to run",
			strings.Fields(cmd)[0])
	}
	if auditLog != nil {
		auditLog.Log(audit.EventCommandSent, "local", cmd, "")
	}
	cid, err := client.Send("send", localID, cmd)
	if err != nil {
		return "", err
	}
	if cid == "" {
		return "", fmt.Errorf("not signed in or command rejected")
	}
	return client.WaitAsync(cid, timeout)
}

// localOperatorCommand returns the command line to run on the operator's own
// rascal, filling in the selected peer as the EXIT when the operator left it
// out. That is what a selected peer means for these two commands.
//
// It returns an error rather than a guess when a `start` has no exit peer and
// nothing is selected: the alternative is a listener spliced to a peer chosen by
// coin flip.
func localOperatorCommand(cmd, selectedPeer string) (string, error) {
	f := strings.Fields(cmd)
	if len(f) == 0 {
		return "", fmt.Errorf("empty command")
	}
	name := f[0]
	if _, ok := localOnlyCommands[name]; !ok {
		return "", fmt.Errorf("%q is not an operator-local command", name)
	}

	// Only `start` takes an exit peer. `stop` and `status` must pass through
	// untouched — appending a peer ID to them would be a parse error at best.
	if len(f) < 2 || f[1] != "start" {
		return strings.Join(f, " "), nil
	}

	idx := exitPeerIndex[name]

	// A missing positional argument before the exit slot is the command's own
	// business to report: `forward start` with no target gets a better message
	// from the command than anything that could be invented here.
	if len(f) < idx {
		return strings.Join(f, " "), nil
	}

	alreadyGiven := len(f) > idx && !strings.HasPrefix(f[idx], "--")
	if alreadyGiven {
		return strings.Join(f, " "), nil
	}
	if selectedPeer == "" {
		return "", fmt.Errorf("%s needs an exit peer: select one, or name it explicitly", name)
	}

	out := append([]string{}, f[:idx]...)
	out = append(out, selectedPeer)
	out = append(out, f[idx:]...)
	return strings.Join(out, " "), nil
}
