package command

// The reply assembled around an executed child process.
//
// WHY THIS IS ITS OWN FILE. These rules were COPIED THREE TIMES — the unix
// shell fallback, the Windows one, and the native direct-exec path — and a
// dozen ordering rules in three places is how two of them come to disagree
// about what an operator reads. `exec_vectors_test.go` is the contract and
// `TestTheThreeExecCallSitesUseTheSharedAssembly` is what keeps a fourth copy
// from appearing; the vectors describe only the paths that call this.
//
// It is also the half a second implementation can honour without reproducing
// the process handling: starting a child, putting it in its own group and
// killing the group on timeout are EFFECTS, while this is the reply.

import (
	"fmt"
	"strings"
	"time"
)

// shutdownDelayMs is how long `kill` and `purge` wait before acting.
//
// THE REPLY GOES FIRST. Without the delay the process stops being able to send
// before the answer leaves, and the operator sees a timeout — which is exactly
// what a LOST implant looks like. The two cases need telling apart.
const shutdownDelayMs = 500

const (
	killReply  = "shutting down"
	purgeReply = "purging"
)

// execKillBanner is prepended when the runtime cap expired. The duration is
// rendered from ExecTimeout, so changing the cap changes the text.
var execKillBanner = fmt.Sprintf("[killed: exceeded %s timeout]", ExecTimeout)

// execTruncationMarker is appended when either stream reached the output cap.
//
// "1MB" IS A LITERAL and MaxOutputSize is not rendered into it. Kept that way
// deliberately: it is an operator-facing string that has been stable, and a
// second implementation matches the bytes rather than a format.
const execTruncationMarker = "\n[truncated: output exceeded 1MB limit]"

// AssembleExecOutput turns a finished child process into the reply an operator
// reads.
//
// THE ORDER IS THE CONTRACT, and two steps of it are easy to get wrong:
//
//   - The TIMEOUT RETURNS EARLY. A command that both timed out and overflowed
//     its output cap carries the banner and NO truncation marker, because the
//     reference never reaches that line. A port that applied both would report
//     two faults where there is one.
//   - The trim happens BEFORE the banner and the marker, so the banner keeps
//     its newline and the marker is appended to trimmed text.
//
// errText is the runtime's own description of the failure, or "" when the child
// succeeded. It becomes the reply ONLY when there is nothing else to say: the
// program's own words always win, so a failed command does not leak the
// implant's implementation language into its answer.
func AssembleExecOutput(stdout, stderr string, truncated, timedOut bool, errText string) string {
	out := stdout
	// One newline, and only when BOTH sides have something.
	//
	// THIS CONDITION IS REDUNDANT TODAY and is kept anyway. The trim below
	// removes a leading newline, so an unconditional join produces the same
	// bytes for every input — MEASURED: removing the condition breaks no
	// vector, and no vector can be written that catches it while the trim is
	// what it is. It mirrors the reference line for line so that if the trim
	// ever becomes trailing-only, both implementations change together instead
	// of one of them silently gaining a blank first line.
	if stderr != "" {
		if out != "" {
			out += "\n"
		}
		out += stderr
	}
	out = strings.TrimSpace(out)

	if timedOut {
		return execKillBanner + "\n" + out
	}
	if truncated {
		out += execTruncationMarker
	}
	if errText != "" && out == "" {
		out = errText
	}
	return out
}

// shutdownDelay is shutdownDelayMs as a duration, for the handlers.
func shutdownDelay() time.Duration {
	return time.Duration(shutdownDelayMs) * time.Millisecond
}
