package command

// A WORKING DIRECTORY PER OPERATOR, NOT PER PROCESS.
//
// `cd` used to call os.Chdir, which moves the WHOLE IMPLANT. That is a live
// hazard today, not a theoretical one: commands arriving over a libp2p direct
// stream run in libp2p's own per-stream goroutine, so two operators tasking the
// same host already execute concurrently. One does `cd /tmp`, the other `cd
// /etc`, and the first one's next relative path lands somewhere nobody chose.
// On a victim host that is how you touch a file you did not mean to touch.
//
// It also breaks the console's own File browser, which has a per-tab path and
// assumed it was its own.
//
// So the directory lives per OPERATOR instead. The key is the source peer the
// protocol handler already injects into the context — the one piece of identity
// every mesh-delivered command carries. A command with no source (a local IPC
// caller, a test) gets the "local" slot.
//
// WHAT THIS DELIBERATELY DOES NOT DO: it does not try to give every command a
// chrooted view. A command that builds its own absolute path (persistence,
// bootstage, morph) is untouched, because it was never resolving an operator's
// relative path in the first place. What is covered is the set an operator can
// hand a relative path to, and sessionResolveTest in the tests is what makes
// "did I miss one" a question with an answer rather than a hope.

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

const sessionLocalKey = "local"

var (
	sessionCwdMu sync.RWMutex
	sessionCwd   = map[string]string{}
)

// sessionKeyOf names whose working directory a command is running in.
//
// "source_peer" is what pkg/protocol's handler puts in the context for every
// mesh-delivered command. It is a string key rather than a typed one because
// that is how the existing code writes it, and changing that is a separate
// edit from this one.
func sessionKeyOf(ctx context.Context) string {
	if ctx == nil {
		return sessionLocalKey
	}
	if v, ok := ctx.Value("source_peer").(string); ok && v != "" {
		return v
	}
	return sessionLocalKey
}

// SessionCwd is the directory this caller's relative paths resolve against.
// Falls back to the process directory, which is the right answer for a session
// that has never run `cd`.
func SessionCwd(ctx context.Context) string {
	key := sessionKeyOf(ctx)
	sessionCwdMu.RLock()
	dir := sessionCwd[key]
	sessionCwdMu.RUnlock()
	if dir != "" {
		return dir
	}
	wd, err := os.Getwd()
	if err != nil {
		return "."
	}
	return wd
}

// SetSessionCwd records this caller's directory. The path is expected to be
// absolute and to exist; `cd` checks both before calling.
func SetSessionCwd(ctx context.Context, dir string) {
	key := sessionKeyOf(ctx)
	sessionCwdMu.Lock()
	sessionCwd[key] = dir
	sessionCwdMu.Unlock()
}

// ResolvePath turns whatever an operator typed into an absolute path, against
// THEIR directory.
//
// This is the one place that does it. Every command that accepts an
// operator-supplied path calls it, and a command that does not is either
// building its own absolute path or is a bug — which is what
// TestEveryOperatorPathCommandResolvesAgainstTheSession exists to catch.
func ResolvePath(ctx context.Context, p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return SessionCwd(ctx)
	}
	// `~` is the operator's shorthand, not the shell's here: nothing expands it
	// for us, and a literal "~/x" would create a directory called "~".
	if p == "~" || strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			p = filepath.Join(home, strings.TrimPrefix(strings.TrimPrefix(p, "~"), "/"))
		}
	}
	if filepath.IsAbs(p) {
		return filepath.Clean(p)
	}
	return filepath.Join(SessionCwd(ctx), p)
}

// resetSessionCwdForTest clears the table so one test cannot leak a directory
// into the next.
func resetSessionCwdForTest() {
	sessionCwdMu.Lock()
	sessionCwd = map[string]string{}
	sessionCwdMu.Unlock()
}
