package privesc

// PTYForm lives here, in the PORTABLE file, while the driver that uses it is
// Linux-only (ptyexploit_linux.go).
//
// The split is load-bearing: the GTFOBins table in gtfobins.go references this
// type and that file builds on every platform, because pkg/privesc is imported
// by the command layer everywhere so it can degrade honestly rather than be
// absent. Put the type next to its driver and a darwin build of the package
// stops compiling.

import "time"

// PTYForm describes an interactive escape: what to run, what prompt to wait for,
// and what to type.
type PTYForm struct {
	// Args are the arguments after the binary name. A placeholder of "@FILE@"
	// is replaced with a readable file the program can open — several of these
	// programs need one before they will show a prompt at all.
	Args []string
	// Ready is any string that means the program is up and listening — a
	// prompt, a status line, a banner.
	Ready []string
	// ReadyBytes waits until the program has written at least this many bytes
	// instead of matching a string, and it is what the pagers use.
	//
	// WHY, measured: a content-based needle for a pager has to know what is IN
	// the file, and the file is whichever of several candidates the host
	// actually has. The first version waited for "tcp" — present in
	// /etc/services, absent from the /proc/self/maps the lab container fell
	// back to — and reported less as "never became interactive" when the
	// screen plainly showed the file and the prompt. A byte count asks the
	// question that is actually being asked: has it drawn anything yet.
	ReadyBytes int
	// SettleAfterReady pauses between "it has drawn something" and the first
	// keystroke.
	//
	// A byte count says the program has WRITTEN, not that it is ready to READ.
	// vim draws its first screen and then finishes initialising; a colon typed
	// in that window is swallowed and the escape silently does nothing —
	// measured, when vim passed its ReadyBytes check and then yielded no
	// shell at all.
	SettleAfterReady time.Duration
	// Escape is the keystrokes that drop a shell. It may contain control
	// characters.
	Escape string
	// AfterEscape is an optional second step some programs need — nano's
	// "Command to execute: " prompt, for instance, appears only after ^R^X.
	AfterEscape []string
	// Quit is what to type to leave the program cleanly once the command has
	// run. Best effort: the session is killed anyway.
	Quit string
	// ReadyTimeout bounds the wait for Ready. Zero means the package default.
	ReadyTimeout time.Duration
}
