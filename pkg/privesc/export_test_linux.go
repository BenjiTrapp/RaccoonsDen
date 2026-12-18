//go:build linux

package privesc

// Hooks the verification harness and the tests use to drive one vector
// directly.
//
// EXPORTED DELIBERATELY rather than reached through Exploit(): the lab's
// sudoers grants ALL, so a scan there reports a single `sudo-all` finding
// instead of one per binary, and the harness has to drive an entry the scan did
// not name. More importantly, the harness MUST use the same expansion the
// engine does — the first version of it ran the raw templates and reported
// every one as broken with "@CMD@: command not found", which is the harness
// lying rather than the table.

import "context"

// ExploitPTYForTest drives one interactive form on a pty.
func ExploitPTYForTest(binary string, f *PTYForm, cmd string) (string, error) {
	return runPTYForm(context.Background(), binary, []string{"sudo", "-n"}, f, cmd)
}

// ExploitPTYSUIDForTest drives one interactive form against a SUID binary
// (no sudo prefix).
func ExploitPTYSUIDForTest(path string, f *PTYForm, cmd string) (string, error) {
	return runPTYForm(context.Background(), path, nil, f, cmd)
}
