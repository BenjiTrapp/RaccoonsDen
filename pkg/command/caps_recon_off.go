//go:build nocap_recon

package command

// Capability "recon" is NOT compiled into this build (-tags nocap_recon). Its commands
// are still registered, as capStubs that name the capability and the way out
// (--via to a peer that has it, or a wider profile) — never "unknown command".

import "internal/sync-mesh/pkg/node"

func registerCapRecon(e *Executor, _ *node.Node, _ *FileHandler) {
	// Every name registered by caps_recon.go must appear here. One that does
	// not falls through to the shell fallback, so `pegraph` in a nocap_recon
	// build tried to exec a program called "pegraph" instead of saying the
	// capability was not compiled in.
	registerStubs(e, "recon", "spray", "recon", "ldap", "bloodhound", "winrm", "wql",
		"security", "tcc", "dylibscan", "relayscan", "pegraph", "weblogs", "dllhunt")
}
