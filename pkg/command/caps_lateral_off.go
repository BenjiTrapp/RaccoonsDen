//go:build nocap_lateral

package command

// Capability "lateral" is NOT compiled into this build (-tags nocap_lateral). Its
// commands are still registered, as capStubs that name the capability and the way
// out (--via to a peer that has it, or a wider profile) — never "unknown command".

import "internal/sync-mesh/pkg/node"

func registerCapLateral(e *Executor, _ *node.Node, _ *FileHandler) {
	registerStubs(e, "lateral", "smb", "netshare-search", "deploy", "validate", "discover", "rly")
}
