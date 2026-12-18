//go:build nocap_vmloot

package command

// Capability "vmloot" is NOT compiled into this build (-tags nocap_vmloot). Its commands
// are still registered, as capStubs that name the capability and the way out
// (--via to a peer that has it, or a wider profile) — never "unknown command".

import "internal/sync-mesh/pkg/node"

func registerCapVmloot(e *Executor, _ *node.Node) {
	registerStubs(e, "vmloot", "vmloot")
}
