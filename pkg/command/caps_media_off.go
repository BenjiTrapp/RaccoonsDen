//go:build nocap_media

package command

// Capability "media" is NOT compiled into this build (-tags nocap_media). Its commands
// are still registered, as capStubs that name the capability and the way out
// (--via to a peer that has it, or a wider profile) — never "unknown command".

import "internal/sync-mesh/pkg/node"

func registerCapMedia(e *Executor, _ *node.Node) {
	registerStubs(e, "media", "screen", "clipboard")
}
