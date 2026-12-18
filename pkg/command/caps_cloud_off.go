//go:build nocap_cloud

package command

// Capability "cloud" is NOT compiled into this build (-tags nocap_cloud). Its commands
// are still registered, as capStubs that name the capability and the way out
// (--via to a peer that has it, or a wider profile) — never "unknown command".

func registerCapCloud(e *Executor) {
	registerStubs(e, "cloud", "cloud")
}
