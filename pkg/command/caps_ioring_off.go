//go:build nocap_ioring

package command

// Capability "ioring" is NOT compiled into this build (-tags nocap_ioring). Its commands
// are still registered, as capStubs that name the capability and the way out
// (--via to a peer that has it, or a wider profile) — never "unknown command".

func registerCapIoring(e *Executor) {
	registerStubs(e, "ioring", "ringreaper")
}
