//go:build nocap_netintel

package command

// Capability "netintel" is NOT compiled into this build (-tags nocap_netintel). Its commands
// are still registered, as capStubs that name the capability and the way out
// (--via to a peer that has it, or a wider profile) — never "unknown command".

func registerCapNetintel(e *Executor) {
	registerStubs(e, "netintel", "netintel")
}
