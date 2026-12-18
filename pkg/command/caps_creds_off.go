//go:build nocap_creds

package command

// Capability "creds" is NOT compiled into this build (-tags nocap_creds). Its commands
// are still registered, as capStubs that name the capability and the way out
// (--via to a peer that has it, or a wider profile) — never "unknown command".

func registerCapCreds(e *Executor) {
	registerStubs(e, "creds", "harvest")
}
