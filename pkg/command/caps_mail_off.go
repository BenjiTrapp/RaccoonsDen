//go:build nocap_mail

package command

// Capability "mail" is NOT compiled into this build (-tags nocap_mail). Its commands
// are still registered, as capStubs that name the capability and the way out
// (--via to a peer that has it, or a wider profile) — never "unknown command".

func registerCapMail(e *Executor) {
	registerStubs(e, "mail", "spearphish")
}
