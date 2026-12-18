//go:build nocap_privesc

package command

// Capability "privesc" is NOT compiled into this build (-tags nocap_privesc). Its
// command is still registered, as a capStub that names the capability and the way
// out (--via to a peer that has it, or a wider profile) — never "unknown command".

func registerCapPrivesc(e *Executor) {
	registerStubs(e, "privesc", "privesc")
}
