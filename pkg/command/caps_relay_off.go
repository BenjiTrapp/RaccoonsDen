//go:build nocap_relay

package command

// Capability "relay" is NOT compiled into this build (-tags nocap_relay).

func registerCapRelay(e *Executor) {
	registerStubs(e, "relay", "relay")
}
