//go:build !nocap_relay

package command

// NTLM/Kerberos relay (pkg/relay): rogue capture, SOCKS hijack, RBCD/shadow-cred/
// ESC8 one-shots. ACTIVE technique, authorized lab only.
//
// pkg/relay only LEAVES the link when the `tap` capability is gated too: the
// forward MITM proxy borrows relay.MITMCA for its leaf-certificate mint. Every
// profile below `full` gates both, so in practice they drop together.

func registerCapRelay(e *Executor) {
	e.Register(NewRelayCommand())
}
