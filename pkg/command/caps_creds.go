//go:build !nocap_creds

package command

// Credential harvesting (SSH, env, cloud, browser, registry, SAM/LSA/DCC2,
// Keychain) and the DPAPI primitives it builds on.

func registerCapCreds(e *Executor) {
	e.Register(NewHarvestCommand())
}
