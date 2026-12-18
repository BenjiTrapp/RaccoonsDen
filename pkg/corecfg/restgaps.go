package corecfg

// RestGaps states honestly what carrying a core's configuration in an appended
// blob costs, per the framework's honesty contract. Surfaced by
// `kitgen corecfg` and in the Builder's module card.
func RestGaps() []string {
	return []string{
		"THE CONFIGURATION IS APPENDED, NOT COMPILED IN, so anyone who can write " +
			"the core's file can rewrite it: the profile, the deployment salt, the module " +
			"table and the operator public key are all editable with a hex editor. This is " +
			"NO WEAKER than the Go core, where signing.publicKeyB64 sits in .rdata and is " +
			"equally rewritable — it is stated because a blob LOOKS more editable than a " +
			"linked constant, and the honest answer is that both are.",

		"THE BLOB IS INTEGRITY-CHECKED, NOT SIGNED. The sha256 prefix detects " +
			"corruption and truncation, which is what a fetched-and-appended artefact " +
			"actually risks. It is not a signature and cannot be: the operator key that " +
			"would verify one is a field inside the blob, so an attacker who rewrites the " +
			"blob re-signs it with their own key. Authenticity of the whole image is " +
			"pkg/morph's job, and a core delivered any other way has whatever authenticity " +
			"its delivery channel gave it and no more.",

		"A CONFIGURED CORE IS ATTRIBUTABLE AT REST by the 9-byte magic 'RDCORECFG', " +
			"which is a fixed framework string and is not derived from the PSK. That is a " +
			"deliberate trade: deriving it would make a core unreadable by the operator " +
			"tooling that has to inspect one, and `kitgen corecfg show` is the only way to " +
			"answer which variant is on which host after a hash burns. A deployment that " +
			"treats the core's own file as a threat has a larger problem than the magic.",

		"NOTHING IN THE BLOB IS ENCRYPTED. It holds no secret — the PSK arrives at " +
			"runtime and the operator private key never reaches a build — but the profile, " +
			"capability list, deployment salt and module source ARE operational detail, and " +
			"a captured core hands them over in plaintext JSON.",
	}
}
