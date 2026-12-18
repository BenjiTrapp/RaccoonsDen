package capmodplan

// RestGaps states honestly what the capability module plane COSTS, per the
// framework's honesty contract. Every line quotes a measurement or names a
// mechanism; none of them is a reassurance.
//
// WHY THIS LIVES HERE AND NOT IN pkg/capmod. This package is build-host only —
// the agent never imports it, and an import-guard test fails the build if that
// changes. These strings are for the operator at build time, so putting them in
// pkg/capmod would ship a paragraph of self-description into every agent for no
// runtime purpose. That is the same boundary that keeps the delivery server and
// the manifest out of the implant.
//
// WHY NOT pkg/evasion's Profile.RestGaps, which is where the plan pointed. That
// method is keyed on evasion-profile knobs and answers "which techniques in
// THIS profile are not satisfiable on THIS target". The module plane is not a
// profile knob: it is a build decision, switched on by the link-time module
// table, so there is no field for it to hang off. The package-level RestGaps()
// shape used by pkg/vmloot, pkg/bandit, pkg/canary and pkg/dpapi is the right
// one, and kitgen surfaces it where a module is actually built.
func RestGaps() []string {
	return []string{
		"WINDOWS WRITES THE MODULE TO DISK IN PLAINTEXT. There is no memfd_create " +
			"equivalent, so pkg/capmod/run_windows.go stages the image at " +
			"%TEMP%\\capmod-<random>\\module.exe, runs it, and deletes it after the child " +
			"is reaped. On Linux the image never touches the filesystem; on Windows it " +
			"always does. The staged file is the DECRYPTED module — the envelope's seal " +
			"protects it in transit and in the memory-only cache, not on disk.",

		"THE WINDOWS SELF-DELETE CAN FAIL, AND THEN THE MODULE STAYS. Removal is " +
			"attempted only after the child has been waited on, so it usually succeeds — " +
			"but a descendant the module left running, or a scanner holding the file, " +
			"defeats it. A failure is reported as ErrArtifactLeft WITH THE PATH rather " +
			"than swallowed, so the operator can clean up; it is not silently retried and " +
			"it is not guaranteed. No explicit DACL is set on the staging directory, so " +
			"'only this user can read it' is NOT claimed.",

		"A CAPTURED MODULE REVEALS THAT CAPABILITY IN FULL. A module is a complete, " +
			"unobfuscated build of one capability group — 10,831,872 bytes for " +
			"capmod-recon (windows/amd64, measured), 352 transitive packages. Whoever " +
			"obtains one gets the whole group's source-level behaviour, not a fragment: " +
			"this is the exact trade the plane makes, a smaller resident agent in exchange " +
			"for a self-contained artefact that can be picked up. The 5,138,432 bytes the " +
			"core saves are not free — they move onto the wire and onto whatever disk the " +
			"module lands on.",

		"DELIVERY HAS NO ROLLBACK PROTECTION. The envelope carries no version, no " +
			"counter and no expiry, so a module signed once verifies forever and an " +
			"operator cannot un-sign one. Anyone holding an older signed module can " +
			"present it indefinitely. This is a gap in the design, not only in the build.",

		"SIX GROUPS CANNOT BE DELIVERED AT ALL, and four of them for reasons no amount " +
			"of work changes: media is in the wrong session for screen and clipboard " +
			"capture; tap needs the core's live handles and stream; relay is an active " +
			"listener that has to outlive the call that started it; netintel is continuous " +
			"passive sniffing rather than an invocation. The other two are a cost " +
			"judgement and not an impossibility — ioring and privesc are about 0.3 MB " +
			"each, so delivering them costs more than carrying them saves.",

		"THREE WHOLE COMMANDS INSIDE DELIVERABLE GROUPS ALSO STAY BAKED: smb (a " +
			"stateful session does not survive a process), rly (it configures a long-lived " +
			"transport on the core's own libp2p identity, which a child does not have), " +
			"and bloodhound (it streams its collection through the core's FileHandler, and " +
			"no host service carries a stream). harvest is delivered but MUST REFUSE its " +
			"sam, lsa, dcc2 and secrets subcommands, which need an impersonated token a " +
			"child process does not inherit.",

		"--via IS CURRENTLY REFUSED FOR EVERY DELIVERED MODULE. mesh.dial is gated on " +
			"the same scope answer as scope.check, and the agent has no ambient target " +
			"allowlist today (its guards are built per command from an operator-supplied " +
			"--scope), so that answer is always no. This is deliberate: an ungated dial " +
			"would let a module that simply never asked reach any address through any " +
			"peers. A real allowlist has to arrive before a delivered capability can use " +
			"--via at all.",

		"THE MODULE CORE STILL MATCHES THIRD-PARTY COFFLOADER AND COBALTSTRIKE RULES. " +
			"Measured against elastic/protections-artifacts pinned at a87715d8: the " +
			"wallet-class rule clears on a module core and those two do not, before AND " +
			"after the Beacon symbol table was re-keyed by hash. The surviving strings are " +
			"inside the object files the core embeds (pkg/bof/*/objs/*.o), in their symbol " +
			"tables and COFF import thunks, which the loader needs in order to resolve " +
			"them. The core keeps bof because it is the Class I plane rather than a " +
			"deliverable group. See docs/E2E_TESTLOG.md Test 171.",
	}
}
