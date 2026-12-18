package bandit

// RestGaps states what Bandit does NOT do. The repository's honesty contract
// requires every feature to carry this; for an implant it is also the only
// honest way to describe a 13 KB artifact that an operator might otherwise
// assume behaves like a Rascal.
//
// Verification levels used below match docs/E2E_TESTLOG.md:
//
//	KAT-verified      deterministic inputs reproduce known answers
//	compile-verified  builds, links, gates pass, unit tests pass
//	UNVERIFIED        never executed on the target platform
func RestGaps() []string {
	return []string{
		// --- what has actually been verified ---
		"VERIFIED (E2E, real Windows 11 host AND real Linux arm64 host): the blob RUNS " +
			"on both. Mapped RW then flipped to RX (never RWX), called at offset 0 from an " +
			"arbitrary address, with no relocation step. Registered with real host facts, " +
			"beaconed, executed commands through the OS shell and returned their output, " +
			"was retasked, and exited cleanly returning 0. See docs/E2E_TESTLOG.md Test 72.",
		"VERIFIED (E2E, Linux arm64): the LOCAL plane carries a full session over AF_UNIX " +
			"with ZERO TCP sockets on the implant process — measured on the live process, " +
			"not asserted. That is the plane's whole claim.",
		"VERIFIED (E2E): the C3 authority gate holds on the target, both directions. A " +
			"task sealed under a RANDOM token and a task sealed under a SPENT token were " +
			"both dropped silently, and in each case the next legitimate task still " +
			"landed — so a failed forgery does not desynchronise the chain.",
		"VERIFIED (KAT): ChaCha20-Poly1305 reproduces the RFC 8439 §2.8.2 vector, " +
			"and SHA-256/base64/the AEAD agree with Go's crypto and x/crypto across " +
			"randomised inputs — the SAME .c files the blob links, not a copy.",
		"VERIFIED (build gates): entry at offset 0, no absolute relocations, no mutable " +
			"globals, one section, no attribution strings, no plaintext API/DLL names, " +
			"config slot present and inside the blob. Both targets, every build, and each " +
			"gate sabotage-checked.",

		// --- what the E2E run did NOT cover ---
		"The linux/x64 blob is the ONE build never executed. windows/x64 and linux/arm64 " +
			"both were. The two Linux targets share " +
			"every line above the syscall layer, but the numbers, the trap instruction and " +
			"the clone/dup3 argument order are per-architecture, so x64 is " +
			"compile-verified only.",
		"VERIFIED (E2E, Windows 11): the named-pipe LOCAL plane carries a full session " +
			"and the complete authority matrix — a legitimate task on the REGISTRATION " +
			"reply, a forged token dropped, the next legitimate task landing, a SPENT " +
			"token dropped, the next legitimate task landing again, and BOP_STAGEUP " +
			"answering `not implemented`. Nothing leaves the host.",
		"The E2E host was Windows 11 **ARM64** running the x64 blob under emulation, and it " +
			"was a standalone machine: Defender AV with real-time protection ON (sig " +
			"1.459.691.0, no detection at runtime and none on a full custom scan) but " +
			"**0 ASR rules, network protection off, cloud block level default, and NOT " +
			"MDE-onboarded**. That is 'this artifact did not trip Defender AV in this " +
			"configuration' — it is NOT a Defender bypass claim and says nothing about EDR.",
		"The blob was executed by a purpose-built standalone runner (VirtualAlloc → copy → " +
			"VirtualProtect RX → call). It has NOT been run through any of loader/sc's six " +
			"injection techniques, which is how it would actually be delivered. Injection " +
			"into a live host process is unverified.",
		"Sysmon recorded the whole run, and the paired Sigma rule did NOT fire: it keys on " +
			"a LOLBin parent and the parent was an unknown binary in %TEMP%. A third rule " +
			"was added for the case the measurement actually produced. Honest consequence: " +
			"once Bandit is injected rather than run standalone, the parent is a legitimate " +
			"signed process and none of the process_creation rules see it.",
		"Also measured: Sysmon logged only 2 network-connect events for ~60 beacons " +
			"(it coalesces by tuple). Counting those events to recover a beacon cadence " +
			"undercounts badly.",

		// --- authority model ---
		"The chain head lives only in RAM. A RESTARTED Bandit resets to the baked root, " +
			"so a previously captured TASK frame becomes acceptable again. Persisting " +
			"the head would close the window and would also put a file on disk, which P4 " +
			"forbids; the trade was made for leaving no artifact. Prefer short chains.",
		"The chain is ordered, finite and single-writer. Two operators cannot task one " +
			"Bandit concurrently without two chains, and an exhausted chain means rebuild.",
		"reg_key is a long-term symmetric key baked into the artifact (argon2id cannot " +
			"run in 13 KB — the same concession pkg/browserhook makes). Whoever recovers " +
			"the artifact can READ that agent's results and impersonate it TO the handler. " +
			"They cannot task it.",
		"There is no Ed25519 anywhere in Bandit. Operator-key authentication exists at " +
			"the handler, not on the target. A handler-brokered deployment inherits it; a " +
			"console-direct deployment does not.",

		// --- transport ---
		"The Linux HTTP plane is PLAINTEXT and takes a literal IPv4 only: no TLS client " +
			"and no DNS resolver fit the budget. Validate() refuses a hostname and refuses " +
			"port 443 rather than letting an operator ship cleartext to a TLS port.",
		"The Windows HTTP plane uses WinHTTP, so its TLS fingerprint is the OS schannel " +
			"stack — NOT the uTLS Chrome ClientHello that pkg/transport gives a Rascal for " +
			"free. Do not assume Bandit traffic blends the way Rascal traffic does.",
		"No cover traffic, no endpoint rotation, no long-poll. The beacon is one POST per " +
			"interval to one path. Jitter is the only shaping, and it is derived from the " +
			"clock, which is adequate for a log and is NOT a CSPRNG (nothing keyed comes " +
			"from it).",
		"The local plane does not bootstrap itself. A Bandit configured for it alone is " +
			"inert until a handler serves the pipe/socket.",

		// --- capability ---
		"BOF loading is NOT in the core. The module ABI exists, the loader and the " +
			"fragmented transfer are implemented, but the COFF-loader module itself is not " +
			"written — BOP_MODRUN will happily run a module and there is no module to run. " +
			"Until it exists, Bandit cannot execute bof-src/*.",
		"Stage-up to a full Rascal is NOT implemented. BOP_STAGEUP answers " +
			"'not implemented' rather than pretending. It ships as a module when it " +
			"ships, because a 30-38 MB transfer has real decisions in it (where the image " +
			"comes from, how it executes, what it leaves) that do not belong in a hidden " +
			"branch of the core.",
		"No sleep masking: the blob's pages stay readable between beacons, which the " +
			"E2E run confirmed is observable — the RX region sat at a stable address for " +
			"the whole session. bof-src/sleepmask's technique applies and is not wired in.",
		"No persistence, no privilege escalation, no self-delete, no process injection. " +
			"Bandit holds a foothold; it does not expand one.",

		// --- platform ---
		"Three targets: windows/x64, linux/x64, linux/arm64. There is NO windows/arm64 " +
			"target — the x64 blob runs under x64 emulation on ARM64 Windows, which is how " +
			"it was tested, and a native ARM64 Windows blob would need its own resolver " +
			"verification.",
		"No macOS target. The Mach-O analogue would need a third OS layer and the dyld " +
			"interposition story is different enough that guessing would be dishonest.",
		"The domain-join gate on Windows reads USERDNSDOMAIN, which is weaker than " +
			"NetGetJoinInformation (that would cost a netapi32 load): it answers 'this " +
			"session has a DNS domain' and is false for a SYSTEM/machine-account context " +
			"on a joined host. On Linux it cannot be answered and is refused at " +
			"generation time rather than silently skipped.",

		// --- tooling ---
		"The generator needs bandit-src/build.sh to have been run on a host with zig and " +
			"mingw-w64. There is no embedded prebuilt blob, so `kitgen bandit` on a fresh " +
			"clone reports the missing target instead of shipping bytes nobody rebuilt.",
		"No paired Sigma/YARA rule for Bandit's own indicators yet. The config slot " +
			"carries no magic marker on purpose, so the old " +
			"detection/yara/mode3_pic_stub.yar anchors do NOT match it — which means the " +
			"detection side is a gap, not a reuse.",
	}
}

// Techniques maps Bandit onto MITRE ATT&CK. Kept narrow on purpose: a claim per
// mechanism that actually exists in the code, not per mechanism it enables.
func Techniques() map[string]string {
	return map[string]string{
		"T1059.003": "exec via cmd.exe /c (windows plane)",
		"T1059.004": "exec via /bin/sh -c (linux plane)",
		"T1071.001": "HTTP(S) application-layer C2",
		"T1559":     "inter-process communication C2 over a named pipe / unix socket",
		"T1573.001": "symmetric encryption of the C2 channel (ChaCha20-Poly1305)",
		"T1027":     "obfuscated API/DLL names (ror13 hashes, XOR'd literals)",
		"T1480.001": "environmental keying gates (hostname/user/RAM/CPU/domain/debugger)",
		"T1620":     "reflective loading of PIC modules into private memory",
		"T1497.001": "debugger/system-check evasion via the keying gates",
	}
}
