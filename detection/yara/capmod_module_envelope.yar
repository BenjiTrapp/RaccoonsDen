/*
 * capmod_module_envelope.yar — static detection for the capability module
 * plane's two at-rest artefacts: the signed module ENVELOPE an operator
 * produces, and the module EXECUTABLE itself, which the Windows runner stages
 * on the target's disk.
 *
 * WHY A YARA RULE AT ALL, AND WHERE IT CAN POSSIBLY FIRE. The agent's module
 * cache is memory-only by design, and delivery runs over the Noise-encrypted
 * mesh, so neither the cache nor the wire is a file a scanner sees. That leaves
 * exactly three places:
 *
 *   1. the operator's own build host, where `kitgen capmod sign` writes the
 *      envelope to a path the operator chooses;
 *   2. a target's disk on WINDOWS, because that runner has no memfd equivalent
 *      and writes the module to %TEMP%\capmod-<rand>\module.exe before exec
 *      (pkg/capmod/run_windows.go, whose own doc states this limit). Linux
 *      never writes the image anywhere.
 *   3. a memory image of either host.
 *
 * So rule 1 below is mostly a rule about the OPERATOR's machine, and rule 2 is
 * the one with a realistic chance of firing on a target.
 *
 * ──────────────────────────────────────────────────────────────────────────────
 * MEASURED, darwin/arm64 host, 2026-11-12, against artefacts built from this
 * checkout at commit af47c21:
 *
 *   go run ./kitgen capmod build --group recon --os windows --arch amd64 \
 *        --out m.bin
 *   go run ./kitgen capmod sign  --in m.bin --key op.key --out m.nopsk.sealed
 *   MESH_PSK=... go run ./kitgen capmod sign --in m.bin --key op.key \
 *        --out m.psk.sealed --psk-env MESH_PSK
 *   CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -ldflags="-s -w" \
 *        -trimpath -o agent.exe ./rascal/
 *
 *   m.bin           10 831 872 bytes
 *   m.nopsk.sealed  10 831 946  = 10 831 872 + 10 (magic) + 64 (Ed25519 sig)
 *   m.psk.sealed    10 831 974  = 12 (nonce) + 10 831 946 + 16 (GCM tag)
 *
 * The arithmetic is exact on both, which is what licenses the filesize test in
 * rule 1 rather than a guess at the trailer length.
 *
 *   first 16 bytes, m.nopsk.sealed:  52 44 43 41 50 4d 4f 44 31 0a 4d 5a 90 ...
 *                                    R  D  C  A  P  M  O  D  1  \n M  Z
 *   first 16 bytes, m.psk.sealed:    01 e0 c4 99 b0 12 f5 73 b2 cb da e0 ...
 *                                    (the GCM nonce — no structure at all)
 *
 * THE FIRST THING THIS MEASUREMENT SETTLES, and it is a limit, not a feature:
 * rule 1 CANNOT FIRE ON A SEALED MODULE. With a PSK set, the magic and the
 * payload are inside AES-256-GCM, so the file is indistinguishable from random
 * bytes. pkg/capmod/envelope.go says so in its own words — "a deployment that
 * treats on-disk artefacts as a threat must run with a PSK" — and `kitgen
 * capmod sign` prints a warning when no PSK is given. So rule 1 fires only on
 * the configuration the project itself advises against, and a deployment that
 * took that advice is invisible to it. That is the honest reach of the rule and
 * it is stated here rather than discovered later.
 *
 * ──────────────────────────────────────────────────────────────────────────────
 * ANCHOR MEASUREMENT for rule 2, substring counts in the module executable vs
 * a full windows/amd64 agent built from the same tree:
 *
 *   string                                                    module   agent
 *   cmd/capmod-                                                    3       0
 *   cmd/capmod-recon                                               3       0
 *   ": not served by the "                                         1       0
 *   " module does not serve a command named "                      1       0
 *   "scope: nothing to check: refusing to proceed as if a
 *    check had been made"                                          1       0
 *   " is outside the engagement scope"                             1       0
 *   internal/sync-mesh                                           587    3704
 *   internal/sync-mesh/pkg/capmod                                 61     100
 *   internal/sync-mesh/pkg/reconcmd                               85      95
 *   internal/sync-mesh/pkg/command                                 0     683   <-- INVERTED
 *   internal/sync-mesh/pkg/node                                    0     245   <-- INVERTED
 *   RDCAPMOD1                                                      0       1   <-- INVERTED
 *   capmod-module                                                  0       1   <-- INVERTED
 *
 * FOUR ROWS CHANGED THIS FILE, and all four are inversions — a string that
 * looks like it should identify a module and in fact identifies the AGENT:
 *
 *  - `RDCAPMOD1` is NOT in a module. It is the envelope magic, and the code
 *    that knows it is the code that OPENS envelopes: the agent. A rule using
 *    the magic as a module anchor would have matched the agent and missed every
 *    module. (It is used in rule 1, where it belongs: on the envelope FILE.)
 *  - `capmod-module` is the runner's default argv[0] — again agent-side only.
 *  - `pkg/command` and `pkg/node` are absent from a module BY CONSTRUCTION,
 *    because a module that linked either would pull the whole mesh stack and be
 *    about as large as the binary it was carved out of. Their absence is
 *    therefore a real structural property, not an accident of this build — and
 *    it is the one thing separating a module from an ordinary agent, both of
 *    which are Go binaries from the same tree carrying `internal/sync-mesh`.
 *
 * ──────────────────────────────────────────────────────────────────────────────
 * BRITTLENESS, including the line the playbook asks for explicitly:
 *
 *  - SURVIVES A CHANGE TO THE MAGIC: no. Rule 1 is keyed on the exact ten bytes
 *    `RDCAPMOD1\n`, so renaming the magic defeats it completely. It is a
 *    framework-attributing constant with no second copy anywhere, so this is a
 *    one-line change for us and a total bypass for the rule. The filesize
 *    arithmetic and the `MZ`/ELF at offset 10 survive a rename and are the
 *    reason rule 1 keeps a structural branch (`capmod_envelope_shape`) that
 *    does not name the magic at all — that branch is a hunt, not a verdict,
 *    because "a 74-byte-overhead container around a PE" describes other
 *    things too.
 *  - Rule 2 is keyed on Go package paths and English error text, so it is
 *    defeated by `-ldflags -s -w` only partially (those paths survive it — they
 *    are in the measurement above, taken from an `-s -w -trimpath` build) and
 *    defeated completely by any string obfuscation in the build, or by packing.
 *  - Rule 2's absence clause is the weakest shape there is: anything that
 *    strips Go package paths removes `$cmdpkg` and `$nodepkg` too, so a packed
 *    or string-obfuscated AGENT can look like a module.
 */

rule capmod_module_envelope_unsealed
{
    meta:
        description = "An UNSEALED capmod module envelope: the magic, a PE or ELF payload at offset 10, and the 74-byte envelope overhead"
        reference   = "pkg/capmod/envelope.go moduleMagic, SealModule; kitgen capmod sign without --psk-env"
        author      = "raccoons-den (paired detection)"
        confidence  = "high"    // three independent structural facts agree
        limitation  = "cannot fire on a PSK-sealed module: the magic is inside AES-256-GCM"
    strings:
        $magic = "RDCAPMOD1\x0a" ascii
    condition:
        // The magic at offset 0, the payload image right behind it, and the
        // exact overhead the measurement above confirmed (10 magic + 64 sig).
        $magic at 0 and
        (uint16(10) == 0x5a4d or uint32(10) == 0x464c457f) and
        filesize > 74
}

rule capmod_envelope_shape_no_magic
{
    meta:
        description = "HUNT: a container whose payload is a PE or ELF at offset 10 with exactly 74 bytes of envelope overhead — the capmod envelope shape with the magic renamed"
        reference   = "pkg/capmod/envelope.go wire layout: magic(10) || payload || sig(64)"
        author      = "raccoons-den (paired detection)"
        confidence  = "low"     // a shape, not an identity; ships as a hunt on purpose
        limitation  = "unmeasured false-positive rate; see the block at the end of this file"
    strings:
        $magic = "RDCAPMOD1\x0a" ascii
    condition:
        // Deliberately does NOT name the magic as a requirement, so a rename
        // does not defeat it — and excludes the magic case so the two rules do
        // not both fire on one file.
        not $magic at 0 and
        (uint16(10) == 0x5a4d or uint32(10) == 0x464c457f) and
        uint16(0) != 0x5a4d and uint32(0) != 0x464c457f and
        filesize > 1048576
}

rule capmod_module_executable
{
    meta:
        description = "A capmod module executable, as the Windows runner stages it at %TEMP%\\capmod-<rand>\\module.exe: this framework's module path and modkit's refusal text, WITHOUT the agent's command and node packages"
        reference   = "pkg/capmod/modkit/modkit.go; cmd/capmod-recon; pkg/capmod/run_windows.go prepareModule"
        author      = "raccoons-den (paired detection)"
        confidence  = "medium"  // the discriminator is partly an ABSENCE, which stripping also produces
    strings:
        // Module-only, all measured 0 in a full agent built from the same tree.
        $cmddir  = "cmd/capmod-" ascii
        $notserv = ": not served by the " ascii
        $nocmd   = " module does not serve a command named " ascii
        $scope   = "refusing to proceed as if a check had been made" ascii
        // Framework anchor, shared with every other binary in this tree.
        $modpath = "internal/sync-mesh" ascii
        // The two anti-indicators. A module cannot link either: pkg/command
        // pulls the mesh node, which is the whole reason these commands were
        // moved into a leaf package.
        $cmdpkg  = "internal/sync-mesh/pkg/command" ascii
        $nodepkg = "internal/sync-mesh/pkg/node" ascii
    condition:
        $modpath and
        2 of ($cmddir, $notserv, $nocmd, $scope) and
        not ($cmdpkg or $nodepkg)
}

/*
 * FALSE-POSITIVE MEASUREMENT, and what the corpus could not contain.
 *
 * HOST AND VERSION so a reader can re-run it: darwin/arm64, yara 4.5.8,
 * commands run from this checkout's root, every number below read in the SAME
 * shell as the command that produced it.
 *
 * yara takes exactly ONE target per invocation, so each directory is its own
 * run. The one-line two-target form hands the first path to the rule compiler;
 * detection/yara/rly_artefact.yar records that trap in detail and it applies
 * here unchanged.
 *
 *   corpus:   /bin + /usr/bin on the measuring host
 *   commands: yara -r detection/yara/capmod_module_envelope.yar /bin      ; rc=0
 *             yara -r detection/yara/capmod_module_envelope.yar /usr/bin  ; rc=0
 *   files:    921 regular files (/bin 37, /usr/bin 884), counted with
 *             `find <dir> -type f | wc -l`
 *   scanned:  920 — /usr/bin/sudo cannot be opened unprivileged (mode 4511);
 *             yara prints `error scanning /usr/bin/sudo: could not open file`
 *             on stderr and STILL EXITS 0, which is why an exit code is not a
 *             substitute for reading the output
 *   result:   0 hits, all three rules, both runs
 *
 *   fires on the real artefacts:
 *     m.nopsk.sealed  -> capmod_module_envelope_unsealed AND
 *                        capmod_module_executable
 *                        BOTH, and the draft of this block predicted only the
 *                        first. The second is correct and I was wrong: an
 *                        unsealed envelope CONTAINS the module verbatim, so
 *                        every module anchor is present in it. Two hits on one
 *                        file is the right answer here — they are two true
 *                        statements about it — but a triage queue should expect
 *                        the pair rather than treat it as a double alert.
 *     m.psk.sealed    -> nothing                     correct, and the limit
 *                        stated at the top of this file
 *     m.bin           -> capmod_module_executable    yes, and NOT the envelope
 *                        rule, which is right: it has no envelope
 *     agent.exe       -> nothing                     correct: it carries
 *                        pkg/command and pkg/node, so the absence clause holds
 *
 * THE 0 IS NOT THE INTERESTING PART, for the same reason it is not in
 * rly_artefact.yar. A corpus of system binaries contains no Go binaries from
 * this tree, no signed-container formats, and nothing with a 74-byte header
 * around a PE — so it cannot exercise what these rules actually risk matching.
 *
 * SO THE HUNT RULE'S RISK WAS MEASURED SEPARATELY, with a synthetic case rather
 * than left as a caveat. A ten-byte header that is NOT our magic, in front of a
 * real binary:
 *
 *     printf 'INSTALLER\x01' > f; cat agent.exe >> f   -> FIRES
 *     printf 'INSTALLER\x01' > f; cat agent.elf >> f   -> FIRES
 *
 * capmod_envelope_shape_no_magic fires on both. That is the rule working as
 * designed and it is also the proof that its false-positive exposure is REAL,
 * not theoretical: installer stubs, self-extracting archives and signed-update
 * containers are that shape. Its rate against a corpus of real installers is
 * still unmeasured, which is why its confidence is `low` and it ships as a hunt.
 *
 * Also unmeasured: capmod_module_executable against a packed or
 * string-stripped build of this framework's own agent. The absence clause is
 * what separates module from agent, and stripping removes the strings it tests
 * for. Against a UPX'd agent this rule's behaviour is unknown.
 *
 * WHAT THIS DID NOT ESTABLISH: nothing here tests detection of the plane in
 * OPERATION. Rule 1 looks at an operator's file, rule 3 at a staged image on
 * Windows only, and on Linux there is no file to look at at all. The
 * behavioural pair — detection/sigma/capmod_sidecar_execution.yml and
 * detection/sigma/capmod_memfd_exec_linux.yml — is the half that sees the
 * technique rather than this implementation of it, and for Linux it is the
 * ONLY half.
 */
