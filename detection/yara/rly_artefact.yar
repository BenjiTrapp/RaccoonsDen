/*
 * rly_artefact.yar — static detection for the relay transport's own artefacts:
 * a rascal built with `-tags relayalt` (the only build that can start the
 * transport) and the narrow sibling kit `rly deliver` puts on a host.
 *
 * WHY THERE IS A YARA RULE AT ALL. The build tag exists for the string table,
 * not for binary size: the relay front end's hostname and the two credential
 * API paths are the strongest static material this feature produces, and an
 * untagged build has no reason to carry them. That makes the tag's boundary
 * this file's anchor — and it makes the rule a measurement of whether the tag
 * is doing its job.
 *
 * MEASURED, darwin/arm64, 2026-11-08, `strings -a <bin> | grep -cF <string>`
 * over three real builds of rascal/ — and RE-MEASURED TWICE, same host, same
 * day, the three builds rebuilt from this checkout each time, reproducing
 * every row below exactly on each pass:
 *
 *   alt      = go build -tags relayalt
 *   plain    = go build                      (untagged)
 *   sibling  = go build -tags "relayalt nocap_bof nocap_cloud nocap_creds
 *              nocap_ioring nocap_lateral nocap_mail nocap_media nocap_netintel
 *              nocap_privesc nocap_recon nocap_relay nocap_tap nocap_vmloot"
 *              i.e. what `kitgen generate --transport rly+tcp --capset sleeper`
 *              resolves to (pkg/capset.ResolveProfile("sleeper"))
 *
 *   string                               alt   plain  sibling
 *   worldaz.relay.teams.microsoft.com      1       0        1
 *   /api/authsvc/v1.0/authz/visitor        1       0        1
 *   /trap-exp/tokens                       1       0        1
 *   X-Skypetoken                           1       0        1
 *   Ms-Teams-Auth-Type                     1       0        1
 *   ExplicitLogin                          1       0        1
 *   internal/sync-mesh/pkg/rlycreds        9       0        9
 *   teams.microsoft.com                    4       2        4   <-- NOT a tell
 *   rly+tcp                               12      12        9   <-- NOT a tell
 *   internal/sync-mesh/pkg/rlysibling     26      26        0   <-- INVERTED
 *   BeaconDataParse                       11      11        0   <-- INVERTED
 *
 * THE LAST FOUR ROWS ARE THE ONES THAT CHANGED THIS FILE, and three of them
 * were found by running the rule rather than by reading the code:
 *
 *  - `teams.microsoft.com` is present in an UNTAGGED build, because pkg/teamsc2
 *    reads the Teams client's own logs. The bare host name discriminates
 *    nothing and is not used below.
 *  - `rly+tcp` is present in an untagged build too — the flag vocabulary ships
 *    everywhere. A first version of the sibling rule used it as an anchor and
 *    FIRED ON THE UNTAGGED BUILD.
 *  - `pkg/rlysibling` is present in an untagged build and ABSENT from the
 *    sibling kit, because the launcher lives in the `lateral` capability group
 *    and `--capset sleeper` drops it. It is an anti-indicator of the sibling,
 *    not an indicator — the same first version used it as corroboration, which
 *    is exactly backwards.
 *  - `BeaconDataParse` is the same shape: present in every ordinary build,
 *    absent from the sibling because `sleeper` drops `bof`. Its ABSENCE beside
 *    the relay strings is what identifies the kit.
 *
 * WHAT THESE RULES CANNOT DO, said rather than left to be discovered:
 *
 *  - They do NOT identify the technique, only this implementation of it. Any
 *    other program that fetches an anonymous Teams visitor token would carry
 *    the same API paths and none of the framework anchors.
 *  - Four of the six vendor anchors are MICROSOFT'S OWN strings. A genuine
 *    Teams desktop binary, a Teams SDK, an Electron bundle or a browser cache
 *    can legitimately contain them — which is why the combined rule requires a
 *    framework anchor alongside, and why the two vendor-string rules are hunts
 *    rather than verdicts.
 *  - FALSE-POSITIVE RATE: a number over one small corpus is at the bottom of
 *    this file, together with the thing that corpus could not contain. Against
 *    real conferencing code the rate is UNMEASURED, not low.
 */

rule rly_relay_front_end_host
{
    meta:
        description = "Relay transport: the Teams TURN relay front-end hostname, absent from an untagged build"
        reference   = "pkg/rlymesh/alloc.go DefaultRelayHost"
        author      = "raccoons-den (paired detection)"
        confidence  = "medium"  // Microsoft's own hostname; any Teams/WebRTC code may carry it
    strings:
        $relay = "relay.teams.microsoft.com" ascii
    condition:
        $relay
}

rule rly_credential_api_paths
{
    meta:
        description = "Relay transport: the two anonymous-visitor credential API paths and their headers"
        reference   = "pkg/rlycreds/creds.go visitorPath, tokensPath, skypeToken(), turnCreds()"
        author      = "raccoons-den (paired detection)"
        confidence  = "medium"  // vendor API strings; a real Teams client can carry them too
    strings:
        $visitor  = "/api/authsvc/v1.0/authz/visitor" ascii
        $tokens   = "/trap-exp/tokens" ascii
        $skypetok = "X-Skypetoken" ascii
        $authtype = "Ms-Teams-Auth-Type" ascii
        $explicit = "ExplicitLogin" ascii
    condition:
        // Three of five, so one vendor string in an unrelated cache or log file
        // is not a hit, while a binary that implements both calls is.
        3 of them
}

rule rly_framework_relay_build
{
    meta:
        description = "A raccoons-den rascal built -tags relayalt: relay credential API plus this framework's module path"
        reference   = "pkg/rlycreds, pkg/rlymesh, rascal/ built with -tags relayalt"
        author      = "raccoons-den (paired detection)"
        confidence  = "high"  // vendor API strings AND a framework anchor in one file
    strings:
        $visitor  = "/api/authsvc/v1.0/authz/visitor" ascii
        $tokens   = "/trap-exp/tokens" ascii
        $relay    = "relay.teams.microsoft.com" ascii
        $modpath  = "internal/sync-mesh" ascii
        $credspkg = "internal/sync-mesh/pkg/rlycreds" ascii
        $meshpkg  = "internal/sync-mesh/pkg/rlymesh" ascii
        $salt     = "sync-mesh/kdf/v1" ascii
    condition:
        // A relay credential/allocation string, corroborated by a framework
        // anchor. Either half alone is a different question: the vendor strings
        // alone are rly_credential_api_paths above, and the framework anchors
        // alone are rd_implant.yar's business.
        ($visitor or $tokens or $relay) and
        ($credspkg or ($modpath and ($meshpkg or $salt)))
}

rule rly_sibling_kit_narrow_capset
{
    meta:
        description = "The sibling kit rly deliver launches: relay transport compiled IN, the sleeper capset compiled OUT"
        reference   = "pkg/rlysibling/sibling.go Transport/Capset/BuildTag; pkg/capset sleeper profile"
        author      = "raccoons-den (paired detection)"
        confidence  = "medium"  // an absence-based rule, and absence is what packing/stripping also produces
    strings:
        $relay    = "relay.teams.microsoft.com" ascii
        $credspkg = "internal/sync-mesh/pkg/rlycreds" ascii
        $modpath  = "internal/sync-mesh" ascii
        // The two anti-indicators, measured: both are in every ordinary build
        // of this framework and in NEITHER case in the sibling kit, because
        // --capset sleeper drops the `lateral` and `bof` groups that carry them.
        $sibpkg   = "internal/sync-mesh/pkg/rlysibling" ascii
        $beacon   = "BeaconDataParse" ascii
    condition:
        $modpath and ($relay or $credspkg) and not ($sibpkg or $beacon)
}

/*
 * FALSE-POSITIVE MEASUREMENT, and what it could not see.
 *
 * HOST AND VERSION, so a reader can re-run it: darwin/arm64, macOS 26.5.2,
 * `yara --version` = 4.5.8, from this checkout's root. Every command in this
 * block was run, and every number in it read, IN ONE SHELL — a `$?` read at a
 * separate prompt is a fresh shell and reports 0 by construction, which is how
 * a wrong exit code got into this block once already (see `commands:` below).
 *
 * RE-MEASURED ON THIS HOST TWICE, 2026-11-08: first because the original draft
 * of this block carried "964 files" — the corpus size recorded by an EARLIER,
 * unrelated task (detection/yara/scgen_*.yar) and not a number anybody counted
 * here, and a borrowed count is not a measurement — and then again when the
 * exit code below turned out not to reproduce. The corpus counts, the single
 * unreadable file, the 0 hits and the per-build fire/no-fire results all
 * reproduced exactly on the second pass; only the exit code did not.
 *
 *   corpus:   /bin + /usr/bin on the measuring host
 *   files:    921 regular files (/bin 37, /usr/bin 884), counted with
 *             `find /bin -type f | wc -l` and the same for /usr/bin
 *   scanned:  920 — /usr/bin/sudo could not be opened (mode 4511, scanned
 *             unprivileged), which yara reports on stderr
 *   commands: yara -r detection/yara/rly_artefact.yar /bin        ; rc=0
 *             yara -r detection/yara/rly_artefact.yar /usr/bin    ; rc=0
 *             TWO RUNS, NOT ONE, because of yara's ARGUMENT GRAMMAR and not
 *             because of an exit code: yara takes exactly one target, so the
 *             one-line form `yara -r rules.yar /bin /usr/bin` the first draft
 *             recorded hands /bin to the RULE compiler and scans nothing.
 *             Re-measured in ONE shell on this host (yara 4.5.8,
 *             darwin/arm64, macOS 26.5.2), both lines of the same prompt:
 *
 *               $ yara -r detection/yara/rly_artefact.yar /bin /usr/bin; echo "rc=$?"
 *               /bin(1): error: input in flex scanner failed
 *               rc=1
 *
 *             It fails LOUDLY here. An earlier version of this block asserted
 *             that this form "STILL EXITS 0" — IT DOES NOT ON THIS yara, and
 *             that 0 came from reading `$?` at a FRESH PROMPT, where it is 0
 *             whatever the previous command did. Whether some other yara
 *             build swallows it is UNMEASURED; the two-run form is required
 *             regardless, and the lesson that does hold is about where `$?`
 *             was read, not about what yara returned.
 *   result:   0 hits, all four rules, both runs, each exiting 0 (the /usr/bin
 *             run prints the one unreadable-file error above on stderr and
 *             still exits 0 — a scan error is not a non-zero exit, so an
 *             exit-code check is not a substitute for reading the output)
 *
 *   fires on the real artefact:  yes — three rules on the full relayalt build
 *                                (rly_sibling_kit_narrow_capset correctly does
 *                                NOT fire there, because that build keeps the
 *                                launcher and the Beacon API), and all four on
 *                                the sibling build measured above
 *   fires on the untagged build: no, after the correction recorded in the
 *                                header. Falsified rather than asserted: a
 *                                probe rule whose condition is
 *                                `$"rly+tcp" or $"…/pkg/rlysibling"` — the two
 *                                anchors the first version used — FIRES ON ALL
 *                                THREE BUILDS, the untagged one included.
 *
 * THE 0 IS NOT THE INTERESTING PART. A corpus of system binaries cannot contain
 * a Microsoft Teams client, a Teams SDK, an Electron app bundle or a browser
 * cache — and those are precisely the files that carry
 * `relay.teams.microsoft.com`, `X-Skypetoken` and `ExplicitLogin` for entirely
 * legitimate reasons. So 0 over that corpus is evidence about system binaries
 * and about nothing else; against real conferencing code the false-positive
 * rate of rly_relay_front_end_host and rly_credential_api_paths is UNMEASURED,
 * NOT LOW. Deploy those two as hunts, and treat rly_framework_relay_build as
 * the rule with a verdict in it.
 *
 * AND rly_sibling_kit_narrow_capset IS AN ABSENCE RULE, which is the weakest
 * shape there is: anything that strips Go package paths, or packs the image,
 * removes `$sibpkg` and `$beacon` too and makes an ordinary relay build look
 * like the narrow kit. Its false-positive rate is unmeasured for the same
 * reason as the others, and its brittleness is worse than theirs by
 * construction.
 *
 * BRITTLENESS, generally. Every anchor is a plain string, so all four rules are
 * defeated by string obfuscation in the build, and none of them can see a
 * packed or encrypted image at all. The behavioural pair
 * (detection/sigma/teams_relay_sibling_process.yml and
 * detection/sigma/teams_relay_credential_fetch.yml) is what survives that,
 * which is why the paired detection for this feature is two Sigma files and
 * this one is the corroborating half rather than the primary.
 */
