/*
 * bandit_pic_implant.yar — memory-scan rules for the Bandit mini-implant
 * (bandit-src/). Paired detection for the offensive capability.
 *
 * READ THIS BEFORE TRUSTING THESE RULES.
 *
 * Bandit deliberately removed the one good anchor its predecessor had. The
 * Mode-3 stub (mode3_pic_stub.yar) is findable because it LOCATES its config by
 * scanning for a fixed 8-byte marker, so that marker is in the artifact.
 * Bandit's config is located by OFFSET from a build manifest, so there is no
 * marker at all — and the config contents are per-build random key material, so
 * they have no stable bytes either. That was an OPSEC decision on the offensive
 * side and it costs the defensive side its cheapest signature.
 *
 * What is left is CODE SHAPE and ALGORITHM CONSTANTS, both of which are
 * compiler- and version-dependent. Expect false negatives on another toolchain,
 * another optimisation level, or any build that reorders the source.
 *
 * VALIDATION — these are measured, not assumed. Run against the real blobs
 * produced by `bandit-src/build.sh all` on the dev host (zig 0.16.0 +
 * x86_64-w64-mingw32-ld), windows-x64 13188 bytes / linux-x64 12848 bytes:
 *   bandit_chacha_sha256_flat_blob   both targets          HIT
 *   bandit_pic_peb_and_chacha        windows only          HIT  (PEB walk is windows-only by design)
 *
 * A THIRD RULE WAS WRITTEN AND DELETED, and the reason belongs here because it
 * is the same trap as pitfall 47 in CLAUDE.md. It matched Bandit's wire frame
 * kinds (`01 11`, `01 02`, …) next to the ChaCha constants. Measured, it:
 *   - MISSED both real blobs, because the frame kinds are 1-byte immediates
 *     inside mov instructions and never appear as adjacent byte pairs; and
 *   - HIT the `kitgen` binary, which links pkg/bandit and x/crypto and is full
 *     of 2-byte sequences like `01 01`.
 * A rule that cannot find the implant and does find the operator's own builder
 * has negative value: it reads as coverage while generating noise. Byte
 * matching on 2-byte wire constants does not work for this implant, and saying
 * so is more useful than shipping the rule with a caveat nobody reads.
 *
 * The honest detection story for Bandit is BEHAVIOURAL, not byte-based:
 *   - a private RX region with no backing module making regular outbound POSTs
 *   - cmd.exe / /bin/sh spawned from a thread whose start address has no module
 *   - an unexpected named-pipe or AF_UNIX client in a process that has no
 *     business being one
 * See detection/sigma/bandit_implant_beacon.yml for that half.
 */

rule bandit_chacha_sha256_flat_blob
{
    meta:
        description = "Bandit core: ChaCha20 constants + the SHA-256 round table in a region with no PE header"
        reference   = "bandit-src/core/crypto.c"
        author      = "raccoons-den (paired detection)"
        confidence  = "low"
        validated   = "HIT on both real blobs (windows-x64, linux-x64)"
        caveat      = "both tables appear in plenty of statically linked software; the discriminator is only the absence of a PE header, which is weak on its own"

    strings:
        /* "expand 32-byte k". Bandit builds these as four u32 immediates rather
         * than a string literal, so the bytes are in the instruction stream. */
        $cc = { 65 78 70 61 6E 64 20 33 32 2D 62 79 74 65 20 6B }

        /* First four SHA-256 round constants as stored little-endian in SHA_K:
         * 428a2f98 71374491 b5c0fbcf e9b5dba5 */
        $k = { 98 2F 8A 42 91 44 37 71 CF FB C0 B5 A5 DB B5 E9 }

        $mz = { 4D 5A }

    condition:
        $cc and $k and not ($mz at 0) and filesize < 256KB
}

rule bandit_pic_peb_and_chacha
{
    meta:
        description = "Bandit windows core: GS:[0x60] PEB fetch in the same blob as the ChaCha20 constants"
        reference   = "bandit-src/core/win.c peb_base(), bandit-src/core/crypto.c"
        author      = "raccoons-den (paired detection)"
        confidence  = "low"
        validated   = "HIT on the real windows-x64 blob; MISS on linux-x64 by design (no PEB there)"
        caveat      = "the PEB fetch is shared with essentially every x64 PIC loader that resolves its own exports, including mode3_pic_stub"

    strings:
        /* mov rax, gs:[0x60] */
        $peb = { 65 48 8B 04 25 60 00 00 00 }
        $cc  = { 65 78 70 61 6E 64 20 33 32 2D 62 79 74 65 20 6B }
        $mz  = { 4D 5A }

    condition:
        $peb and $cc and not ($mz at 0) and filesize < 256KB
}
