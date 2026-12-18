/*
 * mode3_pic_stub.yar — memory/on-disk scan sketch for the Mode-3 PIC shellcode
 * stub (stub-src/shellcode/). Paired detection for the offensive rest-gap.
 *
 * PARTIALLY VALIDATED. The anchors below were confirmed present in a real flat
 * stub.bin (3406 bytes) produced from this stub.c on the dev host with
 * `zig cc` + `x86_64-w64-mingw32-objcopy -O binary --only-section=.text`:
 *   - config marker LE  53 46 47 43 44 52   at the movabs $0x524443474653 site (0x8f4)
 *   - PEB fetch          65 48 8B 04 25 60 00 00 00  (mov %gs:0x60,%rax) @0x95f/0x973
 * and against a REAL patched artifact: cmd/stubpack (Go) baked a real amd64 PE
 * into stub.bin and the C reader (find_config_in + payload_decode) recovered it
 * byte-for-byte — so the marker/complement pair and the frame position are
 * confirmed on a produced artifact, not a hand-built one.
 *
 * Caveats that keep confidence low: (1) validated against a DEV-compiled .bin
 * and a DEV-produced patched artifact, not an in-the-wild artifact; (2) code
 * bytes are compiler/version-dependent — expect false negatives across other
 * toolchains; (3) the marker is only 8 bytes → possible false positives, which is
 * why the CONFIG rule requires the complement too. The acquisition bake
 * (cmd/stubpack) and the decode + PE-map stages are implemented and host-tested,
 * but the HTTPS fetch path is still unimplemented and the full loader remains
 * UNVERIFIED at runtime.
 *
 * Note: the marker never appears as the ASCII text "RDCGFS" — it is stored and
 * compared only as the little-endian u64 immediate (53 46 47 43 44 52), which is
 * why an ASCII anchor would never match.
 *
 * The stub resolves APIs dynamically via ror13 hashing, so there are NO import
 * strings and NO API name strings to anchor on — that is the point of the
 * technique. The one stable, framework-specific anchor is the config marker.
 */

rule rd_mode3_config_marker
{
    meta:
        description = "raccoons-den Mode-3 PIC stub: patched config marker (RD_CFG_MARKER) followed by its complement"
        reference   = "stub-src/shellcode/stub.h (RD_CFG_MARKER = 0x524443474653; marker_xor = ~marker)"
        author      = "raccoons-den (paired detection)"
        confidence  = "medium"   // marker + exact complement; far more specific than the bare marker
        status      = "validated vs a real cmd/stubpack artifact (Go writer + C reader round-trip); NOT vs an in-the-wild artifact"
    strings:
        // A patched stub_config_t starts with the 8-byte marker immediately
        // followed by its 8-byte bit-complement. In the unpatched code the two
        // immediates sit ~10 bytes apart (movabs sites), so this exact 16-byte
        // sequence does not occur in code — it means the config was written.
        $cfg_pair = { 53 46 47 43 44 52 00 00 AC B9 B8 BC BB AD FF FF }
    condition:
        $cfg_pair
}

rule rd_mode3_pic_stub_heuristic
{
    meta:
        description = "raccoons-den Mode-3 PIC stub: config marker near PEB-walk code shape"
        reference   = "stub-src/shellcode/stub.c peb_base() / find_config()"
        author      = "raccoons-den (paired detection)"
        confidence  = "low"      // both anchors confirmed in a dev .bin; still compiler-dependent
        status      = "validated vs dev-compiled stub.bin (marker@0x8f4, PEB gs:[0x60]@0x95f/0x973)"
    strings:
        $marker = { 53 46 47 43 44 52 }
        // `mov rax, gs:[0x60]` — the canonical x64 PEB fetch. Encoding is stable
        // across compilers, but its presence alone is common to much PIC.
        $peb_gs = { 65 48 8B 04 25 60 00 00 00 }
    condition:
        // Both together (marker + PEB fetch) is more specific than either alone,
        // but still a heuristic — validate before deployment.
        all of them
}
