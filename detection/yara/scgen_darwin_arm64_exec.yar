/*
 * scgen_darwin_arm64_exec.yar — paired detection for pkg/scgen's darwin/arm64
 * exec payload.
 *
 * WHAT THIS IS PAIRED WITH: pkg/scgen generates a 13-instruction AArch64 stub
 * that builds an argv on the stack and calls execve("/bin/sh", {"/bin/sh",
 * "-c", CMD, NULL}, NULL). Only the three leading ADR instructions vary with
 * the command length; the remaining 40 bytes of code are byte-for-byte fixed,
 * which is what makes a signature possible at all.
 *
 * VERIFIED AGAINST A REAL ARTEFACT. Every byte sequence below was extracted
 * from a payload this generator produced and that was then EXECUTED on an Apple
 * Silicon host (the embedded command's exit code came back and the file it was
 * told to write appeared). These are not bytes copied from a listing.
 *
 * WHERE THIS RULE IS WEAK — and it is weak in ways that matter:
 *
 * 1) THE SYSCALL PAIR ALONE IS NOT A SIGNAL. `mov x16, #59; svc #0x80` is
 *    exactly how libc performs execve, so the 8 bytes 70 07 80 d2 01 10 00 d4
 *    are expected in system libraries and in any statically linked binary that
 *    can exec. That is why the condition requires the stack-built argv
 *    immediately before it, which libc does NOT do — libc receives argv as a
 *    pointer.
 *
 *    MEASURED, with a correction to the obvious assumption: scanning /bin and
 *    /usr/bin (964 files) produced 0 hits for the strict rule AND 0 for the
 *    hunt rule below. The hunt rule was expected to flood there and did not,
 *    because on current macOS libc lives in the dyld shared cache rather than
 *    in those files — so the false-positive rate of the hunt rule against real
 *    libc code is UNMEASURED here, not low. Treat the FP warning on it as a
 *    prediction, not a result.
 *
 * 2) ONE MUTATION AND IT IS GONE. MEASURED: changing a single register field
 *    (stp x0,x3,[sp] -> stp x0,x5,[sp], four bits) made the strict rule miss
 *    the payload entirely; only the shape-level hunt rule still fired. Reorder
 *    the two independent ADRs, use MOVN instead of MOVZ, insert a NOP — same
 *    outcome. This rule detects THIS generator's unmutated output, and
 *    pkg/fritter exists precisely to break that. An operator who mutates the
 *    payload defeats it by design; the honest counter is the behavioural arm in
 *    detection/sigma/macos_shellcode_shell_exec.yml.
 *
 * 3) THE STRING ANCHOR IS NEARLY WORTHLESS ON ITS OWN. "/bin/sh" appears in a
 *    large fraction of all macOS binaries. It is included only as a secondary
 *    condition, never as a trigger.
 *
 * 4) FILE SCANNING MOSTLY MISSES THE POINT. Shellcode is delivered to be mapped
 *    and executed, not written to disk. The realistic use for this rule is a
 *    MEMORY scan of anonymous executable pages (the MAP_JIT regions described in
 *    detection/sigma/macos_jit_bof_loader.yml) and triage of captured payload
 *    artefacts — staged files, clipboard captures, network-extracted blobs.
 */

rule rd_scgen_darwin_arm64_exec_stub
{
    meta:
        description = "raccoons-den pkg/scgen darwin/arm64 exec stub: stack-built argv feeding execve(/bin/sh,-c,...)"
        reference   = "pkg/scgen/darwin_arm64.go"
        author      = "raccoons-den (paired detection)"
        confidence  = "medium"   // exact bytes from an executed artefact; 0 hits across 964 system binaries; defeated by a 4-bit mutation
        status      = "validated against a generated payload that was executed on darwin/arm64; 0 false positives across /bin + /usr/bin (964 files); MISSES after a single register change"
        arch        = "aarch64"
        platform    = "macos"

    strings:
        /*
         * The argv construction. This is the discriminating part:
         *   stp x0, x3, [sp]        e0 0f 00 a9
         *   stp x4, xzr, [sp,#16]   e4 7f 01 a9
         *   mov x1, sp              e1 03 00 91
         * A stack-built argv handed straight to a syscall is what separates a
         * self-contained stub from libc, which is passed argv by its caller.
         */
        $argv_build = { e0 0f 00 a9 e4 7f 01 a9 e1 03 00 91 }

        /*
         * The execve trap, including the zeroed envp that precedes it:
         *   mov x2, #0              02 00 80 d2
         *   mov x16, #59            70 07 80 d2
         *   svc #0x80               01 10 00 d4
         */
        $execve_trap = { 02 00 80 d2 70 07 80 d2 01 10 00 d4 }

        /*
         * The failure tail — exit(1) rather than falling through into the string
         * table. Present in every payload from this generator:
         *   mov x0, #1              20 00 80 d2
         *   mov x16, #1             30 00 80 d2
         *   svc #0x80               01 10 00 d4
         */
        $exit_tail = { 20 00 80 d2 30 00 80 d2 01 10 00 d4 }

        /* Stack frame for the 4-entry argv: sub sp, sp, #32 */
        $frame = { ff 83 00 d1 }

        /*
         * The string table as this generator lays it out: "/bin/sh" and "-c"
         * adjacent and NUL-terminated, with no padding between them. Weak alone
         * (see caveat 3), useful as corroboration because the ADJACENCY is
         * specific even though the strings are not.
         */
        $strtab = { 2f 62 69 6e 2f 73 68 00 2d 63 00 }

    condition:
        /*
         * The two code anchors must be ADJACENT, in this order, which is the
         * part libc cannot satisfy. 4 bytes apart because `mov x2, #0` of
         * $execve_trap follows `mov x1, sp` of $argv_build directly.
         */
        $argv_build and $execve_trap
        and @execve_trap == @argv_build + 12
        and (
            /* Any one corroborating feature. All three in an unmutated payload. */
            $exit_tail or $frame or $strtab
        )
}

/*
 * A deliberately broader companion for MEMORY scanning, where the generator may
 * have been mutated but the SHAPE survives: a syscall-number load for execve
 * immediately followed by the trap, inside an anonymous executable page that
 * also carries the shell path.
 *
 * THIS ONE WILL FALSE-POSITIVE on libsystem_kernel.dylib and on statically
 * linked binaries, by construction. It is a HUNT rule, not an alert rule, and
 * it is only meaningful when the scanned region is anonymous executable memory
 * rather than a mapped image — which a file scanner cannot tell. Run it from a
 * memory-scanning harness that already knows the region is anonymous, or do not
 * run it at all.
 */
rule rd_scgen_darwin_arm64_execve_shape_hunt
{
    meta:
        description = "HUNT ONLY: execve syscall trap plus shell path in one region (expect libc false positives)"
        reference   = "pkg/scgen/darwin_arm64.go"
        author      = "raccoons-den (paired detection)"
        confidence  = "low"     // predicted to match libc; only usable on anonymous exec memory
        status      = "shape-level; survived a one-register mutation that defeated the strict rule; FP rate against real libc code UNMEASURED (libc is in the dyld shared cache, not in /bin or /usr/bin)"
        arch        = "aarch64"
        platform    = "macos"

    strings:
        $execve_svc = { 70 07 80 d2 01 10 00 d4 }   // mov x16, #59 ; svc #0x80
        $sh         = "/bin/sh" ascii
        $dash_c     = "-c" ascii fullword

    condition:
        $execve_svc and $sh and $dash_c and filesize < 64KB
}
