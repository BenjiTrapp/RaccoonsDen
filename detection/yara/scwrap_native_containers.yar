/*
 * scwrap_native_containers.yar — paired detection for pkg/scwrap's four native
 * containers: a dylib or Mach-O executable on macOS, a shared object or ELF
 * executable on Linux, each carrying raw shellcode as a C array and detonating
 * it in its own process.
 *
 * WHAT MAKES THIS DETECTABLE AT ALL. The containers are compiled from generated
 * C, so the instruction bytes vary with the compiler, its version and the
 * optimisation level — anchoring on code would be anchoring on clang. What does
 * NOT vary is the API sequence the wrapper must use to get executable memory,
 * and on macOS that sequence is unusually specific.
 *
 * VERIFIED AGAINST REAL ARTEFACTS. Every string below was confirmed present in
 * artefacts this package produced and that were then EXECUTED: the Mach-O
 * executable (exit code 11 and its marker file), the dylib loaded through
 * DYLD_INSERT_LIBRARIES into an unsigned host (exit 13), the ELF executable in
 * an aarch64 container (exit 21) and the shared object through LD_PRELOAD
 * (exit 23).
 *
 * WHERE IT IS WEAK:
 *
 * 1) THESE ARE IMPORT NAMES, AND IMPORTS ARE LEGITIMATE. mmap and mprotect
 *    appear in a large share of all binaries. pthread_jit_write_protect_np is
 *    far rarer and is the discriminator on macOS; on Linux there is no
 *    equivalent, so the Linux rules lean entirely on the SIZE BOUNDS and on
 *    .init_array, and are marked hunt rather than alert for that reason.
 *
 *    MEASURED, and better than predicted: 0 false positives across 973 system
 *    Mach-O files and 0 across 677 files in a slim Debian container. The Linux
 *    corpus is narrow — coreutils and a handful of libraries — so treat that
 *    second number as encouraging rather than as a clean bill of health. The
 *    size bounds are doing most of the work, and padding a file defeats them.
 *
 * 2) STRIPPING AND STATIC LINKING DEFEAT THE IMPORT ANCHOR. The Linux builds in
 *    this tree are already linked with -Wl,-s. The symbol names survive because
 *    they are dynamic imports, not debug symbols — but a statically linked
 *    build, or one that calls the syscalls directly instead of through libc,
 *    would carry none of them. Nothing here stops an operator doing that.
 *
 * 3) THE PAYLOAD ITSELF IS NOT ANCHORED. It sits in a read-only data section as
 *    plain bytes, so a payload-specific rule (see
 *    scgen_darwin_arm64_exec.yar) will also match the wrapped artefact — and
 *    that rule is defeated by a four-bit register change. Combining the two is
 *    the realistic approach: container shape plus payload signature.
 */

import "macho"

rule rd_scwrap_macos_jit_shellcode_container
{
    meta:
        description = "raccoons-den pkg/scwrap macOS container: MAP_JIT write-protect toggle plus mprotect, the sequence used to make a payload executable in-process"
        reference   = "pkg/scwrap/scwrap.go"
        author      = "raccoons-den (paired detection)"
        confidence  = "medium"   // pthread_jit_write_protect_np is rare; JIT runtimes also use it
        status      = "validated against an executed dylib and an executed Mach-O executable; 0 false positives across 973 Mach-O files in /usr/lib, /usr/bin and /bin"
        platform    = "macos"

    strings:
        /*
         * The Apple Silicon requirement for writable-then-executable memory.
         * Legitimate users are JIT runtimes — JavaScriptCore, the JVM, .NET,
         * LuaJIT, ffmpeg. A SMALL binary that is not a runtime and calls this
         * is the signal; size is part of the condition for that reason.
         */
        $jit_toggle = "pthread_jit_write_protect_np" ascii

        /* The mapping and the permission flip. */
        $mmap     = "mmap" ascii
        $mprotect = "mprotect" ascii

    condition:
        // 64-bit Mach-O magic, little-endian in the file (cf fa ed fe).
        // `macho` alone is not a boolean in YARA's module API — an earlier
        // version of this rule used it that way and failed to compile, which is
        // why the magic is checked directly.
        uint32(0) == 0xfeedfacf
        and $jit_toggle and $mmap and $mprotect
        /*
         * Under 512 KB. A real JIT runtime is far larger; the wrapped artefacts
         * measured here were a few kilobytes plus the payload. This bound is the
         * difference between a usable rule and one that flags every browser
         * component, and it is also the first thing an operator would defeat by
         * padding the file.
         */
        and filesize < 512KB
}

rule rd_scwrap_macos_dylib_constructor_container
{
    meta:
        description = "raccoons-den pkg/scwrap dylib: a constructor-bearing library with the MAP_JIT sequence and no other exported purpose"
        reference   = "pkg/scwrap/scwrap.go"
        author      = "raccoons-den (paired detection)"
        confidence  = "medium"
        status      = "validated against a dylib loaded via DYLD_INSERT_LIBRARIES and executed; 0 false positives across 973 system Mach-O files"
        platform    = "macos"

    strings:
        $jit_toggle = "pthread_jit_write_protect_np" ascii
        $mprotect   = "mprotect" ascii

    condition:
        /*
         * MH_DYLIB == 6. A library rather than an executable, carrying the JIT
         * sequence, is a narrower statement than either half alone: a dylib has
         * no reason to make its own memory executable unless it is a runtime.
         */
        uint32(0) == 0xfeedfacf and macho.filetype == macho.MH_DYLIB
        and $jit_toggle and $mprotect
        and filesize < 512KB
}

/*
 * The Linux side. No MAP_JIT equivalent exists, so there is no rare API to
 * anchor on and these are HUNT rules — they describe a shape that a great many
 * legitimate programs share.
 *
 * The honest reading: on Linux, a file-level rule for this container is close to
 * worthless on its own, and the behavioural arm
 * (detection/sigma/linux_shellcode_container_exec.yml) is where the detection
 * actually lives.
 */
rule rd_scwrap_linux_so_constructor_hunt
{
    meta:
        description = "HUNT ONLY: a small stripped ELF shared object importing mmap+mprotect with an init array — the shape of an LD_PRELOAD shellcode container"
        reference   = "pkg/scwrap/scwrap.go"
        author      = "raccoons-den (paired detection)"
        confidence  = "low"      // this shape is extremely common in legitimate libraries
        status      = "validated as MATCHING an executed artefact; 0 false positives across 677 files in debian:bookworm-slim (/lib/aarch64-linux-gnu, /usr/bin, /bin) — a NARROW corpus dominated by coreutils, not a claim about a full desktop"
        platform    = "linux"

    strings:
        $mmap     = "mmap" ascii
        $mprotect = "mprotect" ascii
        /* The constructor lands in .init_array; the section name survives -Wl,-s. */
        $init     = ".init_array" ascii

    condition:
        uint32(0) == 0x464c457f          // \x7fELF
        and uint16(16) == 3              // ET_DYN — shared object or PIE
        and $mmap and $mprotect and $init
        and filesize < 128KB
}

rule rd_scwrap_linux_elf_exec_hunt
{
    meta:
        description = "HUNT ONLY: a tiny stripped ELF executable importing mmap+mprotect and nothing else of note"
        reference   = "pkg/scwrap/scwrap.go"
        author      = "raccoons-den (paired detection)"
        confidence  = "low"
        status      = "validated as MATCHING an executed artefact; 0 false positives across the same 677-file slim-container corpus, which is narrow"
        platform    = "linux"

    strings:
        $mmap     = "mmap" ascii
        $mprotect = "mprotect" ascii

    condition:
        uint32(0) == 0x464c457f
        and $mmap and $mprotect
        /*
         * Under 32 KB. The measured artefacts were 3 176 and 3 680 bytes. This
         * is a tight bound chosen to make the rule usable at all, and it is
         * trivially defeated by linking anything else in.
         */
        and filesize < 32KB
}
