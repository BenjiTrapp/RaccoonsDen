/*
 * nim_loader_hardening.yar — static detection for the raccoons-den native Nim
 * loader when built with the ML-metadata / syscall hardening knobs
 * (kitgen generate --mode nim-loader --loader-strobf / --loader-iat-camouflage /
 *  --loader-indirect-syscalls). Paired with loader/nim/{syscalls,camouflage,
 *  strobf}.nim and the offensive surface in pkg/loaderpack.
 *
 * Honesty note: IAT camouflage is DESIGNED to defeat static-PE ML classifiers
 * (EMBER-style), so a static rule cannot key on "looks malicious" — it must key
 * on the loader's own concrete code artifacts. The strongest static anchor is the
 * indirect-syscall trampoline, whose byte encoding is verified below.
 */

rule nim_loader_indirect_syscall_stub
{
    meta:
        description = "Nim loader indirect-syscall trampoline (Hell's/Halo's Gate): mov r10,rcx; mov eax,[rip+SSN]; jmp [rip+gadget]"
        reference   = "loader/nim/syscalls.nim (rd_do_syscall), bof-src/hell"
        author      = "raccoons-den (paired detection)"
        confidence  = "medium"   // compiler-independent tail; may collide with other SysWhispers-style stubs
        attack      = "T1106, T1620"
    strings:
        // Full clang/mingw form: 49 89 CA (mov r10,rcx) then the SSN-load + indirect jmp.
        // RIP-relative displacements are relocation-filled -> wildcarded.
        $full = { 49 89 CA 8B 05 ?? ?? ?? ?? FF 25 ?? ?? ?? ?? }
        // Some toolchains emit 4C 8B D1 for the mov r10,rcx; anchor the distinctive
        // "load SSN to eax from rip-rel, then indirect jmp through rip-rel gadget" tail.
        $tail = { 8B 05 ?? ?? ?? ?? FF 25 ?? ?? ?? ?? }
    condition:
        // PE only, and require the trampoline shape.
        uint16(0) == 0x5A4D and ($full or $tail)
}

rule nim_loader_iat_camouflage_spread
{
    meta:
        description = "Possible IAT-camouflaged loader: benign import spread across user32/gdi32/advapi32/shell32/version padding a tiny real import set (ML-metadata evasion)"
        reference   = "loader/nim/camouflage.nim, https://msecops.de/blog/posts/ml-evasion/"
        author      = "raccoons-den (paired detection)"
        confidence  = "low"    // heuristic: benign-DLL spread is common in real apps; correlate with beacon/loader behaviour, do not alert alone
        attack      = "T1027, T1622"
    strings:
        // The camouflage pool draws its padding imports from these five DLLs; the
        // loader itself needs none of them functionally. Seeing the full spread in
        // a small network-capable binary is the (weak) tell.
        $d1 = "USER32.dll"   nocase ascii
        $d2 = "GDI32.dll"    nocase ascii
        $d3 = "ADVAPI32.dll" nocase ascii
        $d4 = "SHELL32.dll"  nocase ascii
        $d5 = "VERSION.dll"  nocase ascii
        // Concrete padding functions the camouflage picker installs (subset).
        $f1 = "GetSysColor"          ascii
        $f2 = "GetFileVersionInfoSizeA" ascii
        $f3 = "SHGetFileInfoA"       ascii
    condition:
        uint16(0) == 0x5A4D and 4 of ($d*) and 2 of ($f*)
}
