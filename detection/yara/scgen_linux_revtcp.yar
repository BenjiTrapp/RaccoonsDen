/*
 * Reverse-TCP shellcode for Linux, as produced by pkg/scgen — one rule per
 * architecture, because they share nothing but the idea.
 *
 * WHY TWO RULES AND NOT ONE WITH ALTERNATIVES: Linux numbers its syscalls PER
 * ARCHITECTURE and the instruction sets are unrelated. socket is 41 on amd64
 * and 198 on arm64; arm64 has no dup2 at all and must use dup3 with a third
 * argument; the number goes in eax there and in x8 here, and the trap is
 * `syscall` versus `svc #0`. A single rule would be a disjunction pretending to
 * be a pattern.
 *
 * ROBUST FOR A BYTE RULE, and MEASURED: the code block of each stub is
 * bit-identical for every listener. Only the 16-byte sockaddr_in that follows
 * changes with the address and port, so a rule anchored on the code matches the
 * payload whatever infrastructure it dials:
 *
 *     amd64  125 bytes of code, identical for 10.1.10.22:4444 and 203.0.113.9:31337
 *     arm64  144 bytes of code, likewise
 *
 * WHAT IT STILL MISSES: any change to the instruction stream. A different
 * register for the parked descriptor, a reordered dup sequence, an encoder in
 * front of it, or the same program from any other generator will not match.
 * The DARWIN equivalent of this file measured its own brittleness exactly — a
 * single flipped bit defeated both the strict and the hunt rule, because the
 * flip landed inside the syscall-number encoding both anchor on. Assume the
 * same here. The behavioural counterpart is
 * detection/sigma/linux_reverse_tcp_shell_on_socket.yml.
 *
 * PAIRED WITH: pkg/scgen reverse-tcp (linux/amd64, linux/arm64),
 * ATT&CK T1059.004 (Unix Shell) and T1571 (Non-Standard Port).
 */

rule RD_SCGen_Linux_AMD64_ReverseTCP
{
    meta:
        author      = "raccoons-den (paired detection)"
        description = "Reverse-TCP shellcode stub for linux/amd64 from pkg/scgen: socket/connect(checked)/dup2x3/execve"
        reference   = "pkg/scgen/linux_amd64_revtcp.go"
        date        = "2026-10-15"
        attack      = "T1059.004"
        confidence  = "high"
        status      = "validated against a payload that was EXECUTED and returned a shell (emulated x86-64 container; see fp_note for the corpus)"
        fp_note     = "0 hits across 676 files in /bin, /usr/bin and /usr/sbin of debian:bookworm-slim (amd64). MEASURED after the number was first written down wrong: the corpus is 676 files, not the 1360 an earlier draft of this comment claimed. It is dynamically linked userland, where socket code lives in libc rather than in each binary."

    strings:
        // mov edi,2 / mov esi,1 / xor edx,edx / mov eax,41 / syscall / mov rbx,rax
        $socket = {
            BF 02 00 00 00  BE 01 00 00 00  31 D2
            B8 29 00 00 00  0F 05  48 89 C3
        }

        // mov rdi,rbx / lea rsi,[rip+X] / mov edx,16 / mov eax,42 / syscall
        // test rax,rax / jnz <exit>   ← the result IS checked
        $connect_checked = {
            48 89 DF  48 8D 35 ?? ?? ?? ??
            BA 10 00 00 00  B8 2A 00 00 00  0F 05
            48 85 C0  75 ??
        }

        // dup2(fd,0), dup2(fd,1), dup2(fd,2) — the first zeroes esi with xor.
        $dup2_three = {
            48 89 DF  31 F6              B8 21 00 00 00  0F 05
            48 89 DF  BE 01 00 00 00     B8 21 00 00 00  0F 05
            48 89 DF  BE 02 00 00 00     B8 21 00 00 00  0F 05
        }

        // lea rdi,[rip+X] / push 0 / push rdi / mov rsi,rsp / xor edx,edx
        // mov eax,59 / syscall
        $execve = {
            48 8D 3D ?? ?? ?? ??  6A 00  57
            48 89 E6  31 D2  B8 3B 00 00 00  0F 05
        }

        // The data tail: a LINUX sockaddr_in (02 00, not darwin's 10 02), then
        // the path immediately after it.
        $sockaddr_then_path = { 02 00 ?? ?? ?? ?? ?? ?? 00 00 00 00 00 00 00 00 2F 62 69 6E 2F 73 68 00 }

    condition:
        all of them
}

rule RD_SCGen_Linux_ARM64_ReverseTCP
{
    meta:
        author      = "raccoons-den (paired detection)"
        description = "Reverse-TCP shellcode stub for linux/arm64 from pkg/scgen: socket/connect(checked)/dup3x3/execve — dup3 because arm64 Linux has no dup2"
        reference   = "pkg/scgen/linux_arm64_revtcp.go"
        date        = "2026-10-15"
        attack      = "T1059.004"
        confidence  = "high"
        status      = "validated against a payload that was EXECUTED NATIVELY on arm64 and returned a shell"
        fp_note     = "0 hits across 672 files in /bin, /usr/bin and /usr/sbin of debian:bookworm-slim (arm64), measured natively."

    strings:
        // mov x0,#2 / mov x1,#1 / mov x2,#0 / mov x8,#198 / svc #0 / mov x19,x0
        $socket = {
            40 00 80 D2  21 00 80 D2  02 00 80 D2
            C8 18 80 D2  01 00 00 D4  F3 03 00 AA
        }

        // adr x1,.. / mov x2,#16 / mov x8,#203 / svc #0 / cbnz x0,<exit>
        $connect_checked = {
            ?? ?? ?? 10  02 02 80 D2  68 19 80 D2
            01 00 00 D4  ?? ?? 00 B5
        }

        // dup3(fd,N,0) three times. FIVE instructions each, not four: x2 must be
        // zeroed or flags is whatever connect() left behind — which was this
        // stub's first bug.
        $dup3_three = {
            E0 03 13 AA  01 00 80 D2  02 00 80 D2  08 03 80 D2  01 00 00 D4
            E0 03 13 AA  21 00 80 D2  02 00 80 D2  08 03 80 D2  01 00 00 D4
            E0 03 13 AA  41 00 80 D2  02 00 80 D2  08 03 80 D2  01 00 00 D4
        }

        // adr x0,.. / sub sp,#16 / stp x0,xzr,[sp] / mov x1,sp / mov x2,#0
        // mov x8,#221 / svc #0
        $execve = {
            ?? ?? ?? 10  FF 43 00 D1  E0 7F 00 A9
            E1 03 00 91  02 00 80 D2  A8 1B 80 D2  01 00 00 D4
        }

        $sockaddr_then_path = { 02 00 ?? ?? ?? ?? ?? ?? 00 00 00 00 00 00 00 00 2F 62 69 6E 2F 73 68 00 }

    condition:
        all of them
}

rule RD_Linux_ReverseTCP_Shape_Hunt
{
    meta:
        author      = "raccoons-den (paired detection)"
        description = "HUNT: a Linux socket+connect+dup+execve syscall sequence next to an AF_INET sockaddr — the shape of a reverse shell on either architecture, not one specific stub"
        reference   = "pkg/scgen/linux_amd64_revtcp.go"
        date        = "2026-10-15"
        attack      = "T1059.004"
        confidence  = "medium"
        status      = "compiles and matches both executed artefacts"
        fp_note     = "0 hits across 672 (arm64) and 676 (amd64) files in /bin, /usr/bin and /usr/sbin of debian:bookworm-slim — but that is DYNAMICALLY linked userland, where socket code lives in libc rather than in each binary. A statically linked userland is the corpus that would actually test this rule and it has NOT been measured; treat the rate as unknown. yara also warns that $sockaddr may slow down scanning: it has only two fixed leading bytes. That is the price of matching the shape rather than one stub, and it is stated rather than fixed by weakening the rule."

    strings:
        // amd64 syscall numbers, each immediately followed by `syscall`.
        $a_socket  = { B8 29 00 00 00  0F 05 }   // mov eax,41 ; syscall
        $a_connect = { B8 2A 00 00 00  0F 05 }   // mov eax,42
        $a_dup2    = { B8 21 00 00 00  0F 05 }   // mov eax,33
        $a_execve  = { B8 3B 00 00 00  0F 05 }   // mov eax,59

        // arm64: mov x8,#N ; svc #0
        $r_socket  = { C8 18 80 D2  01 00 00 D4 }  // 198
        $r_connect = { 68 19 80 D2  01 00 00 D4 }  // 203
        $r_dup3    = { 08 03 80 D2  01 00 00 D4 }  // 24
        $r_execve  = { A8 1B 80 D2  01 00 00 D4 }  // 221

        // A Linux AF_INET sockaddr with its sin_zero padding.
        $sockaddr  = { 02 00 ?? ?? ?? ?? ?? ?? 00 00 00 00 00 00 00 00 }

    condition:
        /*
         * One architecture's full set AND the sockaddr. Any single syscall is
         * ordinary; socket+connect+dup+execve in one object, next to an AF_INET
         * sockaddr, is a reverse shell by shape whoever wrote it.
         *
         * Not restricted to ELF: the point of shellcode is that it arrives
         * inside something else — a document, a blob, a memory dump.
         */
        $sockaddr and (
            (all of ($a_*)) or (all of ($r_*))
        )
}
