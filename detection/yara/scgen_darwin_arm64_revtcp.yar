/*
 * Reverse-TCP shellcode for darwin/arm64, as produced by pkg/scgen.
 *
 * WHAT THIS CATCHES, and why it is unusually robust for a byte-pattern rule:
 * MEASURED — the 132-byte code block of this stub is BIT-IDENTICAL for every
 * listener. Only the 16-byte sockaddr_in that follows it changes with the
 * address and the port:
 *
 *     10.1.10.22:4444   → 10 02 11 5c 0a 01 0a 16 00*8
 *     203.0.113.9:31337 → 10 02 7a 69 cb 00 71 09 00*8
 *
 * So a rule anchored on the code matches the payload whatever infrastructure it
 * dials — which is the opposite of the usual byte-pattern weakness, where every
 * build is different.
 *
 * WHAT IT STILL MISSES, stated plainly: any change to the stub's instruction
 * stream defeats it. A different register for the parked descriptor, a reordered
 * dup2 sequence, an encoder inserted in front of it, or the same program written
 * by any other generator will not match. This is a signature for THIS output,
 * not for the technique. The behavioural counterpart is
 * detection/sigma/macos_reverse_tcp_shell_on_socket.yml, and that is the rule
 * that survives a rewrite.
 *
 * PAIRED WITH: pkg/scgen reverse-tcp (darwin/arm64), ATT&CK T1059.004
 * (Unix Shell) and T1571-adjacent egress. See docs/playbooks/method/
 * 03-paired-detection.md for why both a byte rule and a behaviour rule exist.
 */

rule RD_SCGen_Darwin_ARM64_ReverseTCP
{
    meta:
        author      = "raccoons-den (paired detection)"
        description = "Reverse-TCP shellcode stub for darwin/arm64 from pkg/scgen: socket/connect/dup2x3/execve with a checked connect"
        reference   = "pkg/scgen/darwin_arm64_revtcp.go"
        date        = "2026-10-15"
        attack      = "T1059.004"
        confidence  = "high"
        status      = "validated against a payload that was EXECUTED on darwin/arm64 and returned a shell"
        fp_note     = "0 hits across 964 files in /bin and /usr/bin; see fp_note on the hunt rule for what that corpus cannot contain"

    strings:
        /*
         * The whole invariant code block. Split into the three syscall groups so
         * a partial match is still visible in the condition rather than being
         * all-or-nothing on one 132-byte string.
         */

        // socket(AF_INET=2, SOCK_STREAM=1, 0) then park the fd in x19.
        //   mov x0,#2 / mov x1,#1 / mov x2,#0 / mov x16,#97 / svc #0x80 / mov x19,x0
        $socket = {
            40 00 80 D2  21 00 80 D2  02 00 80 D2
            30 0C 80 D2  01 10 00 D4  F3 03 00 AA
        }

        // connect(fd, &sockaddr_in, 16) with its result CHECKED.
        //   adr x1,.. / mov x2,#16 / mov x16,#98 / svc #0x80 / cbnz x0, exit
        $connect_checked = {
            ?? ?? ?? 10  02 02 80 D2  50 0C 80 D2
            01 10 00 D4  ?? ?? 00 B5
        }

        // dup2(fd,0), dup2(fd,1), dup2(fd,2) — three identical groups whose only
        // difference is the immediate 0/1/2 in x1.
        //   mov x0,x19 / mov x1,#N / mov x16,#90 / svc #0x80
        $dup2_three = {
            E0 03 13 AA  01 00 80 D2  50 0B 80 D2  01 10 00 D4
            E0 03 13 AA  21 00 80 D2  50 0B 80 D2  01 10 00 D4
            E0 03 13 AA  41 00 80 D2  50 0B 80 D2  01 10 00 D4
        }

        // execve("/bin/sh", {path, NULL}, NULL) with the argv built on the stack.
        //   adr x0,.. / sub sp,#16 / stp x0,xzr,[sp] / mov x1,sp / mov x2,#0 / mov x16,#59 / svc
        $execve = {
            ?? ?? ?? 10  FF 43 00 D1  E0 7F 00 A9
            E1 03 00 91  02 00 80 D2  70 07 80 D2  01 10 00 D4
        }

        // The data that follows: a darwin sockaddr_in for AF_INET, then the path.
        // sin_len=16, AF_INET=2, two bytes of port, four of address, eight zero.
        $sockaddr_then_path = { 10 02 ?? ?? ?? ?? ?? ?? 00 00 00 00 00 00 00 00 2F 62 69 6E 2F 73 68 00 }

    condition:
        /*
         * All four code groups AND the data tail. Requiring the tail as well is
         * what separates this from a generic "AArch64 does syscalls" pattern:
         * the sockaddr_in has to sit immediately after the code, which is this
         * generator's layout and not a property of socket code in general.
         */
        all of them
}

rule RD_SCGen_Darwin_ARM64_ReverseTCP_Hunt
{
    meta:
        author      = "raccoons-den (paired detection)"
        description = "HUNT: darwin/arm64 socket+connect+dup2 syscall sequence followed by an AF_INET sockaddr — the shape of a reverse shell, not one specific stub"
        reference   = "pkg/scgen/darwin_arm64_revtcp.go"
        date        = "2026-10-15"
        attack      = "T1059.004"
        confidence  = "medium"
        status      = "compiles and matches the executed artefact; its false-positive rate against real socket code is UNMEASURED — see fp_note"
        fp_note     = "0 hits across 964 files in /bin and /usr/bin. That is NOT evidence of a low rate: on current macOS libc lives in the dyld shared cache rather than in those files, so the corpus cannot contain the socket code this rule most resembles. Treat the rate as unknown and tune on a corpus that includes the shared cache before deploying."

    strings:
        // mov x16,#97 / svc  — SYS_socket, with no constraint on the surrounding code
        $sys_socket  = { 30 0C 80 D2  01 10 00 D4 }
        // mov x16,#98 / svc  — SYS_connect
        $sys_connect = { 50 0C 80 D2  01 10 00 D4 }
        // mov x16,#90 / svc  — SYS_dup2
        $sys_dup2    = { 50 0B 80 D2  01 10 00 D4 }
        // mov x16,#59 / svc  — SYS_execve
        $sys_execve  = { 70 07 80 D2  01 10 00 D4 }
        // A darwin AF_INET sockaddr with its sin_zero padding.
        $sockaddr_in = { 10 02 ?? ?? ?? ?? ?? ?? 00 00 00 00 00 00 00 00 }

    condition:
        /*
         * socket AND connect AND execve AND an AF_INET sockaddr, with at least
         * the dup2 present as well. Any ONE of these is ordinary; the
         * combination in a single object is a reverse shell by shape, whoever
         * wrote it.
         *
         * Deliberately NOT restricted to Mach-O: the point of shellcode is that
         * it arrives inside something else — a document, a blob, a memory dump.
         */
        $sys_socket and $sys_connect and $sys_execve and $sys_dup2 and $sockaddr_in
}
