#!/usr/bin/env bash
# Cross-compile the httpdrop exfil BOF for every target the rascal loader
# supports, using zig cc as a hermetic clang cross-compiler.
#
#   Windows x64 -> httpdrop.coff.x64.o    (pkg/bof loader_windows.go, WinHTTP)
#   Linux   x64 -> httpdrop.elf.x64.o     (loader_linux.go, dlopen libssl; needs cgo rascal)
#   Linux arm64 -> httpdrop.elf.arm64.o   (loader_linux.go, dlopen libssl; needs cgo rascal)
#   macOS  arm64 -> httpdrop.macho.arm64.o (loader_darwin.go, dlopen libssl; best-effort, JIT-gated)
#
# Flag rationale (must match the loaders' relocation/symbol model):
#   -fno-pic -fno-pie        no GOT: the ELF loader supports only
#                            64/PC32/PLT32/32/32S, NOT GOTPCREL. (ELF targets only.)
#   -fno-builtin -ffreestanding
#                            stop the compiler synthesising memcpy/memset (bare,
#                            non-$ externs the COFF loader cannot resolve).
#   -fno-stack-protector     no __stack_chk_fail extern.
#   -fno-asynchronous-unwind-tables / -fcf-protection=none
#                            no .eh_frame / endbr noise, smaller object.
set -euo pipefail
cd "$(dirname "$0")"

COMMON="-c -Os -fno-builtin -ffreestanding -fno-stack-protector \
        -fno-asynchronous-unwind-tables -fcf-protection=none -I."

echo "[*] Windows x64 (COFF, WinHTTP)"
# -mno-stack-arg-probe: the request/URL buffers give go() a >4KB stack frame, which
# would make clang emit a __chkstk_ms stack probe the COFF loader cannot resolve.
zig cc -target x86_64-windows-gnu $COMMON -mno-stack-arg-probe -o httpdrop.coff.x64.o httpdrop_windows.c

echo "[*] Linux x64 (ELF)"
zig cc -target x86_64-linux-musl  $COMMON -fno-pic -fno-pie -o httpdrop.elf.x64.o   httpdrop_posix.c

echo "[*] Linux arm64 (ELF)"
zig cc -target aarch64-linux-musl $COMMON -fno-pic -fno-pie -o httpdrop.elf.arm64.o httpdrop_posix.c

echo "[*] macOS arm64 (Mach-O, best-effort)"
zig cc -target aarch64-macos $COMMON -o httpdrop.macho.arm64.o httpdrop_posix.c || \
    echo "    (macOS object build failed on this toolchain — best-effort target, see README)"

echo "[*] built:"
ls -l httpdrop.*.o 2>/dev/null || true
