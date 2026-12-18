#!/usr/bin/env bash
# Cross-compile the direct-exec BOF for the Linux targets the rascal loader
# supports, using zig cc as a hermetic clang cross-compiler (same toolchain and
# flag rationale as bof-src/vncserver/build.sh).
#
#   Linux x64   -> execbof.elf.x64.o    (pkg/bof loader_linux.go)
#   Linux arm64 -> execbof.elf.arm64.o  (loader_linux.go)
#
# Windows (COFF) is intentionally NOT built here — a no-cmd.exe CreateProcess
# variant is a documented rest-gap (see pkg/bof/execbof/execbof.go). On Windows
# rascals `run --bof` degrades gracefully to an honest "unsupported" error.
#
# Flag rationale (must match the loaders' relocation/symbol model):
#   -fno-pic -fno-pie   no GOT: the ELF loader supports only
#                       64/PC32/PLT32/32/32S, NOT GOTPCREL.
#   -fno-builtin -ffreestanding
#                       stop the compiler synthesising memcpy/memset externs.
#   -fno-stack-protector          no __stack_chk_fail extern.
#   -fno-asynchronous-unwind-tables / -fcf-protection=none
#                       no .eh_frame / endbr noise.
set -euo pipefail
cd "$(dirname "$0")"

OUT="../../pkg/bof/execbof/objs"
COMMON="-c -Os -fno-builtin -ffreestanding -fno-stack-protector \
        -fno-asynchronous-unwind-tables -fcf-protection=none \
        -fno-pic -fno-pie -I."

echo "[*] Linux x64 (ELF)"
zig cc -target x86_64-linux-musl  $COMMON -o "$OUT/execbof.elf.x64.o"   execbof.c

echo "[*] Linux arm64 (ELF)"
zig cc -target aarch64-linux-musl $COMMON -o "$OUT/execbof.elf.arm64.o" execbof.c

echo "[*] built:"
ls -l "$OUT"/execbof.*.o
