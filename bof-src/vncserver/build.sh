#!/usr/bin/env bash
# Cross-compile the RFB/VNC server BOF for every target the rascal loader
# supports, using zig cc as a hermetic clang cross-compiler.
#
#   Linux x64   -> vncserver.elf.x64.o    (pkg/bof loader_linux.go)
#   Linux arm64 -> vncserver.elf.arm64.o  (loader_linux.go, TrashPandaPaws)
#   Windows x64 -> vncserver.coff.x64.o   (pkg/bof loader_windows.go)
#
# Flag rationale (must match the loaders' relocation/symbol model):
#   -fno-pic -fno-pie        no GOT: the ELF loader supports only
#                            64/PC32/PLT32/32/32S, NOT GOTPCREL.
#   -fno-builtin -ffreestanding
#                            stop the compiler synthesising calls to
#                            memcpy/memset (bare, non-$ externs the COFF
#                            loader cannot resolve) — we supply b_mem*.
#   -fno-stack-protector     no __stack_chk_fail extern.
#   -fno-asynchronous-unwind-tables / -fcf-protection=none
#                            no .eh_frame / endbr noise, smaller object.
set -euo pipefail
cd "$(dirname "$0")"

COMMON="-c -Os -fno-builtin -ffreestanding -fno-stack-protector \
        -fno-asynchronous-unwind-tables -fcf-protection=none -I."

# Note: the *-linux-musl targets are used only because they permit non-PIC
# codegen (glibc targets force PIC/GOT). The object links no libc — every
# extern is resolved at runtime by the rascal's own (glibc) loader — so the
# musl-vs-glibc distinction is irrelevant to the emitted .o.
echo "[*] Linux x64 (ELF)"
zig cc -target x86_64-linux-musl  $COMMON -fno-pic -fno-pie -o vncserver.elf.x64.o   vnc_linux.c

echo "[*] Linux arm64 (ELF)"
zig cc -target aarch64-linux-musl $COMMON -fno-pic -fno-pie -o vncserver.elf.arm64.o vnc_linux.c

echo "[*] Windows x64 (COFF)"
zig cc -target x86_64-windows-gnu $COMMON -o vncserver.coff.x64.o vnc_windows.c

echo "[*] built:"
ls -l vncserver.*.o

# Install into the package that embeds them. Without this step a rebuild changes
# nothing in any rascal: pkg/bof/vncbof embeds objs/*.o at COMPILE time, so an
# object left sitting here is invisible. That was an easy and silent mistake to
# make, hence it is part of the build now.
objs="../../pkg/bof/vncbof/objs"
cp vncserver.elf.x64.o vncserver.elf.arm64.o vncserver.coff.x64.o "$objs/"
echo "[*] installed into pkg/bof/vncbof/objs (embedded at compile time):"
ls -l "$objs"
