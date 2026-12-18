#!/usr/bin/env bash
# Cross-compile the ADV-3 indirect-syscall BOF (Hell's/Halo's Gate). Windows-x64
# only (Win64 syscall ABI + PE parsing + module asm), so only a COFF x64 object
# is produced:
#
#   hell -> hell.coff.x64.o   (loaded by pkg/bof loader_windows.go)
#
# Flags match the other bof-src/*/build.sh (freestanding, no PIC/GOT, no stack
# protector / unwind tables / CET) so the emitted object only carries the Beacon
# API externals plus this object's own intra-module refs (the .data globals used
# by the module-asm trampoline).
set -euo pipefail
cd "$(dirname "$0")"

COMMON="-c -Os -fno-builtin -ffreestanding -fno-stack-protector \
        -fno-asynchronous-unwind-tables -fcf-protection=none -I."

echo "[*] Windows x64 (COFF): hell"
zig cc -target x86_64-windows-gnu $COMMON -o hell.coff.x64.o hell.c

echo "[*] built:"
ls -l ./*.coff.x64.o
