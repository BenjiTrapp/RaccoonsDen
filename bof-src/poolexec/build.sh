#!/usr/bin/env bash
# Cross-compile the ADV-5 thread-pool execution BOF. Windows-x64 only (Win64
# thread-pool ABI), so only a COFF x64 object is produced:
#
#   poolexec -> poolexec.coff.x64.o   (loaded by pkg/bof loader_windows.go)
#
# Flags match the other bof-src/*/build.sh (freestanding, no PIC/GOT, no stack
# protector / unwind tables / CET) so the emitted object only carries the Beacon
# API + KERNEL32$Func externals plus this object's own intra-module refs.
set -euo pipefail
cd "$(dirname "$0")"

COMMON="-c -Os -fno-builtin -ffreestanding -fno-stack-protector \
        -fno-asynchronous-unwind-tables -fcf-protection=none -I."

echo "[*] Windows x64 (COFF): poolexec"
zig cc -target x86_64-windows-gnu $COMMON -o poolexec.coff.x64.o poolexec.c

echo "[*] built:"
ls -l ./*.coff.x64.o
