#!/usr/bin/env bash
# Cross-compile the Process Parameter Poisoning (P³) execution BOF. Windows-x64
# only (walks the x64 PEB + x64 CONTEXT offsets), so only a COFF x64 object is
# produced:
#
#   p3inject -> p3inject.coff.x64.o   (loaded by pkg/bof loader_windows.go)
#
# Flags match the other bof-src/*/build.sh (freestanding, no PIC/GOT, no stack
# protector / unwind tables / CET) so the emitted object only carries the Beacon
# API + KERNEL32$/NTDLL$ externals plus this object's own intra-module refs.
set -euo pipefail
cd "$(dirname "$0")"

COMMON="-c -Os -fno-builtin -ffreestanding -fno-stack-protector \
        -fno-asynchronous-unwind-tables -fcf-protection=none -I."

echo "[*] Windows x64 (COFF): p3inject"
zig cc -target x86_64-windows-gnu $COMMON -o p3inject.coff.x64.o p3inject.c

echo "[*] built:"
ls -l ./*.coff.x64.o
