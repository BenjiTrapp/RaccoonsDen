#!/usr/bin/env bash
# Cross-compile the thread-pool TP_DIRECT remote DLL-injection BOF. Windows-x64
# only (Win64 thread-pool ABI + undocumented ntdll internals), so only a COFF x64
# object is produced:
#
#   dllparty -> dllparty.coff.x64.o   (loaded by pkg/bof loader_windows.go)
#
# Flags match the other bof-src/*/build.sh (freestanding, no PIC/GOT, no stack
# protector / unwind tables / CET) so the emitted object only carries the Beacon
# API + KERNEL32$/NTDLL$ externals plus this object's own intra-module refs.
#
# NOTE: like the rest of bof-src/, this script does NOT run an OPSEC strings gate;
# verify symbol/string hygiene by hand (nm/objdump/strings) — see README.
set -euo pipefail
cd "$(dirname "$0")"

COMMON="-c -Os -fno-builtin -ffreestanding -fno-stack-protector \
        -fno-asynchronous-unwind-tables -fcf-protection=none -I."

echo "[*] Windows x64 (COFF): dllparty"
zig cc -target x86_64-windows-gnu $COMMON -o dllparty.coff.x64.o dllparty.c

echo "[*] built:"
ls -l ./*.coff.x64.o
