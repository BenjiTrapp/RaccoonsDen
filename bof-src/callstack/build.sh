#!/usr/bin/env bash
# Cross-compile the ADV-2 call-stack-spoof BOF. Windows-x64-only (Win64 ABI +
# PE gadget discovery), so only a COFF x64 object is produced:
#
#   callstack-spoof -> callstack-spoof.coff.x64.o   (loaded by pkg/bof loader_windows.go)
#
# Flag rationale matches bof-src/ppid/build.sh and bof-src/telemetry/build.sh
# (freestanding, no PIC/GOT, no stack protector / unwind tables) so the emitted
# object only carries externals the loader resolves (Beacon API + KERNEL32$Func)
# plus this object's own intra-module call/refs.
set -euo pipefail
cd "$(dirname "$0")"

COMMON="-c -Os -fno-builtin -ffreestanding -fno-stack-protector \
        -fno-asynchronous-unwind-tables -fcf-protection=none -I."

echo "[*] Windows x64 (COFF): callstack-spoof"
zig cc -target x86_64-windows-gnu $COMMON -o callstack-spoof.coff.x64.o callstack-spoof.c

echo "[*] built:"
ls -l ./*.coff.x64.o
