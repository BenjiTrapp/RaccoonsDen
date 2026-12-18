#!/usr/bin/env bash
# Cross-compile the Sprint 3 process-ghosting BOF. Windows-only, so only a COFF
# x64 object is produced:
#
#   ghosting -> ghosting.coff.x64.o   (loaded by pkg/bof loader_windows.go)
#
# Flag rationale matches bof-src/telemetry/build.sh and bof-src/ppid/build.sh
# (freestanding, no PIC/GOT, no stack protector / unwind tables) so the emitted
# object only carries externals the loader resolves (Beacon API + NTDLL$Func).
set -euo pipefail
cd "$(dirname "$0")"

COMMON="-c -Os -fno-builtin -ffreestanding -fno-stack-protector \
        -fno-asynchronous-unwind-tables -fcf-protection=none -I."

echo "[*] Windows x64 (COFF): ghosting"
zig cc -target x86_64-windows-gnu $COMMON -o ghosting.coff.x64.o ghosting.c

echo "[*] built:"
ls -l ./*.coff.x64.o
