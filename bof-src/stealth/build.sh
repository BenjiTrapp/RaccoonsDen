#!/usr/bin/env bash
# Cross-compile the Sprint 3 argv-scrubbing BOF. Windows-only, so only a COFF
# x64 object is produced:
#
#   argv-scrub -> argv-scrub.coff.x64.o   (loaded by pkg/bof loader_windows.go)
#
# Flag rationale matches bof-src/telemetry/build.sh and bof-src/ppid/build.sh
# (freestanding, no PIC/GOT, no stack protector / unwind tables) so the emitted
# object only carries externals the loader resolves (Beacon API + KERNEL32$Func).
set -euo pipefail
cd "$(dirname "$0")"

COMMON="-c -Os -fno-builtin -ffreestanding -fno-stack-protector \
        -fno-asynchronous-unwind-tables -fcf-protection=none -I."

echo "[*] Windows x64 (COFF): argv-scrub"
zig cc -target x86_64-windows-gnu $COMMON -o argv-scrub.coff.x64.o argv-scrub.c

echo "[*] built:"
ls -l ./*.coff.x64.o
