#!/usr/bin/env bash
# Cross-compile the GPO/policy-rollout BOF. Windows-only, so only a COFF x64
# object is produced:
#
#   gporoll -> gporoll.coff.x64.o   (loaded by pkg/bof loader_windows.go)
#
# Flag rationale matches bof-src/ppid/build.sh and bof-src/sideload/build.sh
# (freestanding, no PIC/GOT, no stack protector / unwind tables) so the emitted
# object only carries externals the loader resolves (Beacon API + MODULE$Func).
set -euo pipefail
cd "$(dirname "$0")"

COMMON="-c -Os -fno-builtin -ffreestanding -fno-stack-protector \
        -fno-asynchronous-unwind-tables -fcf-protection=none -I."

echo "[*] Windows x64 (COFF): gporoll"
zig cc -target x86_64-windows-gnu $COMMON -o gporoll.coff.x64.o gporoll.c

echo "[*] built:"
ls -l ./*.coff.x64.o
