#!/usr/bin/env bash
# Cross-compile the Kerberos-relay capture BOF. Windows-only, so only a COFF x64
# object is produced:
#
#   krbrelay -> krbrelay.coff.x64.o   (loaded by pkg/bof loader_windows.go)
#
# Flags match the other bof-src/ objects (freestanding, no PIC/GOT, no stack
# protector / unwind tables) so the emitted object only carries the externals
# the COFF loader resolves (Beacon API + LIB$Func imports: WS2_32/OLE32/KERNEL32).
set -euo pipefail
cd "$(dirname "$0")"

COMMON="-c -Os -fno-builtin -ffreestanding -fno-stack-protector \
        -fno-asynchronous-unwind-tables -fcf-protection=none -I."

echo "[*] Windows x64 (COFF): krbrelay"
zig cc -target x86_64-windows-gnu $COMMON -o krbrelay.coff.x64.o krbrelay.c

echo "[*] built:"
ls -l ./*.coff.x64.o
