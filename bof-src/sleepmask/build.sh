#!/usr/bin/env bash
# Cross-compile the ADV-1 sleep-mask BOF. Windows-x64 only (Win64 timer-queue +
# VirtualProtect + ADVAPI32$SystemFunction032 ABI), so only a COFF x64 object is
# produced:
#
#   sleepmask -> sleepmask.coff.x64.o   (loaded by pkg/bof loader_windows.go)
#
# Flags match the other bof-src/*/build.sh (freestanding, no PIC/GOT, no stack
# protector / unwind tables / CET) so the emitted object only carries the Beacon
# API + KERNEL32$/ADVAPI32$ externals plus this object's own intra-module refs.
set -euo pipefail
cd "$(dirname "$0")"

COMMON="-c -Os -fno-builtin -ffreestanding -fno-stack-protector \
        -fno-asynchronous-unwind-tables -fcf-protection=none -I."

echo "[*] Windows x64 (COFF): sleepmask"
zig cc -target x86_64-windows-gnu $COMMON -o sleepmask.coff.x64.o sleepmask.c

echo "[*] built:"
ls -l ./*.coff.x64.o

# Drop the object where the Go wrapper embeds it.
DEST="../../pkg/bof/sleepmaskbof/objs"
mkdir -p "$DEST"
cp -f sleepmask.coff.x64.o "$DEST/sleepmask.coff.x64.o"
echo "[*] copied -> $DEST/sleepmask.coff.x64.o"
