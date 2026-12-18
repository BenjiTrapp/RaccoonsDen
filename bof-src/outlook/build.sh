#!/usr/bin/env bash
# Cross-compile the outlook-send BOF. Windows-x64 only (Outlook COM object model
# via OLE Automation), so only a COFF x64 object is produced:
#
#   outlook-send -> outlook-send.coff.x64.o   (loaded by pkg/bof loader_windows.go)
#
# Flags match the other bof-src/*/build.sh (freestanding, no PIC/GOT, no stack
# protector / unwind tables / CET) so the emitted object only carries the Beacon
# API + KERNEL32$/OLE32$/OLEAUT32$ externals plus this object's own intra-module
# refs.
set -euo pipefail
cd "$(dirname "$0")"

COMMON="-c -Os -fno-builtin -ffreestanding -fno-stack-protector \
        -fno-asynchronous-unwind-tables -fcf-protection=none -I."

echo "[*] Windows x64 (COFF): outlook-send"
zig cc -target x86_64-windows-gnu $COMMON -o outlook-send.coff.x64.o outlook-send.c

echo "[*] built:"
ls -l ./*.coff.x64.o

# Drop the object where the Go wrapper embeds it.
DEST="../../pkg/bof/outlookbof/objs"
mkdir -p "$DEST"
cp -f outlook-send.coff.x64.o "$DEST/outlook-send.coff.x64.o"
echo "[*] copied -> $DEST/outlook-send.coff.x64.o"
