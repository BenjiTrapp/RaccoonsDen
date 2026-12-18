#!/usr/bin/env bash
# Cross-compile the ETWTi stack-hiding proxied-call BOF. Windows-x64 only (Win64
# calling convention + thread-pool trampoline), so only a COFF x64 object:
#
#   proxyload -> proxyload.coff.x64.o   (loaded by pkg/bof loader_windows.go)
#
# Flags match the other bof-src/*/build.sh (freestanding, no PIC/GOT, no stack
# protector / unwind tables / CET) so the object carries only the Beacon API +
# KERNEL32$/NTDLL$ externals plus the module-level `proxy_cb` trampoline.
#
# NOTE: like the rest of bof-src/, this script does NOT run an OPSEC strings gate;
# verify symbol/string hygiene by hand (nm/objdump/strings) — see README.
set -euo pipefail
cd "$(dirname "$0")"

COMMON="-c -Os -fno-builtin -ffreestanding -fno-stack-protector \
        -fno-asynchronous-unwind-tables -fcf-protection=none -I."

echo "[*] Windows x64 (COFF): proxyload"
zig cc -target x86_64-windows-gnu $COMMON -o proxyload.coff.x64.o proxyload.c

echo "[*] built:"
ls -l ./*.coff.x64.o
