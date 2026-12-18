#!/usr/bin/env bash
# Cross-compile the ADV-4 hardware-breakpoint AMSI/ETW bypass BOF. Windows-x64
# only (debug registers Dr0-Dr7 + Win64 CONTEXT + VEH), so only a COFF x64
# object is produced:
#
#   hwbp-guard -> hwbp-guard.coff.x64.o   (loaded by pkg/bof loader_windows.go)
#
# Flag rationale matches the other bof-src/*/build.sh (freestanding, no PIC/GOT,
# no stack protector / unwind tables / CET) so the emitted object only carries
# externals the loader resolves (Beacon API + KERNEL32$Func) plus this object's
# own intra-module refs (the .data target globals + string literals).
set -euo pipefail
cd "$(dirname "$0")"

COMMON="-c -Os -fno-builtin -ffreestanding -fno-stack-protector \
        -fno-asynchronous-unwind-tables -fcf-protection=none -I."

echo "[*] Windows x64 (COFF): hwbp-guard"
zig cc -target x86_64-windows-gnu $COMMON -o hwbp-guard.coff.x64.o hwbp-guard.c

echo "[*] built:"
ls -l ./*.coff.x64.o
