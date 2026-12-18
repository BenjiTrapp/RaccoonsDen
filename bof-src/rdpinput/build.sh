#!/usr/bin/env bash
# Build the input-injection BOF. Windows x64 only: rdpview drives an RDP
# session and RDP targets are Windows, so a Linux or arm64 object would be dead
# weight embedded in every rascal. See pkg/bof/rdpinputbof for the refusal that
# says so to the operator.
#
# zig cc is used as a hermetic clang cross-compiler, exactly as
# bof-src/vncserver/build.sh does, so the two objects come out of the same
# toolchain and the same flags.
set -euo pipefail
cd "$(dirname "$0")"

COMMON="-c -Os -fno-builtin -ffreestanding -fno-stack-protector \
        -fno-asynchronous-unwind-tables -fcf-protection=none -I."

echo "[*] Windows x64 (COFF)"
zig cc -target x86_64-windows-gnu $COMMON -o rdpinput.coff.x64.o rdpinput.c

echo "[*] built:"
ls -l rdpinput.*.o
