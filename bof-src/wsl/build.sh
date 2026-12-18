#!/usr/bin/env bash
# Cross-compile the WSL command-execution BOF. Windows-x64 only — it drives the
# WSL user-session COM service (LxssUserSession) directly, so there is no Linux
# or macOS analogue; only a COFF x64 object is produced:
#
#   wsl -> wsl.coff.x64.o   (loaded by pkg/bof loader_windows.go)
#
# Delivered through the normal signed armory workflow (like bof-src/httpdrop and
# bof-src/poolexec): the object is checked in here, the operator adds it with
#   kitgen armory add wsl --file bof-src/wsl/wsl.coff.x64.o --os windows --arch x64 --entry go
# and runs it via  armory exec wsl -- list  /  armory exec wsl -- exec <distro> <cmd>.
#
# Flag rationale (must match the COFF loader's relocation/symbol model):
#   -fno-builtin -ffreestanding   stop the compiler synthesising memcpy/memset
#                                 (bare, non-$ externs the loader cannot resolve).
#   -fno-stack-protector          no __stack_chk_fail extern.
#   -fno-asynchronous-unwind-tables / -fcf-protection=none
#                                 no .eh_frame / endbr noise, smaller object.
#   -mno-stack-arg-probe          go()/initializeCom() have >4KB stack frames
#                                 (the version-bucket dispatch + local buffers),
#                                 which would otherwise emit a __chkstk_ms probe
#                                 the COFF loader cannot resolve.
set -euo pipefail
cd "$(dirname "$0")"

COMMON="-c -Os -fno-builtin -ffreestanding -fno-stack-protector \
        -fno-asynchronous-unwind-tables -fcf-protection=none -I."

echo "[*] Windows x64 (COFF): wsl"
zig cc -target x86_64-windows-gnu $COMMON -mno-stack-arg-probe -o wsl.coff.x64.o wsl.c

echo "[*] built:"
ls -l ./*.coff.x64.o
