#!/usr/bin/env bash
# Cross-compile the Phantom DLL Hollowing BOF. Windows-only, so only a COFF
# x64 object is produced:
#
#   phantom -> phantom.coff.x64.o   (loaded by pkg/bof loader_windows.go)
#
# Flag rationale matches bof-src/ghosting/build.sh and bof-src/hell/build.sh
# (freestanding, no PIC/GOT, no stack protector / unwind tables) so the emitted
# object carries only the externals the loader resolves: the Beacon API and
# KERNEL32$/NTDLL$ imports.
#
# It also runs the site-selector self-test, because a BOF that compiles is not a
# BOF that works and the selector is the part whose failure is silent.
set -euo pipefail
cd "$(dirname "$0")"

#   -mno-stack-arg-probe  pick_host()/mode_* carry WCHAR path buffers and a
#                         WIN32_FIND_DATAW, giving them >4KB stack frames.
#                         Without this clang emits a __chkstk_ms stack probe —
#                         a bare symbol the COFF loader cannot resolve, so the
#                         object would load and then fault on the first call.
#                         Same reason as bof-src/httpdrop and bof-src/potato.
COMMON="-c -Os -fno-builtin -ffreestanding -fno-stack-protector -mno-stack-arg-probe \
        -fno-asynchronous-unwind-tables -fcf-protection=none -I."

echo "[*] Windows x64 (COFF): phantom"
zig cc -target x86_64-windows-gnu $COMMON -o phantom.coff.x64.o phantom.c

echo "[*] built:"
ls -l ./*.coff.x64.o

echo "[*] external symbols the loader must resolve:"
if command -v llvm-nm >/dev/null 2>&1; then
    llvm-nm --undefined-only phantom.coff.x64.o | sed 's/^/    /'
elif command -v nm >/dev/null 2>&1; then
    nm --undefined-only phantom.coff.x64.o 2>/dev/null | sed 's/^/    /' || true
fi

echo
./selftest.sh
