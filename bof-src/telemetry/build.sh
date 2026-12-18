#!/usr/bin/env bash
# Cross-compile the Module T telemetry-blinding BOFs. These are Windows-only
# in-process patchers, so only a COFF x64 object is produced per BOF.
#
#   amsi-patch -> amsi-patch.coff.x64.o   (pkg/bof loader_windows.go)
#   etw-blind  -> etw-blind.coff.x64.o
#
# Flag rationale matches bof-src/vncserver/build.sh (no PIC/GOT, freestanding, no
# stack protector / unwind tables) so the emitted object only carries externals
# the loader can resolve (Beacon API + KERNEL32$Func).
set -euo pipefail
cd "$(dirname "$0")"

COMMON="-c -Os -fno-builtin -ffreestanding -fno-stack-protector \
        -fno-asynchronous-unwind-tables -fcf-protection=none -I."

for bof in amsi-patch etw-blind; do
    echo "[*] Windows x64 (COFF): $bof"
    zig cc -target x86_64-windows-gnu $COMMON -o "${bof}.coff.x64.o" "${bof}.c"
done

echo "[*] built:"
ls -l ./*.coff.x64.o
