#!/usr/bin/env bash
# Build the Entra PRT-cookie BOF. Windows x64 only, and for a sharper reason
# than usual: the capability IS a Windows COM object. There is no Linux
# equivalent of IProofOfPossessionCookieInfoManager, so a Linux or arm64 object
# would be dead weight embedded in every rascal.
#
# zig cc as a hermetic clang cross-compiler, same as bof-src/rdpinput and
# bof-src/vncserver, so all three objects come out of one toolchain.
set -euo pipefail
cd "$(dirname "$0")"

# -mno-stack-arg-probe: the URI buffer is only 1 KB, so no probe SHOULD be
# emitted — but the flag is here anyway because __chkstk_ms is a BARE symbol
# this COFF loader cannot resolve (it resolves __imp_* only), so an object that
# references it fails to load entirely rather than misbehaving. Measured once
# on bof-src/rdpinput; see bof-src/potato/build.sh for the same note. A test
# asserts the symbol is absent from the built object.
COMMON="-c -Os -fno-builtin -fno-stack-protector -mno-stack-arg-probe \
        -fno-asynchronous-unwind-tables -fcf-protection=none -I."

echo "[*] Windows x64 (COFF)"
zig cc -target x86_64-windows-gnu $COMMON -o aadprt.coff.x64.o aadprt.c

echo "[*] built:"
ls -l aadprt.*.o
