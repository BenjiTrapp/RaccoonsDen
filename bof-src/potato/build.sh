#!/usr/bin/env bash
# Cross-compile the Windows Potato named-pipe-impersonation BOF (potato.c) with
# zig cc as a hermetic clang cross-compiler, and install the object into the Go
# package that embeds it.
#
#   Windows x64 -> potato.coff.x64.o   (pkg/bof loader_windows.go)
#
# The Potato family is Windows-only: the impersonation primitive is built on
# ConnectNamedPipe / ImpersonateNamedPipeClient / DuplicateTokenEx /
# CreateProcessWithTokenW, none of which exist elsewhere. There is no Linux or
# macOS object to build; run --bof on those targets degrades to an honest
# "unsupported" error (see pkg/bof/potatobof).
#
# Flag rationale (must match the COFF loader's relocation/symbol model):
#   -fms-extensions          rpc.h's RpcTryExcept/__except SEH intrinsics are
#                            MSVC extensions; clang needs this flag to accept
#                            them (kept even though this BOF does not use SEH, so
#                            a future in-tree coercer can).
#   -fno-builtin -ffreestanding
#                            stop the compiler synthesising calls to memcpy/
#                            memset (bare, non-$ externs the COFF loader cannot
#                            resolve) — potato.c zeroes buffers by hand.
#   -fno-stack-protector     no __stack_chk_fail extern.
#   -mno-stack-arg-probe     go()/run_as_token()/report_token_identity() have
#                            >4KB stack frames; without this clang emits a
#                            __chkstk_ms stack-probe call — a bare symbol the
#                            COFF loader cannot resolve (it only resolves
#                            __imp_*), so the object would fail to load. Same
#                            rationale as bof-src/wsl/build.sh.
#   -fno-asynchronous-unwind-tables / -fcf-protection=none
#                            no .eh_frame / endbr noise, smaller object.
set -euo pipefail
cd "$(dirname "$0")"

COMMON="-c -Os -fno-builtin -ffreestanding -fno-stack-protector -mno-stack-arg-probe \
        -fno-asynchronous-unwind-tables -fcf-protection=none -fms-extensions -I."

echo "[*] Windows x64 (COFF)"
zig cc -target x86_64-windows-gnu $COMMON -o potato.coff.x64.o potato.c

echo "[*] undefined imports (must all be LIB\$Func the loader can resolve):"
x86_64-w64-mingw32-nm -u potato.coff.x64.o 2>/dev/null || true

echo "[*] built:"
ls -l potato.coff.x64.o

# Install into the package that embeds it. Without this step a rebuild changes
# nothing in any rascal: pkg/bof/potatobof embeds objs/*.o at COMPILE time, so an
# object left sitting here is invisible. That was an easy and silent mistake to
# make, hence it is part of the build now (pitfall 16).
objs="../../pkg/bof/potatobof/objs"
mkdir -p "$objs"
cp potato.coff.x64.o "$objs/"
echo "[*] installed into pkg/bof/potatobof/objs (embedded at compile time):"
ls -l "$objs"
