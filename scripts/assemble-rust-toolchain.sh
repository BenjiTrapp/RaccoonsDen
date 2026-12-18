#!/usr/bin/env bash
# scripts/assemble-rust-toolchain.sh — builds the ONE archive
# kitgen-rust-toolchain (see Makefile) embeds: rustc+cargo+std for the host
# and x86_64-pc-windows-gnu, mingw-w64, nasm, cmake and libclang, all under one
# root so there is one archive and one stamp instead of five.
#
# This is the expensive half spike-rust-mesh/README.md measured ("The real
# cost is the build, not the bytes"): rustup target add, mingw-w64, nasm, a
# CMake toolchain file and bindgen's clang args, in the order that spike hit
# each error. Nothing here is guesswork — every step was verified by hand
# (Task 2 of the rust-core-milestone-4 plan) before this script existed.
#
# Usage: assemble-rust-toolchain.sh <host-os> <host-arch> <target-triple> <build-dir> <out-tar-gz>
#
# Darwin hosts only: mingw-w64/nasm/cmake/libclang are located via Homebrew
# and Xcode Command Line Tools paths that only exist on macOS. A non-darwin
# host is refused rather than silently producing an empty or wrong bundle.
set -euo pipefail

# Disabled globally, not just around tar: without this, Homebrew-downloaded
# files commonly carry a com.apple.quarantine xattr that both `cp -R` and
# `tar` can serialize as "._<name>" AppleDouble sidecar files on macOS.
export COPYFILE_DISABLE=1

if [ "$#" -ne 5 ]; then
  echo "usage: $0 <host-os> <host-arch> <target-triple> <build-dir> <out-tar-gz>" >&2
  exit 1
fi

HOST_OS="$1"
HOST_ARCH="$2"
RUST_TARGET="$3"
BUILD_DIR="$4"
OUT_TAR_GZ="$5"

if [ "$HOST_OS" != "darwin" ]; then
  echo "[✗] assemble-rust-toolchain.sh only knows how to assemble a bundle on darwin" \
       "(mingw-w64/nasm/cmake/libclang are located via Homebrew + Xcode CLT paths)." \
       "Got HOST_OS=$HOST_OS." >&2
  exit 1
fi

case "$HOST_ARCH" in
  arm64) RUST_HOST_TRIPLE="aarch64-apple-darwin" ;;
  amd64) RUST_HOST_TRIPLE="x86_64-apple-darwin" ;;
  *)
    echo "[✗] assemble-rust-toolchain.sh has no rustup host triple for darwin/$HOST_ARCH" >&2
    exit 1
    ;;
esac

if [ "$RUST_TARGET" != "x86_64-pc-windows-gnu" ]; then
  echo "[✗] assemble-rust-toolchain.sh only assembles x86_64-pc-windows-gnu —" \
       "the one target spike-rust-mesh proved linking BoringSSL for from a darwin" \
       "host (docs/RUST_BUILD_TARGETS.md). Got RUST_TARGET=$RUST_TARGET." >&2
  exit 1
fi

for cmd in curl tar gzip brew; do
  command -v "$cmd" >/dev/null 2>&1 || { echo "[✗] assemble-rust-toolchain.sh needs '$cmd' on PATH" >&2; exit 1; }
done

ROOT="$BUILD_DIR/root"
rm -rf "$ROOT"
mkdir -p "$ROOT"

echo "[*] rustup target add: installing a minimal rustc+cargo+std for $RUST_HOST_TRIPLE + $RUST_TARGET..."
export RUSTUP_HOME="$BUILD_DIR/rustup"
export CARGO_HOME="$BUILD_DIR/cargo"
RUSTUP_INIT="$BUILD_DIR/rustup-init.sh"
if [ ! -s "$RUSTUP_HOME/toolchains/stable-$RUST_HOST_TRIPLE/bin/cargo" ]; then
  # THE DOWNLOADED SCRIPT IS CHECKSUMMED BEFORE IT IS RUN. This was a bare
  # `curl` followed by `sh`: a remote shell script executed with no verification
  # at all, in the build that produces the toolchain every Rust core is compiled
  # with. A change at that URL -- for any reason, hostile or not -- would be
  # executed silently, and the embed gate downstream only ever reports on the
  # toolchain it was handed.
  #
  # MEASURED 2026-11-25 on Hackepeter-2.local. The hash is a FLOOR, not a pin:
  # rustup publishes a new installer whenever it likes, so a mismatch is
  # expected eventually and is a prompt to look rather than a bug. Overridable
  # for exactly that case, which is what keeps the check from becoming something
  # people learn to delete.
  RUSTUP_INIT_SHA256="${RUSTUP_INIT_SHA256:-d890e2fef6fa991b19cde2e608199bc1dca4e37f41f884edf8849ff693048de6}"
  curl -fsSL -o "$RUSTUP_INIT" https://sh.rustup.rs
  GOT_SHA="$( (shasum -a 256 "$RUSTUP_INIT" 2>/dev/null || sha256sum "$RUSTUP_INIT") | awk '{print $1}')"
  if [ "$GOT_SHA" != "$RUSTUP_INIT_SHA256" ]; then
    echo "[x] https://sh.rustup.rs does not match the recorded checksum." >&2
    echo "    expected: $RUSTUP_INIT_SHA256" >&2
    echo "    got:      $GOT_SHA" >&2
    echo "    This script EXECUTES that file, so it stops rather than running an" >&2
    echo "    installer nobody has looked at. rustup does publish new installers:" >&2
    echo "    read the diff, then re-run with RUSTUP_INIT_SHA256=$GOT_SHA and record" >&2
    echo "    the new value in this script." >&2
    exit 1
  fi
  echo "[*] rustup-init.sh sha256 $GOT_SHA matches the recorded value"
  sh "$RUSTUP_INIT" -y --no-modify-path --profile minimal --default-toolchain stable \
    --default-host "$RUST_HOST_TRIPLE"
fi
export PATH="$CARGO_HOME/bin:$PATH"
rustup target add "$RUST_TARGET"

# The REAL, standalone binaries live under the toolchain directory, not
# CARGO_HOME/bin (which rustup populates with PROXIES that need rustup on
# PATH to resolve a default toolchain). Copying the toolchain directory
# wholesale, elsewhere, with rustup absent, was verified by hand before this
# script was written: bin/cargo and bin/rustc resolve their own sysroot via
# @rpath relative to their own location and need nothing else.
cp -R "$RUSTUP_HOME/toolchains/stable-$RUST_HOST_TRIPLE" "$ROOT/rust"
rm -f "$ROOT/rust/bin/rustdoc" "$ROOT/rust/bin/rust-gdb" "$ROOT/rust/bin/rust-gdbgui" "$ROOT/rust/bin/rust-lldb"
rm -rf "$ROOT/rust/share"

echo "[*] mingw-w64: locating the x86_64-w64-mingw32 cross toolchain (the Windows cross linker)..."
MINGW_PREFIX="$(brew --prefix mingw-w64)/toolchain-x86_64"
if [ ! -d "$MINGW_PREFIX" ]; then
  echo "[✗] mingw-w64's x86_64 cross toolchain not found at $MINGW_PREFIX — 'brew install mingw-w64'" >&2
  exit 1
fi
cp -R "$MINGW_PREFIX" "$ROOT/mingw"
rm -rf "$ROOT/mingw/share/doc" "$ROOT/mingw/share/man" "$ROOT/mingw/share/info"

echo "[*] nasm: locating BoringSSL's assembler (CMAKE_ASM_NASM_COMPILER)..."
NASM_BIN="$(command -v nasm || true)"
if [ -z "$NASM_BIN" ]; then
  echo "[✗] nasm not found on PATH — 'brew install nasm'" >&2
  exit 1
fi
mkdir -p "$ROOT/nasm/bin"
cp "$NASM_BIN" "$ROOT/nasm/bin/nasm"

echo "[*] cmake: locating boring-sys's build system..."
CMAKE_PREFIX="$(brew --prefix cmake)"
if [ ! -x "$CMAKE_PREFIX/bin/cmake" ]; then
  echo "[✗] cmake not found at $CMAKE_PREFIX/bin/cmake — 'brew install cmake'" >&2
  exit 1
fi
mkdir -p "$ROOT/cmake"
cp -R "$CMAKE_PREFIX/bin" "$ROOT/cmake/bin"
cp -R "$CMAKE_PREFIX/share" "$ROOT/cmake/share"

echo "[*] libclang: locating what bindgen's clang-sys loads to parse BoringSSL's headers..."
# bindgen never shells out to a `clang` binary — only the LIBRARY is needed,
# via LIBCLANG_PATH. No clang executable is embedded.
LIBCLANG=""
for candidate in \
  /Library/Developer/CommandLineTools/usr/lib/libclang.dylib \
  /Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/lib/libclang.dylib
do
  if [ -f "$candidate" ]; then LIBCLANG="$candidate"; break; fi
done
if [ -z "$LIBCLANG" ]; then
  echo "[✗] libclang.dylib not found under Xcode Command Line Tools — install them (xcode-select --install)" >&2
  exit 1
fi
mkdir -p "$ROOT/clang"
cp "$LIBCLANG" "$ROOT/clang/libclang.dylib"

echo "[*] packing $OUT_TAR_GZ ..."
mkdir -p "$(dirname "$OUT_TAR_GZ")"
# `tar czf` delegates compression to tar's OWN built-in gzip, which on this
# host's bsdtar defaults to gzip level 6, not 9 — measured: 502,999,419 B via
# `tar czf` vs 500,172,171 B via explicit `gzip -9` on byte-identical input.
# Piping to a standalone `gzip -9` makes the compression level what the rest
# of this script (and the task-2 report) actually claims it is.
tar cf - -C "$ROOT" rust mingw nasm cmake clang | gzip -9 > "$OUT_TAR_GZ"

SIZE=$(du -sh "$OUT_TAR_GZ" | cut -f1)
echo "[✓] Rust toolchain bundle assembled: $OUT_TAR_GZ ($SIZE)"
