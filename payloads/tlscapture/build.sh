#!/usr/bin/env bash
#
# Build the on-target TLS capture library, stripped and OPSEC-clean.
#
# BUILD-HOST ONLY. Like loader/nim, this is never part of `go build ./rascal`.
# It produces a preload shared object that the operator adds to the private
# armory and delivers on demand:
#
#   ./build.sh                       # native: .so on Linux, .dylib on macOS
#   CC=aarch64-linux-gnu-gcc ARCH=arm64 ./build.sh    # cross-compile a Linux arm64 .so
#   CC=musl-gcc ./build.sh           # static-friendly musl .so
#
# Then, on the controller host:
#   kitgen armory add tlscap --file dist/libshim_linux_x64.so \
#       --os linux --arch x64 --format so --sign <priv-b64>
#
# The rascal stages the object filelessly (memfd) and sets it as an
# operator-launched child's preload; it is never object-loaded. See the
# `intercept` peer command.
#
set -euo pipefail

cd "$(dirname "$0")"
SRC="tls_capture.c agent_io.c rules.c hold.c"
ARCH="${ARCH:-$(uname -m)}"
case "$ARCH" in
  x86_64|amd64) ARCH=x64 ;;
  aarch64|arm64) ARCH=arm64 ;;
esac
OS="$(uname -s)"
OUTDIR="dist"
mkdir -p "$OUTDIR"

# Attribution set that must NEVER appear in the delivered artifact. The neutral
# runtime env names (IPCR_*) and the generic wire marker are allowed.
ATTRIB='tls-intercept|tlscapture|BenjiTrapp|Benji|raccoon|Raccoon|TLSI_'

strip_bin="${STRIP:-strip}"

build_linux() {
  local cc="${CC:-gcc}" out="$OUTDIR/libshim_linux_${ARCH}.so"
  echo "[*] Linux .so via $cc ($ARCH) -> $out"
  # -fvisibility=hidden hides internal symbols at compile time; the version
  # script keeps only the public interposer names global and forces the rest
  # local, so the delivered object carries no internal symbol names.
  $cc -O2 -fPIC -fvisibility=hidden -D_GNU_SOURCE -pthread \
      -Wall -Wextra -Wno-unused-parameter \
      -shared -Wl,--no-as-needed -Wl,--version-script=versions.map \
      -o "$out" $SRC -ldl -pthread
  "$strip_bin" -x "$out" 2>/dev/null || "$strip_bin" "$out"
  finalize "$out"
}

build_macos() {
  local cc="${CC:-cc}" out="$OUTDIR/libshim_darwin_${ARCH}.dylib"
  local prefix
  prefix="$(pkg-config --variable=prefix openssl 2>/dev/null || true)"
  [ -z "$prefix" ] && prefix="$(ls -d /opt/homebrew/opt/openssl@3 /usr/local/opt/openssl@3 2>/dev/null | head -1 || true)"
  if [ -z "$prefix" ]; then
    echo "!!! macOS build needs OpenSSL headers: brew install openssl@3" >&2
    exit 1
  fi
  echo "[*] macOS .dylib via $cc ($ARCH, openssl=$prefix) -> $out"
  # macOS overrides via dyld interpose (a __DATA,__interpose section), not by
  # redefining the library symbols, so there is no public interposer name list
  # to keep. Instead unexport the internal prefix so no tlsi_* name lands in the
  # delivered dylib's symbol table; the interpose section still works.
  printf '_tlsi_*\n' > "$OUTDIR/.unexp"
  $cc -O2 -fPIC -Wall -Wextra -Wno-unused-parameter \
      -I"$prefix/include" -dynamiclib \
      -Wl,-unexported_symbols_list,"$OUTDIR/.unexp" \
      -o "$out" $SRC -L"$prefix/lib" -lssl -lcrypto -lpthread
  "$strip_bin" -x "$out" 2>/dev/null || true
  rm -f "$OUTDIR/.unexp"
  echo "    note: macOS is best-effort — SIP strips DYLD_INSERT_LIBRARIES from"
  echo "    protected binaries; self-built / non-protected targets only."
  finalize "$out"
}

finalize() {
  local out="$1"
  # OPSEC gate: fail the build if any attribution string survived into the
  # delivered artifact. The neutral IPCR_* env names and the 'TLS1' wire marker
  # are intentionally present and not matched here.
  if strings -a "$out" | grep -Eiq "$ATTRIB"; then
    echo "!!! OPSEC FAIL: attribution string found in $out" >&2
    strings -a "$out" | grep -Ei "$ATTRIB" | sort -u >&2
    rm -f "$out"
    exit 1
  fi
  # Confirm the internal prefix did not leak into the dynamic symbol table.
  if command -v nm >/dev/null 2>&1; then
    if nm -D "$out" 2>/dev/null | grep -q ' tlsi_'; then
      echo "!!! OPSEC FAIL: internal tlsi_ symbol exported by $out" >&2
      nm -D "$out" | grep ' tlsi_' >&2
      rm -f "$out"
      exit 1
    fi
  fi
  local sum
  sum="$( (sha256sum "$out" 2>/dev/null || shasum -a 256 "$out") | awk '{print $1}')"
  echo "[+] $out  ($(wc -c <"$out") bytes)  sha256=$sum"
  echo "[+] OPSEC self-check passed (no attribution strings, no internal exports)"
}

case "$OS" in
  Linux)  build_linux ;;
  Darwin) build_macos ;;
  *)      echo "[*] $OS: building Linux-shaped .so"; build_linux ;;
esac
