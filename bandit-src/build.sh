#!/usr/bin/env bash
#
# build.sh — build the Bandit PIC shellcode core for windows/x64, linux/x64
# and linux/arm64.
#
# BUILD-HOST ONLY. Like loader/nim, loader/sc and payloads/tlscapture, nothing
# here is part of `go build ./rascal`. The operator-facing entry point is
# `kitgen bandit`, which consumes out/<target>/bandit.bin plus its manifest.
#
# Toolchain (the target needs none of it):
#   - zig                      (brew install zig)        — compiler, both targets
#   - x86_64-w64-mingw32-ld    (brew install mingw-w64)   — COFF link + objcopy
#   - x86_64-w64-mingw32-objcopy
#
# Usage:
#   ./build.sh                 # all three targets
#   ./build.sh windows         # windows/x64
#   ./build.sh linux           # linux/x64 + linux/arm64
#   ./build.sh linux-arm64     # one of them
#   ./build.sh clean
#
# The build is a GATE, not just a compile. It fails rather than emit a blob that
# would be silently broken at runtime:
#   G1  entry at offset 0          — the fault measured in stub-src/shellcode
#   G2  no absolute relocation     — ADDR64/R_X86_64_64 cannot work in a flat blob
#   G3  no .bss, no writable data  — the blob must run when mapped read-execute
#   G4  one section only           — nothing alloc-able may be dropped
#   G5  no attribution strings     — same gate loader/sc applies
#   G6  no plaintext API/DLL name  — those must come from ror13 hashes
#   G7  config symbol present      — otherwise the generator has nothing to patch
#
set -euo pipefail
cd "$(dirname "$0")"

SRC_COMMON=(core/entry.c core/common.c core/crypto.c core/codec.c)
OUT=out

CFLAGS_COMMON=(
  -Os -fno-builtin -ffreestanding -nostdlib
  -fno-stack-protector -fno-asynchronous-unwind-tables -fno-unwind-tables
  -fcf-protection=none
  -ffunction-sections -fdata-sections
  -fno-jump-tables
  -Wall -Wextra -Werror=implicit-function-declaration
  -Wno-missing-field-initializers
  -std=c99
)

# Windows-only: clang emits a call to ___chkstk_ms for any stack frame over a
# page, and there is no CRT in this link to provide it. Bandit keeps its big
# buffers in the arena rather than on the stack, so the probe has nothing to do
# anyway — but a future frame growing past 4 KiB must fail loudly at compile
# time, not resolve to a CRT that is not there.
CFLAGS_WIN=(-mno-stack-arg-probe)

# Attribution + internal names that must never survive into a target artifact.
# Mirrors loader/sc/build.sh. "bandit" is on the list because the implant type
# name is as attributing as the framework name.
ATTRIB='raccoons-den|raccoon|Raccoon|BenjiTrapp|Benji|bandit|Bandit|BANDIT|internal/sync-mesh|RD_|sync-mesh'

# Plaintext API and DLL names: these are resolved by ror13 hash and must not be
# readable in the blob. If one appears, an XOR array was forgotten.
APINAMES='winhttp|WinHttp|kernel32|KERNEL32|ntdll|NTDLL|VirtualAlloc|LoadLibrary|CreateProcess|cmd\.exe|/bin/sh|/proc/self'

die() { echo "!! $*" >&2; exit 2; }
fail() { echo "!!! GATE FAILED: $*" >&2; exit 1; }
note() { echo "    $*"; }

need() { command -v "$1" >/dev/null 2>&1 || die "missing tool: $1"; }

# ---------------------------------------------------------------- windows

build_windows() {
  local d="$OUT/windows-x64"
  mkdir -p "$d"
  echo "[*] windows/x64"

  local objs=()
  for f in "${SRC_COMMON[@]}" core/win.c; do
    local o="$d/$(basename "${f%.c}").o"
    zig cc -target x86_64-windows-gnu "${CFLAGS_COMMON[@]}" "${CFLAGS_WIN[@]}" \
      -DBANDIT_WINDOWS=1 -c "$f" -o "$o"
    objs+=("$o")
  done

  # Link with the single-section script. -r would keep relocations; a full link
  # resolves the intra-blob REL32s, which is the whole point.
  x86_64-w64-mingw32-ld -T core/pic.ld --no-undefined -e bandit_entry \
    -o "$d/bandit.elf" "${objs[@]}" 2>"$d/link.log" || {
      sed 's/^/      /' "$d/link.log" >&2
      die "windows link failed"
    }
  # mingw ld warns about the image base when the section starts low; that is
  # expected and harmless for a blob we extract raw. Any OTHER warning is not.
  if grep -v 'section below image base' "$d/link.log" | grep -q .; then
    sed 's/^/      /' "$d/link.log" >&2
    die "windows link emitted unexpected diagnostics"
  fi

  x86_64-w64-mingw32-objcopy -O binary "$d/bandit.elf" "$d/bandit.bin"
  gates "$d" "windows" "x64" "x86_64-w64-mingw32-nm" "x86_64-w64-mingw32-objdump" "${objs[@]}"
}

# ------------------------------------------------------------------ linux

build_linux() {
  local arch="${1:-x64}"
  local zigtarget nmtool
  case "$arch" in
    x64)   zigtarget=x86_64-linux-gnu ;;
    arm64) zigtarget=aarch64-linux-gnu ;;
    *) die "unknown linux arch: $arch" ;;
  esac
  local d="$OUT/linux-$arch"
  mkdir -p "$d"
  echo "[*] linux/$arch"

  local objs=()
  for f in "${SRC_COMMON[@]}" core/lin.c; do
    local o="$d/$(basename "${f%.c}").o"
    # -fPIE + hidden visibility is load-bearing, not a preference: with -fno-pic
    # clang addresses .rodata with absolute R_X86_64_32 relocations, which is
    # exactly what G2 forbids — the first build of this target failed the gate
    # with 28 of them (B64A, SHA_K and every XOR literal). PIE codegen turns
    # them into PC-relative references, and hidden visibility keeps them direct
    # instead of routing through a GOT that a flat blob has no linker for.
    zig cc -target "$zigtarget" "${CFLAGS_COMMON[@]}" \
      -fPIE -fvisibility=hidden -DBANDIT_LINUX=1 -c "$f" -o "$o"
    objs+=("$o")
  done

  # zig ships lld; -nostdlib keeps the CRT out and --no-undefined makes a
  # forgotten primitive a link error instead of a crash on target.
  zig cc -target "$zigtarget" -nostdlib -Wl,-T,core/pic.ld \
    -Wl,-e,bandit_entry -Wl,--no-undefined -Wl,--build-id=none \
    -o "$d/bandit.elf" "${objs[@]}" 2>"$d/link.log" || {
      sed 's/^/      /' "$d/link.log" >&2
      die "linux/$arch link failed"
    }

  zig objcopy -O binary "$d/bandit.elf" "$d/bandit.bin"
  gates "$d" "linux" "$arch" "nm" "objdump" "${objs[@]}"
}

# ------------------------------------------------------------------- gates

gates() {
  local d="$1" osname="$2" archname="$3" NM="$4" OBJDUMP="$5"
  shift 5
  local objs=("$@")
  local bin="$d/bandit.bin" elf="$d/bandit.elf"

  [ -s "$bin" ] || fail "$osname/$archname: empty blob"

  # G1 — entry at offset 0.
  local entry base
  entry=$("$NM" "$elf" 2>/dev/null | awk '$3=="bandit_entry"{print $1}' | head -1)
  base=$("$OBJDUMP" -h "$elf" | awk '$2==".text"{print $4}' | head -1)
  [ -n "$entry" ] || fail "$osname/$archname: bandit_entry not in the symbol table"
  [ -n "$base" ] || fail "$osname/$archname: no .text section in the linked image"
  local eoff
  eoff=$(( 0x$entry - 0x$base ))
  [ "$eoff" -eq 0 ] || fail "$osname/$archname: bandit_entry is at +$eoff, must be +0 (pic.ld ordering broke)"
  note "G1 entry at offset 0"

  # G2 — no absolute relocation anywhere in the kept sections. An ADDR64 or
  # R_X86_64_64 would be an address baked at link time, which is wrong the
  # moment the blob is copied somewhere else.
  local abs
  # Per-architecture list of the relocation types that bake an ABSOLUTE
  # address. aarch64 reaches data with adrp/add PAGE-relative pairs
  # (ADR_PREL_PG_HI21 + ADD_ABS_LO12_NC), which ARE position-independent despite
  # the "ABS" in the second name — only ABS64/ABS32/PREL-less forms are a fault.
  local absre='ADDR64|R_X86_64_64|ADDR32[^N]|R_X86_64_32|R_AARCH64_ABS64|R_AARCH64_ABS32|R_AARCH64_PREL64'
  abs=$("$OBJDUMP" -r "${objs[@]}" 2>/dev/null \
        | grep -E "$absre" \
        | grep -v '\.pdata' | grep -v '\.xdata' || true)
  if [ -n "$abs" ]; then
    echo "$abs" | sed 's/^/      /' >&2
    fail "$osname/$archname: absolute relocation in a flat blob (see bandit.h R1)"
  fi
  note "G2 no absolute relocations"

  # G3 — no mutable global anywhere: the blob must tolerate an RX mapping.
  #
  # This reads the OBJECT FILES with nm rather than the linked image's .bss
  # size, because a sabotage test proved the image check is not a gate: with
  # *(.bss*) under /DISCARD/ a mutable global was silently thrown away, .bss
  # measured zero, and the build went green while leaving code that writes to a
  # discarded address.
  #
  # B/b = bss, C/c = common, D/d = initialised writable data. Two exclusions,
  # both deliberate:
  #   - names starting with '.' are SECTION symbols (.bss, .data, .bcfg), not
  #     variables; every object has them and they say nothing.
  #   - g_cfg is the config slot. It must live in a section WITH contents (a
  #     zero initialiser would land it in .bss and it would not be in the blob
  #     at all), and the code only ever READS it — entry.c copies it to the
  #     stack on the first instruction. It is the one allowed data symbol.
  local mut
  mut=$("$NM" "${objs[@]}" 2>/dev/null \
        | awk '$2 ~ /^[BbCcDd]$/ { if ($3 !~ /^\./ && $3 != "g_cfg") print $2, $3 }' \
        | sort -u || true)
  if [ -n "$mut" ]; then
    echo "$mut" | sed 's/^/      /' >&2
    fail "$osname/$archname: mutable global data — the blob would write into its own image, which faults under an RX mapping (bandit.h)"
  fi
  note "G3 no mutable globals"

  # G4 — exactly one alloc-able section survived, so nothing was dropped.
  local nsec
  nsec=$("$OBJDUMP" -h "$elf" | awk '/ALLOC/{n++} END{print n+0}')
  [ "$nsec" -le 1 ] || fail "$osname/$archname: $nsec alloc sections, expected 1 (pic.ld)"
  note "G4 single section"

  # G5 — attribution.
  if strings -a "$bin" | grep -Eq "$ATTRIB"; then
    strings -a "$bin" | grep -E "$ATTRIB" | sort -u | sed 's/^/      /' >&2
    rm -f "$bin"
    fail "$osname/$archname: attribution string in the blob"
  fi
  note "G5 no attribution strings"

  # G6 — plaintext API / DLL / path names.
  if strings -a "$bin" | grep -Eq "$APINAMES"; then
    strings -a "$bin" | grep -E "$APINAMES" | sort -u | sed 's/^/      /' >&2
    rm -f "$bin"
    fail "$osname/$archname: plaintext API/DLL name in the blob (an X() array was missed)"
  fi
  note "G6 no plaintext API/DLL names"

  # G7 — the config symbol, and its offset for the generator.
  local cfg cfgoff cfgsize
  cfg=$("$NM" "$elf" 2>/dev/null | awk '$3=="g_cfg"{print $1}' | head -1)
  [ -n "$cfg" ] || fail "$osname/$archname: g_cfg not found — nothing for the generator to patch"
  cfgoff=$(( 0x$cfg - 0x$base ))
  cfgsize=$(cfg_size)
  local total
  total=$(wc -c <"$bin" | tr -d ' ')
  [ "$(( cfgoff + cfgsize ))" -le "$total" ] \
    || fail "$osname/$archname: g_cfg at +$cfgoff +$cfgsize exceeds the $total-byte blob"
  note "G7 config at +$cfgoff, $cfgsize bytes"

  cat >"$d/manifest.json" <<EOF
{
  "os": "$osname",
  "arch": "$archname",
  "blob": "bandit.bin",
  "size": $total,
  "entry_offset": 0,
  "cfg_offset": $cfgoff,
  "cfg_size": $cfgsize,
  "abi": 1
}
EOF

  local sum
  sum=$( (sha256sum "$bin" 2>/dev/null || shasum -a 256 "$bin") | awk '{print $1}')
  echo "[+] $bin  ($osname/$archname, $total bytes)  code=$cfgoff  cfg=$cfgsize  sha256=$sum"
}

# cfg_size derives sizeof(bandit_cfg_t) from the header rather than hardcoding
# it, so the C and the generator cannot drift apart unnoticed. (`nm -S` prints
# the size in hex; strtonum() is a gawk extension and macOS awk has no such
# function, so the conversion happens in the shell.)
cfg_size() {
  local probe hexsz
  probe="$(mktemp -t bcfg)"
  mv "$probe" "$probe.c"
  cat >"$probe.c" <<'EOF'
#include "bandit.h"
char probe[sizeof(bandit_cfg_t)];
EOF
  zig cc -target x86_64-linux-gnu -Icore -c "$probe.c" -o "$probe.o" 2>/dev/null
  hexsz=$(nm -S "$probe.o" 2>/dev/null | awk '$4=="probe"{print $2}' | head -1)
  rm -f "$probe.c" "$probe.o"
  [ -n "$hexsz" ] || { echo 0; return; }
  printf '%d\n' "$((16#$hexsz))"
}

# -------------------------------------------------------------------- main

need zig
case "${1:-all}" in
  clean) rm -rf "$OUT"; echo "[+] cleaned"; exit 0 ;;
  windows) need x86_64-w64-mingw32-ld; need x86_64-w64-mingw32-objcopy; build_windows ;;
  linux) build_linux x64; build_linux arm64 ;;
  linux-x64) build_linux x64 ;;
  linux-arm64) build_linux arm64 ;;
  all)
    need x86_64-w64-mingw32-ld; need x86_64-w64-mingw32-objcopy
    build_windows
    build_linux x64
    build_linux arm64
    ;;
  *) die "usage: $0 [all|windows|linux|linux-x64|linux-arm64|clean]" ;;
esac
