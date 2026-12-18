#!/usr/bin/env bash
# Run the site-selector self-test against synthetic PEs AND real ones.
#
# WHY A REAL PE MATTERS HERE. The synthetic fixtures in selftest.c cover the
# corner cases no real binary conveniently contains (a .text saturated with
# relocations, a data directory sitting in the only free window). What they
# cannot cover is scale: a real DLL has thousands of relocation entries spread
# over dozens of blocks, and a selector that mis-walks the block list passes
# every synthetic case and fails on the first real file.
#
# The real PEs are GENERATED with zig rather than committed: a Windows system
# DLL is not ours to redistribute, and a test that needs a download is a test
# that fails offline. The 32-bit target is the important one — x86 code is full
# of HIGHLOW relocations INSIDE .text, while x64 keeps almost all of its
# relocations in .rdata/.data, so only the 32-bit build actually exercises the
# avoidance logic.
set -euo pipefail
cd "$(dirname "$0")"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

echo "[*] compiling the selector for this host"
zig cc -O2 -Wall -o "$TMP/selftest" selftest.c

SAMPLES=()
cat > "$TMP/sample.c" <<'CSRC'
#include <windows.h>
/* Exports + a static table, so the image gets an export directory and enough
 * absolute references to produce relocations inside .text on x86. */
__declspec(dllexport) int  add(int a, int b) { return a + b; }
__declspec(dllexport) const char *name(void) { return "sample"; }
static int table[64];
__declspec(dllexport) int  sum(void) { int s = 0; for (int i = 0; i < 64; i++) s += table[i]; return s; }
static const char *strs[32] = { "a","b","c","d","e","f","g","h" };
__declspec(dllexport) const char *pick(int i) { return strs[i & 31]; }
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID x) { (void)h; (void)r; (void)x; return TRUE; }
CSRC

for tgt in x86_64-windows-gnu x86-windows-gnu; do
    out="$TMP/sample-${tgt%%-*}.dll"
    if zig cc -target "$tgt" -shared -O2 -o "$out" "$TMP/sample.c" 2>/dev/null; then
        echo "[*] built real PE: $(basename "$out") ($(wc -c < "$out") bytes)"
        SAMPLES+=("$out")
    else
        echo "[!] could not build $tgt — that target is SKIPPED, not passed"
    fi
done

if [ ${#SAMPLES[@]} -eq 0 ]; then
    echo "[!] no real PE could be built; running synthetic cases only"
    "$TMP/selftest"
else
    "$TMP/selftest" "${SAMPLES[@]}"
fi
