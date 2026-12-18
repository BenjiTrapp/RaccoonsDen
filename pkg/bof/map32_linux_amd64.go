//go:build linux && amd64

package bof

import "golang.org/x/sys/unix"

// mapLowFlag asks the kernel to place a mapping in the low 2 GiB of the address
// space (x86-64 only).
//
// WHY THIS EXISTS, MEASURED. A COFF/ELF object compiled for the small or
// medium code model emits R_X86_64_32 — an ABSOLUTE 32-bit, zero-extended
// relocation. Linux puts an ordinary anonymous or memfd mapping wherever it
// likes, which on x86-64 is high: the loader was landing at 0x40_6000_0000 and
// above, so every such relocation failed with
//
//	relocation error (type=10, sym=): R_X86_64_32 overflow: 276791148544
//
// and the object was refused outright. That is what kept four BOF end-to-end
// tests red in CI while passing locally — they SKIP on arm64, where this
// relocation does not occur, so `ci-local` on an Apple-silicon host never saw
// it.
//
// MAP_32BIT makes the address encodable instead of patching the relocation,
// which is the right layer: the object is not wrong, the placement was.
//
// THE COSTS, because they are real:
//
//   - It is x86-64 only. On arm64 this constant is 0 and the behaviour is
//     unchanged (see map32_linux_other.go).
//   - It draws from a 2 GiB window shared with everything else that asked for
//     it, so it CAN fail when that window is busy or fragmented. The caller
//     therefore retries without it rather than giving up — and then an
//     R_X86_64_32 object fails with the honest overflow message it had before.
//   - A low mapping is slightly more predictable to an attacker than a high
//     one. For an operator-side loader that already maps its own code this is
//     not the interesting exposure, and refusing to load at all was worse.
const mapLowFlag = unix.MAP_32BIT
