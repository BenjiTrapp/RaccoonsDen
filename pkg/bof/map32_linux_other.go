//go:build linux && !amd64

package bof

// mapLowFlag is a no-op outside x86-64.
//
// MAP_32BIT exists only on x86-64 Linux, and the relocation it exists for
// (R_X86_64_32, an absolute 32-bit address) does not occur in aarch64 objects —
// those use ADRP/ADD page-relative pairs, which are position-independent by
// construction. So there is nothing to fix here and nothing to ask the kernel
// for.
const mapLowFlag = 0
