package bof

// Mach-O relocatable-object (.o) support for the macOS BOF loader (mac-9).
//
// This file is the PORTABLE, verifiable core: a thin semantic layer over the
// stdlib debug/macho parser (which already decodes sections, symbols, section
// data and relocations for us) plus the pure relocation-patching kernels. None
// of it needs cgo, so the parser and the relocation math are unit-tested on any
// host — see macho_obj_test.go. The cgo executor that maps memory and actually
// calls the entry point lives in loader_darwin.go (darwin && cgo); the
// Apple-Silicon JIT gate that decides whether that executor can run at all lives
// in jit_darwin.go.
//
// HONESTY (mac-9 scope, per the honesty contract): the relocation *math* here is
// unit-verified against hand-computed encodings, and the end-to-end in-memory
// *execution* is execute-verified on darwin/arm64 (TestRun_EndToEnd_Darwin) —
// MAP_JIT execution works on any build WITHOUT hardened runtime, which is the dev
// and typical rascal case. The remaining rest-gap is a hardened-runtime build
// lacking the com.apple.security.cs.allow-jit entitlement (or under Library
// Validation): jitAvailable() detects it and Run degrades gracefully (runbof →
// DirectExec; busybof surfaces the honest reason). See loader_darwin.go.

import (
	"bytes"
	"debug/macho"
	"encoding/binary"
	"fmt"
)

// Mach-O ARM64 relocation types (subset debug/macho exposes as RelocTypeARM64).
const (
	arm64RelocUnsigned         = 0  // ARM64_RELOC_UNSIGNED (data pointer)
	arm64RelocSubtractor       = 1  // ARM64_RELOC_SUBTRACTOR (paired, precedes UNSIGNED)
	arm64RelocBranch26         = 2  // ARM64_RELOC_BRANCH26 (BL/B)
	arm64RelocPage21           = 3  // ARM64_RELOC_PAGE21 (ADRP)
	arm64RelocPageOff12        = 4  // ARM64_RELOC_PAGEOFF12 (ADD/LDR lo12)
	arm64RelocGOTLoadPage21    = 5  // ARM64_RELOC_GOT_LOAD_PAGE21 (ADRP of GOT entry)
	arm64RelocGOTLoadPageOff12 = 6  // ARM64_RELOC_GOT_LOAD_PAGEOFF12 (LDR of GOT entry)
	arm64RelocPointerToGOT     = 7  // ARM64_RELOC_POINTER_TO_GOT
	arm64RelocAddend           = 10 // ARM64_RELOC_ADDEND (paired, precedes PAGE21/PAGEOFF12)
)

// Mach-O x86_64 relocation types (subset).
const (
	x8664RelocUnsigned   = 0 // X86_64_RELOC_UNSIGNED
	x8664RelocSigned     = 1 // X86_64_RELOC_SIGNED
	x8664RelocBranch     = 2 // X86_64_RELOC_BRANCH (call/jmp)
	x8664RelocGOTLoad    = 3 // X86_64_RELOC_GOT_LOAD (mov of GOT entry, relaxable)
	x8664RelocGOT        = 4 // X86_64_RELOC_GOT
	x8664RelocSubtractor = 5 // X86_64_RELOC_SUBTRACTOR
	x8664RelocSigned1    = 6 // X86_64_RELOC_SIGNED_1
	x8664RelocSigned2    = 7 // X86_64_RELOC_SIGNED_2
	x8664RelocSigned4    = 8 // X86_64_RELOC_SIGNED_4
)

// Mach-O section flag: pure instructions / some machine instructions → executable.
const (
	sMachoRegular         = 0x0
	sAttrPureInstructions = 0x80000000
	sAttrSomeInstructions = 0x00000400
)

// MachOSection is one section with its bytes and relocations resolved by
// debug/macho. Idx is the 1-based Mach-O section number (matching Symbol.Sect).
type MachOSection struct {
	Name   string
	Seg    string
	Addr   uint64
	Size   uint64
	Align  uint32
	Flags  uint32
	Data   []byte
	Relocs []macho.Reloc
	Idx    int
}

// Exec reports whether this section holds machine code (→ needs RX / MAP_JIT).
func (s *MachOSection) Exec() bool {
	return s.Flags&(sAttrPureInstructions|sAttrSomeInstructions) != 0
}

// MachOObj is a parsed relocatable object.
type MachOObj struct {
	Cpu      macho.Cpu
	Sections []MachOSection
	Symbols  []macho.Symbol
	byteOrd  binary.ByteOrder
}

// ParseMachOObj parses a Mach-O relocatable object (MH_OBJECT). It rejects fat
// binaries (a BOF object is a single-arch .o) and non-object file types.
func ParseMachOObj(data []byte) (*MachOObj, error) {
	f, err := macho.NewFile(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("parse Mach-O: %w", err)
	}
	if f.Type != machoTypeObject {
		return nil, fmt.Errorf("not a relocatable object (MH_OBJECT); file type=%d", f.Type)
	}

	obj := &MachOObj{Cpu: f.Cpu, byteOrd: f.ByteOrder}
	for i, sec := range f.Sections {
		sd, derr := sec.Data()
		if derr != nil {
			// zero-fill sections (e.g. __bss) have no file bytes; that's fine.
			sd = nil
		}
		obj.Sections = append(obj.Sections, MachOSection{
			Name:   sec.Name,
			Seg:    sec.Seg,
			Addr:   sec.Addr,
			Size:   sec.Size,
			Align:  sec.Align,
			Flags:  sec.Flags,
			Data:   sd,
			Relocs: sec.Relocs,
			Idx:    i + 1, // Mach-O section numbers are 1-based
		})
	}
	if f.Symtab != nil {
		obj.Symbols = f.Symtab.Syms
	}
	return obj, nil
}

// machoTypeObject is MH_OBJECT (debug/macho.TypeObj).
const machoTypeObject = macho.TypeObj

// Mach-O nlist type bits (from <mach-o/nlist.h>).
const (
	nStab = 0xe0 // N_STAB debugging-symbol mask
	nType = 0x0e // N_TYPE mask
	nExt  = 0x01 // N_EXT external bit
	nUndf = 0x00 // N_UNDF undefined
	nSect = 0x0e // N_SECT defined in a section
)

// SymIsUndefinedExternal reports an undefined external symbol (N_UNDF + N_EXT,
// Sect==0) — the ones we resolve from the Beacon API / libc.
func SymIsUndefinedExternal(s *macho.Symbol) bool {
	if s.Type&nStab != 0 {
		return false // debugging symbol
	}
	return s.Type&nExt != 0 && s.Sect == 0 && s.Type&nType == nUndf
}

// SymIsDefined reports a symbol defined in a section of this object.
func SymIsDefined(s *macho.Symbol) bool {
	if s.Type&nStab != 0 {
		return false
	}
	return s.Sect != 0
}

// ── Pure relocation-patching kernels (unit-tested; no cgo, no memory mapping) ──
//
// Each takes the little-endian bytes AT the patch location and mutates them in
// place. Callers compute S (symbol/GOT address), P (patch address) and the
// paired addend, then invoke the kernel for the reloc type. Keeping these pure
// is what makes the relocation logic verifiable on any host even though the
// execution that consumes their output is JIT-entitlement-gated.

// patchUnsigned writes an absolute value of `length` bytes (2^length: 3→8,2→4).
func patchUnsigned(loc []byte, val uint64, length uint8) error {
	switch length {
	case 3:
		if len(loc) < 8 {
			return errShort
		}
		binary.LittleEndian.PutUint64(loc, val)
	case 2:
		if len(loc) < 4 {
			return errShort
		}
		binary.LittleEndian.PutUint32(loc, uint32(val))
	default:
		return fmt.Errorf("unsupported UNSIGNED length %d", length)
	}
	return nil
}

// patchBranch26 encodes a BL/B branch: imm26 = ((S+A) - P) >> 2. Range ±128MB.
func patchBranch26(loc []byte, delta int64) error {
	if len(loc) < 4 {
		return errShort
	}
	if delta > 0x7ffffff || delta < -0x8000000 {
		return fmt.Errorf("BRANCH26 out of ±128MB range: %d (needs a veneer)", delta)
	}
	insn := binary.LittleEndian.Uint32(loc)
	insn = (insn & 0xfc000000) | uint32((delta>>2)&0x03ffffff)
	binary.LittleEndian.PutUint32(loc, insn)
	return nil
}

// patchPage21 encodes an ADRP: page(S+A) - page(P), split into immlo/immhi.
func patchPage21(loc []byte, target, pc uint64) error {
	if len(loc) < 4 {
		return errShort
	}
	delta := int64(target&^0xfff) - int64(pc&^0xfff)
	if delta > 0xffffffff || delta < -0x100000000 {
		return fmt.Errorf("PAGE21 out of ±4GB range: %d", delta)
	}
	page := delta >> 12
	immlo := uint32(page&0x3) << 29
	immhi := uint32((page>>2)&0x7ffff) << 5
	insn := binary.LittleEndian.Uint32(loc)
	insn = (insn & 0x9f00001f) | immlo | immhi
	binary.LittleEndian.PutUint32(loc, insn)
	return nil
}

// patchPageOff12 encodes the low-12-bit ADD/LDR immediate. It inspects the
// instruction to pick the scale: an LDR/STR (bits 27-28 == 0b11) is scaled by
// its access size; an ADD (and everything else) is unscaled.
func patchPageOff12(loc []byte, target uint64) error {
	if len(loc) < 4 {
		return errShort
	}
	insn := binary.LittleEndian.Uint32(loc)
	off := target & 0xfff

	// Load/store register (unsigned immediate) class — the same test ld64 uses:
	// (insn & 0x3B000000) == 0x39000000. For these the 12-bit immediate is scaled
	// by the access size (bits [31:30]); an ADD (and everything else) is unscaled.
	if insn&0x3B000000 == 0x39000000 {
		shift := uint64(insn >> 30) // 0=byte,1=half,2=word,3=dword
		// 128-bit SIMD LDR/STR (size==0, opc bit set → 0x04800000) scales by 4.
		if shift == 0 && insn&0x04800000 == 0x04800000 {
			shift = 4
		}
		if off&((1<<shift)-1) != 0 {
			return fmt.Errorf("PAGEOFF12 offset %#x not aligned for load/store scale %d", off, shift)
		}
		off >>= shift
	}
	insn = (insn & 0xffc003ff) | uint32(off)<<10
	binary.LittleEndian.PutUint32(loc, insn)
	return nil
}

// patchX86PCRel32 writes a 4-byte PC-relative displacement (S + A - P), used by
// X86_64_RELOC_BRANCH / SIGNED / GOT_LOAD. The signed adjustment (-1/-2/-4) for
// SIGNED_1/2/4 is folded into A by the caller.
func patchX86PCRel32(loc []byte, delta int64) error {
	if len(loc) < 4 {
		return errShort
	}
	if delta > 0x7fffffff || delta < -0x80000000 {
		return fmt.Errorf("x86_64 PC-relative reloc out of ±2GB range: %d", delta)
	}
	binary.LittleEndian.PutUint32(loc, uint32(int32(delta)))
	return nil
}

var errShort = fmt.Errorf("patch location too short")
