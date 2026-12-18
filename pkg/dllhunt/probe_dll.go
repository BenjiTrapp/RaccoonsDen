package dllhunt

// The probe library: a structurally valid, inert PE DLL emitted byte by byte.
//
// WHY BUILD ONE RATHER THAN SHIP ONE. A compiled probe DLL would be a binary
// blob in the implant with an import table, a CRT reference and a signature a
// scanner can learn. This is ~1.5 KB assembled at runtime, has NO imports, NO
// exports, NO DllMain (AddressOfEntryPoint = 0, which is legal for a DLL and
// means the loader calls nothing), and no code in it at all — its .text is a
// single `ret`. There is nothing in it to execute even if something tried.
//
// WHY IT STILL HAS TO BE A VALID PE. The probe exists to ask the real Windows
// loader where it resolves a name. A malformed file would be rejected during
// mapping and the answer would be "inconclusive" for a reason that has nothing
// to do with the search order — turning the one check that settles a candidate
// into noise.
//
// This file is portable on purpose: emitting PE bytes needs no Windows, so the
// structure is unit-tested with debug/pe on whatever host the suite runs on.
// That is the same trick pkg/pegraph's tests use to make PE corner cases
// testable at all.

import (
	"bytes"
	"encoding/binary"
)

// Machine types the probe can be emitted for. It must match the bitness of the
// process that will map it, or the loader rejects the image and the verdict is
// inconclusive for the wrong reason.
const (
	probeMachineAMD64 = 0x8664
	probeMachineI386  = 0x014c
	probeMachineARM64 = 0xAA64
)

const (
	probeFileAlign    = 0x200
	probeSectionAlign = 0x1000
	probeHeaderSize   = 0x200
	probeImageBase64  = 0x180000000
	probeImageBase32  = 0x10000000
)

// buildProbeDLL returns the bytes of an inert DLL for the given machine type.
//
// The layout is deliberately the simplest thing the loader accepts:
//
//	0x000  IMAGE_DOS_HEADER (e_magic MZ, e_lfanew -> 0x40)
//	0x040  IMAGE_NT_HEADERS (PE\0\0, FileHeader, OptionalHeader)
//	       + one IMAGE_SECTION_HEADER for .text
//	0x200  .text — a single 0xC3 (ret), padded to file alignment
func buildProbeDLL(machine uint16) []byte {
	pe32Plus := machine != probeMachineI386

	var text [probeFileAlign]byte
	text[0] = 0xC3 // ret — never reached; present so .text is not all zeroes

	buf := &bytes.Buffer{}

	// ── IMAGE_DOS_HEADER ──
	dos := make([]byte, 0x40)
	copy(dos[0:], "MZ")
	binary.LittleEndian.PutUint16(dos[0x02:], 0x90) // e_cblp
	binary.LittleEndian.PutUint16(dos[0x04:], 0x03) // e_cp
	binary.LittleEndian.PutUint16(dos[0x0A:], 0x04) // e_minalloc
	binary.LittleEndian.PutUint16(dos[0x0C:], 0xFFFF)
	binary.LittleEndian.PutUint16(dos[0x10:], 0xB8)
	binary.LittleEndian.PutUint16(dos[0x18:], 0x40) // e_lfarlc
	binary.LittleEndian.PutUint32(dos[0x3C:], 0x40) // e_lfanew
	buf.Write(dos)

	// ── IMAGE_NT_HEADERS ──
	buf.WriteString("PE\x00\x00")

	// IMAGE_FILE_HEADER
	fh := make([]byte, 20)
	binary.LittleEndian.PutUint16(fh[0:], machine)
	binary.LittleEndian.PutUint16(fh[2:], 1) // NumberOfSections
	// TimeDateStamp left zero: a fixed stamp is a static signature, and the
	// loader does not care.
	optSize := uint16(0xF0) // PE32+
	chars := uint16(0x2000 | 0x0020 | 0x0002)
	// IMAGE_FILE_DLL | IMAGE_FILE_LARGE_ADDRESS_AWARE | IMAGE_FILE_EXECUTABLE_IMAGE
	if !pe32Plus {
		optSize = 0xE0
		chars = 0x2000 | 0x0100 | 0x0002 // DLL | 32BIT_MACHINE | EXECUTABLE_IMAGE
	}
	binary.LittleEndian.PutUint16(fh[16:], optSize)
	binary.LittleEndian.PutUint16(fh[18:], chars)
	buf.Write(fh)

	// IMAGE_OPTIONAL_HEADER
	opt := make([]byte, optSize)
	if pe32Plus {
		binary.LittleEndian.PutUint16(opt[0:], 0x20B) // PE32+
	} else {
		binary.LittleEndian.PutUint16(opt[0:], 0x10B) // PE32
	}
	opt[2] = 14                                                // MajorLinkerVersion
	binary.LittleEndian.PutUint32(opt[4:], probeFileAlign)     // SizeOfCode
	binary.LittleEndian.PutUint32(opt[16:], 0)                 // AddressOfEntryPoint — no DllMain
	binary.LittleEndian.PutUint32(opt[20:], probeSectionAlign) // BaseOfCode

	if pe32Plus {
		binary.LittleEndian.PutUint64(opt[24:], probeImageBase64)
		binary.LittleEndian.PutUint32(opt[32:], probeSectionAlign)   // SectionAlignment
		binary.LittleEndian.PutUint32(opt[36:], probeFileAlign)      // FileAlignment
		binary.LittleEndian.PutUint16(opt[40:], 6)                   // MajorOperatingSystemVersion
		binary.LittleEndian.PutUint16(opt[48:], 6)                   // MajorSubsystemVersion
		binary.LittleEndian.PutUint32(opt[56:], probeSectionAlign*2) // SizeOfImage
		binary.LittleEndian.PutUint32(opt[60:], probeHeaderSize)     // SizeOfHeaders
		binary.LittleEndian.PutUint16(opt[68:], 3)                   // Subsystem: CONSOLE
		// DllCharacteristics: DYNAMIC_BASE | NX_COMPAT. A probe with neither
		// looks like a 2005 binary to anything that inspects it.
		binary.LittleEndian.PutUint16(opt[70:], 0x0040|0x0100)
		binary.LittleEndian.PutUint64(opt[72:], 0x100000) // SizeOfStackReserve
		binary.LittleEndian.PutUint64(opt[80:], 0x1000)   // SizeOfStackCommit
		binary.LittleEndian.PutUint64(opt[88:], 0x100000) // SizeOfHeapReserve
		binary.LittleEndian.PutUint64(opt[96:], 0x1000)   // SizeOfHeapCommit
		binary.LittleEndian.PutUint32(opt[108:], 16)      // NumberOfRvaAndSizes
	} else {
		binary.LittleEndian.PutUint32(opt[24:], 0)                 // BaseOfData
		binary.LittleEndian.PutUint32(opt[28:], probeImageBase32)  // ImageBase
		binary.LittleEndian.PutUint32(opt[32:], probeSectionAlign) // SectionAlignment
		binary.LittleEndian.PutUint32(opt[36:], probeFileAlign)    // FileAlignment
		binary.LittleEndian.PutUint16(opt[40:], 6)
		binary.LittleEndian.PutUint16(opt[48:], 6)
		binary.LittleEndian.PutUint32(opt[56:], probeSectionAlign*2)
		binary.LittleEndian.PutUint32(opt[60:], probeHeaderSize)
		binary.LittleEndian.PutUint16(opt[68:], 3)
		binary.LittleEndian.PutUint16(opt[70:], 0x0040|0x0100)
		binary.LittleEndian.PutUint32(opt[72:], 0x100000)
		binary.LittleEndian.PutUint32(opt[76:], 0x1000)
		binary.LittleEndian.PutUint32(opt[80:], 0x100000)
		binary.LittleEndian.PutUint32(opt[84:], 0x1000)
		binary.LittleEndian.PutUint32(opt[92:], 16)
	}
	buf.Write(opt)

	// ── one IMAGE_SECTION_HEADER: .text ──
	sec := make([]byte, 40)
	copy(sec[0:8], ".text\x00\x00\x00")
	binary.LittleEndian.PutUint32(sec[8:], probeFileAlign)     // VirtualSize
	binary.LittleEndian.PutUint32(sec[12:], probeSectionAlign) // VirtualAddress
	binary.LittleEndian.PutUint32(sec[16:], probeFileAlign)    // SizeOfRawData
	binary.LittleEndian.PutUint32(sec[20:], probeHeaderSize)   // PointerToRawData
	// CNT_CODE | MEM_EXECUTE | MEM_READ
	binary.LittleEndian.PutUint32(sec[36:], 0x00000020|0x20000000|0x40000000)
	buf.Write(sec)

	// Pad the headers out to SizeOfHeaders, then the section payload.
	for buf.Len() < probeHeaderSize {
		buf.WriteByte(0)
	}
	buf.Write(text[:])
	return buf.Bytes()
}

// probeMachineForHost returns the machine type matching the running process, so
// the probe is mappable by the loader that will be asked about it.
func probeMachineForHost(goarch string) uint16 {
	switch goarch {
	case "386":
		return probeMachineI386
	case "arm64":
		return probeMachineARM64
	default:
		return probeMachineAMD64
	}
}
