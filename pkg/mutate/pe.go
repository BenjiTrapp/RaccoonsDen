package mutate

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"fmt"
)

// PE structural constants.
const (
	elfanewOff    = 0x3C // offset of e_lfanew in the DOS header
	coffSize      = 20   // IMAGE_FILE_HEADER size
	peSigSize     = 4    // "PE\0\0"
	optMagicPE32  = 0x10b
	optMagicPE32p = 0x20b

	// CheckSum sits at offset 64 within the optional header for BOTH PE32 and
	// PE32+ (PE32+ drops BaseOfData but widens ImageBase, so the field position
	// is unchanged).
	checkSumOff = 64

	// Data-directory array offset within the optional header.
	ddArrayOffPE32  = 96  // 0x60
	ddArrayOffPE32p = 112 // 0x70
	ddEntrySize     = 8   // {VirtualAddress u32, Size u32}
	debugDirIndex   = 6   // IMAGE_DIRECTORY_ENTRY_DEBUG

	sectionHeaderSize = 40 // IMAGE_SECTION_HEADER
	imageDebugDirSize = 28 // IMAGE_DEBUG_DIRECTORY entry

	richHeaderStart = 0x80 // Rich header region begins here (MSVC toolchains)
)

// mutatePE cleans loader-irrelevant metadata from an in-place PE image. Every
// edit targets a field the Windows loader does not consult when mapping/running
// the image (timestamps, checksum, Rich header, section names, debug directory,
// the Go build-ID string), so execution is preserved.
func mutatePE(raw []byte, o Options, r *Report) error {
	if len(raw) < elfanewOff+4 {
		return fmt.Errorf("truncated: %d bytes", len(raw))
	}
	f, err := pe.NewFile(bytes.NewReader(raw))
	if err != nil {
		return err
	}
	defer f.Close()

	eLfanew := int(binary.LittleEndian.Uint32(raw[elfanewOff:]))
	if eLfanew <= 0 || eLfanew+peSigSize+coffSize > len(raw) {
		return fmt.Errorf("invalid e_lfanew=%d", eLfanew)
	}
	optStart := eLfanew + peSigSize + coffSize
	if optStart+2 > len(raw) {
		return fmt.Errorf("optional header out of bounds")
	}
	magic := binary.LittleEndian.Uint16(raw[optStart:])
	ddArrayOff := ddArrayOffPE32
	if magic == optMagicPE32p {
		ddArrayOff = ddArrayOffPE32p
	}
	// An Authenticode signature does not survive any edit below. Refusing is the
	// honest default: a mutated signed image still advertises a certificate,
	// and one that no longer verifies is a louder signal than no certificate at
	// all. AllowSigned proceeds for the caller who means it.
	if peIsSigned(raw, optStart+ddArrayOff) && !o.AllowSigned {
		return fmt.Errorf("image carries an Authenticode signature; mutating it would " +
			"invalidate the certificate while leaving it in place (set AllowSigned to " +
			"proceed and strip nothing else)")
	}

	sizeOpt := int(f.FileHeader.SizeOfOptionalHeader)
	sectionTableOff := optStart + sizeOpt
	numSections := int(f.FileHeader.NumberOfSections)

	// 1. TimeDateStamp (IMAGE_FILE_HEADER + 8) — build timestamp. Which value is
	// right is a goal decision, and the population disagrees with itself
	// depending on which population you ask; see TimestampMode.
	tsOff := eLfanew + peSigSize + 4
	switch o.Timestamp {
	case TimestampKeep:
		r.skip("timestamp", "kept")
	case TimestampPlausible:
		if tsOff+4 <= len(raw) {
			old := binary.LittleEndian.Uint32(raw[tsOff:])
			// IDEMPOTENT ON PURPOSE. The goal is to HAVE a plausible build
			// time, not a fresh one, so an image that already carries one is
			// left alone. The first version rewrote it unconditionally and the
			// package's idempotence test caught it: re-running binmutate — which
			// an operator does by accident — produced different bytes and a
			// different hash every time, and cascaded into the checksum too.
			if PlausibleTimestamp(old) {
				r.skip("timestamp", fmt.Sprintf("already a plausible date (%d)", old))
			} else {
				ts := plausibleTimestamp()
				binary.LittleEndian.PutUint32(raw[tsOff:], ts)
				r.apply(fmt.Sprintf("timestamp(%d→%d)", old, ts))
			}
		}
	default:
		if zero(raw, tsOff, 4) {
			r.apply("timestamp")
		}
	}

	// 3. Rich header — undocumented MSVC toolchain fingerprint between the DOS
	// stub and the PE header. Absent on Go-linked images, so report honestly.
	if eLfanew > richHeaderStart {
		region := raw[richHeaderStart:eLfanew]
		if isAllZero(region) {
			r.skip("rich-header", "absent")
		} else {
			zero(raw, richHeaderStart, eLfanew-richHeaderStart)
			r.apply("rich-header")
		}
	} else {
		r.skip("rich-header", "no room before PE header")
	}

	// 4. Section names — cosmetic to the loader (sections are located by the
	// section table's offsets, not their names). Conditional since the
	// measurement: an all-zero name occurs in 0 of 171 System32 PEs, so the
	// wipe trades "cannot be signature-matched by name" for "can be matched by
	// a shape no real binary has". Which trade is right depends on the goal,
	// so it is a knob rather than a policy.
	if o.KeepSectionNames {
		r.skip("section-names", "kept: an all-zero name occurs in no ordinary PE")
	} else if numSections > 0 && sectionTableOff > 0 {
		wiped := 0
		for i := 0; i < numSections; i++ {
			if zero(raw, sectionTableOff+i*sectionHeaderSize, 8) {
				wiped++
			}
		}
		if wiped > 0 {
			r.apply(fmt.Sprintf("section-names(%d)", wiped))
		}
	}

	// 5. Debug directory + CodeView/PDB path.
	mutatePEDebug(raw, f, optStart, ddArrayOff, r)

	// 6. Go build ID string.
	wipeGoBuildIDString(raw, r)

	// 7. Linker version — only for the classifier-facing goal, where the pair
	// is a feature rather than a thing to scramble.
	if o.LinkerVersion {
		zeroLinkerVersion(raw, optStart, r)
	}

	// 8. CheckSum, LAST. It is a sum over the whole file, so computing it before
	// the edits above would produce a value that is wrong for the bytes that
	// actually ship — a checksum that looks computed and is not.
	applyChecksum(raw, optStart, o.Checksum, r)

	return nil
}

// mutatePEDebug zeroes the Debug data-directory entry, the IMAGE_DEBUG_DIRECTORY
// array it points at, and each entry's referenced data (the CodeView record
// carrying the PDB path). Go binaries built with -w usually have none; that is
// reported rather than faked.
func mutatePEDebug(raw []byte, f *pe.File, optStart, ddArrayOff int, r *Report) {
	var dd []pe.DataDirectory
	switch oh := f.OptionalHeader.(type) {
	case *pe.OptionalHeader32:
		dd = oh.DataDirectory[:]
	case *pe.OptionalHeader64:
		dd = oh.DataDirectory[:]
	default:
		r.skip("debug", "no optional header")
		return
	}
	if debugDirIndex >= len(dd) || dd[debugDirIndex].Size == 0 {
		r.skip("debug", "not present")
		// Still zero the (empty) directory slot for good measure.
		zero(raw, optStart+ddArrayOff+debugDirIndex*ddEntrySize, ddEntrySize)
		return
	}

	dirOff := rvaToFileOffset(f, dd[debugDirIndex].VirtualAddress)
	dirSize := int(dd[debugDirIndex].Size)
	if dirOff >= 0 {
		n := dirSize / imageDebugDirSize
		for i := 0; i < n; i++ {
			e := dirOff + i*imageDebugDirSize
			if e+imageDebugDirSize > len(raw) {
				break
			}
			sizeOfData := int(binary.LittleEndian.Uint32(raw[e+16:]))
			ptrRaw := int(binary.LittleEndian.Uint32(raw[e+24:]))
			zero(raw, ptrRaw, sizeOfData) // CodeView record / PDB path
		}
		zero(raw, dirOff, dirSize) // the directory array itself
	}
	// Neutralise the data-directory pointer last.
	zero(raw, optStart+ddArrayOff+debugDirIndex*ddEntrySize, ddEntrySize)
	r.apply("debug")
}

// rvaToFileOffset maps a relative virtual address to its file offset using the
// section table, or -1 if it falls outside every section.
func rvaToFileOffset(f *pe.File, rva uint32) int {
	for _, s := range f.Sections {
		span := s.VirtualSize
		if s.Size > span {
			span = s.Size
		}
		if rva >= s.VirtualAddress && rva < s.VirtualAddress+span {
			return int(s.Offset + (rva - s.VirtualAddress))
		}
	}
	return -1
}

func isAllZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}
