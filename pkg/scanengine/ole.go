package scanengine

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"
)

// Office / OLE analysis for Builtin.
//
// WHAT THIS DOES, and what it deliberately does not. It walks a Compound File
// Binary (the container behind legacy .doc/.xls/.ppt, MSI and many caches) far
// enough to list its directory entries, flags the storages that mean "this
// document carries macros", and carves any PE image embedded in the container. It
// does NOT decompress MS-OVBA macro streams: VBA module source is stored
// compressed, so a byte-scan for "Sub AutoOpen" can miss it, and pretending to
// detect it from a raw scan would be exactly the kind of false negative that
// matters. What it reports instead is the PRESENCE of a macro storage, which is
// itself the signal a triage needs.

const (
	cfbDirEntryLen = 128
	cfbEndOfChain  = 0xFFFFFFFE
	cfbFreeSector  = 0xFFFFFFFF
	cfbMaxSectors  = 1 << 22 // hard cap: refuse a FAT claiming billions of sectors
)

// macroStorageNames are the CFB storages/streams that indicate a document with
// macros (legacy OLE and the OOXML vbaProject.bin container).
var macroStorageNames = []string{
	"vba", "_vba_project", "macros", "vbaProject", "PROJECT", "PROJECTwm", "dir",
}

// macroSourceMarkers are substrings of VBA source that survive in the container
// even when the module streams are compressed (project metadata, event handler
// names). Presence is corroboration, not proof.
var macroSourceMarkers = []string{
	"Attribute VB_Name", "Sub AutoOpen", "Sub Auto_Open", "Sub Workbook_Open",
	"Sub Document_Open", "CreateObject(", "URLDownloadToFile", "Shell(",
	"powershell", "WScript.Shell", "Chr(", "Environ(",
}

func analyzeOLE(data []byte) []Finding {
	var findings []Finding

	names, err := cfbDirectoryNames(data)
	if err == nil {
		hasMacro := false
		for _, n := range names {
			for _, m := range macroStorageNames {
				if strings.EqualFold(n, m) {
					hasMacro = true
					break
				}
			}
		}
		if hasMacro {
			findings = append(findings, Finding{"ole.macro_storage",
				"container holds an Office macro storage (VBA)", 2.5})
		}
	} else {
		findings = append(findings, Finding{"ole.unparseable",
			"OLE container could not be walked: " + err.Error(), 0.3})
	}

	// Corroborating markers in the raw bytes; cheap and independent of the walk.
	hits := scanMarkers(data, macroSourceMarkers)
	if len(hits) > 0 {
		findings = append(findings, Finding{"ole.macro_markers",
			"VBA source markers present: " + strings.Join(hits, ", "), 1.5})
	}

	// Embedded PE images (droppers hide a payload inside a document).
	if pe, off := carvePE(data); off >= 0 {
		a := analyzePE(pe)
		weight := 1.5
		desc := fmt.Sprintf("embedded PE image at offset %d", off)
		if len(a.findings) > 0 {
			desc += " (its own findings are added below)"
		}
		findings = append(findings, Finding{"ole.embedded_pe", desc, weight})
		for i := range a.findings {
			a.findings[i].ID = "embedded." + a.findings[i].ID
		}
		findings = append(findings, a.findings...)
	}
	return findings
}

func scanMarkers(data []byte, markers []string) []string {
	var hits []string
	for _, m := range markers {
		if bytes.Contains(data, []byte(m)) {
			hits = append(hits, m)
		}
	}
	return hits
}

// carvePE finds the first embedded PE image: an MZ whose e_lfanew points at a
// valid PE signature. It returns the slice from the MZ onward (the caller only
// parses headers, so trailing length is not needed) and the offset, or (-1) if
// none.
func carvePE(data []byte) ([]byte, int) {
	for i := 0; i+0x40 < len(data); i++ {
		if data[i] != 'M' || data[i+1] != 'Z' {
			continue
		}
		lfanew := int(binary.LittleEndian.Uint32(data[i+0x3C : i+0x40]))
		peOff := i + lfanew
		if lfanew <= 0 || peOff+4 > len(data) {
			continue
		}
		if bytes.Equal(data[peOff:peOff+4], []byte{'P', 'E', 0x00, 0x00}) {
			return data[i:], i
		}
	}
	return nil, -1
}

// cfbDirectoryNames walks a CFB's FAT chain to the directory and returns the
// names of its entries. It is a reader, not a validator: malformed chains stop
// early rather than loop, and the hard sector cap bounds a hostile header.
func cfbDirectoryNames(data []byte) ([]string, error) {
	if len(data) < 512 || !bytes.Equal(data[0:8], magicOLE) {
		return nil, fmt.Errorf("not a CFB container")
	}
	sectorShift := binary.LittleEndian.Uint16(data[0x1E:0x20])
	if sectorShift < 7 || sectorShift > 20 {
		return nil, fmt.Errorf("implausible sector shift %d", sectorShift)
	}
	sectorSize := 1 << sectorShift
	sector := func(n uint32) []byte {
		off := (uint64(n) + 1) * uint64(sectorSize)
		if off+uint64(sectorSize) > uint64(len(data)) {
			return nil
		}
		return data[off : off+uint64(sectorSize)]
	}

	fat, err := readFAT(data, sectorSize, sector)
	if err != nil {
		return nil, err
	}

	dirStart := binary.LittleEndian.Uint32(data[0x30:0x34])
	var names []string
	seen := 0
	for s := dirStart; s != cfbEndOfChain && s != cfbFreeSector; {
		if int(s) > cfbMaxSectors || seen > cfbMaxSectors {
			return names, fmt.Errorf("directory chain exceeds the sector cap")
		}
		seen++
		buf := sector(s)
		if buf == nil {
			break
		}
		for off := 0; off+cfbDirEntryLen <= len(buf); off += cfbDirEntryLen {
			e := buf[off : off+cfbDirEntryLen]
			nameLen := int(binary.LittleEndian.Uint16(e[64:66]))
			if nameLen < 2 || nameLen > 64 {
				continue
			}
			name := decodeUTF16LE(e[:nameLen-2]) // drop the terminating NUL
			if name != "" {
				names = append(names, name)
			}
		}
		if int(s) >= len(fat) {
			break
		}
		s = fat[s]
	}
	return names, nil
}

// readFAT assembles the FAT from the DIFAT array plus any DIFAT extension
// sectors. It bounds everything by the sector cap.
func readFAT(data []byte, sectorSize int, sector func(uint32) []byte) ([]uint32, error) {
	var fatSectors []uint32
	for i := 0; i < 109; i++ {
		v := binary.LittleEndian.Uint32(data[0x4C+i*4 : 0x50+i*4])
		if v == cfbEndOfChain || v == cfbFreeSector {
			continue
		}
		fatSectors = append(fatSectors, v)
	}
	// DIFAT extension chain.
	next := binary.LittleEndian.Uint32(data[0x44:0x48])
	count := binary.LittleEndian.Uint32(data[0x48:0x4C])
	for c := uint32(0); c < count && next != cfbEndOfChain && next != cfbFreeSector; c++ {
		buf := sector(next)
		if buf == nil || len(buf) < 4 {
			break
		}
		entries := len(buf)/4 - 1
		for i := 0; i < entries; i++ {
			v := binary.LittleEndian.Uint32(buf[i*4 : i*4+4])
			if v != cfbFreeSector && v != cfbEndOfChain {
				fatSectors = append(fatSectors, v)
			}
		}
		next = binary.LittleEndian.Uint32(buf[entries*4:])
		if len(fatSectors) > cfbMaxSectors {
			return nil, fmt.Errorf("FAT exceeds the sector cap")
		}
	}

	var fat []uint32
	for _, fs := range fatSectors {
		buf := sector(fs)
		if buf == nil {
			break
		}
		for i := 0; i+4 <= len(buf); i += 4 {
			fat = append(fat, binary.LittleEndian.Uint32(buf[i:i+4]))
		}
	}
	return fat, nil
}

func decodeUTF16LE(b []byte) string {
	var sb strings.Builder
	for i := 0; i+1 < len(b); i += 2 {
		r := rune(binary.LittleEndian.Uint16(b[i : i+2]))
		if r == 0 {
			continue
		}
		sb.WriteRune(r)
	}
	return sb.String()
}
