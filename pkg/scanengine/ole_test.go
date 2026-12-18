package scanengine

import (
	"encoding/binary"
	"testing"
)

// buildMinimalCFB writes a valid-enough Compound File Binary with a single named
// directory entry, so the walker is exercised on real structure rather than a
// mock. Layout: 512-byte header, then sector 0 (directory) and sector 1 (FAT).
func buildMinimalCFB(t *testing.T, entryName string) []byte {
	t.Helper()
	const sectorSize = 512
	const total = sectorSize * 3
	data := make([]byte, total)

	// Header.
	copy(data[0:8], []byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1})
	binary.LittleEndian.PutUint16(data[0x1E:], 9) // 2^9 = 512 byte sectors
	binary.LittleEndian.PutUint16(data[0x20:], 6) // 2^6 = 64 byte mini sectors
	binary.LittleEndian.PutUint32(data[0x2C:], 1) // 1 FAT sector
	binary.LittleEndian.PutUint32(data[0x30:], 0) // first directory sector = 0
	// DIFAT[0] = sector 1 (the FAT); the rest are free.
	for i := 0; i < 109; i++ {
		v := uint32(0xFFFFFFFF)
		if i == 0 {
			v = 1
		}
		binary.LittleEndian.PutUint32(data[0x4C+i*4:], v)
	}
	binary.LittleEndian.PutUint32(data[0x44:], 0xFFFFFFFE) // no DIFAT extension
	binary.LittleEndian.PutUint32(data[0x48:], 0)

	// Sector 0 (offset 512): one directory entry.
	dir := data[sectorSize:]
	name := []byte(entryName)
	// UTF-16LE, with a terminating NUL.
	for i, b := range name {
		dir[i*2] = b
	}
	binary.LittleEndian.PutUint16(dir[64:], uint16((len(name)+1)*2))
	dir[66] = 2 // object type: stream

	// Sector 1 (offset 1024): FAT. Sector 0 ends the chain; everything else free.
	fat := data[2*sectorSize:]
	binary.LittleEndian.PutUint32(fat[0:], 0xFFFFFFFE)
	binary.LittleEndian.PutUint32(fat[4:], 0xFFFFFFFE)
	for i := 2; i < sectorSize/4; i++ {
		binary.LittleEndian.PutUint32(fat[i*4:], 0xFFFFFFFF)
	}
	return data
}

func TestCFBDirectoryWalk(t *testing.T) {
	data := buildMinimalCFB(t, "VBA")
	names, err := cfbDirectoryNames(data)
	if err != nil {
		t.Fatalf("walk: %v", err)
	}
	if !contains(names, "VBA") {
		t.Errorf("directory names = %v, want to include VBA", names)
	}
}

func TestAnalyzeOLEFlagsMacroStorage(t *testing.T) {
	data := buildMinimalCFB(t, "VBA")
	findings := analyzeOLE(data)
	if !hasFinding(findings, "ole.macro_storage") {
		t.Errorf("a container with a VBA storage did not produce ole.macro_storage: %v", findings)
	}
}

func TestAnalyzeOLEFlagsMacroMarkers(t *testing.T) {
	// Not a valid CFB: the marker scan is independent of the directory walk on
	// purpose, so corroborating source still fires on a container the walk cannot
	// parse.
	data := append([]byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1},
		[]byte("....Attribute VB_Name = \"Module1\"....Sub AutoOpen()....")...)
	findings := analyzeOLE(data)
	if !hasFinding(findings, "ole.macro_markers") {
		t.Errorf("VBA source markers did not produce ole.macro_markers: %v", findings)
	}
}

func TestCarvePE(t *testing.T) {
	// A PE header embedded at an offset inside a larger container.
	inner := make([]byte, 0x80)
	inner[0], inner[1] = 'M', 'Z'
	inner[0x3C] = 0x40
	copy(inner[0x40:], []byte{'P', 'E', 0x00, 0x00})

	container := append([]byte("junk-prefix-here"), inner...)
	pe, off := carvePE(container)
	if off != len("junk-prefix-here") {
		t.Fatalf("carvePE offset = %d, want %d", off, len("junk-prefix-here"))
	}
	if len(pe) == 0 || pe[0] != 'M' {
		t.Errorf("carvePE returned a slice that does not start at MZ")
	}

	if _, off := carvePE([]byte("no pe in here")); off != -1 {
		t.Errorf("carvePE found a PE where there is none (offset %d)", off)
	}
}

func hasFinding(fs []Finding, id string) bool {
	for _, f := range fs {
		if f.ID == id {
			return true
		}
	}
	return false
}
