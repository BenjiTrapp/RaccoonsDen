package bof

import (
	"encoding/binary"
	"testing"
)

// buildMinimalCOFF constructs a valid minimal AMD64 COFF with one section, one symbol, and a string table.
func buildMinimalCOFF(t *testing.T) []byte {
	t.Helper()

	// Layout:
	// [0..19]    FileHeader (20 bytes)
	// [20..59]   SectionHeader (40 bytes)
	// [60..63]   Section raw data (4 bytes: "TEST")
	// [64..81]   Symbol table (1 symbol × 18 bytes)
	// [82..93]   String table (4-byte size + "longname\0" = 4+9=13 bytes)

	buf := make([]byte, 95)

	// FileHeader
	binary.LittleEndian.PutUint16(buf[0:2], IMAGE_FILE_MACHINE_AMD64) // Machine
	binary.LittleEndian.PutUint16(buf[2:4], 1)                        // NumberOfSections
	binary.LittleEndian.PutUint32(buf[4:8], 0)                        // TimeDateStamp
	binary.LittleEndian.PutUint32(buf[8:12], 64)                      // PointerToSymbolTable
	binary.LittleEndian.PutUint32(buf[12:16], 1)                      // NumberOfSymbols
	binary.LittleEndian.PutUint16(buf[16:18], 0)                      // SizeOfOptionalHeader
	binary.LittleEndian.PutUint16(buf[18:20], 0)                      // Characteristics

	// SectionHeader at offset 20
	copy(buf[20:28], ".text\x00\x00\x00")                                               // Name
	binary.LittleEndian.PutUint32(buf[28:32], 4)                                        // VirtualSize
	binary.LittleEndian.PutUint32(buf[32:36], 0)                                        // VirtualAddress
	binary.LittleEndian.PutUint32(buf[36:40], 4)                                        // SizeOfRawData
	binary.LittleEndian.PutUint32(buf[40:44], 60)                                       // PointerToRawData
	binary.LittleEndian.PutUint32(buf[44:48], 0)                                        // PointerToRelocations
	binary.LittleEndian.PutUint32(buf[48:52], 0)                                        // PointerToLineNumbers
	binary.LittleEndian.PutUint16(buf[52:54], 0)                                        // NumberOfRelocations
	binary.LittleEndian.PutUint16(buf[54:56], 0)                                        // NumberOfLineNumbers
	binary.LittleEndian.PutUint32(buf[56:60], IMAGE_SCN_MEM_EXECUTE|IMAGE_SCN_MEM_READ) // Characteristics

	// Section data at offset 60
	copy(buf[60:64], "TEST")

	// Symbol at offset 64 (18 bytes)
	// Short name "go" (inline)
	copy(buf[64:72], "go\x00\x00\x00\x00\x00\x00") // NameBytes
	binary.LittleEndian.PutUint32(buf[72:76], 0)   // Value
	binary.LittleEndian.PutUint16(buf[76:78], 1)   // SectionNumber (1-based)
	binary.LittleEndian.PutUint16(buf[78:80], 0)   // Type
	buf[80] = IMAGE_SYM_CLASS_EXTERNAL             // StorageClass
	buf[81] = 0                                    // NumberOfAuxSymbols

	// String table at offset 82 (after symbols: 64 + 1*18 = 82)
	binary.LittleEndian.PutUint32(buf[82:86], 13) // String table size (includes the 4-byte size field)
	copy(buf[86:95], "longname\x00")

	return buf
}

func TestParse_ValidCOFF(t *testing.T) {
	data := buildMinimalCOFF(t)
	coff, err := Parse(data)
	if err != nil {
		t.Fatalf("Parse error: %v", err)
	}
	if coff.Header.Machine != IMAGE_FILE_MACHINE_AMD64 {
		t.Errorf("Machine = 0x%x, want 0x%x", coff.Header.Machine, IMAGE_FILE_MACHINE_AMD64)
	}
	if len(coff.Sections) != 1 {
		t.Fatalf("Sections = %d, want 1", len(coff.Sections))
	}
	if len(coff.Symbols) != 1 {
		t.Fatalf("Symbols = %d, want 1", len(coff.Symbols))
	}
}

func TestParse_ValidCOFF_I386(t *testing.T) {
	data := buildMinimalCOFF(t)
	binary.LittleEndian.PutUint16(data[0:2], IMAGE_FILE_MACHINE_I386)
	coff, err := Parse(data)
	if err != nil {
		t.Fatalf("Parse error: %v", err)
	}
	if coff.Header.Machine != IMAGE_FILE_MACHINE_I386 {
		t.Errorf("Machine = 0x%x, want 0x%x", coff.Header.Machine, IMAGE_FILE_MACHINE_I386)
	}
}

func TestCOFF_SectionData_WithData(t *testing.T) {
	data := buildMinimalCOFF(t)
	coff, err := Parse(data)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	sd := coff.SectionData(&coff.Sections[0])
	if string(sd) != "TEST" {
		t.Errorf("SectionData = %q, want TEST", sd)
	}
}

func TestCOFF_SectionName_Parsed(t *testing.T) {
	data := buildMinimalCOFF(t)
	coff, err := Parse(data)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	name := coff.SectionName(&coff.Sections[0])
	if name != ".text" {
		t.Errorf("SectionName = %q, want .text", name)
	}
}

func TestCOFF_SymbolName_Inline_Parsed(t *testing.T) {
	data := buildMinimalCOFF(t)
	coff, err := Parse(data)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	name := coff.SymbolName(&coff.Symbols[0])
	if name != "go" {
		t.Errorf("SymbolName = %q, want go", name)
	}
}

func TestCOFF_SymbolName_StringTable(t *testing.T) {
	data := buildMinimalCOFF(t)
	coff, err := Parse(data)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	// Modify symbol to use string table: first 4 bytes = 0, next 4 = offset 4 into string table
	sym := &coff.Symbols[0]
	sym.NameBytes = [8]byte{0, 0, 0, 0, 4, 0, 0, 0}
	name := coff.SymbolName(sym)
	if name != "longname" {
		t.Errorf("SymbolName (string table) = %q, want longname", name)
	}
}

func TestCOFF_SymbolIsDefined(t *testing.T) {
	data := buildMinimalCOFF(t)
	coff, err := Parse(data)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if !coff.Symbols[0].IsDefined() {
		t.Error("symbol with SectionNumber=1 should be defined")
	}
}

func TestCOFF_SymbolIsExternal_Parsed(t *testing.T) {
	data := buildMinimalCOFF(t)
	coff, err := Parse(data)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if !coff.Symbols[0].IsExternal() {
		t.Error("symbol with StorageClass=EXTERNAL should be external")
	}
}

func TestParse_SymbolTableExceedsFile(t *testing.T) {
	data := buildMinimalCOFF(t)
	// Truncate to cut off the string table
	_, err := Parse(data[:80])
	if err == nil {
		t.Error("expected error when symbol table exceeds file")
	}
}

func TestParse_ZeroSections(t *testing.T) {
	data := buildMinimalCOFF(t)
	binary.LittleEndian.PutUint16(data[2:4], 0) // NumberOfSections = 0
	coff, err := Parse(data)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(coff.Sections) != 0 {
		t.Errorf("Sections = %d, want 0", len(coff.Sections))
	}
}

func TestSymbol_IsExternal_Boundary(t *testing.T) {
	// Test both external classes
	for _, class := range []uint8{IMAGE_SYM_CLASS_EXTERNAL, IMAGE_SYM_CLASS_EXTERNAL_DEF} {
		s := &Symbol{StorageClass: class}
		if !s.IsExternal() {
			t.Errorf("IsExternal should be true for class %d", class)
		}
	}
}
