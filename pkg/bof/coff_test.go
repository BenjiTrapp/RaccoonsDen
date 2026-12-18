package bof

import (
	"testing"
)

func TestParse_TooSmall(t *testing.T) {
	_, err := Parse([]byte{1, 2, 3})
	if err == nil {
		t.Error("Parse should fail for data < 20 bytes")
	}
}

func TestParse_UnsupportedMachine(t *testing.T) {
	data := make([]byte, 200)
	// Set machine to an unsupported type
	data[0] = 0xFF
	data[1] = 0xFF
	_, err := Parse(data)
	if err == nil {
		t.Error("Parse should fail for unsupported machine type")
	}
}

func TestSymbol_IsDefined(t *testing.T) {
	tests := []struct {
		section int16
		want    bool
	}{
		{0, false},
		{-1, false},
		{1, true},
		{5, true},
	}
	for _, tt := range tests {
		s := &Symbol{SectionNumber: tt.section}
		if got := s.IsDefined(); got != tt.want {
			t.Errorf("IsDefined(section=%d) = %v, want %v", tt.section, got, tt.want)
		}
	}
}

func TestSymbol_IsExternal(t *testing.T) {
	tests := []struct {
		class uint8
		want  bool
	}{
		{IMAGE_SYM_CLASS_EXTERNAL, true},
		{IMAGE_SYM_CLASS_EXTERNAL_DEF, true},
		{0, false},
		{3, false},
		{100, false},
	}
	for _, tt := range tests {
		s := &Symbol{StorageClass: tt.class}
		if got := s.IsExternal(); got != tt.want {
			t.Errorf("IsExternal(class=%d) = %v, want %v", tt.class, got, tt.want)
		}
	}
}

func TestReaderAt(t *testing.T) {
	data := readerAt([]byte("hello world"))
	buf := make([]byte, 5)
	n, err := data.ReadAt(buf, 6)
	if err != nil {
		t.Fatalf("ReadAt error: %v", err)
	}
	if n != 5 {
		t.Errorf("ReadAt n = %d, want 5", n)
	}
	if string(buf) != "world" {
		t.Errorf("ReadAt = %q, want %q", string(buf), "world")
	}
}

func TestReaderAt_EOF(t *testing.T) {
	data := readerAt([]byte("hi"))
	buf := make([]byte, 5)
	_, err := data.ReadAt(buf, 100)
	if err == nil {
		t.Error("ReadAt beyond data should return error")
	}
}

func TestReaderAt_Partial(t *testing.T) {
	data := readerAt([]byte("hi"))
	buf := make([]byte, 5)
	n, err := data.ReadAt(buf, 0)
	if n != 2 {
		t.Errorf("ReadAt n = %d, want 2", n)
	}
	if err == nil {
		t.Error("partial ReadAt should return EOF")
	}
}

func TestCOFF_SectionName(t *testing.T) {
	c := &COFF{}
	s := &SectionHeader{}
	copy(s.Name[:], ".text\x00\x00\x00")
	name := c.SectionName(s)
	if name != ".text" {
		t.Errorf("SectionName = %q, want %q", name, ".text")
	}
}

func TestCOFF_SectionName_Full(t *testing.T) {
	c := &COFF{}
	s := &SectionHeader{}
	copy(s.Name[:], "12345678")
	name := c.SectionName(s)
	if name != "12345678" {
		t.Errorf("SectionName = %q, want %q", name, "12345678")
	}
}

func TestCOFF_SectionData_Empty(t *testing.T) {
	c := &COFF{Raw: make([]byte, 100)}
	s := &SectionHeader{PointerToRawData: 0, SizeOfRawData: 10}
	data := c.SectionData(s)
	if len(data) != 10 {
		t.Errorf("SectionData len = %d, want 10 (zeroed)", len(data))
	}
}

func TestCOFF_SymbolName_Inline(t *testing.T) {
	c := &COFF{}
	sym := &Symbol{}
	copy(sym.NameBytes[:], "go\x00\x00\x00\x00\x00\x00")
	name := c.SymbolName(sym)
	if name != "go" {
		t.Errorf("SymbolName = %q, want %q", name, "go")
	}
}

func TestCOFF_SectionRelocations_None(t *testing.T) {
	c := &COFF{}
	s := &SectionHeader{NumberOfRelocations: 0}
	relocs := c.SectionRelocations(s)
	if relocs != nil {
		t.Errorf("SectionRelocations should be nil for 0 relocs, got %d", len(relocs))
	}
}

func TestMachineConstants(t *testing.T) {
	if IMAGE_FILE_MACHINE_AMD64 != 0x8664 {
		t.Errorf("AMD64 = 0x%x, want 0x8664", IMAGE_FILE_MACHINE_AMD64)
	}
	if IMAGE_FILE_MACHINE_I386 != 0x14c {
		t.Errorf("I386 = 0x%x, want 0x14c", IMAGE_FILE_MACHINE_I386)
	}
}
