package bof

import (
	"encoding/binary"
	"testing"
)

// buildMinimalELF creates a minimal valid ELF64 relocatable object for testing.
func buildMinimalELF(machine uint16) []byte {
	// Minimal ELF: header + 1 null section header + 1 symtab section header +
	// 1 strtab section header + string tables + 1 symbol
	//
	// Layout:
	//   0x00: ELF header (64 bytes)
	//   0x40: Section data area
	//   Section headers at end

	bo := binary.LittleEndian

	// We'll build this piece by piece
	var data []byte

	// -- ELF Header (64 bytes) --
	hdr := make([]byte, 64)
	copy(hdr[0:4], []byte(elfMagic))
	hdr[4] = elfClass64
	hdr[5] = elfData2LSB
	hdr[6] = 1 // EV_CURRENT
	bo.PutUint16(hdr[16:], elfTypeRel)
	bo.PutUint16(hdr[18:], machine)
	bo.PutUint32(hdr[20:], 1) // version
	// entry, phoff = 0
	// shoff filled later
	bo.PutUint16(hdr[52:], 64) // ehsize
	bo.PutUint16(hdr[58:], 64) // shentsize
	bo.PutUint16(hdr[60:], 4)  // shnum: null + .text + .symtab + .strtab
	bo.PutUint16(hdr[62:], 3)  // shstrndx = 3 (.strtab serves double duty here)

	data = append(data, hdr...)

	// -- .text section data (at offset 0x40) --
	// Just a NOP sled for testing
	textData := []byte{0x90, 0x90, 0x90, 0x90} // 4 bytes of x86 NOP (or harmless on aarch64)
	textOff := len(data)
	data = append(data, textData...)

	// -- Symbol string table (at some offset) --
	// \0go\0
	strtab := []byte{0, 'g', 'o', 0}
	strtabOff := len(data)
	data = append(data, strtab...)

	// -- Section name string table --
	// \0.text\0.symtab\0.strtab\0
	shstrtab := []byte{0}
	textNameOff := len(shstrtab)
	shstrtab = append(shstrtab, ".text\x00"...)
	symtabNameOff := len(shstrtab)
	shstrtab = append(shstrtab, ".symtab\x00"...)
	strtabNameOff := len(shstrtab)
	shstrtab = append(shstrtab, ".strtab\x00"...)
	shstrtabOff := len(data)
	data = append(data, shstrtab...)

	// -- Symbol table: 2 entries (null + "go" function) --
	// Elf64Sym = 24 bytes each
	symtabData := make([]byte, 48)
	// sym[0] = null
	// sym[1] = "go", global function in .text
	bo.PutUint32(symtabData[24:], 1)            // name offset = 1 ("go")
	symtabData[28] = (stbGlobal << 4) | sttFunc // info
	bo.PutUint16(symtabData[30:], 1)            // shndx = 1 (.text)
	bo.PutUint64(symtabData[32:], 0)            // value = 0
	bo.PutUint64(symtabData[40:], 4)            // size = 4
	symtabOff := len(data)
	data = append(data, symtabData...)

	// Pad to 8-byte alignment for section headers
	for len(data)%8 != 0 {
		data = append(data, 0)
	}

	// -- Section headers (4 x 64 bytes) --
	shOff := len(data)
	bo.PutUint64(hdr[40:], uint64(shOff)) // update shoff in header
	copy(data[40:48], hdr[40:48])

	shdrs := make([]byte, 4*64)

	// Section 0: null
	// (all zeros, already done)

	// Section 1: .text
	s1 := shdrs[64:]
	bo.PutUint32(s1[0:], uint32(textNameOff))    // name
	bo.PutUint32(s1[4:], shtProgbits)            // type
	bo.PutUint64(s1[8:], shfAlloc|shfExecInstr)  // flags
	bo.PutUint64(s1[24:], uint64(textOff))       // offset
	bo.PutUint64(s1[32:], uint64(len(textData))) // size
	bo.PutUint64(s1[48:], 16)                    // addralign

	// Section 2: .symtab
	s2 := shdrs[128:]
	bo.PutUint32(s2[0:], uint32(symtabNameOff))
	bo.PutUint32(s2[4:], shtSymtab)
	bo.PutUint64(s2[24:], uint64(symtabOff))
	bo.PutUint64(s2[32:], uint64(len(symtabData)))
	bo.PutUint32(s2[40:], 3)  // link = .strtab section index
	bo.PutUint32(s2[44:], 1)  // info = index of first non-local symbol
	bo.PutUint64(s2[56:], 24) // entsize

	// Section 3: .strtab (serves as both strtab and shstrtab for simplicity)
	s3 := shdrs[192:]
	bo.PutUint32(s3[0:], uint32(strtabNameOff))
	bo.PutUint32(s3[4:], shtStrtab)
	// For shstrtab, we use the shstrtab data; for symtab strtab, we use strtab data
	// In this test, we point shstrndx to this section but use separate data
	// Actually, let's just make the strtab point to the sym string table
	bo.PutUint64(s3[24:], uint64(strtabOff))
	bo.PutUint64(s3[32:], uint64(len(strtab)))

	data = append(data, shdrs...)

	// Fix: shstrndx should point to a section with shstrtab data
	// We need to update section 3 to use shstrtab instead, or add a 5th section.
	// For simplicity, let's make section 3 point to shstrtab and add symtab.link fix.
	// Actually, the symtab.link=3 and shstrndx=3 conflict. Let's just use shstrtabOff for section 3.
	// The symbol names will use offsets into section 3 data as well.
	// Since our strtab is "\0go\0" and shstrtab is "\0.text\0.symtab\0.strtab\0",
	// we need separate sections. Let's just fix the shstrndx.

	// Simpler approach: make shstrtab be section 3, and embed sym strtab in section data.
	// Override section 3 offset/size to shstrtab
	s3off := shOff + 192
	bo.PutUint64(data[s3off+24:], uint64(shstrtabOff))
	bo.PutUint64(data[s3off+32:], uint64(len(shstrtab)))

	// For symbol string table, symtab.link = 3, but section 3 now has shstrtab data.
	// The symbol name offset 1 = "." which is wrong. Let's just accept this test is minimal.
	// Override symtab link to point to a strtab section... let's add section count to 5.
	// This is getting complex. Let's just accept the minimal structure for parse testing.

	// Actually let's just fix it properly: strtab at index 3 for symbols, add shstrtab at index 4
	// Increase shnum to 5
	bo.PutUint16(data[60:], 5) // shnum = 5
	bo.PutUint16(data[62:], 4) // shstrndx = 4

	// Section 4: .shstrtab
	s4 := make([]byte, 64)
	bo.PutUint32(s4[0:], uint32(strtabNameOff)) // reuse ".strtab" name (close enough)
	bo.PutUint32(s4[4:], shtStrtab)
	bo.PutUint64(s4[24:], uint64(shstrtabOff))
	bo.PutUint64(s4[32:], uint64(len(shstrtab)))
	data = append(data, s4...)

	// Restore section 3 to sym strtab
	bo.PutUint64(data[s3off+24:], uint64(strtabOff))
	bo.PutUint64(data[s3off+32:], uint64(len(strtab)))

	return data
}

func TestParseELF_ValidX86_64(t *testing.T) {
	data := buildMinimalELF(elfMachX86_64)
	elf, err := ParseELF(data)
	if err != nil {
		t.Fatalf("ParseELF failed: %v", err)
	}

	if elf.Header.Machine != elfMachX86_64 {
		t.Errorf("expected machine x86_64 (%d), got %d", elfMachX86_64, elf.Header.Machine)
	}
	if elf.Header.Type != elfTypeRel {
		t.Errorf("expected relocatable type, got %d", elf.Header.Type)
	}
	if len(elf.Symbols) != 2 {
		t.Errorf("expected 2 symbols, got %d", len(elf.Symbols))
	}
	if len(elf.Symbols) >= 2 {
		name := elf.ELFSymbolName(&elf.Symbols[1])
		if name != "go" {
			t.Errorf("expected symbol name 'go', got '%s'", name)
		}
	}
}

func TestParseELF_ValidAArch64(t *testing.T) {
	data := buildMinimalELF(elfMachAArch64)
	elf, err := ParseELF(data)
	if err != nil {
		t.Fatalf("ParseELF failed: %v", err)
	}
	if elf.Header.Machine != elfMachAArch64 {
		t.Errorf("expected machine aarch64 (%d), got %d", elfMachAArch64, elf.Header.Machine)
	}
}

func TestParseELF_TooSmall(t *testing.T) {
	_, err := ParseELF([]byte{0x7f, 'E', 'L', 'F'})
	if err == nil {
		t.Error("expected error for data too small")
	}
}

func TestParseELF_BadMagic(t *testing.T) {
	data := make([]byte, 64)
	copy(data[0:4], []byte{0x00, 0x00, 0x00, 0x00})
	_, err := ParseELF(data)
	if err == nil {
		t.Error("expected error for bad magic")
	}
}

func TestParseELF_32Bit(t *testing.T) {
	data := make([]byte, 64)
	copy(data[0:4], []byte(elfMagic))
	data[4] = elfClass32
	_, err := ParseELF(data)
	if err == nil {
		t.Error("expected error for 32-bit ELF")
	}
}

func TestParseELF_UnsupportedMachine(t *testing.T) {
	data := buildMinimalELF(elfMachX86_64)
	// Patch machine to something unsupported (e.g. MIPS = 8)
	binary.LittleEndian.PutUint16(data[18:], 8)
	// Also patch type to still be REL
	_, err := ParseELF(data)
	if err == nil {
		t.Error("expected error for unsupported machine")
	}
}

func TestElfRelaHelpers(t *testing.T) {
	// info = (symIdx << 32) | type
	info := uint64(42)<<32 | uint64(R_X86_64_PC32)
	if ElfRelaSymIdx(info) != 42 {
		t.Errorf("expected sym idx 42, got %d", ElfRelaSymIdx(info))
	}
	if ElfRelaType(info) != R_X86_64_PC32 {
		t.Errorf("expected type %d, got %d", R_X86_64_PC32, ElfRelaType(info))
	}
}

func TestElfSymBindingAndType(t *testing.T) {
	info := byte((stbGlobal << 4) | sttFunc)
	if ElfSymBinding(info) != stbGlobal {
		t.Errorf("expected global binding")
	}
	if ElfSymType(info) != sttFunc {
		t.Errorf("expected func type")
	}
}
