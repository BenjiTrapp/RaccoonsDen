package bof

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	IMAGE_FILE_MACHINE_AMD64 = 0x8664
	IMAGE_FILE_MACHINE_I386  = 0x14c

	IMAGE_REL_AMD64_ADDR64   = 0x0001
	IMAGE_REL_AMD64_ADDR32NB = 0x0003
	IMAGE_REL_AMD64_REL32    = 0x0004
	IMAGE_REL_AMD64_REL32_1  = 0x0005
	IMAGE_REL_AMD64_REL32_2  = 0x0006
	IMAGE_REL_AMD64_REL32_3  = 0x0007
	IMAGE_REL_AMD64_REL32_4  = 0x0008
	IMAGE_REL_AMD64_REL32_5  = 0x0009

	IMAGE_REL_I386_DIR32 = 0x0006
	IMAGE_REL_I386_REL32 = 0x0014

	IMAGE_SYM_CLASS_EXTERNAL     = 2
	IMAGE_SYM_CLASS_EXTERNAL_DEF = 5

	IMAGE_SCN_MEM_EXECUTE = 0x20000000
	IMAGE_SCN_MEM_READ    = 0x40000000
	IMAGE_SCN_MEM_WRITE   = 0x80000000
)

type FileHeader struct {
	Machine              uint16
	NumberOfSections     uint16
	TimeDateStamp        uint32
	PointerToSymbolTable uint32
	NumberOfSymbols      uint32
	SizeOfOptionalHeader uint16
	Characteristics      uint16
}

type SectionHeader struct {
	Name                 [8]byte
	VirtualSize          uint32
	VirtualAddress       uint32
	SizeOfRawData        uint32
	PointerToRawData     uint32
	PointerToRelocations uint32
	PointerToLineNumbers uint32
	NumberOfRelocations  uint16
	NumberOfLineNumbers  uint16
	Characteristics      uint32
}

type Relocation struct {
	VirtualAddress   uint32
	SymbolTableIndex uint32
	Type             uint16
}

type Symbol struct {
	NameBytes          [8]byte
	Value              uint32
	SectionNumber      int16
	Type               uint16
	StorageClass       uint8
	NumberOfAuxSymbols uint8
}

type COFF struct {
	Header   FileHeader
	Sections []SectionHeader
	Symbols  []Symbol
	StrTable []byte
	Raw      []byte
}

func Parse(data []byte) (*COFF, error) {
	if len(data) < 20 {
		return nil, errors.New("data too small for COFF header")
	}

	c := &COFF{Raw: data}
	r := io.NewSectionReader(readerAt(data), 0, int64(len(data)))

	if err := binary.Read(r, binary.LittleEndian, &c.Header); err != nil {
		return nil, fmt.Errorf("read file header: %w", err)
	}

	if c.Header.Machine != IMAGE_FILE_MACHINE_AMD64 && c.Header.Machine != IMAGE_FILE_MACHINE_I386 {
		return nil, fmt.Errorf("unsupported machine type: 0x%x", c.Header.Machine)
	}

	c.Sections = make([]SectionHeader, c.Header.NumberOfSections)
	for i := range c.Sections {
		if err := binary.Read(r, binary.LittleEndian, &c.Sections[i]); err != nil {
			return nil, fmt.Errorf("read section %d: %w", i, err)
		}
	}

	symOff := c.Header.PointerToSymbolTable
	symEnd := symOff + c.Header.NumberOfSymbols*18
	if uint32(len(data)) < symEnd+4 {
		return nil, errors.New("symbol table exceeds file size")
	}

	c.Symbols = make([]Symbol, c.Header.NumberOfSymbols)
	symReader := io.NewSectionReader(readerAt(data), int64(symOff), int64(c.Header.NumberOfSymbols*18))
	for i := range c.Symbols {
		if err := binary.Read(symReader, binary.LittleEndian, &c.Symbols[i]); err != nil {
			return nil, fmt.Errorf("read symbol %d: %w", i, err)
		}
	}

	strTabSize := binary.LittleEndian.Uint32(data[symEnd : symEnd+4])
	if uint32(len(data)) < symEnd+strTabSize {
		return nil, errors.New("string table exceeds file size")
	}
	c.StrTable = data[symEnd : symEnd+strTabSize]

	return c, nil
}

func (c *COFF) SymbolName(sym *Symbol) string {
	if sym.NameBytes[0] == 0 && sym.NameBytes[1] == 0 && sym.NameBytes[2] == 0 && sym.NameBytes[3] == 0 {
		offset := binary.LittleEndian.Uint32(sym.NameBytes[4:8])
		if int(offset) < len(c.StrTable) {
			end := offset
			for int(end) < len(c.StrTable) && c.StrTable[end] != 0 {
				end++
			}
			return string(c.StrTable[offset:end])
		}
		return ""
	}
	n := 0
	for n < 8 && sym.NameBytes[n] != 0 {
		n++
	}
	return string(sym.NameBytes[:n])
}

func (c *COFF) SectionName(s *SectionHeader) string {
	n := 0
	for n < 8 && s.Name[n] != 0 {
		n++
	}
	return string(s.Name[:n])
}

func (c *COFF) SectionData(s *SectionHeader) []byte {
	if s.PointerToRawData == 0 || s.SizeOfRawData == 0 {
		return make([]byte, s.SizeOfRawData)
	}
	return c.Raw[s.PointerToRawData : s.PointerToRawData+s.SizeOfRawData]
}

func (c *COFF) SectionRelocations(s *SectionHeader) []Relocation {
	if s.NumberOfRelocations == 0 {
		return nil
	}
	relocs := make([]Relocation, s.NumberOfRelocations)
	off := int64(s.PointerToRelocations)
	r := io.NewSectionReader(readerAt(c.Raw), off, int64(s.NumberOfRelocations)*10)
	for i := range relocs {
		binary.Read(r, binary.LittleEndian, &relocs[i])
	}
	return relocs
}

func (sym *Symbol) IsDefined() bool {
	return sym.SectionNumber > 0
}

func (sym *Symbol) IsExternal() bool {
	return sym.StorageClass == IMAGE_SYM_CLASS_EXTERNAL || sym.StorageClass == IMAGE_SYM_CLASS_EXTERNAL_DEF
}

type readerAt []byte

func (r readerAt) ReadAt(p []byte, off int64) (int, error) {
	if off >= int64(len(r)) {
		return 0, io.EOF
	}
	n := copy(p, r[off:])
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}
