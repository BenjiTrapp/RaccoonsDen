package bof

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// ELF constants for relocatable object files (.o)

// ELF identification
const (
	elfMagic       = "\x7fELF"
	elfClass32     = 1
	elfClass64     = 2
	elfData2LSB    = 1 // Little-endian
	elfData2MSB    = 2 // Big-endian
	elfTypeRel     = 1 // Relocatable
	elfMachX86_64  = 62
	elfMachAArch64 = 183
)

// ELF section types
const (
	shtNull     = 0
	shtProgbits = 1
	shtSymtab   = 2
	shtStrtab   = 3
	shtRela     = 4
	shtNobits   = 8
	shtRel      = 9
)

// ELF section flags
const (
	shfWrite     = 0x1
	shfAlloc     = 0x2
	shfExecInstr = 0x4
)

// ELF symbol binding
const (
	stbLocal  = 0
	stbGlobal = 1
	stbWeak   = 2
)

// ELF symbol type
const (
	sttNotype  = 0
	sttFunc    = 2
	sttSection = 3
)

// x86_64 relocation types
const (
	R_X86_64_NONE  = 0
	R_X86_64_64    = 1  // S + A
	R_X86_64_PC32  = 2  // S + A - P
	R_X86_64_PLT32 = 4  // S + A - P (same as PC32 for static linking)
	R_X86_64_32    = 10 // S + A (zero-extended)
	R_X86_64_32S   = 11 // S + A (sign-extended)
)

// aarch64 relocation types
const (
	R_AARCH64_NONE                = 0
	R_AARCH64_ABS64               = 257 // S + A
	R_AARCH64_ABS32               = 258 // S + A
	R_AARCH64_PREL32              = 261 // S + A - P
	R_AARCH64_CALL26              = 283 // S + A - P (BL instruction)
	R_AARCH64_JUMP26              = 282 // S + A - P (B instruction)
	R_AARCH64_ADR_PREL_LO21       = 274 // S + A - P
	R_AARCH64_ADR_PREL_PG_HI21    = 275 // Page(S+A) - Page(P)
	R_AARCH64_ADD_ABS_LO12_NC     = 277 // S + A (bits [11:0])
	R_AARCH64_LDST8_ABS_LO12_NC   = 278
	R_AARCH64_LDST16_ABS_LO12_NC  = 284
	R_AARCH64_LDST32_ABS_LO12_NC  = 285
	R_AARCH64_LDST64_ABS_LO12_NC  = 286
	R_AARCH64_LDST128_ABS_LO12_NC = 299
	R_AARCH64_MOVW_UABS_G0_NC     = 264
	R_AARCH64_MOVW_UABS_G1_NC     = 266
	R_AARCH64_MOVW_UABS_G2_NC     = 268
	R_AARCH64_MOVW_UABS_G3        = 269
)

// ELF64 file header
type Elf64Header struct {
	Ident     [16]byte
	Type      uint16
	Machine   uint16
	Version   uint32
	Entry     uint64
	PhOff     uint64
	ShOff     uint64
	Flags     uint32
	EhSize    uint16
	PhEntSize uint16
	PhNum     uint16
	ShEntSize uint16
	ShNum     uint16
	ShStrNdx  uint16
}

// ELF64 section header
type Elf64Shdr struct {
	Name      uint32
	Type      uint32
	Flags     uint64
	Addr      uint64
	Offset    uint64
	Size      uint64
	Link      uint32
	Info      uint32
	AddrAlign uint64
	EntSize   uint64
}

// ELF64 symbol
type Elf64Sym struct {
	Name  uint32
	Info  uint8
	Other uint8
	Shndx uint16
	Value uint64
	Size  uint64
}

// ELF64 relocation with addend
type Elf64Rela struct {
	Offset uint64
	Info   uint64
	Addend int64
}

// Parsed ELF relocatable object
type ELF struct {
	Header   Elf64Header
	Sections []Elf64Shdr
	Symbols  []Elf64Sym
	StrTab   []byte // symbol string table
	ShStrTab []byte // section name string table
	Raw      []byte
}

func ParseELF(data []byte) (*ELF, error) {
	if len(data) < 64 {
		return nil, errors.New("data too small for ELF header")
	}

	// Check magic
	if string(data[:4]) != elfMagic {
		return nil, errors.New("not an ELF file")
	}

	// Must be 64-bit
	if data[4] != elfClass64 {
		return nil, errors.New("only 64-bit ELF supported")
	}

	// Must be little-endian
	if data[5] != elfData2LSB {
		return nil, errors.New("only little-endian ELF supported")
	}

	e := &ELF{Raw: data}
	bo := binary.LittleEndian

	// Parse header
	e.Header.Type = bo.Uint16(data[16:])
	e.Header.Machine = bo.Uint16(data[18:])
	e.Header.Version = bo.Uint32(data[20:])
	e.Header.Entry = bo.Uint64(data[24:])
	e.Header.PhOff = bo.Uint64(data[32:])
	e.Header.ShOff = bo.Uint64(data[40:])
	e.Header.Flags = bo.Uint32(data[48:])
	e.Header.EhSize = bo.Uint16(data[52:])
	e.Header.PhEntSize = bo.Uint16(data[54:])
	e.Header.PhNum = bo.Uint16(data[56:])
	e.Header.ShEntSize = bo.Uint16(data[58:])
	e.Header.ShNum = bo.Uint16(data[60:])
	e.Header.ShStrNdx = bo.Uint16(data[62:])
	copy(e.Header.Ident[:], data[:16])

	if e.Header.Type != elfTypeRel {
		return nil, fmt.Errorf("not a relocatable ELF (type=%d)", e.Header.Type)
	}

	if e.Header.Machine != elfMachX86_64 && e.Header.Machine != elfMachAArch64 {
		return nil, fmt.Errorf("unsupported ELF machine: %d (need x86_64 or aarch64)", e.Header.Machine)
	}

	// Parse section headers
	shOff := e.Header.ShOff
	shNum := int(e.Header.ShNum)
	shSize := int(e.Header.ShEntSize)
	if shSize < 64 {
		shSize = 64
	}

	if int(shOff)+shNum*shSize > len(data) {
		return nil, errors.New("section headers exceed file size")
	}

	e.Sections = make([]Elf64Shdr, shNum)
	for i := 0; i < shNum; i++ {
		off := int(shOff) + i*shSize
		s := &e.Sections[i]
		s.Name = bo.Uint32(data[off:])
		s.Type = bo.Uint32(data[off+4:])
		s.Flags = bo.Uint64(data[off+8:])
		s.Addr = bo.Uint64(data[off+16:])
		s.Offset = bo.Uint64(data[off+24:])
		s.Size = bo.Uint64(data[off+32:])
		s.Link = bo.Uint32(data[off+40:])
		s.Info = bo.Uint32(data[off+44:])
		s.AddrAlign = bo.Uint64(data[off+48:])
		s.EntSize = bo.Uint64(data[off+56:])
	}

	// Load section name string table
	if int(e.Header.ShStrNdx) < shNum {
		shstr := &e.Sections[e.Header.ShStrNdx]
		if int(shstr.Offset+shstr.Size) <= len(data) {
			e.ShStrTab = data[shstr.Offset : shstr.Offset+shstr.Size]
		}
	}

	// Find symbol table and string table
	for i := 0; i < shNum; i++ {
		s := &e.Sections[i]
		if s.Type == shtSymtab {
			if int(s.Offset+s.Size) > len(data) {
				return nil, errors.New("symtab exceeds file size")
			}
			symData := data[s.Offset : s.Offset+s.Size]
			numSyms := int(s.Size) / 24 // sizeof(Elf64Sym) = 24
			e.Symbols = make([]Elf64Sym, numSyms)
			for j := 0; j < numSyms; j++ {
				off := j * 24
				sym := &e.Symbols[j]
				sym.Name = bo.Uint32(symData[off:])
				sym.Info = symData[off+4]
				sym.Other = symData[off+5]
				sym.Shndx = bo.Uint16(symData[off+6:])
				sym.Value = bo.Uint64(symData[off+8:])
				sym.Size = bo.Uint64(symData[off+16:])
			}

			// Associated string table
			if int(s.Link) < shNum {
				strtab := &e.Sections[s.Link]
				if int(strtab.Offset+strtab.Size) <= len(data) {
					e.StrTab = data[strtab.Offset : strtab.Offset+strtab.Size]
				}
			}
			break
		}
	}

	return e, nil
}

// ELFSymbolName returns the name of a symbol from the string table.
func (e *ELF) ELFSymbolName(sym *Elf64Sym) string {
	if e.StrTab == nil || int(sym.Name) >= len(e.StrTab) {
		return ""
	}
	end := int(sym.Name)
	for end < len(e.StrTab) && e.StrTab[end] != 0 {
		end++
	}
	return string(e.StrTab[sym.Name:end])
}

// ELFSectionName returns the name of a section from the section string table.
func (e *ELF) ELFSectionName(s *Elf64Shdr) string {
	if e.ShStrTab == nil || int(s.Name) >= len(e.ShStrTab) {
		return ""
	}
	end := int(s.Name)
	for end < len(e.ShStrTab) && e.ShStrTab[end] != 0 {
		end++
	}
	return string(e.ShStrTab[s.Name:end])
}

// SectionData returns the raw data of a section.
func (e *ELF) ELFSectionData(s *Elf64Shdr) []byte {
	if s.Type == shtNobits || s.Size == 0 {
		return make([]byte, s.Size)
	}
	if int(s.Offset+s.Size) > len(e.Raw) {
		return nil
	}
	return e.Raw[s.Offset : s.Offset+s.Size]
}

// SectionRelocations returns the RELA entries for a section.
func (e *ELF) ELFSectionRelocations(relaSection *Elf64Shdr) []Elf64Rela {
	if relaSection.Type != shtRela {
		return nil
	}
	data := e.ELFSectionData(relaSection)
	if data == nil {
		return nil
	}
	bo := binary.LittleEndian
	count := len(data) / 24 // sizeof(Elf64Rela) = 24
	relas := make([]Elf64Rela, count)
	for i := 0; i < count; i++ {
		off := i * 24
		relas[i].Offset = bo.Uint64(data[off:])
		relas[i].Info = bo.Uint64(data[off+8:])
		relas[i].Addend = int64(bo.Uint64(data[off+16:]))
	}
	return relas
}

// Helper: extract relocation symbol index and type from Elf64Rela.Info
func ElfRelaSymIdx(info uint64) uint32 {
	return uint32(info >> 32)
}

func ElfRelaType(info uint64) uint32 {
	return uint32(info & 0xffffffff)
}

// SymBinding returns the binding of a symbol (local, global, weak).
func ElfSymBinding(info uint8) uint8 {
	return info >> 4
}

// SymType returns the type of a symbol (notype, func, section, etc.).
func ElfSymType(info uint8) uint8 {
	return info & 0xf
}
