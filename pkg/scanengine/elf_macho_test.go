package scanengine

import (
	"debug/elf"
	"testing"
)

// TestElfSuspiciousImportsIsConservative pins the deliberately short ELF
// symbol table: common, benign dynamic-linker symbols (mmap, dlopen, execve —
// used by huge amounts of ordinary software, named in the table's own doc
// comment as exactly what must NOT be in it) must not fire, while the small
// set of injection/anti-debug primitives must.
func TestElfSuspiciousImportsIsConservative(t *testing.T) {
	syms := []elf.ImportedSymbol{
		{Name: "mmap"}, {Name: "dlopen"}, {Name: "execve"}, {Name: "malloc"}, // benign, must not fire
		{Name: "ptrace"}, {Name: "memfd_create"}, // injection
		{Name: "prctl"}, // antidebug
	}
	got := elfSuspiciousImports(syms)
	want := map[string]bool{"ptrace": true, "memfd_create": true, "prctl": true}
	if len(got) != len(want) {
		t.Fatalf("elfSuspiciousImports = %v, want exactly %v", got, want)
	}
	for _, g := range got {
		if !want[g] {
			t.Errorf("elfSuspiciousImports fired on %q, which must be conservative-excluded", g)
		}
	}

	cats := elfCategorizeSymbols(got)
	foundInjection, foundAntidebug := false, false
	for _, c := range cats {
		switch c {
		case "injection":
			foundInjection = true
		case "antidebug":
			foundAntidebug = true
		}
	}
	if !foundInjection || !foundAntidebug {
		t.Errorf("categories = %v, want both injection and antidebug", cats)
	}
}

// TestElfSuspiciousImportsEmptyIsNotAFinding pins that a static binary with no
// dynamic symbol table (the common Go CGO_ENABLED=0 case) produces no
// findings from this pass — absence here is not evidence of anything, see the
// function's own doc comment.
func TestElfSuspiciousImportsEmptyIsNotAFinding(t *testing.T) {
	if got := elfSuspiciousImports(nil); len(got) != 0 {
		t.Errorf("elfSuspiciousImports(nil) = %v, want empty", got)
	}
}

// TestELFWritableExecutableSegmentFlagged hand-builds a minimal ELF64 with one
// PT_LOAD program header carrying PF_W|PF_X, which a modern toolchain's
// default linker script never produces (W^X) and which a packer/self-
// modifying loader needs. elf_fixture_test.go's real-binary coverage cannot
// exercise this path (a normal build never has one), so it is tested directly
// against a constructed header.
func TestELFWritableExecutableSegmentFlagged(t *testing.T) {
	data := minimalELFWithProgFlags(t, elf.PF_R|elf.PF_W|elf.PF_X)
	findings := analyzeELF(data)
	var found bool
	for _, f := range findings {
		if f.ID == "elf.writable_executable_segment" {
			found = true
			if f.Weight != 2.0 {
				t.Errorf("elf.writable_executable_segment weight = %.2f, want 2.0", f.Weight)
			}
		}
	}
	if !found {
		t.Error("expected elf.writable_executable_segment for a PT_LOAD with PF_W|PF_X, got none")
	}

	// The negative case: R+X only (ordinary code segment) must not flag.
	clean := minimalELFWithProgFlags(t, elf.PF_R|elf.PF_X)
	for _, f := range analyzeELF(clean) {
		if f.ID == "elf.writable_executable_segment" {
			t.Error("elf.writable_executable_segment fired on an R+X-only segment")
		}
	}
}

// minimalELFWithProgFlags hand-builds the smallest ELF64 debug/elf will parse,
// with exactly one PT_LOAD program header carrying the given flags.
func minimalELFWithProgFlags(t *testing.T, flags elf.ProgFlag) []byte {
	t.Helper()
	const (
		ehSize = 64 // ELF64 header
		phSize = 56 // one Elf64_Phdr
	)
	buf := make([]byte, ehSize+phSize)
	le := func(off int, v uint16) { buf[off], buf[off+1] = byte(v), byte(v>>8) }
	le32 := func(off int, v uint32) {
		for i := 0; i < 4; i++ {
			buf[off+i] = byte(v >> (8 * i))
		}
	}
	le64 := func(off int, v uint64) {
		for i := 0; i < 8; i++ {
			buf[off+i] = byte(v >> (8 * i))
		}
	}
	// e_ident
	copy(buf[0:], []byte{0x7f, 'E', 'L', 'F'})
	buf[4] = 2 // ELFCLASS64
	buf[5] = 1 // ELFDATA2LSB
	buf[6] = 1 // EV_CURRENT
	// e_type (ET_EXEC=2), e_machine (EM_X86_64=62), e_version
	le(16, 2)
	le(18, 62)
	le32(20, 1)
	// e_entry, e_phoff (right after the 64-byte header), e_shoff (none)
	le64(24, 0x1000)
	le64(32, ehSize)
	le64(40, 0)
	// e_ehsize, e_phentsize, e_phnum
	le(52, ehSize)
	le(54, phSize)
	le(56, 1)

	// one Elf64_Phdr at offset ehSize: p_type=PT_LOAD(1), p_flags, rest zero
	ph := ehSize
	le32(ph+0, 1) // PT_LOAD
	le32(ph+4, uint32(flags))

	return buf
}
