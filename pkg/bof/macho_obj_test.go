package bof

import (
	"encoding/binary"
	"testing"
)

// The relocation-patching kernels are pure functions, so they are verified here
// on ANY host against hand-computed AArch64 encodings — this is the verifiable
// heart of mac-9 (the in-memory *execution* that consumes their output is
// JIT-entitlement-gated and can't run on an unentitled build; see loader_darwin).

func le32(v uint32) []byte {
	b := make([]byte, 4)
	binary.LittleEndian.PutUint32(b, v)
	return b
}
func rd32(b []byte) uint32 { return binary.LittleEndian.Uint32(b) }

func TestPatchUnsigned(t *testing.T) {
	b := make([]byte, 8)
	if err := patchUnsigned(b, 0x1122334455667788, 3); err != nil {
		t.Fatal(err)
	}
	if got := binary.LittleEndian.Uint64(b); got != 0x1122334455667788 {
		t.Errorf("uint64 = %#x", got)
	}
	b4 := make([]byte, 4)
	if err := patchUnsigned(b4, 0xdeadbeef, 2); err != nil {
		t.Fatal(err)
	}
	if got := binary.LittleEndian.Uint32(b4); got != 0xdeadbeef {
		t.Errorf("uint32 = %#x", got)
	}
	if err := patchUnsigned(make([]byte, 4), 0, 1); err == nil {
		t.Error("length 1 should be rejected")
	}
}

func TestPatchBranch26(t *testing.T) {
	// BL #0 base = 0x94000000. delta 0x100 → imm26 = 0x40 → 0x94000040.
	loc := le32(0x94000000)
	if err := patchBranch26(loc, 0x100); err != nil {
		t.Fatal(err)
	}
	if got := rd32(loc); got != 0x94000040 {
		t.Errorf("BL patched = %#x, want 0x94000040", got)
	}
	// Negative branch: delta -4 → imm26 = 0x3ffffff (all ones) → 0x97ffffff.
	loc = le32(0x94000000)
	if err := patchBranch26(loc, -4); err != nil {
		t.Fatal(err)
	}
	if got := rd32(loc); got != 0x97ffffff {
		t.Errorf("BL -4 patched = %#x, want 0x97ffffff", got)
	}
	// Out of ±128MB range must error (routes to a veneer in the loader).
	if err := patchBranch26(le32(0x94000000), 0x8000000); err == nil {
		t.Error("BRANCH26 beyond +128MB should error")
	}
}

func TestPatchPage21(t *testing.T) {
	// ADRP x0 base = 0x90000000. pc=0x1000 target=0x5000 → pageDelta=4.
	// immhi = (4>>2)<<5 = 0x20 ; immlo = 0. → 0x90000020.
	loc := le32(0x90000000)
	if err := patchPage21(loc, 0x5000, 0x1000); err != nil {
		t.Fatal(err)
	}
	if got := rd32(loc); got != 0x90000020 {
		t.Errorf("ADRP patched = %#x, want 0x90000020", got)
	}
	// Same page → delta 0 → instruction unchanged low bits.
	loc = le32(0x90000000)
	if err := patchPage21(loc, 0x1abc, 0x1000); err != nil {
		t.Fatal(err)
	}
	if got := rd32(loc); got != 0x90000000 {
		t.Errorf("ADRP same-page = %#x, want 0x90000000", got)
	}
}

func TestPatchPageOff12_Add(t *testing.T) {
	// ADD x0,x0,#0 base = 0x91000000 (not load/store → unscaled).
	loc := le32(0x91000000)
	if err := patchPageOff12(loc, 0x5678); err != nil {
		t.Fatal(err)
	}
	// off = 0x678 → <<10 = 0x19E000 → 0x9119E000.
	if got := rd32(loc); got != 0x9119E000 {
		t.Errorf("ADD lo12 = %#x, want 0x9119E000", got)
	}
}

func TestPatchPageOff12_LoadScaled(t *testing.T) {
	// LDR x0,[x0,#0] base = 0xF9400000 → load/store, size=3 (dword) → scale 8.
	// target 0x2010 → off 0x010 → off>>3 = 2 → <<10 = 0x800 → 0xF9400800.
	loc := le32(0xF9400000)
	if err := patchPageOff12(loc, 0x2010); err != nil {
		t.Fatal(err)
	}
	if got := rd32(loc); got != 0xF9400800 {
		t.Errorf("LDR lo12 = %#x, want 0xF9400800", got)
	}
	// Misaligned offset for a scaled load must error.
	if err := patchPageOff12(le32(0xF9400000), 0x2004); err == nil {
		t.Error("misaligned scaled load offset should error")
	}
}

func TestParseMachOObj_RejectsNonObject(t *testing.T) {
	if _, err := ParseMachOObj([]byte("not mach-o")); err == nil {
		t.Error("garbage should not parse as a Mach-O object")
	}
}
