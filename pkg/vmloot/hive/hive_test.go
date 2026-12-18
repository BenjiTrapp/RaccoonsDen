package hive

import (
	"bytes"
	"encoding/binary"
	"testing"
	"unicode/utf16"
)

// hiveBuilder assembles a minimal but spec-faithful regf hive in memory: a 4 KiB
// base block followed by a single hbin whose cells are addressed by offset from
// hbinBase (0x1000), exactly as Open/cell() expect. It is the KAT fixture for the
// registry parser — no real hive is needed to prove path/value/class parsing.
type hiveBuilder struct {
	bin []byte // the hbin region (offset 0 here == file offset hbinBase)
}

func newHiveBuilder() *hiveBuilder {
	// Reserve a 0x20-byte pseudo hbin header so no real cell lands at offset 0
	// (offset 0 is the "no list" sentinel in subkeyOffsets/Value).
	return &hiveBuilder{bin: make([]byte, 0x20)}
}

// addCell writes a cell (4-byte negative size header = allocated, then data,
// 8-byte aligned) and returns its offset relative to hbinBase.
func (hb *hiveBuilder) addCell(data []byte) uint32 {
	off := uint32(len(hb.bin))
	size := 4 + len(data)
	if pad := size % 8; pad != 0 {
		size += 8 - pad
	}
	hdr := make([]byte, 4)
	binary.LittleEndian.PutUint32(hdr, uint32(int32(-size))) // negative == allocated
	hb.bin = append(hb.bin, hdr...)
	hb.bin = append(hb.bin, data...)
	for len(hb.bin) < int(off)+size {
		hb.bin = append(hb.bin, 0)
	}
	return off
}

func utf16le(s string) []byte {
	u := utf16.Encode([]rune(s))
	b := make([]byte, len(u)*2)
	for i, r := range u {
		binary.LittleEndian.PutUint16(b[2*i:], r)
	}
	return b
}

// addNK builds an nk cell with an ASCII (KEY_COMP_NAME) name.
func (hb *hiveBuilder) addNK(name string, subkeyListOff, valCount, valListOff, classOff uint32, classLen int) uint32 {
	nk := make([]byte, 0x4C+len(name))
	copy(nk[0:2], "nk")
	binary.LittleEndian.PutUint16(nk[0x02:], 0x20) // KEY_COMP_NAME (ASCII name)
	binary.LittleEndian.PutUint32(nk[0x1C:], subkeyListOff)
	binary.LittleEndian.PutUint32(nk[0x24:], valCount)
	binary.LittleEndian.PutUint32(nk[0x28:], valListOff)
	binary.LittleEndian.PutUint32(nk[0x30:], classOff)
	binary.LittleEndian.PutUint16(nk[0x48:], uint16(len(name)))
	binary.LittleEndian.PutUint16(nk[0x4A:], uint16(classLen))
	copy(nk[0x4C:], name)
	return hb.addCell(nk)
}

// addLF builds an lf subkey-list cell over the given child nk offsets.
func (hb *hiveBuilder) addLF(children []uint32) uint32 {
	cell := make([]byte, 4+len(children)*8)
	copy(cell[0:2], "lf")
	binary.LittleEndian.PutUint16(cell[2:], uint16(len(children)))
	for i, off := range children {
		binary.LittleEndian.PutUint32(cell[4+i*8:], off) // offset; hash left 0
	}
	return hb.addCell(cell)
}

// addValueList builds a value-list cell over the given vk offsets.
func (hb *hiveBuilder) addValueList(vks []uint32) uint32 {
	cell := make([]byte, len(vks)*4)
	for i, off := range vks {
		binary.LittleEndian.PutUint32(cell[i*4:], off)
	}
	return hb.addCell(cell)
}

// addInlineVK builds a vk holding a small (<=4 B) value inline in the offset field.
func (hb *hiveBuilder) addInlineVK(name string, typ uint32, data []byte) uint32 {
	vk := make([]byte, 0x14+len(name))
	copy(vk[0:2], "vk")
	binary.LittleEndian.PutUint16(vk[0x02:], uint16(len(name)))
	binary.LittleEndian.PutUint32(vk[0x04:], 0x80000000|uint32(len(data))) // inline flag
	copy(vk[0x08:0x0C], data)
	binary.LittleEndian.PutUint32(vk[0x0C:], typ)
	binary.LittleEndian.PutUint16(vk[0x10:], 0x1) // VALUE_COMP_NAME (ASCII)
	copy(vk[0x14:], name)
	return hb.addCell(vk)
}

// addVK builds a vk whose data lives in a separate data cell.
func (hb *hiveBuilder) addVK(name string, typ uint32, data []byte) uint32 {
	dataOff := hb.addCell(data)
	vk := make([]byte, 0x14+len(name))
	copy(vk[0:2], "vk")
	binary.LittleEndian.PutUint16(vk[0x02:], uint16(len(name)))
	binary.LittleEndian.PutUint32(vk[0x04:], uint32(len(data)))
	binary.LittleEndian.PutUint32(vk[0x08:], dataOff)
	binary.LittleEndian.PutUint32(vk[0x0C:], typ)
	binary.LittleEndian.PutUint16(vk[0x10:], 0x1)
	copy(vk[0x14:], name)
	return hb.addCell(vk)
}

// finish emits the full hive: base block ("regf" + root offset) + hbin.
func (hb *hiveBuilder) finish(rootOff uint32) []byte {
	base := make([]byte, hbinBase)
	copy(base[0:4], "regf")
	binary.LittleEndian.PutUint32(base[0x24:], rootOff)
	return append(base, hb.bin...)
}

func TestHiveParse(t *testing.T) {
	hb := newHiveBuilder()

	// Four Lsa subkeys, each carrying an 8-char class name (bootkey material).
	classes := map[string]string{"JD": "0011aabb", "Skew1": "2233ccdd", "GBG": "4455eeff", "Data": "66778899"}
	var lsaChildren []uint32
	for _, name := range []string{"JD", "Skew1", "GBG", "Data"} {
		cls := utf16le(classes[name])
		classOff := hb.addCell(cls)
		lsaChildren = append(lsaChildren, hb.addNK(name, 0xFFFFFFFF, 0, 0xFFFFFFFF, classOff, len(cls)))
	}
	lsaList := hb.addLF(lsaChildren)

	// Lsa also carries a REG_BINARY value in a separate data cell.
	blob := []byte{0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04, 0x05}
	blobVK := hb.addVK("Blob", 3 /*REG_BINARY*/, blob)
	lsaValList := hb.addValueList([]uint32{blobVK})
	lsa := hb.addNK("Lsa", lsaList, 1, lsaValList, 0xFFFFFFFF, 0)

	control := hb.addNK("Control", hb.addLF([]uint32{lsa}), 0, 0xFFFFFFFF, 0xFFFFFFFF, 0)
	cs1 := hb.addNK("ControlSet001", hb.addLF([]uint32{control}), 0, 0xFFFFFFFF, 0xFFFFFFFF, 0)

	// Select\Current = DWORD 1 (inline).
	cur := make([]byte, 4)
	binary.LittleEndian.PutUint32(cur, 1)
	curVK := hb.addInlineVK("Current", 4 /*REG_DWORD*/, cur)
	sel := hb.addNK("Select", 0xFFFFFFFF, 1, hb.addValueList([]uint32{curVK}), 0xFFFFFFFF, 0)

	root := hb.addNK("ROOT", hb.addLF([]uint32{cs1, sel}), 0, 0xFFFFFFFF, 0xFFFFFFFF, 0)
	raw := hb.finish(root)

	h, err := Open(raw)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	// Path resolution across four levels.
	lsaKey, err := h.OpenKey(`ControlSet001\Control\Lsa`)
	if err != nil {
		t.Fatalf("OpenKey Lsa: %v", err)
	}

	// Class names (the SYSKEY/bootkey inputs) must round-trip exactly.
	for _, name := range []string{"JD", "Skew1", "GBG", "Data"} {
		sub, err := lsaKey.Subkey(name)
		if err != nil {
			t.Fatalf("Subkey %s: %v", name, err)
		}
		cls, err := sub.ClassName()
		if err != nil {
			t.Fatalf("ClassName %s: %v", name, err)
		}
		if cls != classes[name] {
			t.Fatalf("ClassName %s = %q, want %q", name, cls, classes[name])
		}
	}

	// SubkeyNames enumeration.
	names := lsaKey.SubkeyNames()
	if len(names) != 4 {
		t.Fatalf("Lsa SubkeyNames = %v, want 4", names)
	}

	// Non-inline REG_BINARY value.
	got, typ, err := lsaKey.Value("Blob")
	if err != nil {
		t.Fatalf("Value Blob: %v", err)
	}
	if typ != 3 || !bytes.Equal(got, blob) {
		t.Fatalf("Value Blob = %x (typ %d), want %x (typ 3)", got, typ, blob)
	}

	// Inline REG_DWORD value via Select\Current.
	selKey, err := h.OpenKey("Select")
	if err != nil {
		t.Fatalf("OpenKey Select: %v", err)
	}
	data, typ, err := selKey.Value("Current")
	if err != nil {
		t.Fatalf("Value Current: %v", err)
	}
	if typ != 4 || len(data) < 4 || binary.LittleEndian.Uint32(data[:4]) != 1 {
		t.Fatalf("Value Current = %x (typ %d), want DWORD 1", data, typ)
	}

	// A missing key/value must error, not panic.
	if _, err := h.OpenKey(`ControlSet001\Nope`); err == nil {
		t.Fatalf("OpenKey of missing key should error")
	}
	if _, _, err := lsaKey.Value("Missing"); err == nil {
		t.Fatalf("Value of missing name should error")
	}
}
