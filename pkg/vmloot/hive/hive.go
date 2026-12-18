// Package hive is a minimal, read-only Windows registry hive (regf) parser
// sufficient to feed the offline SILPH/DPAPI credential math: it resolves a key
// path, reads a value's raw bytes, enumerates subkeys/values, and reads a key's
// class name (where the SYSKEY/bootkey material hides). It parses the standard
// cell types (nk/vk/sk/lf/lh/li/ri) plus big-data (db) values.
//
// It performs no writes and no log/transaction replay — a hive captured from a
// powered-off or snapshotted guest is clean; a hive with an unflushed transaction
// log (.LOG1/.LOG2) is read as-is (documented rest-gap).
package hive

import (
	"encoding/binary"
	"fmt"
	"strings"
	"unicode/utf16"
)

// hbinBase is the byte offset where the hive bins (and thus all cell offsets)
// are anchored, immediately after the 4 KiB base block.
const hbinBase = 0x1000

// Hive is a parsed registry hive.
type Hive struct {
	b       []byte
	rootOff uint32
}

// Open validates the base block and locates the root cell.
func Open(b []byte) (*Hive, error) {
	if len(b) < hbinBase {
		return nil, fmt.Errorf("hive: too small (%d bytes)", len(b))
	}
	if string(b[0:4]) != "regf" {
		return nil, fmt.Errorf("hive: bad regf signature")
	}
	root := binary.LittleEndian.Uint32(b[0x24:0x28])
	return &Hive{b: b, rootOff: root}, nil
}

// cell returns the data bytes of the cell at hive-relative offset off (the bytes
// after the 4-byte cell size header).
func (h *Hive) cell(off uint32) ([]byte, bool) {
	base := hbinBase + int(off)
	if base < 0 || base+4 > len(h.b) {
		return nil, false
	}
	sz := int32(binary.LittleEndian.Uint32(h.b[base : base+4]))
	if sz < 0 {
		sz = -sz // negative == allocated
	}
	if sz < 4 || base+int(sz) > len(h.b) {
		return nil, false
	}
	return h.b[base+4 : base+int(sz)], true
}

// Key is a handle to a key node (nk cell).
type Key struct {
	h  *Hive
	nk []byte
}

// Root returns the hive's root key.
func (h *Hive) Root() (*Key, error) {
	nk, ok := h.cell(h.rootOff)
	if !ok || len(nk) < 0x4C || string(nk[0:2]) != "nk" {
		return nil, fmt.Errorf("hive: invalid root key")
	}
	return &Key{h: h, nk: nk}, nil
}

// OpenKey resolves a backslash-separated path from the root (case-insensitive).
func (h *Hive) OpenKey(path string) (*Key, error) {
	k, err := h.Root()
	if err != nil {
		return nil, err
	}
	for _, comp := range splitPath(path) {
		sub, err := k.Subkey(comp)
		if err != nil {
			return nil, fmt.Errorf("hive: %q: %w", path, err)
		}
		k = sub
	}
	return k, nil
}

// name returns the key's name.
func (k *Key) name() string {
	flags := binary.LittleEndian.Uint16(k.nk[0x02:0x04])
	nameLen := int(binary.LittleEndian.Uint16(k.nk[0x48:0x4A]))
	if 0x4C+nameLen > len(k.nk) {
		return ""
	}
	raw := k.nk[0x4C : 0x4C+nameLen]
	if flags&0x20 != 0 { // KEY_COMP_NAME: ASCII/latin1
		return string(raw)
	}
	return decodeUTF16(raw)
}

// ClassName returns the key's class-name string (used for the LSA bootkey).
func (k *Key) ClassName() (string, error) {
	classOff := binary.LittleEndian.Uint32(k.nk[0x30:0x34])
	classLen := int(binary.LittleEndian.Uint16(k.nk[0x4A:0x4C]))
	if classOff == 0xFFFFFFFF || classLen == 0 {
		return "", fmt.Errorf("hive: key has no class name")
	}
	data, ok := k.h.cell(classOff)
	if !ok || len(data) < classLen {
		return "", fmt.Errorf("hive: bad class-name cell")
	}
	return decodeUTF16(data[:classLen]), nil
}

// subkeyOffsets flattens a subkey-list cell (lf/lh/li/ri) into nk offsets.
func (h *Hive) subkeyOffsets(listOff uint32) []uint32 {
	if listOff == 0xFFFFFFFF || listOff == 0 {
		return nil
	}
	cell, ok := h.cell(listOff)
	if !ok || len(cell) < 4 {
		return nil
	}
	sig := string(cell[0:2])
	count := int(binary.LittleEndian.Uint16(cell[2:4]))
	var out []uint32
	switch sig {
	case "lf", "lh": // 8-byte entries: offset + hash
		for i := 0; i < count; i++ {
			p := 4 + i*8
			if p+4 > len(cell) {
				break
			}
			out = append(out, binary.LittleEndian.Uint32(cell[p:p+4]))
		}
	case "li": // 4-byte entries: offset
		for i := 0; i < count; i++ {
			p := 4 + i*4
			if p+4 > len(cell) {
				break
			}
			out = append(out, binary.LittleEndian.Uint32(cell[p:p+4]))
		}
	case "ri": // 4-byte entries: pointers to sub-lists
		for i := 0; i < count; i++ {
			p := 4 + i*4
			if p+4 > len(cell) {
				break
			}
			out = append(out, h.subkeyOffsets(binary.LittleEndian.Uint32(cell[p:p+4]))...)
		}
	}
	return out
}

// Subkey returns the named child key (case-insensitive).
func (k *Key) Subkey(name string) (*Key, error) {
	listOff := binary.LittleEndian.Uint32(k.nk[0x1C:0x20])
	for _, off := range k.h.subkeyOffsets(listOff) {
		nk, ok := k.h.cell(off)
		if !ok || len(nk) < 0x4C || string(nk[0:2]) != "nk" {
			continue
		}
		child := &Key{h: k.h, nk: nk}
		if strings.EqualFold(child.name(), name) {
			return child, nil
		}
	}
	return nil, fmt.Errorf("subkey %q not found", name)
}

// SubkeyNames lists the child key names.
func (k *Key) SubkeyNames() []string {
	listOff := binary.LittleEndian.Uint32(k.nk[0x1C:0x20])
	var out []string
	for _, off := range k.h.subkeyOffsets(listOff) {
		nk, ok := k.h.cell(off)
		if !ok || len(nk) < 0x4C || string(nk[0:2]) != "nk" {
			continue
		}
		out = append(out, (&Key{h: k.h, nk: nk}).name())
	}
	return out
}

// Value returns the raw data bytes and the registry type of the named value.
// An empty name selects the key's default value.
func (k *Key) Value(name string) ([]byte, uint32, error) {
	valCount := int(binary.LittleEndian.Uint32(k.nk[0x24:0x28]))
	valListOff := binary.LittleEndian.Uint32(k.nk[0x28:0x2C])
	if valCount == 0 || valListOff == 0xFFFFFFFF {
		return nil, 0, fmt.Errorf("value %q not found (no values)", name)
	}
	list, ok := k.h.cell(valListOff)
	if !ok {
		return nil, 0, fmt.Errorf("bad value list")
	}
	for i := 0; i < valCount; i++ {
		p := i * 4
		if p+4 > len(list) {
			break
		}
		vkOff := binary.LittleEndian.Uint32(list[p : p+4])
		vk, ok := k.h.cell(vkOff)
		if !ok || len(vk) < 0x14 || string(vk[0:2]) != "vk" {
			continue
		}
		vName := k.h.valueName(vk)
		if strings.EqualFold(vName, name) {
			data, typ, err := k.h.valueData(vk)
			return data, typ, err
		}
	}
	return nil, 0, fmt.Errorf("value %q not found", name)
}

// ValueNames lists the value names of the key.
func (k *Key) ValueNames() []string {
	valCount := int(binary.LittleEndian.Uint32(k.nk[0x24:0x28]))
	valListOff := binary.LittleEndian.Uint32(k.nk[0x28:0x2C])
	if valCount == 0 || valListOff == 0xFFFFFFFF {
		return nil
	}
	list, ok := k.h.cell(valListOff)
	if !ok {
		return nil
	}
	var out []string
	for i := 0; i < valCount; i++ {
		p := i * 4
		if p+4 > len(list) {
			break
		}
		vk, ok := k.h.cell(binary.LittleEndian.Uint32(list[p : p+4]))
		if !ok || len(vk) < 0x14 || string(vk[0:2]) != "vk" {
			continue
		}
		out = append(out, k.h.valueName(vk))
	}
	return out
}

func (h *Hive) valueName(vk []byte) string {
	nameLen := int(binary.LittleEndian.Uint16(vk[0x02:0x04]))
	flags := binary.LittleEndian.Uint16(vk[0x10:0x12])
	if nameLen == 0 {
		return "" // default value
	}
	if 0x14+nameLen > len(vk) {
		return ""
	}
	raw := vk[0x14 : 0x14+nameLen]
	if flags&0x1 != 0 { // VALUE_COMP_NAME: ASCII
		return string(raw)
	}
	return decodeUTF16(raw)
}

func (h *Hive) valueData(vk []byte) ([]byte, uint32, error) {
	dataSize := binary.LittleEndian.Uint32(vk[0x04:0x08])
	dataOff := binary.LittleEndian.Uint32(vk[0x08:0x0C])
	typ := binary.LittleEndian.Uint32(vk[0x0C:0x10])

	// Inline value: high bit set, up to 4 bytes stored in the offset field.
	if dataSize&0x80000000 != 0 {
		n := int(dataSize & 0xFFFF)
		if n > 4 {
			n = 4
		}
		return append([]byte(nil), vk[0x08:0x08+n]...), typ, nil
	}

	size := int(dataSize)
	// Big data: values over 16344 bytes are split into segments via a "db" cell.
	if size > 16344 {
		return h.bigData(dataOff, size, typ)
	}
	cell, ok := h.cell(dataOff)
	if !ok || len(cell) < size {
		if ok {
			return append([]byte(nil), cell...), typ, nil // truncated but usable
		}
		return nil, 0, fmt.Errorf("bad value data cell")
	}
	return append([]byte(nil), cell[:size]...), typ, nil
}

// bigData reassembles a value stored as a "db" segment list.
func (h *Hive) bigData(dbOff uint32, size int, typ uint32) ([]byte, uint32, error) {
	db, ok := h.cell(dbOff)
	if !ok || len(db) < 8 || string(db[0:2]) != "db" {
		return nil, 0, fmt.Errorf("bad big-data cell")
	}
	segCount := int(binary.LittleEndian.Uint16(db[2:4]))
	listOff := binary.LittleEndian.Uint32(db[4:8])
	list, ok := h.cell(listOff)
	if !ok {
		return nil, 0, fmt.Errorf("bad big-data segment list")
	}
	out := make([]byte, 0, size)
	const segMax = 16344
	for i := 0; i < segCount && len(out) < size; i++ {
		p := i * 4
		if p+4 > len(list) {
			break
		}
		seg, ok := h.cell(binary.LittleEndian.Uint32(list[p : p+4]))
		if !ok {
			break
		}
		take := segMax
		if len(seg) < take {
			take = len(seg)
		}
		if len(out)+take > size {
			take = size - len(out)
		}
		out = append(out, seg[:take]...)
	}
	return out, typ, nil
}

func splitPath(p string) []string {
	p = strings.ReplaceAll(p, "/", "\\")
	var out []string
	for _, c := range strings.Split(p, "\\") {
		if c != "" {
			out = append(out, c)
		}
	}
	return out
}

func decodeUTF16(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	return strings.TrimRight(string(utf16.Decode(u)), "\x00")
}
