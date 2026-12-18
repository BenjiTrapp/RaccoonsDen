package parse

// HPACK encoding helpers for tests. Only what is needed to build inputs for the
// decoder, so the tests exercise real wire bytes rather than internal state.

// hpackInt appends a prefix-coded integer, RFC 7541 section 5.1.
func hpackInt(out []byte, prefix byte, bits uint, v int) []byte {
	mask := int((1 << bits) - 1)
	if v < mask {
		return append(out, prefix|byte(v))
	}
	out = append(out, prefix|byte(mask))
	v -= mask
	for v >= 0x80 {
		out = append(out, byte(v&0x7f)|0x80)
		v >>= 7
	}
	return append(out, byte(v))
}

// hpackStr appends a string literal, optionally Huffman coded.
func hpackStr(out []byte, s string, huff bool) []byte {
	if huff {
		enc := huffmanEncode(s)
		out = hpackInt(out, 0x80, 7, len(enc))
		return append(out, enc...)
	}
	out = hpackInt(out, 0x00, 7, len(s))
	return append(out, s...)
}

// hpackIndexed emits an indexed header field.
func hpackIndexed(out []byte, idx int) []byte {
	return hpackInt(out, 0x80, 7, idx)
}

// hpackLiteralIndexed emits a literal with incremental indexing, which is what
// grows the dynamic table.
func hpackLiteralIndexed(out []byte, name, value string, huff bool) []byte {
	out = hpackInt(out, 0x40, 6, 0) // new name
	out = hpackStr(out, name, huff)
	return hpackStr(out, value, huff)
}

// hpackLiteralIndexedName emits a literal whose name comes from the table.
func hpackLiteralIndexedName(out []byte, nameIdx int, value string, huff bool) []byte {
	out = hpackInt(out, 0x40, 6, nameIdx)
	return hpackStr(out, value, huff)
}

// hpackLiteralNoIndex emits a literal that must not enter the table.
func hpackLiteralNoIndex(out []byte, name, value string, huff bool) []byte {
	out = hpackInt(out, 0x00, 4, 0)
	out = hpackStr(out, name, huff)
	return hpackStr(out, value, huff)
}

// hpackTableSizeUpdate emits a dynamic table size update.
func hpackTableSizeUpdate(out []byte, size int) []byte {
	return hpackInt(out, 0x20, 5, size)
}
