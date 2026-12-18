package parse

import (
	"strings"
	"testing"
)

// The structural check that catches transcription errors in a hand-written
// Huffman table. A wrong bit length or a duplicated code still decodes, just
// into the wrong characters, so eyeballing 257 entries proves nothing. Two
// properties do:
//
//   - no code may be a prefix of another, or decoding is ambiguous
//   - the Kraft sum over all code lengths must be exactly 1, which means the
//     code is complete: every bit pattern leads somewhere and no code is missing
func TestHuffmanTableIsValidPrefixCode(t *testing.T) {
	type entry struct {
		sym  int
		code uint32
		bits uint8
	}
	var all []entry
	for sym, hc := range huffTable {
		all = append(all, entry{sym, hc.code, hc.bits})

		// A code must fit in its declared length.
		if hc.bits == 0 || hc.bits > 30 {
			t.Fatalf("symbol %d: implausible bit length %d", sym, hc.bits)
		}
		if hc.bits < 32 && hc.code >= 1<<uint(hc.bits) {
			t.Errorf("symbol %d: code %#x does not fit in %d bits", sym, hc.code, hc.bits)
		}
	}

	// Prefix-freedom, checked pairwise on the shorter length.
	for i := 0; i < len(all); i++ {
		for j := i + 1; j < len(all); j++ {
			a, b := all[i], all[j]
			if a.bits > b.bits {
				a, b = b, a
			}
			shift := b.bits - a.bits
			if b.code>>uint(shift) == a.code {
				t.Fatalf("symbol %d (%#x/%d) is a prefix of symbol %d (%#x/%d)",
					a.sym, a.code, a.bits, b.sym, b.code, b.bits)
			}
		}
	}

	// Kraft sum, scaled to avoid floating point: sum of 2^(30-bits) must be 2^30.
	var sum uint64
	for _, e := range all {
		sum += 1 << uint(30-e.bits)
	}
	if sum != 1<<30 {
		t.Errorf("Kraft sum = %d, want %d; the code is %s", sum, uint64(1)<<30,
			map[bool]string{true: "over-complete", false: "incomplete"}[sum > 1<<30])
	}
}

func TestHuffmanRoundTrip(t *testing.T) {
	cases := []string{
		"",
		"a",
		"www.example.com",
		"/index.html?foo=bar&baz=1",
		"Mon, 28 Sep 2026 08:23:44 GMT",
		"no-cache, no-store, must-revalidate",
		"application/json; charset=utf-8",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
		strings.Repeat("abcdefghijklmnopqrstuvwxyz0123456789", 20),
		"\x00\x01\x7f\x80\xfe\xff", // the long, rare codes
	}
	for _, want := range cases {
		got, err := huffmanDecode(huffmanEncode(want))
		if err != nil {
			t.Errorf("decode(encode(%q)) failed: %v", trunc(want), err)
			continue
		}
		if got != want {
			t.Errorf("round trip mismatch:\n got %q\nwant %q", trunc(got), trunc(want))
		}
	}
}

// Known-answer test with a value from RFC 7541 appendix C.4.1, so the table is
// pinned to the specification and not merely self-consistent.
func TestHuffmanKnownAnswer(t *testing.T) {
	// "www.example.com" encodes to f1e3c2e5f23a6ba0ab90f4ff.
	want := []byte{0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff}
	got := huffmanEncode("www.example.com")
	if len(got) != len(want) {
		t.Fatalf("encoded length %d, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("encoding differs from RFC 7541 C.4.1 at byte %d: %#x vs %#x\n got %x\nwant %x",
				i, got[i], want[i], got, want)
		}
	}

	decoded, err := huffmanDecode(want)
	if err != nil {
		t.Fatalf("decoding the RFC's own bytes failed: %v", err)
	}
	if decoded != "www.example.com" {
		t.Errorf("decoded %q", decoded)
	}

	// The second literal from the same example: "custom-key".
	want2 := []byte{0x25, 0xa8, 0x49, 0xe9, 0x5b, 0xa9, 0x7d, 0x7f}
	if d, err := huffmanDecode(want2); err != nil || d != "custom-key" {
		t.Errorf("decode(custom-key bytes) = %q, %v", d, err)
	}
}

// Padding rules exist so a corrupt block cannot be silently read as text.
func TestHuffmanRejectsBadPadding(t *testing.T) {
	// Padding must be all ones. Zeros are not valid EOS bits.
	if _, err := huffmanDecode([]byte{0xf1, 0xe3, 0x00}); err == nil {
		t.Error("zero padding was accepted")
	}
	// A full byte of padding is too much; that is a missing symbol, not padding.
	if _, err := huffmanDecode([]byte{0xff}); err == nil {
		t.Error("eight bits of padding were accepted")
	}
	// EOS as an actual symbol is forbidden.
	eos := []byte{0xff, 0xff, 0xff, 0xff}
	if _, err := huffmanDecode(eos); err == nil {
		t.Error("an encoded EOS symbol was accepted")
	}
}

func trunc(s string) string {
	if len(s) <= 60 {
		return s
	}
	return s[:60] + "..."
}
