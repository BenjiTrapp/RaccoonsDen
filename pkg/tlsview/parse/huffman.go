package parse

import "sync"

// Huffman decoding for HPACK string literals.
//
// Decoding walks a binary trie built once from huffTable. Codes run up to 30
// bits, so a flat lookup table would need a gigabyte; a trie costs one node per
// bit of depth and is plenty fast for the volumes here.

type huffNode struct {
	// children indexed by the next bit. Nil means the path is invalid.
	child [2]*huffNode
	// sym is set on leaves; -1 on interior nodes.
	sym int
}

var (
	huffRootOnce sync.Once
	huffRoot     *huffNode
)

func huffmanTrie() *huffNode {
	huffRootOnce.Do(func() {
		huffRoot = &huffNode{sym: -1}
		for sym, hc := range huffTable {
			n := huffRoot
			for i := int(hc.bits) - 1; i >= 0; i-- {
				bit := (hc.code >> uint(i)) & 1
				next := n.child[bit]
				if next == nil {
					next = &huffNode{sym: -1}
					n.child[bit] = next
				}
				n = next
			}
			n.sym = sym
		}
	})
	return huffRoot
}

/*
 * huffmanDecode expands one Huffman-coded string.
 *
 * Padding rules from RFC 7541 section 5.2 are enforced rather than ignored,
 * because a decoder that accepts anything as padding will happily turn a
 * corrupt block into believable text:
 *
 *   - padding must be fewer than 8 bits
 *   - padding must be the most significant bits of the EOS code, that is all
 *     ones
 *   - EOS may not appear as a decoded symbol
 */
func huffmanDecode(in []byte) (string, error) {
	root := huffmanTrie()
	out := make([]byte, 0, len(in)*8/5)

	n := root
	depth := 0

	for _, b := range in {
		for i := 7; i >= 0; i-- {
			bit := (b >> uint(i)) & 1
			n = n.child[bit]
			if n == nil {
				return "", errHPACKHuffman
			}
			depth++
			if n.sym >= 0 {
				if n.sym == huffEOS {
					// EOS is padding only, never a value.
					return "", errHPACKHuffman
				}
				out = append(out, byte(n.sym))
				if len(out) > MaxHeaderListSize {
					return "", errHPACKTooLarge
				}
				n = root
				depth = 0
			}
		}
	}

	if n != root {
		// A partial code is left over; it must be valid EOS padding, which is
		// all ones and shorter than a byte.
		if depth >= 8 {
			return "", errHPACKHuffman
		}
		if !huffOnlyOnesPath(root, in, depth) {
			return "", errHPACKHuffman
		}
	}

	return string(out), nil
}

// huffOnlyOnesPath reports whether the trailing `depth` bits of in are all ones,
// which is the only legal padding.
func huffOnlyOnesPath(root *huffNode, in []byte, depth int) bool {
	if depth == 0 || len(in) == 0 {
		return depth == 0
	}
	last := in[len(in)-1]
	mask := byte((1 << uint(depth)) - 1)
	return last&mask == mask
}

// huffmanEncode is only used by tests, to build inputs for the decoder without
// hand-assembling bit patterns.
func huffmanEncode(s string) []byte {
	var out []byte
	var acc uint64
	var bits uint

	for i := 0; i < len(s); i++ {
		hc := huffTable[s[i]]
		acc = acc<<uint(hc.bits) | uint64(hc.code)
		bits += uint(hc.bits)
		for bits >= 8 {
			bits -= 8
			out = append(out, byte(acc>>bits))
		}
	}
	if bits > 0 {
		// Pad with the high bits of EOS, which are all ones.
		pad := 8 - bits
		acc = acc<<pad | uint64((1<<pad)-1)
		out = append(out, byte(acc))
	}
	return out
}
