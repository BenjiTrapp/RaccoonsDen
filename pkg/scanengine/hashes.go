package scanengine

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
)

// Hashes are the identity of a scanned buffer. MD5 and SHA1 are included because
// the rest of the intel world still keys on them; SHA256 is the one to quote. The
// vendor engine returns only SHA1/SHA256; Builtin returns all three so a hash
// lookup can hit whichever feed a caller has.
type Hashes struct {
	MD5    string `json:"md5"`
	SHA1   string `json:"sha1"`
	SHA256 string `json:"sha256"`
}

func hashAll(data []byte) Hashes {
	m := md5.Sum(data)
	s1 := sha1.Sum(data)
	s256 := sha256.Sum256(data)
	return Hashes{
		MD5:    hex.EncodeToString(m[:]),
		SHA1:   hex.EncodeToString(s1[:]),
		SHA256: hex.EncodeToString(s256[:]),
	}
}

// --- fuzzy hash -------------------------------------------------------------
//
// A context-triggered piecewise hash in the shape of ssdeep ("bs:h1:h2"), so a
// near-duplicate of a known sample lands on a similar string. It follows the
// published algorithm — a 7-byte rolling window triggers a fixed hash at block
// boundaries, with two block sizes emitted — but it is NOT verified against
// libfuzzy, so it must not be compared to real ssdeep strings. It is here to make
// "this binary is a lightly-rebuilt cousin of that one" visible in-tree, not to
// interoperate with a feed.
const (
	spamSumLength = 64
	minBlockSize  = 3
	rollingWindow = 7
	fnvPrime      = 0x01000193
	hashInit      = 0x28021967
)

const fuzzyB64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

// FuzzyHash returns the piecewise hash of a buffer.
func FuzzyHash(data []byte) string {
	if len(data) == 0 {
		return ""
	}
	bs := minBlockSize
	for bs*spamSumLength < len(data) {
		bs *= 2
	}
	h1 := fuzzyBlock(data, uint32(bs))
	h2 := fuzzyBlock(data, uint32(bs)*2)
	return fmt.Sprintf("%d:%s:%s", bs, h1, h2)
}

// fuzzyBlock runs the rolling-trigger pass at one block size.
func fuzzyBlock(data []byte, blockSize uint32) string {
	var out strings.Builder
	var roll [rollingWindow]byte
	var h1, h2, h3 uint32
	var fnv uint32 = hashInit
	n := 0

	for _, c := range data {
		// rolling hash
		h2 -= h1
		h2 += rollingWindow * uint32(c)
		h1 += uint32(c)
		h1 -= h3
		h3 <<= 5
		h3 ^= uint32(c)
		roll[n%rollingWindow] = c
		n++

		// fixed hash over the bytes since the last trigger
		fnv = fnv*fnvPrime ^ uint32(c)

		if (h1+h2+h3)%blockSize == blockSize-1 {
			ch := fuzzyChar(fnv)
			if ch != 0 {
				out.WriteByte(ch)
				if out.Len() >= spamSumLength {
					break
				}
			}
			fnv = hashInit
		}
	}
	// Flush the tail so an exact match of a truncated buffer still hashes.
	if fnv != hashInit && out.Len() < spamSumLength {
		if ch := fuzzyChar(fnv); ch != 0 {
			out.WriteByte(ch)
		}
	}
	if out.Len() == 0 {
		return fuzzyB64[0:0]
	}
	return out.String()
}

// fuzzyChar maps a hash to a base64 character, dropping the NUL byte the way
// ssdeep does so signatures stay printable.
func fuzzyChar(h uint32) byte {
	b := h % 64
	if b == 0 {
		return 0
	}
	return fuzzyB64[b]
}
