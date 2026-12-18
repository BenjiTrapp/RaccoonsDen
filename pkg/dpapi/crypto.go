package dpapi

// Shared DPAPI crypto primitives (pure Go, CGO-free).
//
// These mirror the long-published Windows DPAPI on-disk schemes (the same math
// implemented by SharpDPAPI, mimikatz dpapi::*, impacket dpapi.py and the
// dpapick library). Every function here takes raw bytes and returns raw bytes,
// so the whole package is unit-testable on any OS with round-trip / known-answer
// vectors (see the *_test.go files) — no Windows, no CryptUnprotectData, no live
// host state. The live-artifact acquisition that feeds these functions is the
// quiet, no-decrypt harvest collector in pkg/harvest (Windows-only edge); the
// decryption itself is offline by design (OpSec: no on-host DPAPI calls).

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"unicode/utf16"

	"golang.org/x/crypto/md4"
	"golang.org/x/crypto/pbkdf2"
)

// Wincrypt ALG_ID values that appear in masterkey / blob headers.
const (
	calgSHA1   = 0x8004
	calgSHA256 = 0x800c
	calgSHA384 = 0x800d
	calgSHA512 = 0x800e

	calg3DES   = 0x6603
	calgAES128 = 0x660e
	calgAES192 = 0x660f
	calgAES256 = 0x6610
	calgDES    = 0x6601
)

var (
	errUnknownHashAlgo   = errors.New("dpapi: unknown hash ALG_ID")
	errUnknownCipherAlgo = errors.New("dpapi: unknown cipher ALG_ID")
	errShort             = errors.New("dpapi: truncated structure")
)

// hashAlgo describes a Wincrypt hash by its Go constructor and dimensions.
type hashAlgo struct {
	id        uint32
	digestLen int
	blockSize int
	new       func() hash.Hash
}

// cipherAlgo describes a Wincrypt symmetric cipher by key/iv/block sizes.
type cipherAlgo struct {
	id       uint32
	keyLen   int
	ivLen    int
	block    int
	newBlock func(key []byte) (cipher.Block, error)
}

func lookupHash(id uint32) (hashAlgo, error) {
	switch id {
	case calgSHA1:
		return hashAlgo{id, 20, 64, sha1.New}, nil
	case calgSHA256:
		return hashAlgo{id, 32, 64, sha256.New}, nil
	case calgSHA384:
		return hashAlgo{id, 48, 128, sha512.New384}, nil
	case calgSHA512:
		return hashAlgo{id, 64, 128, sha512.New}, nil
	default:
		return hashAlgo{}, fmt.Errorf("%w (0x%04x)", errUnknownHashAlgo, id)
	}
}

func lookupCipher(id uint32) (cipherAlgo, error) {
	switch id {
	case calgAES128:
		return cipherAlgo{id, 16, 16, 16, aes.NewCipher}, nil
	case calgAES192:
		return cipherAlgo{id, 24, 16, 16, aes.NewCipher}, nil
	case calgAES256:
		return cipherAlgo{id, 32, 16, 16, aes.NewCipher}, nil
	case calg3DES:
		return cipherAlgo{id, 24, 8, 8, des.NewTripleDESCipher}, nil
	case calgDES:
		return cipherAlgo{id, 8, 8, 8, des.NewCipher}, nil
	default:
		return cipherAlgo{}, fmt.Errorf("%w (0x%04x)", errUnknownCipherAlgo, id)
	}
}

// utf16le encodes a Go string as UTF-16LE bytes (no BOM, no terminator).
func utf16le(s string) []byte {
	u := utf16.Encode([]rune(s))
	out := make([]byte, 2*len(u))
	for i, r := range u {
		binary.LittleEndian.PutUint16(out[2*i:], r)
	}
	return out
}

// sha1Of returns SHA-1(data).
func sha1Of(data []byte) []byte {
	h := sha1.Sum(data)
	return h[:]
}

// md4Of returns MD4(data) — the NT-hash primitive (over UTF-16LE input).
func md4Of(data []byte) []byte {
	h := md4.New()
	h.Write(data)
	return h.Sum(nil)
}

// hmacHash returns HMAC(key, data) under the given hash constructor.
func hmacHash(newH func() hash.Hash, key, data []byte) []byte {
	m := hmac.New(newH, key)
	m.Write(data)
	return m.Sum(nil)
}

// hmacNew returns an incremental HMAC under the hashAlgo, keyed by key.
func hmacNew(ha hashAlgo, key []byte) hash.Hash {
	return hmac.New(ha.new, key)
}

// dataDecrypt performs the masterkey/CBC unwrap: derive keyLen+ivLen bytes via
// PBKDF2(pwdKey, salt=iv, rounds, prf=hashAlgo), then AES/3DES-CBC-decrypt raw.
// This is dpapick's crypto.dataDecrypt; raw must be block-aligned.
func dataDecrypt(ca cipherAlgo, ha hashAlgo, raw, pwdKey, salt []byte, rounds int) ([]byte, error) {
	derived := pbkdf2.Key(pwdKey, salt, rounds, ca.keyLen+ca.ivLen, ha.new)
	key := derived[:ca.keyLen]
	iv := derived[ca.keyLen : ca.keyLen+ca.ivLen]
	if len(raw)%ca.block != 0 {
		return nil, fmt.Errorf("dpapi: ciphertext not block-aligned (%d %% %d)", len(raw), ca.block)
	}
	block, err := ca.newBlock(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(raw))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(out, raw)
	return out, nil
}

// dpapiHMAC recomputes the masterkey integrity tag:
// HMAC( HMAC(pwdKey, hmacSalt), value ) under hashAlgo. Matches
// crypto.DPAPIHmac in dpapick / the mimikatz masterkey verification.
func dpapiHMAC(ha hashAlgo, pwdKey, hmacSalt, value []byte) []byte {
	encKey := hmacHash(ha.new, pwdKey, hmacSalt)
	return hmacHash(ha.new, encKey, value)
}

// cbcDecryptZeroIV decrypts data with a zero IV (used by the blob path, where
// the session key already binds the salt). data must be block-aligned.
func cbcDecryptZeroIV(ca cipherAlgo, key, data []byte) ([]byte, error) {
	if len(key) < ca.keyLen {
		return nil, fmt.Errorf("dpapi: derived key too short (%d < %d)", len(key), ca.keyLen)
	}
	block, err := ca.newBlock(key[:ca.keyLen])
	if err != nil {
		return nil, err
	}
	if len(data)%ca.block != 0 {
		return nil, fmt.Errorf("dpapi: blob data not block-aligned (%d %% %d)", len(data), ca.block)
	}
	iv := make([]byte, ca.ivLen)
	out := make([]byte, len(data))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(out, data)
	return out, nil
}

// cryptDeriveKey reproduces the CryptoAPI CryptDeriveKey expansion used when a
// session key shorter than the cipher's key length must be stretched (the
// classic 0x36/0x5c ipad/opad SHA trick). If the input is already long enough
// it is returned as-is (after an optional hash-down when longer than blockSize).
func cryptDeriveKey(ha hashAlgo, ca cipherAlgo, key []byte) []byte {
	if len(key) > ha.blockSize {
		key = hmacDigestOnce(ha, key)
	}
	if len(key) >= ca.keyLen {
		return key[:ca.keyLen]
	}
	ipad := make([]byte, ha.blockSize)
	opad := make([]byte, ha.blockSize)
	for i := 0; i < ha.blockSize; i++ {
		var b byte
		if i < len(key) {
			b = key[i]
		}
		ipad[i] = b ^ 0x36
		opad[i] = b ^ 0x5c
	}
	h1 := ha.new()
	h1.Write(ipad)
	h2 := ha.new()
	h2.Write(opad)
	out := append(h1.Sum(nil), h2.Sum(nil)...)
	return out[:ca.keyLen]
}

// hmacDigestOnce hashes key once with the plain hash (not HMAC) — the "hash
// down" branch of CryptDeriveKey when the material exceeds the block size.
func hmacDigestOnce(ha hashAlgo, key []byte) []byte {
	h := ha.new()
	h.Write(key)
	return h.Sum(nil)
}

// pkcs7Unpad removes PKCS#7 padding, tolerating unpadded/over-long values by
// returning the input unchanged when the trailer is not valid padding.
func pkcs7Unpad(b []byte, block int) []byte {
	if len(b) == 0 {
		return b
	}
	n := int(b[len(b)-1])
	if n <= 0 || n > block || n > len(b) {
		return b
	}
	for _, c := range b[len(b)-n:] {
		if int(c) != n {
			return b
		}
	}
	return b[:len(b)-n]
}
