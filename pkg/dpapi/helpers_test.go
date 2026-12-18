package dpapi

import (
	"crypto/cipher"
	"testing"
)

// pkcs7Pad appends PKCS#7 padding to a multiple of block (test-side encrypt).
func pkcs7Pad(b []byte, block int) []byte {
	n := block - (len(b) % block)
	if n == 0 {
		n = block
	}
	pad := make([]byte, n)
	for i := range pad {
		pad[i] = byte(n)
	}
	return append(append([]byte(nil), b...), pad...)
}

// cbcEncryptZeroIV is the encrypt counterpart of cbcDecryptZeroIV.
func cbcEncryptZeroIV(t *testing.T, ca cipherAlgo, key, data []byte) []byte {
	t.Helper()
	blk, err := ca.newBlock(key[:ca.keyLen])
	if err != nil {
		t.Fatal(err)
	}
	iv := make([]byte, ca.ivLen)
	out := make([]byte, len(data))
	cipher.NewCBCEncrypter(blk, iv).CryptBlocks(out, data)
	return out
}
