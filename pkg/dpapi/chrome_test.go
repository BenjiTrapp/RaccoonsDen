package dpapi

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/json"
	"testing"
)

func TestChromeEncryptedKeyBlob(t *testing.T) {
	blob := []byte{0x01, 0x02, 0x03, 0x04, 0xAA, 0xBB}
	raw := append([]byte("DPAPI"), blob...)
	ls, _ := json.Marshal(map[string]any{
		"os_crypt": map[string]any{
			"encrypted_key": base64.StdEncoding.EncodeToString(raw),
		},
	})
	got, err := ChromeEncryptedKeyBlob(ls)
	if err != nil {
		t.Fatalf("extract: %v", err)
	}
	if !bytes.Equal(got, blob) {
		t.Errorf("blob = %x, want %x", got, blob)
	}

	// Missing os_crypt → honest error.
	if _, err := ChromeEncryptedKeyBlob([]byte(`{}`)); err != ErrNoOSCrypt {
		t.Errorf("want ErrNoOSCrypt, got %v", err)
	}
}

func TestDecryptChromeValue(t *testing.T) {
	key := bytes.Repeat([]byte{0x42}, 32)
	pt := []byte("s3cr3t-password")
	nonce := bytes.Repeat([]byte{0x07}, 12)

	blk, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(blk)
	ct := gcm.Seal(nil, nonce, pt, nil)
	value := append(append([]byte("v10"), nonce...), ct...)

	got, err := DecryptChromeValue(key, value)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if !bytes.Equal(got, pt) {
		t.Errorf("plaintext = %q, want %q", got, pt)
	}

	// v20 App-Bound is an honest rest-gap.
	if _, err := DecryptChromeValue(key, append([]byte("v20"), value[3:]...)); err != ErrChromeAppBound {
		t.Errorf("want ErrChromeAppBound, got %v", err)
	}
	// Unknown scheme.
	if _, err := DecryptChromeValue(key, []byte("xxxdata")); err != ErrChromeValue {
		t.Errorf("want ErrChromeValue, got %v", err)
	}
}
