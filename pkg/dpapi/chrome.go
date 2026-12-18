package dpapi

// Chromium os_crypt: recover the AES key and decrypt v10/v11 secret values.
//
// Chromium (Chrome/Edge/Brave) stores its column-encryption key in Local State
// under os_crypt.encrypted_key: base64, prefixed with the ASCII marker "DPAPI",
// the remainder a DPAPI blob sealed to the user's masterkey. Once that blob is
// decrypted (ParseBlob + Blob.Decrypt) the result is a 32-byte AES-256 key that
// decrypts the "v10"/"v11" AES-GCM values in Login Data / Cookies / Web Data.

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/json"
	"errors"
)

var (
	// ErrNoOSCrypt is returned when Local State has no os_crypt.encrypted_key.
	ErrNoOSCrypt = errors.New("dpapi: Local State has no os_crypt.encrypted_key")
	// ErrChromeAppBound is returned for App-Bound-Encryption ("v20") values,
	// which require the separate app-bound key and are an honest rest-gap.
	ErrChromeAppBound = errors.New("dpapi: Chromium App-Bound Encryption (v20) not supported offline")
	// ErrChromeValue is returned for values with an unrecognised scheme prefix.
	ErrChromeValue = errors.New("dpapi: unrecognised Chromium value scheme")
)

// ChromeEncryptedKeyBlob extracts the DPAPI blob bytes from a Local State file:
// it base64-decodes os_crypt.encrypted_key and strips the 5-byte "DPAPI" marker.
// The returned bytes are ready for ParseBlob → Blob.Decrypt with the masterkey;
// the decrypted result is the 32-byte AES key for DecryptChromeValue.
func ChromeEncryptedKeyBlob(localState []byte) ([]byte, error) {
	var ls struct {
		OSCrypt struct {
			EncryptedKey string `json:"encrypted_key"`
		} `json:"os_crypt"`
	}
	if err := json.Unmarshal(localState, &ls); err != nil {
		return nil, err
	}
	if ls.OSCrypt.EncryptedKey == "" {
		return nil, ErrNoOSCrypt
	}
	raw, err := base64.StdEncoding.DecodeString(ls.OSCrypt.EncryptedKey)
	if err != nil {
		return nil, err
	}
	if len(raw) < 5 || string(raw[:5]) != "DPAPI" {
		return nil, ErrNoOSCrypt
	}
	return raw[5:], nil
}

// DecryptChromeValue decrypts a "v10"/"v11" Chromium value with the 32-byte
// os_crypt key: nonce = bytes[3:15], ciphertext+tag = bytes[15:], AES-256-GCM,
// no AAD. "v20" (App-Bound Encryption) is reported as an unsupported rest-gap.
func DecryptChromeValue(aesKey, value []byte) ([]byte, error) {
	if len(value) < 3 {
		return nil, ErrChromeValue
	}
	switch string(value[:3]) {
	case "v10", "v11":
	case "v20":
		return nil, ErrChromeAppBound
	default:
		return nil, ErrChromeValue
	}
	if len(value) < 3+12+16 {
		return nil, errShort
	}
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := value[3:15]
	ct := value[15:]
	return gcm.Open(nil, nonce, ct, nil)
}
