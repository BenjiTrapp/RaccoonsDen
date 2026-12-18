package loaderpack

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

var testKey = []byte("sync-mesh/loader/rc4/v1")

func TestEncodeDecodeRoundTrip(t *testing.T) {
	// Non-trivial payload: not a multiple of 4 (exercises ipv4 padding) and
	// includes bytes that look like text and bytes that don't.
	payload := []byte("MZ\x90\x00\x03\x00\x00\x00rascal-payload-\xff\xfe\x01\x02\x03")
	for _, d := range []Disguise{DisguiseRaw, DisguiseIPv4List, DisguiseJSON} {
		t.Run(string(d), func(t *testing.T) {
			enc, err := Encode(payload, testKey, d)
			if err != nil {
				t.Fatalf("Encode(%s): %v", d, err)
			}
			dec, err := Decode(enc, testKey, d)
			if err != nil {
				t.Fatalf("Decode(%s): %v", d, err)
			}
			if !bytes.Equal(dec, payload) {
				t.Fatalf("%s round-trip mismatch:\n got  %q\n want %q", d, dec, payload)
			}
		})
	}
}

func TestDecodeWrongKeyDiffers(t *testing.T) {
	payload := []byte("secret rascal bytes")
	enc, err := Encode(payload, testKey, DisguiseRaw)
	if err != nil {
		t.Fatal(err)
	}
	dec, err := Decode(enc, []byte("a-different-key"), DisguiseRaw)
	if err != nil {
		t.Fatalf("decode should not error on wrong key (RC4 is length-preserving): %v", err)
	}
	if bytes.Equal(dec, payload) {
		t.Fatal("wrong key produced the correct plaintext")
	}
}

func TestEmptyKeyRejected(t *testing.T) {
	if _, err := Encode([]byte("x"), nil, DisguiseRaw); err == nil {
		t.Fatal("expected error for empty key")
	}
}

func TestIPv4ListLooksLikeAddresses(t *testing.T) {
	enc, err := Encode([]byte("hello world payload"), testKey, DisguiseIPv4List)
	if err != nil {
		t.Fatal(err)
	}
	// Every non-empty line must parse as a dotted quad — otherwise it would not
	// pass a casual "is this an IP allowlist?" glance.
	if _, err := decodeIPv4List(enc); err != nil {
		t.Fatalf("emitted ipv4 list does not re-parse: %v", err)
	}
}

// TestGenerateFixture writes the cross-language fixtures the Nim loader test
// (loader/nim/tests/tdecrypt.nim) reads back. It only runs when
// LOADERPACK_GENFIXTURE=1 so a normal `go test` never mutates the tree; the
// generated files are committed and serve as the durable Go<->Nim contract.
func TestGenerateFixture(t *testing.T) {
	if os.Getenv("LOADERPACK_GENFIXTURE") != "1" {
		t.Skip("set LOADERPACK_GENFIXTURE=1 to regenerate loader/nim/tests/testdata")
	}
	// A recognizable plaintext with the same shape a real payload has: a PE
	// magic prefix plus arbitrary bytes.
	plaintext := []byte("MZ\x90\x00this-is-the-rascal-plaintext\x00\xde\xad\xbe\xef")
	dir := filepath.Join("..", "..", "loader", "nim", "tests", "testdata")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "plaintext.bin"), plaintext, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "key.txt"), testKey, 0o644); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		d    Disguise
		name string
	}{
		{DisguiseRaw, "payload.raw"},
		{DisguiseIPv4List, "payload.txt"},
		{DisguiseJSON, "payload.json"},
	} {
		enc, err := Encode(plaintext, testKey, tc.d)
		if err != nil {
			t.Fatalf("encode %s: %v", tc.d, err)
		}
		if err := os.WriteFile(filepath.Join(dir, tc.name), enc, 0o644); err != nil {
			t.Fatal(err)
		}
		t.Logf("wrote %s (%d bytes)", tc.name, len(enc))
	}
}
