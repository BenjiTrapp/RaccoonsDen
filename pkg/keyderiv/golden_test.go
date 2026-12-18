package keyderiv

import (
	"encoding/hex"
	"strings"
	"testing"
)

// Golden vectors lock the key schedule (argon2id salt/params + HKDF-Expand) so a
// regression that silently changes derived keys — which would break interop with
// already-deployed peers AND invalidate every YARA/detection anchor — fails loudly
// here. The values were produced by the current schedule; they must only change in
// a deliberate, versioned migration (blueprint 8.1 golden-tests).
//
// If argon2id parameters or appSalt change, EVERY vector below changes: that is
// the point. Do not "fix" this test by regenerating; fix the schedule or bump a
// version.
var goldenVectors = []struct {
	psk, label string
	key32Hex   string // hex of Key32(psk,label)
	marker     string // Marker open bracket, e.g. "[2e0388fe]"
}{
	{"correct horse battery staple", "envelope",
		"2e0388fe7fce79ca6ca002bcb4e0c6ba6cbef7c8acbc03fda426e515af8b0fe1", "[2e0388fe]"},
	{"correct horse battery staple", "knock",
		"18a5079e76ceefd797fe8c7bd23567777cf971e51b97daaf66948c413b4d96f8", "[18a5079e]"},
	{"", "envelope",
		"b2b9e71733ed0be29e3bf72d050b1185186be70def9888d241d3190546b1178b", "[b2b9e717]"},
	{"p@ss wörd 🦝 \t\n", "obfs",
		"e126948ec921bbe864433101a8a446184dbcb854ce48b52a00223aa1704db856", "[e126948e]"},
	{"x", "envelope",
		"fc15ecd581099330ac6a2d7d68599fa4517fb6affaeb3c30c44d980230e630e5", "[fc15ecd5]"},
}

func TestGoldenVectors(t *testing.T) {
	for _, v := range goldenVectors {
		k := Key32(v.psk, v.label)
		if got := hex.EncodeToString(k[:]); got != v.key32Hex {
			t.Errorf("Key32(%q,%q) = %s, want golden %s", v.psk, v.label, got, v.key32Hex)
		}
		// IDHex must be a stable prefix of the full key hex.
		if got := IDHex(v.psk, v.label, 16); got != v.key32Hex[:16] {
			t.Errorf("IDHex(%q,%q,16) = %s, want %s", v.psk, v.label, got, v.key32Hex[:16])
		}
		open, close := Marker(v.psk, v.label)
		if open != v.marker {
			t.Errorf("Marker(%q,%q) open = %s, want %s", v.psk, v.label, open, v.marker)
		}
		// close mirrors open with a leading slash: "[abcd1234]" -> "[/abcd1234]".
		wantClose := "[/" + strings.TrimPrefix(v.marker, "[")
		if close != wantClose {
			t.Errorf("Marker(%q,%q) close = %s, want %s", v.psk, v.label, close, wantClose)
		}
	}
}

// TestMarkerShapeAndDomainSeparation covers Marker (previously untested): brackets,
// slash-close mirroring, and that a different label yields a different tag.
func TestMarkerShapeAndDomainSeparation(t *testing.T) {
	psk := "shared-secret"
	oA, cA := Marker(psk, "lots")
	oB, cB := Marker(psk, "deaddrop")

	for _, s := range []string{oA, cA, oB, cB} {
		if !strings.HasPrefix(s, "[") || !strings.HasSuffix(s, "]") {
			t.Errorf("marker %q is not bracketed", s)
		}
	}
	if !strings.HasPrefix(cA, "[/") {
		t.Errorf("close marker %q must start with [/", cA)
	}
	// The tag inside open (minus brackets) must equal IDHex(...,8).
	tag := strings.TrimSuffix(strings.TrimPrefix(oA, "["), "]")
	if tag != IDHex(psk, "lots", 8) {
		t.Errorf("marker tag %q != IDHex 8", tag)
	}
	// Different labels -> different markers (domain separation).
	if oA == oB {
		t.Errorf("markers for different labels must differ: %s == %s", oA, oB)
	}
}

// TestKey32EdgeCasePSKs exercises the edge PSKs from blueprint 8.1: empty,
// special characters, and a very long PSK. Each must produce a full, non-zero,
// distinct 32-byte key without panicking.
func TestKey32EdgeCasePSKs(t *testing.T) {
	psks := []string{
		"",
		"p@ss wörd 🦝 \t\n\x00binary",
		strings.Repeat("A", 100_000),
	}
	seen := map[[32]byte]string{}
	var zero [32]byte
	for _, psk := range psks {
		k := Key32(psk, "envelope")
		if k == zero {
			t.Errorf("Key32(%q) produced an all-zero key", short(psk))
		}
		if prev, dup := seen[k]; dup {
			t.Errorf("Key32 collision between %q and %q", short(psk), short(prev))
		}
		seen[k] = psk
	}
}

func short(s string) string {
	if len(s) > 24 {
		return s[:24] + "…"
	}
	return s
}
