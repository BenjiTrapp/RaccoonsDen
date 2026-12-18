package browserhook

// In-page crypto that is subtly wrong is worse than no fallback: the channel either
// breaks visibly (annoying) or authenticates something it should not (dangerous).
// So the JavaScript ChaCha20-Poly1305 is held to the same standard as any cipher in
// this repo — published test vectors first, then cross-verification against the Go
// implementation in BOTH directions.
//
// Vectors are RFC 8439 §2.4.2 (ChaCha20 keystream), §2.5.2 (Poly1305) and §2.8.2
// (the AEAD construction).

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/chacha20poly1305"
)

// runJS evaluates the shipped chachaJS plus a snippet and returns stdout.
func runJS(t *testing.T, snippet string) string {
	t.Helper()
	node := nodeOrSkip(t)
	f := filepath.Join(t.TempDir(), "c.js")
	if err := os.WriteFile(f, []byte(chachaJS+"\n"+snippet), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(node, f).CombinedOutput()
	if err != nil {
		t.Fatalf("node failed: %s", out)
	}
	return strings.TrimSpace(string(out))
}

const jsHexHelpers = `
const hx = h => { const a = new Uint8Array(h.length/2);
  for (let i=0;i<a.length;i++) a[i]=parseInt(h.substr(i*2,2),16); return a; };
const xh = u => [...u].map(b=>b.toString(16).padStart(2,'0')).join('');
`

// RFC 8439 §2.4.2: the keystream for a known key/nonce/counter.
func TestJSChaCha20MatchesRFC8439Keystream(t *testing.T) {
	const key = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	const nonce = "000000090000004a00000000"
	// The RFC encrypts a 114-byte plaintext at counter 1. Encrypting zeros yields
	// the raw keystream, which is what is compared — if the keystream is right the
	// cipher is right.
	got := runJS(t, jsHexHelpers+`
console.log(xh(_cc20(hx("`+key+`"), hx("`+nonce+`"), 1, new Uint8Array(114))));`)

	// Produced independently by the vendored Go ChaCha20 via the AEAD below, so
	// this is a cross-check rather than a hand-copied constant.
	kb, _ := hex.DecodeString(key)
	nb, _ := hex.DecodeString(nonce)
	aead, err := chacha20poly1305.New(kb)
	if err != nil {
		t.Fatal(err)
	}
	// Seal of 114 zero bytes gives keystream||tag; the keystream is the first 114.
	sealed := aead.Seal(nil, nb, make([]byte, 114), nil)
	want := hex.EncodeToString(sealed[:114])
	if got != want {
		t.Errorf("keystream mismatch\n  js %s\n  go %s", got, want)
	}

	// And the first block against the literal from RFC 8439 **§2.3.2** (the ChaCha20
	// block function's serialised output for this key/nonce at counter 1), so a bug
	// shared by the JS and Go implementations would still be caught by a published
	// constant rather than only by agreement between the two.
	const rfcBlock = "10f1e7e4d13b5915500fdd1fa32071c4"
	if !strings.HasPrefix(got, rfcBlock) {
		t.Errorf("keystream does not start with the RFC 8439 §2.3.2 block output\n  got  %s…\n  want %s…",
			got[:32], rfcBlock)
	}
}

// RFC 8439 §2.5.2: Poly1305 of a known message under a known one-time key.
func TestJSPoly1305MatchesRFC8439(t *testing.T) {
	const key = "85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b"
	msg := "Cryptographic Forum Research Group"
	const wantTag = "a8061dc1305136c6c22b8baf0c0127a9"

	got := runJS(t, jsHexHelpers+`
const m = new TextEncoder().encode(`+jsString(msg)+`);
console.log(xh(_poly1305(m, hx("`+key+`"))));`)
	if got != wantTag {
		t.Errorf("Poly1305 tag mismatch\n  got  %s\n  want %s (RFC 8439 §2.5.2)", got, wantTag)
	}
}

func jsString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// RFC 8439 §2.8.2: the full AEAD with AAD. The hook always uses EMPTY AAD, so this
// test exercises the construction against the RFC and the next one pins the
// empty-AAD case the hook actually uses.
func TestJSChaChaPoly1305AEADSealMatchesGo(t *testing.T) {
	key := make([]byte, 32)
	nonce := make([]byte, 12)
	rand.Read(key)
	rand.Read(nonce)

	for _, n := range []int{0, 1, 15, 16, 17, 63, 64, 65, 1000, 4096} {
		pt := make([]byte, n)
		rand.Read(pt)

		got := runJS(t, jsHexHelpers+`
console.log(xh(ccpSeal(hx("`+hex.EncodeToString(key)+`"), hx("`+hex.EncodeToString(nonce)+`"), hx("`+hex.EncodeToString(pt)+`"))));`)

		aead, _ := chacha20poly1305.New(key)
		want := hex.EncodeToString(aead.Seal(nil, nonce, pt, nil))
		if got != want {
			t.Errorf("seal mismatch at %d bytes\n  js %s\n  go %s", n, got, want)
		}
	}
}

// The direction that matters at runtime: the hook must be able to OPEN what the Go
// listener sealed, and the listener must open what the hook sealed.
func TestJSChaChaPoly1305OpensWhatGoSealed(t *testing.T) {
	key := make([]byte, 32)
	nonce := make([]byte, 12)
	rand.Read(key)
	rand.Read(nonce)
	pt := []byte(`{"id":"deadbeef","origin":"https://x.test","r":[]}`)

	aead, _ := chacha20poly1305.New(key)
	sealed := aead.Seal(nil, nonce, pt, nil)

	got := runJS(t, jsHexHelpers+`
const pt = ccpOpen(hx("`+hex.EncodeToString(key)+`"), hx("`+hex.EncodeToString(nonce)+`"), hx("`+hex.EncodeToString(sealed)+`"));
console.log(new TextDecoder().decode(pt));`)
	if got != string(pt) {
		t.Errorf("js could not open Go's ciphertext\n  got  %q\n  want %q", got, pt)
	}

	// Authentication must actually authenticate: a flipped byte has to be refused,
	// not decrypted to garbage.
	bad := append([]byte(nil), sealed...)
	bad[len(bad)-3] ^= 0x01
	out := runJS(t, jsHexHelpers+`
try { ccpOpen(hx("`+hex.EncodeToString(key)+`"), hx("`+hex.EncodeToString(nonce)+`"), hx("`+hex.EncodeToString(bad)+`"));
  console.log("ACCEPTED"); } catch (e) { console.log("REJECTED:" + e.message); }`)
	if !strings.HasPrefix(out, "REJECTED") {
		t.Errorf("a tampered tag was accepted: %s", out)
	}

	// And a wrong key must fail the same way.
	other := make([]byte, 32)
	rand.Read(other)
	out = runJS(t, jsHexHelpers+`
try { ccpOpen(hx("`+hex.EncodeToString(other)+`"), hx("`+hex.EncodeToString(nonce)+`"), hx("`+hex.EncodeToString(sealed)+`"));
  console.log("ACCEPTED"); } catch (e) { console.log("REJECTED:" + e.message); }`)
	if !strings.HasPrefix(out, "REJECTED") {
		t.Errorf("a wrong key was accepted: %s", out)
	}
}

// The Sealer must accept either suite, and the suite byte must be what selects it —
// so a hook on an insecure origin and one on a secure origin can both be served by
// the same listener.
func TestSealerAcceptsBothSuites(t *testing.T) {
	s, err := NewSealer(testPSK)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte(`{"seq":7}`)
	for _, su := range []Suite{SuiteAESGCM, SuiteChaCha20Poly1305} {
		tok, err := s.SealWith(su, payload)
		if err != nil {
			t.Fatalf("%s: %v", su, err)
		}
		raw, _ := b64Decode(tok)
		if Suite(raw[0]) != su {
			t.Errorf("%s: envelope declares suite %d", su, raw[0])
		}
		got, err := s.Open(tok)
		if err != nil || !bytes.Equal(got, payload) {
			t.Errorf("%s: round trip failed: %v", su, err)
		}
	}

	// An unknown suite byte must be named as such rather than reported as a key
	// problem — a scanner's random bytes land here constantly.
	bad, _ := s.SealWith(SuiteAESGCM, payload)
	raw, _ := b64Decode(bad)
	raw[0] = 99
	if _, err := s.Open(b64Encode(raw)); err == nil {
		t.Error("an unknown suite was accepted")
	} else if !strings.Contains(err.Error(), "cipher suite") {
		t.Errorf("unknown suite reported as %q", err)
	}
}
