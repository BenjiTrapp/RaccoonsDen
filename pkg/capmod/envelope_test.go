package capmod_test

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"

	"internal/sync-mesh/pkg/capmod"
	"internal/sync-mesh/pkg/keyderiv"
	"internal/sync-mesh/pkg/signing"
)

// The trust anchor in pkg/signing is process-global and append-only: there is
// no way to un-trust a key. So every test in this file that needs a trusted
// operator shares ONE key, installed once, and the keyless-build property —
// which needs the anchor to be empty — runs in a child process (see
// TestKeylessBuildRefusesEveryModule) rather than relying on test ordering.
var (
	trustOnce sync.Once
	opPriv    ed25519.PrivateKey
)

func trustedOperator(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	trustOnce.Do(func() {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("keygen: %v", err)
		}
		if err := signing.AddOperatorKey(base64.StdEncoding.EncodeToString(pub)); err != nil {
			t.Fatalf("AddOperatorKey: %v", err)
		}
		opPriv = priv
	})
	if opPriv == nil {
		t.Fatal("trusted operator key was not installed")
	}
	return opPriv
}

// rawSeal builds an outer envelope around an arbitrary inner blob using only
// the standard library, so tests can construct blobs SealModule would never
// produce (valid seal, hostile contents) without trusting the code under test.
func rawSeal(t *testing.T, psk string, inner []byte) []byte {
	t.Helper()
	key := keyderiv.Key32(psk, "capmod")
	block, err := aes.NewCipher(key[:])
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	return gcm.Seal(nonce, nonce, inner, nil)
}

const testMagic = "RDCAPMOD1\n"

func inner(payload []byte, priv ed25519.PrivateKey) []byte {
	out := []byte(testMagic)
	out = append(out, payload...)
	return append(out, ed25519.Sign(priv, payload)...)
}

func TestSealOpenRoundTrip(t *testing.T) {
	priv := trustedOperator(t)
	payload := []byte("\x7fELF pretend this is a capability module")

	blob, err := capmod.SealModule(payload, priv, "psk-roundtrip")
	if err != nil {
		t.Fatalf("SealModule: %v", err)
	}
	got, err := capmod.OpenModule(blob, "psk-roundtrip")
	if err != nil {
		t.Fatalf("a module sealed by the trusted operator under the right PSK did not open: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("round trip altered the module: got %q want %q", got, payload)
	}
}

// The seal must actually hide the module and its marker at rest — that is the
// only thing the PSK layer is for.
func TestSealedBlobHidesPayloadAndMagic(t *testing.T) {
	priv := trustedOperator(t)
	payload := []byte("a-distinctive-module-body-0123456789")
	blob, err := capmod.SealModule(payload, priv, "psk-hide")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(blob, payload) {
		t.Error("the module body is visible in the sealed blob; the cache would hold it in the clear")
	}
	if bytes.Contains(blob, []byte(testMagic)) {
		t.Error("the envelope magic is visible in the sealed blob; the cache would be attributable at rest")
	}
}

// Pins the exact byte layout against an independent decrypt, so a second
// implementation can be written from the docs and the test, not from the code.
func TestLayoutIsNonceThenGCMOfMagicPayloadSig(t *testing.T) {
	priv := trustedOperator(t)
	payload := []byte("layout-check")
	blob, err := capmod.SealModule(payload, priv, "psk-layout")
	if err != nil {
		t.Fatal(err)
	}

	key := keyderiv.Key32("psk-layout", "capmod")
	block, _ := aes.NewCipher(key[:])
	gcm, _ := cipher.NewGCM(block)
	if len(blob) < gcm.NonceSize() {
		t.Fatalf("blob shorter than a nonce: %d", len(blob))
	}
	pt, err := gcm.Open(nil, blob[:12], blob[12:], nil)
	if err != nil {
		t.Fatalf("blob is not nonce(12)||AES-256-GCM(inner) under Key32(psk,\"capmod\"): %v", err)
	}
	want := inner(payload, priv)
	if !bytes.Equal(pt, want) {
		t.Fatalf("inner layout wrong:\n got %x\nwant %x (magic||payload||ed25519(payload))", pt, want)
	}
	if len(blob) != 12+len(want)+16 {
		t.Fatalf("blob length %d, want nonce 12 + inner %d + tag 16", len(blob), len(want))
	}
}

// Review Focus 1 — the authority model. The PSK is shared by every agent in the
// mesh, so holding it must never be enough to get code accepted.
func TestRightPSKWrongKeyIsRefused(t *testing.T) {
	trustedOperator(t)
	_, wrongPriv, _ := ed25519.GenerateKey(rand.Reader)
	blob, err := capmod.SealModule([]byte("module"), wrongPriv, "psk")
	if err != nil {
		t.Fatal(err)
	}
	got, err := capmod.OpenModule(blob, "psk")
	if !errors.Is(err, capmod.ErrBadSignature) {
		t.Fatalf("a correctly sealed, wrongly signed module was accepted: err=%v", err)
	}
	if got != nil {
		t.Fatalf("OpenModule returned a payload alongside a refusal: %q", got)
	}
}

// A signature that is valid for a DIFFERENT payload (the splice attack): the
// attacker holds the PSK, takes a real signed module, and swaps the body.
func TestSplicedPayloadUnderRealSignatureIsRefused(t *testing.T) {
	priv := trustedOperator(t)
	real := inner([]byte("legitimate module"), priv)
	sig := real[len(real)-ed25519.SignatureSize:]

	forged := []byte(testMagic)
	forged = append(forged, []byte("malicious module")...)
	forged = append(forged, sig...)

	_, err := capmod.OpenModule(rawSeal(t, "psk", forged), "psk")
	if !errors.Is(err, capmod.ErrBadSignature) {
		t.Fatalf("a swapped module body under a genuine signature was accepted: err=%v", err)
	}
}

// Same refusal when the outer layer is skipped: dropping the PSK must not drop
// the authority check.
func TestNoPSKSkipsTheOuterLayer(t *testing.T) {
	priv := trustedOperator(t)
	payload := []byte("no-psk module")

	blob, err := capmod.SealModule(payload, priv, "")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(blob, []byte(testMagic)) {
		t.Fatalf("psk==\"\" should leave the bare inner envelope, got prefix %x", blob[:min(len(blob), 12)])
	}
	got, err := capmod.OpenModule(blob, "")
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("psk==\"\" round trip failed: %q, %v", got, err)
	}

	_, wrongPriv, _ := ed25519.GenerateKey(rand.Reader)
	bad, err := capmod.SealModule(payload, wrongPriv, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := capmod.OpenModule(bad, ""); !errors.Is(err, capmod.ErrBadSignature) {
		t.Fatalf("with no PSK a wrongly signed module was accepted — the signature check must not depend on the seal: err=%v", err)
	}
}

// With no operator key baked in, pkg/signing verifies nothing. The module plane
// must then refuse EVERYTHING, including a blob signed by the right key. The
// trust anchor is global and cannot be emptied, so this runs in a child process
// whose anchor is genuinely empty.
func TestKeylessBuildRefusesEveryModule(t *testing.T) {
	if os.Getenv("CAPMOD_KEYLESS_CHILD") == "1" {
		keylessChild(t)
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestKeylessBuildRefusesEveryModule$", "-test.v")
	cmd.Env = append(os.Environ(), "CAPMOD_KEYLESS_CHILD=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("keyless child failed — a keyless build accepted a module or the check did not run:\n%s", out)
	}
	if !strings.Contains(string(out), "KEYLESS-CHILD-CHECKED") {
		t.Fatalf("keyless child exited 0 but never ran its assertions (vacuous pass):\n%s", out)
	}
}

func keylessChild(t *testing.T) {
	if signing.Configured() {
		t.Fatal("child process has an operator key configured; this test cannot prove the keyless property")
	}
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	for _, psk := range []string{"", "psk"} {
		blob, err := capmod.SealModule([]byte("module"), priv, psk)
		if err != nil {
			t.Fatal(err)
		}
		got, err := capmod.OpenModule(blob, psk)
		if !errors.Is(err, capmod.ErrBadSignature) || got != nil {
			t.Fatalf("keyless build (psk=%q) did not refuse a module: payload=%q err=%v", psk, got, err)
		}
	}
	t.Log("KEYLESS-CHILD-CHECKED")
}

func TestTamperedPayloadIsRefused(t *testing.T) {
	priv := trustedOperator(t)
	blob, err := capmod.SealModule([]byte("module body"), priv, "psk")
	if err != nil {
		t.Fatal(err)
	}
	// Flip one byte in every region: nonce, ciphertext, tag.
	for _, i := range []int{0, 12, len(blob) / 2, len(blob) - 1} {
		cp := append([]byte(nil), blob...)
		cp[i] ^= 0x01
		got, err := capmod.OpenModule(cp, "psk")
		if !errors.Is(err, capmod.ErrSealOpen) || got != nil {
			t.Errorf("flipping byte %d of the sealed blob was not rejected as a failed seal: payload=%q err=%v", i, got, err)
		}
	}
}

func TestWrongPSKIsRefused(t *testing.T) {
	priv := trustedOperator(t)
	blob, err := capmod.SealModule([]byte("module"), priv, "right")
	if err != nil {
		t.Fatal(err)
	}
	_, err = capmod.OpenModule(blob, "wrong")
	if !errors.Is(err, capmod.ErrSealOpen) {
		t.Fatalf("wrong PSK: err=%v, want ErrSealOpen", err)
	}
	// A wrong PSK must never report anything about the signature: that would
	// tell a prober which half of the pair it had right.
	if errors.Is(err, capmod.ErrBadSignature) {
		t.Fatal("wrong PSK surfaced ErrBadSignature; a prober can now tell which layer failed")
	}
}

// A wrong PSK must look identical whether or not the module was signed by the
// trusted key.
func TestWrongPSKIsIndependentOfSigner(t *testing.T) {
	trustedOperator(t)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	blob, _ := capmod.SealModule([]byte("m"), other, "right")
	if _, err := capmod.OpenModule(blob, "wrong"); !errors.Is(err, capmod.ErrSealOpen) {
		t.Fatalf("err=%v, want ErrSealOpen", err)
	}
}

// Pins the classification of blobs that were never a module envelope, per case
// and per PSK mode. Task 6's conformance vectors depend on these being stable,
// so each case asserts the exact error rather than "one of the module errors".
//
// With a PSK, the outer layer cannot be classified without opening it, so every
// foreign blob is ErrSealOpen. Without a PSK the blob is read as the bare inner
// form: no magic is ErrNotEnveloped, and magic with no usable signature is an
// envelope that fails verification, so ErrBadSignature.
func TestForeignBlobClassification(t *testing.T) {
	trustedOperator(t)
	rnd := make([]byte, 300)
	rand.Read(rnd)

	cases := []struct {
		name  string
		blob  []byte
		noPSK error // want from OpenModule(blob, "")
		psk   error // want from OpenModule(blob, "psk")
	}{
		{"nil", nil, capmod.ErrNotEnveloped, capmod.ErrSealOpen},
		{"empty", []byte{}, capmod.ErrNotEnveloped, capmod.ErrSealOpen},
		{"one byte", []byte{0x00}, capmod.ErrNotEnveloped, capmod.ErrSealOpen},
		{"shorter than nonce", bytes.Repeat([]byte{0xAA}, 11), capmod.ErrNotEnveloped, capmod.ErrSealOpen},
		{"nonce only", bytes.Repeat([]byte{0xAA}, 12), capmod.ErrNotEnveloped, capmod.ErrSealOpen},
		{"magic only", []byte(testMagic), capmod.ErrBadSignature, capmod.ErrSealOpen},
		{"elf-ish", append([]byte("\x7fELF"), bytes.Repeat([]byte{0x41}, 200)...), capmod.ErrNotEnveloped, capmod.ErrSealOpen},
		{"random", rnd, capmod.ErrNotEnveloped, capmod.ErrSealOpen},
	}
	for _, tc := range cases {
		for _, m := range []struct {
			psk  string
			want error
		}{{"", tc.noPSK}, {"psk", tc.psk}} {
			got, err := capmod.OpenModule(tc.blob, m.psk)
			if got != nil {
				t.Errorf("%s (psk=%q): returned a payload for a foreign blob: %q", tc.name, m.psk, got)
			}
			if err != m.want {
				t.Errorf("%s (psk=%q): err=%v, want %v; conformance vectors rely on this classification staying fixed", tc.name, m.psk, err, m.want)
			}
		}
	}
}

// Blobs that unseal correctly but are not well-formed inner envelopes. Each must
// be refused; none may reach the signature-verified success path.
func TestMalformedInnerIsRefused(t *testing.T) {
	priv := trustedOperator(t)
	good := inner([]byte("payload"), priv)

	cases := map[string]struct {
		blob []byte
		want error
	}{
		"no magic":            {[]byte("payload" + strings.Repeat("x", 64)), capmod.ErrNotEnveloped},
		"wrong magic version": {append([]byte("RDCAPMOD2\n"), good[len(testMagic):]...), capmod.ErrNotEnveloped},
		"magic, no signature": {[]byte(testMagic + "payload"), capmod.ErrBadSignature},
		"magic, short sig":    {good[:len(good)-1], capmod.ErrBadSignature},
		"magic, empty":        {[]byte(testMagic), capmod.ErrBadSignature},
		"trailing byte":       {append(append([]byte(nil), good...), 0), capmod.ErrBadSignature},
		"corrupted signature": {func() []byte { c := append([]byte(nil), good...); c[len(c)-1] ^= 1; return c }(), capmod.ErrBadSignature},
		"corrupted payload":   {func() []byte { c := append([]byte(nil), good...); c[len(testMagic)] ^= 1; return c }(), capmod.ErrBadSignature},
	}
	for name, tc := range cases {
		for _, sealed := range []bool{true, false} {
			psk, blob := "", tc.blob
			if sealed {
				psk, blob = "psk", rawSeal(t, "psk", tc.blob)
			}
			got, err := capmod.OpenModule(blob, psk)
			if got != nil || !errors.Is(err, tc.want) {
				t.Errorf("%s (sealed=%v): payload=%q err=%v, want %v and no payload", name, sealed, got, err, tc.want)
			}
		}
	}
}

func TestSealModuleRejectsBadPrivateKey(t *testing.T) {
	for _, k := range []ed25519.PrivateKey{nil, {}, make([]byte, 31), make([]byte, 63)} {
		// ed25519.Sign panics on a wrong-length key; the operator tool must get an error.
		out, err := capmod.SealModule([]byte("m"), k, "psk")
		if err == nil || out != nil {
			t.Errorf("key of length %d: got out=%x err=%v, want an error and no output", len(k), out, err)
		}
	}
}

// R3: two seals of identical input must differ. The nonce is injectable only so
// conformance vectors can be byte-compared; the production wrapper must keep
// drawing a fresh one, or the same key would encrypt under a repeated nonce.
func TestSealModuleIsRandomised(t *testing.T) {
	priv := trustedOperator(t)
	a, err := capmod.SealModule([]byte("same"), priv, "psk")
	if err != nil {
		t.Fatal(err)
	}
	b, err := capmod.SealModule([]byte("same"), priv, "psk")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(a, b) {
		t.Fatal("two SealModule calls on identical input produced identical bytes: the nonce is no longer random, which breaks AES-GCM")
	}
	if bytes.Equal(a[:12], b[:12]) {
		t.Fatal("the two seals share a nonce")
	}
}

// The deterministic path (export_test.go only) must honour the nonce it is given
// and otherwise produce an ordinary, openable envelope.
func TestSealModuleWithFixedNonceIsDeterministicAndOpens(t *testing.T) {
	priv := trustedOperator(t)
	nonce := [12]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}

	a, err := capmod.SealModuleWith([]byte("vec"), priv, "psk", nonce)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := capmod.SealModuleWith([]byte("vec"), priv, "psk", nonce)
	if !bytes.Equal(a, b) {
		t.Fatal("same inputs and nonce gave different bytes; conformance vectors would not be reproducible")
	}
	if !bytes.Equal(a[:12], nonce[:]) {
		t.Fatalf("blob does not start with the supplied nonce: %x", a[:12])
	}
	got, err := capmod.OpenModule(a, "psk")
	if err != nil || string(got) != "vec" {
		t.Fatalf("deterministic envelope did not open: %q, %v", got, err)
	}
}
