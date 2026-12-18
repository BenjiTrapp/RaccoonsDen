package packer

// The claim is narrow and the tests are shaped around it: the bytes come back,
// and ANY edit to the launcher or the padding makes them not come back. The
// second half is the whole point — it is what "the key is derived from the
// launcher's own bytes" means in practice.

import (
	"bytes"
	"math/rand"
	"strings"
	"testing"
)

func fakeLauncher(t *testing.T, n int) []byte {
	t.Helper()
	// Shaped like a small ELF so the test is not accidentally relying on
	// high-entropy input: a real launcher is mostly structured bytes.
	b := make([]byte, n)
	copy(b, []byte{0x7f, 'E', 'L', 'F', 2, 1, 1, 0})
	for i := 8; i < n; i++ {
		b[i] = byte(i % 251)
	}
	return b
}

func TestRoundTripReturnsTheExactPayload(t *testing.T) {
	launcher := fakeLauncher(t, 300_000)
	payload := make([]byte, 120_000)
	rand.New(rand.NewSource(1)).Read(payload)

	res, err := Pack(launcher, payload, 0)
	if err != nil {
		t.Fatal(err)
	}
	// Every byte must be accounted for; "it got bigger" is not an answer.
	sum := res.LauncherLen + res.HeadPad + res.PayloadLen + res.TailPad
	if sum != len(res.Bytes) {
		t.Errorf("accounting says %d bytes, the file is %d", sum, len(res.Bytes))
	}
	if res.Offset != res.LauncherLen+res.HeadPad {
		t.Errorf("offset %d does not match launcher+pad %d", res.Offset, res.LauncherLen+res.HeadPad)
	}
	// The launcher must be untouched: it has to still be a runnable binary.
	if !bytes.Equal(res.Bytes[:len(launcher)], launcher) {
		t.Error("the launcher bytes were modified")
	}
	// And the payload must not be findable in the clear.
	if bytes.Contains(res.Bytes, payload[:2048]) {
		t.Error("the payload appears verbatim in the packed file")
	}

	got, err := Unpack(res.Bytes, res.Offset)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("round trip returned %d bytes, want %d", len(got), len(payload))
	}
}

// THE POINT OF THE WHOLE PACKAGE. A single flipped byte anywhere in the prefix —
// launcher or padding — must make the payload unopenable. This is what a NOP
// over a check looks like.
func TestAnyEditToTheLauncherOrPaddingBreaksDecryption(t *testing.T) {
	launcher := fakeLauncher(t, 200_000)
	payload := []byte(strings.Repeat("payload-", 4096))
	res, err := Pack(launcher, payload, 0)
	if err != nil {
		t.Fatal(err)
	}

	// Positions chosen to cover the launcher's start, its middle, its last byte,
	// and the padding that follows it — all four are key material.
	for _, pos := range []int{0, 7, len(launcher) / 2, len(launcher) - 1,
		len(launcher), res.Offset - 1} {
		tampered := append([]byte(nil), res.Bytes...)
		tampered[pos] ^= 0x01
		if _, err := Unpack(tampered, res.Offset); err == nil {
			t.Errorf("a flipped byte at %d (of a %d-byte prefix) still decrypted", pos, res.Offset)
			continue
		} else if !strings.Contains(err.Error(), "PATCHED") {
			t.Errorf("the failure at %d does not explain itself: %v", pos, err)
		}
	}

	// A flipped ciphertext byte must fail too — the AEAD tag, not the key.
	ct := append([]byte(nil), res.Bytes...)
	ct[res.Offset+headerLen+20] ^= 0xFF
	if _, err := Unpack(ct, res.Offset); err == nil {
		t.Error("a flipped ciphertext byte decrypted")
	}

	// And an edited HEADER must fail: it is authenticated as additional data, so
	// the lengths cannot be rewritten to make a truncated payload look whole.
	hd := append([]byte(nil), res.Bytes...)
	hd[res.Offset+9] ^= 0x10 // inside plainLen
	if _, err := Unpack(hd, res.Offset); err == nil {
		t.Error("an edited header decrypted — it is not authenticated")
	}

	// Truncating the tail padding is also a tamper of the file, but NOT of the
	// key material: the tail is after the payload. It must still open, because
	// claiming otherwise would be a false promise.
	short := append([]byte(nil), res.Bytes[:len(res.Bytes)-MinTailPad/2]...)
	if _, err := Unpack(short, res.Offset); err != nil {
		t.Errorf("trimming tail padding broke the payload, which the layout says it should not: %v", err)
	}
}

func TestTheOffsetMustLeaveRealKeyMaterial(t *testing.T) {
	launcher := fakeLauncher(t, 100_000)
	payload := []byte("x")

	// An offset that lands inside the launcher, or immediately after it, is
	// refused: with no padding the key material is just the launcher, so two
	// artefacts from the same launcher would share a key.
	for _, off := range []int{1, len(launcher), len(launcher) + 1024} {
		if _, err := Pack(launcher, payload, off); err == nil {
			t.Errorf("offset %d was accepted", off)
		} else if !strings.Contains(err.Error(), "key material") {
			t.Errorf("offset %d: the refusal does not explain why: %v", off, err)
		}
	}

	// Two packs of the same launcher and payload must differ: fresh padding,
	// fresh nonce, therefore a fresh key.
	a, err := Pack(launcher, []byte("same payload"), 0)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Pack(launcher, []byte("same payload"), 0)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(a.Bytes, b.Bytes) {
		t.Error("two packs produced identical files — the padding is not fresh")
	}
	// Cross-opening must fail: a's offset and key do not belong to b.
	if _, err := Unpack(b.Bytes, a.Offset); err == nil && a.Offset != b.Offset {
		t.Error("b opened with a's offset")
	}
}

func TestWrongOffsetAndUnpackedFilesAreReportedClearly(t *testing.T) {
	res, err := Pack(fakeLauncher(t, 120_000), []byte("hello"), 0)
	if err != nil {
		t.Fatal(err)
	}
	// An offset into the padding finds no magic.
	if _, err := Unpack(res.Bytes, res.Offset-100); err == nil {
		t.Error("a wrong offset decrypted")
	} else if !strings.Contains(err.Error(), "not packed") {
		t.Errorf("the wrong-offset error should also admit the file might not be packed: %v", err)
	}
	// An offset past the end.
	if _, err := Unpack(res.Bytes, len(res.Bytes)+1); err == nil {
		t.Error("an out-of-range offset was accepted")
	}
	// A plain file.
	if _, err := Unpack(fakeLauncher(t, 50_000), 10_000); err == nil {
		t.Error("an unpacked file was reported as packed")
	}
}

func TestRefusalsAndSizeReporting(t *testing.T) {
	if _, err := Pack(nil, []byte("x"), 0); err == nil {
		t.Error("packing without a launcher was accepted")
	} else if !strings.Contains(err.Error(), "does not generate one") {
		t.Errorf("the no-launcher error should say this packs INTO a launcher: %v", err)
	}
	if _, err := Pack(fakeLauncher(t, 100_000), nil, 0); err == nil {
		t.Error("packing nothing was accepted")
	}

	// Compressible payload: the note must report the ratio.
	comp, err := Pack(fakeLauncher(t, 100_000), []byte(strings.Repeat("A", 100_000)), 0)
	if err != nil {
		t.Fatal(err)
	}
	if comp.CompLen >= comp.PlainLen {
		t.Errorf("100 KB of 'A' compressed to %d", comp.CompLen)
	}
	if !strings.Contains(strings.Join(comp.Notes, " "), "compressed") {
		t.Errorf("the ratio is not reported: %v", comp.Notes)
	}

	// Incompressible payload: the note must SAY compression did not help,
	// instead of quietly reporting 100%.
	rnd := make([]byte, 60_000)
	rand.New(rand.NewSource(7)).Read(rnd)
	inc, err := Pack(fakeLauncher(t, 100_000), rnd, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(inc.Notes, " "), "did NOT help") {
		t.Errorf("incompressible input is not reported as such: %v", inc.Notes)
	}
	// And a small payload in a big launcher must be called out as conspicuous.
	small, err := Pack(fakeLauncher(t, 400_000), []byte("tiny"), 0)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(small.Notes, " "), "conspicuous") {
		t.Errorf("a tiny payload in a large file is not flagged: %v", small.Notes)
	}
}

// The notes must say the thing that stops this being oversold.
func TestNotesSayItIsAntiTamperAndNotConfidentiality(t *testing.T) {
	all := strings.ToLower(strings.Join(Notes(), " "))
	for _, want := range []string{
		"not confidentiality",
		"decrypt offline",
		"patching the launcher breaks decryption",
		"padding is key material",
		"nothing here executes anything",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("the notes do not state %q", want)
		}
	}
	// It must point at the mechanism that IS off-target-proof, so an operator
	// who needs that is not left thinking this is it.
	if !strings.Contains(all, "environmental keying") {
		t.Error("the notes do not point at environmental keying as the stronger alternative")
	}
}
