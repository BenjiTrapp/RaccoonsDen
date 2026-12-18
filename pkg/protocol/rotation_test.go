package protocol

import (
	"encoding/base64"
	"testing"
	"time"
)

func TestRotationNotice_OnlyOldPSKOpens(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	blob, err := SealRotationNotice("old-psk", "new-psk", now, 60*time.Second)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}

	// Correct (old) PSK recovers the new one.
	n, err := OpenRotationNotice("old-psk", blob, now)
	if err != nil {
		t.Fatalf("open with old psk: %v", err)
	}
	if n.NewPSK != "new-psk" {
		t.Fatalf("recovered new psk = %q, want new-psk", n.NewPSK)
	}

	// A non-member (wrong PSK) cannot recover the new key.
	if _, err := OpenRotationNotice("wrong-psk", blob, now); err == nil {
		t.Fatal("a wrong PSK must not open the rotation notice")
	}
}

func TestRotationNotice_TamperFails(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	blob, err := SealRotationNotice("old-psk", "new-psk", now, 60*time.Second)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	blob[len(blob)-1] ^= 0xFF // flip a ciphertext byte
	if _, err := OpenRotationNotice("old-psk", blob, now); err == nil {
		t.Fatal("tampered rotation notice must fail authentication")
	}
}

func TestRotationNotice_ExpiredGraceRejected(t *testing.T) {
	issued := time.Unix(1_700_000_000, 0)
	blob, err := SealRotationNotice("old-psk", "new-psk", issued, 60*time.Second)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	// Within grace (+skew): accepted.
	if _, err := OpenRotationNotice("old-psk", blob, issued.Add(80*time.Second)); err != nil {
		t.Fatalf("within grace+skew should open: %v", err)
	}
	// Well past grace+skew: rejected as expired (replay protection).
	if _, err := OpenRotationNotice("old-psk", blob, issued.Add(10*time.Minute)); err != ErrRotationExpired {
		t.Fatalf("expired notice: got %v, want ErrRotationExpired", err)
	}
}

func TestSealRotationNotice_Rejections(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	cases := []struct {
		old, new string
		grace    time.Duration
	}{
		{"", "n", time.Minute},        // empty old
		{"o", "", time.Minute},        // empty new
		{"same", "same", time.Minute}, // no-op rotation
		{"o", "n", 0},                 // non-positive grace
	}
	for i, c := range cases {
		if _, err := SealRotationNotice(c.old, c.new, now, c.grace); err == nil {
			t.Errorf("case %d: expected rejection, got nil", i)
		}
	}
}

func TestRotatingEnvelope_GraceAcceptsBothKeys(t *testing.T) {
	issued := time.Unix(1_700_000_000, 0)
	re := NewRotatingEnvelope("old-psk")

	// A message sealed under the OLD key before rotation.
	oldMsg, err := re.Seal([]byte("hello from old key"))
	if err != nil {
		t.Fatalf("seal old: %v", err)
	}

	re.Rotate("new-psk", issued, 60*time.Second)

	// New seals use the new key.
	newMsg, err := re.Seal([]byte("hello from new key"))
	if err != nil {
		t.Fatalf("seal new: %v", err)
	}

	// During grace, BOTH open.
	within := issued.Add(30 * time.Second)
	if pt, err := re.Open(oldMsg, within); err != nil || string(pt) != "hello from old key" {
		t.Fatalf("grace-period old-key open failed: pt=%q err=%v", pt, err)
	}
	if pt, err := re.Open(newMsg, within); err != nil || string(pt) != "hello from new key" {
		t.Fatalf("new-key open failed: pt=%q err=%v", pt, err)
	}

	// After grace closes, the old key is refused; the new key still works.
	after := issued.Add(2 * time.Minute)
	if _, err := re.Open(oldMsg, after); err == nil {
		t.Fatal("old-key message must be refused after grace closes")
	}
	if _, err := re.Open(newMsg, after); err != nil {
		t.Fatalf("new-key message must still open after grace: %v", err)
	}
}

func TestRotatingEnvelope_ExpireGraceDropsPrevious(t *testing.T) {
	issued := time.Unix(1_700_000_000, 0)
	re := NewRotatingEnvelope("old-psk")
	re.Rotate("new-psk", issued, 60*time.Second)

	if !re.InGrace(issued.Add(10 * time.Second)) {
		t.Fatal("should be in grace shortly after rotation")
	}
	// ExpireGrace before the deadline is a no-op.
	re.ExpireGrace(issued.Add(10 * time.Second))
	if !re.InGrace(issued.Add(10 * time.Second)) {
		t.Fatal("ExpireGrace before deadline must not drop the previous key")
	}
	// After the deadline it drops the previous key.
	re.ExpireGrace(issued.Add(2 * time.Minute))
	if re.InGrace(issued.Add(2 * time.Minute)) {
		t.Fatal("previous key should be dropped after grace deadline")
	}
}

// TestOpenRotationWithKeys models the receiver's key selection: a notice sealed
// under the mesh's current PSK opens under the current candidate; one sealed
// under the outgoing PSK opens under the previous candidate during grace; and a
// notice under an unknown key opens under neither.
func TestOpenRotationWithKeys(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)

	// Sealed under the current PSK (a peer already synced onto psk-v2 receiving a
	// v2→v3 rotation): opens under the "current" candidate.
	curBlob, err := SealRotationNotice("psk-v2", "psk-v3", now, 60*time.Second)
	if err != nil {
		t.Fatalf("seal current: %v", err)
	}
	n, err := openRotationWithKeys([]string{"psk-v2", "psk-v1"}, curBlob, now)
	if err != nil || n.NewPSK != "psk-v3" {
		t.Fatalf("current-key open: n=%v err=%v", n, err)
	}

	// Sealed under the OUTGOING PSK (a laggard that rotated ahead sees a notice
	// still sealed under v1): opens under the "previous" candidate.
	prevBlob, err := SealRotationNotice("psk-v1", "psk-v2", now, 60*time.Second)
	if err != nil {
		t.Fatalf("seal previous: %v", err)
	}
	n, err = openRotationWithKeys([]string{"psk-v2", "psk-v1"}, prevBlob, now)
	if err != nil || n.NewPSK != "psk-v2" {
		t.Fatalf("previous-key open: n=%v err=%v", n, err)
	}

	// Sealed under an unknown key: opens under neither candidate.
	badBlob, err := SealRotationNotice("attacker-psk", "evil", now, 60*time.Second)
	if err != nil {
		t.Fatalf("seal bad: %v", err)
	}
	if _, err := openRotationWithKeys([]string{"psk-v2", "psk-v1"}, badBlob, now); err == nil {
		t.Fatal("notice under an unknown PSK must not open")
	}

	// Empty candidates are skipped without a spurious match.
	if _, err := openRotationWithKeys([]string{"", ""}, curBlob, now); err == nil {
		t.Fatal("all-empty candidates must not open")
	}
}

// TestNewMeshPSK checks the generated PSK is a valid 32-byte base64 secret and
// that successive calls differ.
func TestNewMeshPSK(t *testing.T) {
	a, err := newMeshPSK()
	if err != nil {
		t.Fatalf("newMeshPSK: %v", err)
	}
	raw, err := base64.StdEncoding.DecodeString(a)
	if err != nil {
		t.Fatalf("PSK is not valid base64: %v", err)
	}
	if len(raw) != 32 {
		t.Fatalf("PSK length = %d bytes, want 32", len(raw))
	}
	b, _ := newMeshPSK()
	if a == b {
		t.Fatal("two generated PSKs must not be identical")
	}
}

func TestRotationRoundTrip_NoticeThenApply(t *testing.T) {
	// End-to-end at the crypto layer: operator seals a notice; a receiving node
	// opens it with its current PSK, then applies it to its rotating envelope.
	issued := time.Unix(1_700_000_000, 0)
	blob, err := SealRotationNotice("psk-v1", "psk-v2", issued, 90*time.Second)
	if err != nil {
		t.Fatalf("seal notice: %v", err)
	}
	n, err := OpenRotationNotice("psk-v1", blob, issued)
	if err != nil {
		t.Fatalf("open notice: %v", err)
	}

	re := NewRotatingEnvelope("psk-v1")
	re.Rotate(n.NewPSK, time.Unix(n.IssuedAtUnix, 0), time.Duration(n.GraceSeconds)*time.Second)

	// A peer that already rotated seals under v2; a laggard peer still on v1 within
	// grace can still be reached because our Open accepts the previous key.
	v2msg, _ := NewEnvelope("psk-v2").Seal([]byte("post-rotation"))
	if pt, err := re.Open(v2msg, issued.Add(10*time.Second)); err != nil || string(pt) != "post-rotation" {
		t.Fatalf("post-rotation message open failed: %v", err)
	}
}

// TestApplyRotation_FiresRotationCallback pins the M2 wiring: applyRotation must
// invoke the registered rotation callback with the new PSK, issue time and grace so
// sibling channels (opchat's outer seal) rotate on the same event and window.
func TestApplyRotation_FiresRotationCallback(t *testing.T) {
	p := &Protocol{renv: NewRotatingEnvelope("psk-v1"), currentPSK: "psk-v1"}

	var gotPSK string
	var gotIssued time.Time
	var gotGrace time.Duration
	calls := 0
	p.SetRotationCallback(func(newPSK string, issuedAt time.Time, grace time.Duration) {
		calls++
		gotPSK, gotIssued, gotGrace = newPSK, issuedAt, grace
	})

	issued := time.Unix(1_700_000_500, 0)
	p.applyRotation("psk-v2", issued, 90*time.Second)

	if calls != 1 {
		t.Fatalf("rotation callback fired %d times, want 1", calls)
	}
	if gotPSK != "psk-v2" || !gotIssued.Equal(issued) || gotGrace != 90*time.Second {
		t.Fatalf("callback got (%q, %v, %v), want (psk-v2, %v, 90s)", gotPSK, gotIssued, gotGrace, issued)
	}
	// Sanity: the envelope + tracked PSKs actually advanced too.
	if p.currentMeshPSK() != "psk-v2" {
		t.Fatalf("currentPSK = %q, want psk-v2", p.currentMeshPSK())
	}
}

// TestApplyRotation_NoCallbackIsSafe confirms applyRotation is a no-op-safe when no
// rotation callback has been registered (the common single-plane case).
func TestApplyRotation_NoCallbackIsSafe(t *testing.T) {
	p := &Protocol{renv: NewRotatingEnvelope("psk-v1"), currentPSK: "psk-v1"}
	p.applyRotation("psk-v2", time.Unix(1_700_000_600, 0), 30*time.Second) // must not panic
	if p.currentMeshPSK() != "psk-v2" {
		t.Fatalf("currentPSK = %q, want psk-v2", p.currentMeshPSK())
	}
}
