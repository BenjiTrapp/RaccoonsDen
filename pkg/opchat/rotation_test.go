package opchat

import (
	"testing"
	"time"

	"internal/sync-mesh/pkg/keyderiv"
)

// sealChatForPSK builds a minimal sealed OpChat (no live node) whose outer seal
// key is derived from psk — enough to exercise seal/open/RotateSeal directly.
func sealChatForPSK(psk string) *OpChat {
	return &OpChat{sealed: true, sealKey: keyderiv.Key32(psk, "opchat")}
}

// TestRotateSeal_FollowsRotationWithGrace pins the M2 behaviour: after a rotation
// opchat seals under the NEW PSK-derived key, still opens messages sealed under the
// OUTGOING key while the grace window is open, and refuses the outgoing key once
// the window has closed.
func TestRotateSeal_FollowsRotationWithGrace(t *testing.T) {
	const oldPSK, newPSK = "psk-old", "psk-new"

	// A peer still on the old PSK produces a frame sealed under the old key.
	oldPeer := sealChatForPSK(oldPSK)
	oldFrame, err := oldPeer.seal([]byte("sealed under the outgoing key"))
	if err != nil {
		t.Fatalf("seal old: %v", err)
	}

	// A fresh node on the new PSK produces a frame under the new key.
	newPeer := sealChatForPSK(newPSK)
	newFrame, err := newPeer.seal([]byte("sealed under the incoming key"))
	if err != nil {
		t.Fatalf("seal new: %v", err)
	}

	// The node under test starts on the old PSK, then applies the rotation with a
	// live grace window (issuedAt = now, so sealGrace is in the future).
	oc := sealChatForPSK(oldPSK)
	oc.RotateSeal(newPSK, time.Now(), time.Minute)

	// It must now seal under the NEW key: a fresh new-PSK node can open its output.
	produced, err := oc.seal([]byte("hello after rotation"))
	if err != nil {
		t.Fatalf("seal after rotation: %v", err)
	}
	if pt, ok := newPeer.open(produced); !ok || string(pt) != "hello after rotation" {
		t.Fatalf("post-rotation frame not openable under new key: ok=%v pt=%q", ok, pt)
	}

	// During grace it opens BOTH the outgoing-key frame and the incoming-key frame.
	if pt, ok := oc.open(oldFrame); !ok || string(pt) != "sealed under the outgoing key" {
		t.Fatalf("grace: outgoing-key frame should still open: ok=%v pt=%q", ok, pt)
	}
	if pt, ok := oc.open(newFrame); !ok || string(pt) != "sealed under the incoming key" {
		t.Fatalf("grace: incoming-key frame should open: ok=%v pt=%q", ok, pt)
	}

	// After the grace window closes, the outgoing key is refused (and expireSealGrace
	// drops it). Re-apply the rotation with an already-elapsed window to simulate this.
	oc2 := sealChatForPSK(oldPSK)
	oc2.RotateSeal(newPSK, time.Now().Add(-time.Hour), time.Minute) // sealGrace already in the past
	if _, ok := oc2.open(oldFrame); ok {
		t.Fatal("expired grace: outgoing-key frame must NOT open")
	}
	if pt, ok := oc2.open(newFrame); !ok || string(pt) != "sealed under the incoming key" {
		t.Fatalf("expired grace: current (new) key must still open: ok=%v pt=%q", ok, pt)
	}

	// expireSealGrace should have (or now) clear the retired key material.
	oc2.expireSealGrace(time.Now())
	oc2.keyMu.RLock()
	prevOK := oc2.sealPrevOK
	oc2.keyMu.RUnlock()
	if prevOK {
		t.Fatal("expireSealGrace did not drop the retired outgoing key after its window closed")
	}
}

// TestRotateSeal_NoopWithoutPSK confirms rotation is inert in no-PSK dev mode.
func TestRotateSeal_NoopWithoutPSK(t *testing.T) {
	oc := &OpChat{sealed: false}
	oc.RotateSeal("whatever", time.Now(), time.Minute)
	oc.keyMu.RLock()
	defer oc.keyMu.RUnlock()
	if oc.sealPrevOK {
		t.Fatal("RotateSeal must be a no-op when no PSK is configured (sealed=false)")
	}
}
