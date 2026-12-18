package node

import (
	"bytes"
	"testing"

	"internal/sync-mesh/pkg/keyderiv"
)

// seal/open are pure (they never touch the *Node), so we can exercise the alarm
// envelope crypto directly with a hand-built AlarmGossip.

func TestAlarmSealOpenRoundTrip(t *testing.T) {
	a := &AlarmGossip{key: keyderiv.Key32("psk-correct-horse", "mesh-alarm")}
	payload := []byte(`{"build_id":"deadbeef","source":"self","reason":"sandbox"}`)

	sealed, err := a.seal(payload)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	if bytes.Contains(sealed, payload) {
		t.Fatal("payload appears in plaintext inside the sealed blob")
	}
	got, ok := a.open(sealed)
	if !ok {
		t.Fatal("open failed on our own sealed blob")
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("round-trip mismatch: %q != %q", got, payload)
	}
}

func TestAlarmWrongPSKRejected(t *testing.T) {
	a := &AlarmGossip{key: keyderiv.Key32("psk-A", "mesh-alarm")}
	b := &AlarmGossip{key: keyderiv.Key32("psk-B", "mesh-alarm")}
	sealed, _ := a.seal([]byte("secret alarm"))
	if _, ok := b.open(sealed); ok {
		t.Fatal("a different PSK must not open the alarm (forgery/eavesdrop guard)")
	}
}

func TestAlarmTruncatedRejected(t *testing.T) {
	a := &AlarmGossip{key: keyderiv.Key32("psk", "mesh-alarm")}
	sealed, _ := a.seal([]byte("x"))
	if _, ok := a.open(sealed[:alarmNonceSize-1]); ok {
		t.Fatal("a truncated blob must not open")
	}
	if _, ok := a.open(nil); ok {
		t.Fatal("nil must not open")
	}
}
