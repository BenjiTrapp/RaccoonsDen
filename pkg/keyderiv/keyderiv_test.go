package keyderiv

import "testing"

func TestKey32_DeterministicPerPSKAndLabel(t *testing.T) {
	a := Key32("mesh-psk", "envelope")
	b := Key32("mesh-psk", "envelope")
	if a != b {
		t.Fatal("same psk+label must yield the same key")
	}
}

func TestKey32_DomainSeparation(t *testing.T) {
	env := Key32("mesh-psk", "envelope")
	knock := Key32("mesh-psk", "knock")
	if env == knock {
		t.Fatal("distinct labels must yield independent keys")
	}
}

func TestKey32_DifferentPSKs(t *testing.T) {
	a := Key32("psk-a", "envelope")
	b := Key32("psk-b", "envelope")
	if a == b {
		t.Fatal("different PSKs must yield different keys")
	}
}

func TestKey32_NonZero(t *testing.T) {
	k := Key32("mesh-psk", "swarm")
	var zero [32]byte
	if k == zero {
		t.Fatal("derived key must not be all-zero")
	}
}

func TestIDHex_TruncationAndFull(t *testing.T) {
	full := IDHex("mesh-psk", "mdns", 0)
	if len(full) != 64 {
		t.Fatalf("full IDHex should be 64 hex chars, got %d", len(full))
	}
	short := IDHex("mesh-psk", "mdns", 12)
	if len(short) != 12 {
		t.Fatalf("truncated IDHex should be 12 chars, got %d", len(short))
	}
	if full[:12] != short {
		t.Fatal("truncated IDHex should be a prefix of the full value")
	}
	// Over-long request clamps to the full length rather than panicking.
	if got := IDHex("mesh-psk", "mdns", 999); got != full {
		t.Fatal("over-long nHexChars should clamp to full value")
	}
}

func TestMasterKey_Cached(t *testing.T) {
	// Second derivation for the same PSK must hit the cache and match.
	a := masterKey("cache-me")
	b := masterKey("cache-me")
	if a != b {
		t.Fatal("cached master key must be stable")
	}
}
