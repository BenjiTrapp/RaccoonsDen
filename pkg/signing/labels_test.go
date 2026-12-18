package signing

import "testing"

func TestOperatorLabel_RegistryLookup(t *testing.T) {
	// Unknown KID (and empty) → not verified.
	if _, ok := OperatorLabel(""); ok {
		t.Fatal("empty KID must not resolve a label")
	}
	if _, ok := OperatorLabel("deadbeefdeadbeef"); ok {
		t.Fatal("unregistered KID must not resolve a label")
	}

	// Register and look up.
	AddOperatorLabel("a1b2c3d4e5f60718", "alice")
	label, ok := OperatorLabel("a1b2c3d4e5f60718")
	if !ok || label != "alice" {
		t.Fatalf("registered KID: got (%q,%v), want (alice,true)", label, ok)
	}

	// Blank kid/label are ignored by AddOperatorLabel (no panic, no entry).
	AddOperatorLabel("", "nobody")
	AddOperatorLabel("kid-only", "")
	if _, ok := OperatorLabel("kid-only"); ok {
		t.Fatal("AddOperatorLabel must ignore an empty label")
	}
}
