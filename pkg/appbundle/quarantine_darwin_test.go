//go:build darwin

package appbundle

import (
	"os"
	"path/filepath"
	"testing"
)

func TestQuarantineRoundTrip_Darwin(t *testing.T) {
	p := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}

	// A freshly written file carries no quarantine attribute.
	present, _, err := Quarantine(p)
	if err != nil {
		t.Fatalf("Quarantine (clean): %v", err)
	}
	if present {
		t.Fatal("freshly written file unexpectedly quarantined")
	}

	// Set, then read back.
	const val = "0083;00000000;Safari;"
	if err := SetQuarantine(p, val); err != nil {
		t.Fatalf("SetQuarantine: %v", err)
	}
	present, got, err := Quarantine(p)
	if err != nil {
		t.Fatalf("Quarantine (set): %v", err)
	}
	if !present || got != val {
		t.Fatalf("Quarantine = (%v, %q), want (true, %q)", present, got, val)
	}

	// Clear, then confirm gone.
	if err := ClearQuarantine(p); err != nil {
		t.Fatalf("ClearQuarantine: %v", err)
	}
	present, _, err = Quarantine(p)
	if err != nil {
		t.Fatalf("Quarantine (cleared): %v", err)
	}
	if present {
		t.Fatal("quarantine attribute still present after ClearQuarantine")
	}

	// Clearing an already-clean file is a no-op.
	if err := ClearQuarantine(p); err != nil {
		t.Fatalf("ClearQuarantine (idempotent): %v", err)
	}
}
