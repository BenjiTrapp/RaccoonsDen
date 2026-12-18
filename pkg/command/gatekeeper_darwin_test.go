//go:build darwin

package command

import (
	"os"
	"path/filepath"
	"testing"

	"internal/sync-mesh/pkg/appbundle"
)

// TestGatekeeperCommand_QuarantineRoundTrip_Darwin drives a quarantined file
// through the command: it must report present=true, then `clear` must strip it
// and report Cleared with present=false.
func TestGatekeeperCommand_QuarantineRoundTrip_Darwin(t *testing.T) {
	f := filepath.Join(t.TempDir(), "delivered.bin")
	if err := os.WriteFile(f, []byte("payload"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := appbundle.SetQuarantine(f, "0081;00000000;Safari;"); err != nil {
		t.Skipf("cannot set quarantine xattr on this volume: %v", err)
	}

	rep := parseGatekeeperJSON(t, f)
	if !rep.Supported {
		t.Fatal("darwin build must support quarantine reads")
	}
	if !rep.QuarantinePresent {
		t.Fatal("expected the set quarantine attribute to be reported present")
	}

	cleared := parseGatekeeperJSON(t, f+" clear")
	if !cleared.Cleared || cleared.QuarantinePresent {
		t.Errorf("clear did not strip quarantine: %+v", cleared)
	}
	if present, _, err := appbundle.Quarantine(f); err != nil || present {
		t.Errorf("attribute still present after clear (present=%v err=%v)", present, err)
	}
}
