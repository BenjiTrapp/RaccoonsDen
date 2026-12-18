package recon

import (
	"runtime"
	"testing"
)

func TestTCCStatus_Structure(t *testing.T) {
	rep := TCCStatus()
	if rep == nil {
		t.Fatal("TCCStatus returned nil")
	}

	// The operation→permission gate table is platform-independent: it must be
	// present and fully populated on every OS so a caller always gets the same
	// shape (only the resolved statuses differ).
	if len(rep.Gates) == 0 {
		t.Fatal("expected a non-empty gate table on every platform")
	}
	for i, g := range rep.Gates {
		if g.Operation == "" || g.Permission == "" {
			t.Errorf("gate[%d] has empty operation/permission: %+v", i, g)
		}
		switch g.Status {
		case "granted", "denied", "unknown":
		default:
			t.Errorf("gate[%d] status = %q, want granted|denied|unknown", i, g.Status)
		}
	}

	if runtime.GOOS == "darwin" {
		if !rep.Supported {
			t.Fatal("expected Supported=true on darwin")
		}
		if len(rep.Permissions) == 0 {
			t.Fatal("expected per-permission list on darwin")
		}
		// Full Disk Access must be the one permission with a real (probed)
		// status; the intrusive-to-probe ones must be honestly "unknown".
		fda, sawFDA := "", false
		for _, p := range rep.Permissions {
			switch p.Name {
			case "Full Disk Access":
				sawFDA = true
				fda = p.Status
			case "Screen Recording", "Accessibility", "Camera", "Microphone":
				if p.Status != "unknown" {
					t.Errorf("%s status = %q, want unknown (probing it would prompt the user)", p.Name, p.Status)
				}
			}
		}
		if !sawFDA {
			t.Fatal("Full Disk Access permission missing from darwin report")
		}
		switch fda {
		case "granted", "denied", "unknown":
		default:
			t.Errorf("Full Disk Access status = %q, want granted|denied|unknown", fda)
		}
	} else {
		if rep.Supported {
			t.Error("expected Supported=false on non-darwin")
		}
		// Every gate must resolve to "unknown" when TCC does not apply.
		for _, g := range rep.Gates {
			if g.Status != "unknown" {
				t.Errorf("non-darwin gate %q status = %q, want unknown", g.Operation, g.Status)
			}
		}
	}
}

func TestBuildGates_ResolvesFromStatusMap(t *testing.T) {
	gates := buildGates(map[string]string{"Full Disk Access": "granted"})
	sawFDAGranted := false
	for _, g := range gates {
		if g.Permission == "Full Disk Access" {
			if g.Status != "granted" {
				t.Errorf("FDA-gated op %q status = %q, want granted", g.Operation, g.Status)
			}
			sawFDAGranted = true
		}
		// Permissions not present in the status map must default to "unknown",
		// never be left empty.
		if g.Status == "" {
			t.Errorf("gate %q has empty status", g.Operation)
		}
	}
	if !sawFDAGranted {
		t.Fatal("expected at least one Full Disk Access gate")
	}

	// A nil status map (non-darwin path) must yield all-unknown, not a panic.
	for _, g := range buildGates(nil) {
		if g.Status != "unknown" {
			t.Errorf("nil-status gate %q = %q, want unknown", g.Operation, g.Status)
		}
	}
}
