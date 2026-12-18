package command

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestGatekeeperCommand_Meta(t *testing.T) {
	c := NewGatekeeperCommand()
	if c.Name() != "gatekeeper" {
		t.Errorf("Name() = %q", c.Name())
	}
	if c.Description() == "" {
		t.Error("empty description")
	}
}

func TestGatekeeperCommand_UsageOnEmpty(t *testing.T) {
	c := NewGatekeeperCommand()
	if _, err := c.Execute(context.Background(), ""); err == nil {
		t.Error("expected a usage error when no path is given")
	}
}

// parseGatekeeperJSON runs the command with the json flag and decodes the report.
func parseGatekeeperJSON(t *testing.T, args string) gatekeeperReport {
	t.Helper()
	out, err := NewGatekeeperCommand().Execute(context.Background(), args+" json")
	if err != nil {
		t.Fatalf("Execute(%q) error: %v", args, err)
	}
	var rep gatekeeperReport
	if uerr := json.Unmarshal([]byte(out), &rep); uerr != nil {
		t.Fatalf("output is not a JSON report: %q (%v)", out, uerr)
	}
	return rep
}

// On any host the command must always emit a well-formed report and set the
// path. On darwin it is Supported=true and reads the (absent) attribute; off
// darwin it honestly reports Supported=false rather than a misleading verdict.
func TestGatekeeperCommand_JSONShape(t *testing.T) {
	f := filepath.Join(t.TempDir(), "sample.bin")
	if err := os.WriteFile(f, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	rep := parseGatekeeperJSON(t, f)
	if rep.Path != f {
		t.Errorf("Path = %q, want %q", rep.Path, f)
	}
	if rep.Assessment == "" {
		t.Error("assessment must never be empty")
	}
	if rep.Supported && rep.QuarantinePresent {
		t.Error("a freshly written temp file must not be quarantined")
	}
}

func TestGatekeeperCommand_ClearOnCleanFileIsNoop(t *testing.T) {
	f := filepath.Join(t.TempDir(), "clean.bin")
	if err := os.WriteFile(f, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	rep := parseGatekeeperJSON(t, f+" clear")
	if rep.Supported && rep.Cleared {
		t.Error("clear on a non-quarantined file must not report Cleared=true")
	}
}
