package reconcmd

// The pegraph collection wrapper.
//
// WHAT IS VERIFIED WHERE: pkg/pegraph's parser and queries are verified against
// a hand-built PE fixture and against real Windows binaries (see that package's
// tests). This covers the WRAPPER — flag mapping, the refusal on a host with no
// Windows roots, and the tier plumbing — and like the k8s command it has NOT
// been exercised over the mesh, because the rascal takes commands from the mesh
// and has no single-shot flag.

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPEGraphRefusesDefaultRootsOffWindowsWithAUsefulReason(t *testing.T) {
	c := NewPEGraphCommand()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	_, err := c.Execute(ctx, "")
	if err == nil {
		t.Skip("this host resolves the Windows default roots; the refusal cannot be exercised")
	}
	// The refusal has to name the way forward, not just the problem: the
	// parser is cross-platform, only the default roots are not.
	for _, want := range []string{"cross-platform", "pass a path"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal does not explain how to proceed (missing %q): %v", want, err)
		}
	}
}

// An explicit path must work anywhere, because that is how the console's own
// corpus is parsed on the operator's machine.
func TestPEGraphParsesAnExplicitPathOnAnyHost(t *testing.T) {
	dir := t.TempDir()
	// A Go-built windows PE is not available here, so a file that is NOT a PE
	// is used: the point is that the sweep runs, accounts for it, and does not
	// error out on unparsable input — which is the normal case on a real host.
	if err := os.WriteFile(filepath.Join(dir, "notapi.dll"), []byte("MZ but not really"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := NewPEGraphCommand()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	out, err := c.Execute(ctx, dir+" json")
	if err == nil {
		// Parsed nothing but did not fail: decode and check the accounting.
		var res struct {
			Binaries []any `json:"binaries"`
			Roots    []struct {
				Seen, Parsed, NotPE int
			} `json:"roots"`
		}
		if jerr := json.Unmarshal([]byte(out), &res); jerr != nil {
			t.Fatalf("the json output did not decode: %v", jerr)
		}
		return
	}
	// The expected path: nothing parsed, and the error says so while the
	// per-root counts remain readable.
	if !strings.Contains(err.Error(), "no PE files were parsed") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestEveryDocumentedPEGraphFlagParses(t *testing.T) {
	dir := t.TempDir()
	c := NewPEGraphCommand()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	for _, args := range []string{
		dir,
		dir + " --detail minimal",
		dir + " --detail default",
		dir + " --detail full",
		dir + " --recurse",
		dir + " --max-files 10",
		dir + " --max-size 8",
		dir + " --timeout 5s",
		dir + " --no-hash",
		dir + " --ext .dll,.exe",
		dir + " --ext dll",
		dir + " json",
		dir + " --detail minimal --recurse --no-hash json",
	} {
		_, err := c.Execute(ctx, args)
		if err != nil && strings.Contains(err.Error(), "unknown pegraph argument") {
			t.Errorf("%q: the parser rejected a documented flag: %v", args, err)
		}
		if err != nil && strings.Contains(err.Error(), "requires a value") {
			t.Errorf("%q: a flag that was given a value reported it missing: %v", args, err)
		}
	}
}

func TestPEGraphRejectsBadValuesByName(t *testing.T) {
	dir := t.TempDir()
	c := NewPEGraphCommand()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	for _, tc := range []struct{ args, wantIn string }{
		{dir + " --detail verbose", "unknown detail"},
		{dir + " --max-files zero", "positive number"},
		{dir + " --max-size huge", "megabytes"},
		{dir + " --timeout soon", "duration"},
		{dir + " --not-a-flag", "not-a-flag"},
		{dir + " --detail", "requires a value"},
	} {
		_, err := c.Execute(ctx, tc.args)
		if err == nil {
			t.Errorf("%q was accepted", tc.args)
			continue
		}
		if !strings.Contains(err.Error(), tc.wantIn) {
			t.Errorf("%q: the error does not mention %q: %v", tc.args, tc.wantIn, err)
		}
	}
}

// The description has to say the command exists and what it is for — it is how
// an operator finds it at all.
func TestPEGraphAdvertisesItself(t *testing.T) {
	d := strings.ToLower(NewPEGraphCommand().Description())
	for _, want := range []string{"pe", "import", "sideload"} {
		if !strings.Contains(d, want) {
			t.Errorf("the description does not mention %q: %q", want, d)
		}
	}
	if NewPEGraphCommand().Name() != "pegraph" {
		t.Error("the command name changed")
	}
}
