// Package importguard is shared by the tests that assert an implant never links
// an operator-only package (pkg/browserhook, pkg/capmod). It is test support
// and imports "testing", so only _test.go files should import it.
package importguard

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Deps returns the full set of import paths in target's dependency graph.
// target is a path `go list` accepts, relative to the calling test's directory.
//
// It also marks every in-module source file in that graph as an input of the
// calling test. `go test` caches a PASS keyed on the files the *test process*
// opened, and the `go list` below runs in a child it cannot see — so without
// this, adding a forbidden import to the target (or to anything it already
// imports) leaves a cached PASS in place and the guard stays green on exactly
// the change it exists to catch. Reading the files makes any edit to them
// invalidate the cache, and reading their directories does the same for a
// newly added file.
func Deps(t testing.TB, target string) map[string]bool {
	t.Helper()
	out, err := exec.Command("go", "list", "-deps", "-f",
		`{{.ImportPath}}{{"\t"}}{{.Dir}}{{"\t"}}{{join .GoFiles ","}}`, target).CombinedOutput()
	if err != nil {
		t.Fatalf("go list failed: %v\n%s", err, out)
	}
	deps := map[string]bool{}
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Split(strings.TrimSpace(line), "\t")
		if f[0] == "" {
			continue
		}
		deps[f[0]] = true
		if len(f) == 3 && strings.HasPrefix(f[0], "internal/sync-mesh/") {
			// Opening the directory puts its entry names in the cache key, so a
			// brand-new file — not in any earlier run's read set — also
			// invalidates it. A new file carrying the import is the likeliest way
			// to make this mistake.
			_, _ = os.ReadDir(f[1])
			for _, name := range strings.Split(f[2], ",") {
				if name != "" {
					_, _ = os.ReadFile(filepath.Join(f[1], name))
				}
			}
		}
	}
	if len(deps) < 50 {
		t.Fatalf("only %d dependencies resolved — the query is wrong, not the graph", len(deps))
	}
	return deps
}
