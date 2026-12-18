package vscodeext

import (
	"os/exec"
	"strings"
	"testing"
)

// modulePrefix is this repository's module path. Checking against it is the
// entire point of this test: this package exists so two mutually distrustful
// consumers — the Initial-Access controller
// (/api/initaccess/vscodeext) and the persistence implant
// (pkg/command/persist_apply_vscodeext.go), both of which import it today —
// can share it, and neither side may end up pulling the other's
// dependency tree in through here. Mirrors pkg/persistwire's own boundary
// test, for the same reason that package states in its own doc comment.
const modulePrefix = "internal/sync-mesh"

func TestPackageImportsNothingFromThisRepository(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go toolchain not available")
	}
	cmd := exec.Command(goBin, "list", "-deps", modulePrefix+"/pkg/vscodeext")
	cmd.Dir = "../.."
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list -deps %s/pkg/vscodeext: %v\n%s", modulePrefix, err, out)
	}

	for _, pkg := range strings.Fields(string(out)) {
		if pkg == modulePrefix+"/pkg/vscodeext" {
			continue // the package under test names itself
		}
		if strings.HasPrefix(pkg, modulePrefix) {
			t.Errorf("pkg/vscodeext depends on %s, a path from this repository; it must be importable unmodified by both sides of the dual use it exists for", pkg)
		}
	}
}
