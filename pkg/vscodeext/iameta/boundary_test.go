package iameta

import (
	"os/exec"
	"strings"
	"testing"
)

// modulePrefix is this repository's module path. iameta has no reason to
// import anything from this repository, including pkg/vscodeext itself —
// Techniques and RestGaps are plain string literals (see this package's own
// doc comment for why that matters) — so this test asserts zero, not "only
// pkg/vscodeext", the same way pkg/vscodeext's own boundary test asserts
// zero for itself.
const modulePrefix = "internal/sync-mesh"

func TestPackageImportsNothingFromThisRepository(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go toolchain not available")
	}
	cmd := exec.Command(goBin, "list", "-deps", modulePrefix+"/pkg/vscodeext/iameta")
	cmd.Dir = "../../.."
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list -deps %s/pkg/vscodeext/iameta: %v\n%s", modulePrefix, err, out)
	}

	for _, pkg := range strings.Fields(string(out)) {
		if pkg == modulePrefix+"/pkg/vscodeext/iameta" {
			continue // the package under test names itself
		}
		if strings.HasPrefix(pkg, modulePrefix) {
			t.Errorf("pkg/vscodeext/iameta depends on %s, a path from this repository; it has no reason to depend on anything here, including pkg/vscodeext itself", pkg)
		}
	}
}
