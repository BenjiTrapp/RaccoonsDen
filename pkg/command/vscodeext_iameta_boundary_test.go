package command

import (
	"os/exec"
	"strings"
	"testing"
)

// vscodeextIAMetaPkg is the package pkg/command's dependency closure must
// never contain. pkg/vscodeext/iameta exists only because of a task-2 review
// finding on the vscode-extension-dual plan: MITRE ATT&CK ID string literals
// and operator-facing rest-gap text were split out of pkg/vscodeext into
// their own package specifically so that pkg/command — which the design's
// decision B8 makes an importer of pkg/vscodeext for its renderer — never
// links them into the implant binary. D10 of the persistence design treats
// a new technique-identifying string entering the implant binary as a
// measured regression, not an assumed-absent one.
//
// THE BOUNDARY THIS GUARDS IS LIVE, as of plan 2. `go list -deps
// internal/sync-mesh/pkg/command` now contains
// `internal/sync-mesh/pkg/vscodeext`: the persistence family's apply,
// revert, verify, locate and scan all landed in pkg/command and import the
// renderer for DirNamePattern, Options and ValidateRawDescription. So the
// regression this test exists for — `iameta`'s MITRE IDs and rest-gap prose
// riding into the implant on the back of that import — is reachable today by
// one line in any file of this package, and this test is the thing that
// fails the build when it is. iameta's own package doc claims pkg/command
// never links it; this is what turns that claim into something checkable
// rather than something a reviewer has to notice.
//
// The sentence this replaced told a reader that nothing in pkg/command
// imported pkg/vscodeext or its iameta sibling at all, and that the
// regression guarded here only became reachable once plan 2 landed. That
// was true when it was written and false from the moment plan 2 landed, and
// it told a reader checking whether the boundary was enforced that it was
// not yet — about a guard that was, by then, the only thing enforcing it.
// (Paraphrased rather than quoted: docs/inflightprose_test.go's Guard A
// greps that sentence's scheduling clause as a literal, and it should,
// including inside a quotation of itself.)
const vscodeextIAMetaPkg = "internal/sync-mesh/pkg/vscodeext/iameta"

// vscodeextRendererPkg is the import that makes the regression above
// possible at all, and which this test asserts is still present — see
// TestDependencyClosureExcludesVscodeextIAMeta's own second check.
const vscodeextRendererPkg = "internal/sync-mesh/pkg/vscodeext"

func TestDependencyClosureExcludesVscodeextIAMeta(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go toolchain not available")
	}
	cmd := exec.Command(goBin, "list", "-deps", "internal/sync-mesh/pkg/command")
	cmd.Dir = "../.."
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list -deps internal/sync-mesh/pkg/command: %v\n%s", err, out)
	}
	rendererLinked := false
	for _, pkg := range strings.Fields(string(out)) {
		if pkg == vscodeextRendererPkg {
			rendererLinked = true
		}
		if pkg == vscodeextIAMetaPkg {
			t.Errorf("pkg/command's dependency closure includes %s; its MITRE ATT&CK IDs and rest-gap text must stay console-only (see that package's own doc comment, and D10 of the persistence design)", vscodeextIAMetaPkg)
		}
	}
	// The other direction, so this guard cannot go quietly vacuous. Its
	// whole premise is that pkg/command imports the RENDERER and must not
	// pick up its sibling along the way; if the renderer import ever
	// disappeared, the check above would pass having guarded nothing, and
	// the comment at the top of this file would be false again in the
	// opposite direction. This is the assertion that keeps that comment
	// honest rather than leaving it a claim about a measurement nobody
	// re-takes.
	if !rendererLinked {
		t.Errorf("pkg/command's dependency closure does NOT include %s — this guard's premise "+
			"(that the family's own apply/revert/verify import the renderer, which is what makes "+
			"linking its iameta sibling possible) no longer holds, so the exclusion above is "+
			"passing without guarding anything; either the family stopped importing the renderer, "+
			"or this test is looking at the wrong package", vscodeextRendererPkg)
	}
}
