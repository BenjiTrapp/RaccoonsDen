//go:build !windows

package command

// vscodeExtDirWritable is this family's unix half of locate's Feasible
// probe (Important 2 of the review). It answers in two steps, and the
// first one is this family's OWN check, not a reused primitive:
//
//  1. vscodeExtNearestExistingAncestor (persist_apply_vscodeext.go) must
//     find that the first already-existing component of path is a
//     DIRECTORY. If it is a plain file, nothing can ever be created at
//     path — os.MkdirAll, the exact call apply makes, stats each ancestor
//     and returns ENOTDIR for one that exists and is not a directory — so
//     this returns false without asking any permission question at all.
//  2. Only then does it reuse dirCreatable (persist_access_unix.go) for
//     the WRITE-PERMISSION question, unchanged: dirCreatable walks up to
//     that same nearest existing ancestor and tests write permission there
//     via access(2) with the process's real uid/gid — exactly what
//     systemdUnitFamily.locate and shellProfileFamily.locate
//     (persist_apply_linux.go) already ask of their own prospective
//     locators with the same call.
//
// Step 1 is a correction, and an earlier version of this comment claimed
// the opposite: it said this function reused dirCreatable UNCHANGED rather
// than inventing anything for this family alone, which stopped being true
// the moment step 1 was added. What it got wrong was not the reuse but the
// sufficiency — dirCreatable's own loop stops at the first EXISTING
// component and returns writable(path) WITHOUT checking that component is
// a directory, and a plain file an operator can write to answers true. So
// locate reported Feasible: true for a path an ancestor file makes
// impossible, which is the one direction this probe must never get wrong
// (a false "infeasible" costs an operator a retry; a false "feasible" is
// an install the card promised and apply then refuses).
//
// THE SHARED LEAF STILL HAS THAT HOLE, and this narrowness is deliberate.
// dirCreatable is pre-existing code shared with the systemd-unit and
// shell-profile families (persist_apply_linux.go), so the same file-
// ancestor shape still reports creatable for both of them; fixing it there
// changes their behaviour and belongs to whoever owns them. The wider fix
// is a directory check inside dirCreatable itself, which would make step 1
// here redundant. Until then step 1 stays, and a reader should not take
// this function's correctness as evidence about theirs —
// persist_apply_dylibproxy_darwin_test.go's own
// TestDylibProxyLocateInfeasibleWhenTheDirectoryIsNotWritable records the
// same hole from the other side.
func vscodeExtDirWritable(path string) bool {
	if _, isDir, found := vscodeExtNearestExistingAncestor(path); !found || !isDir {
		return false
	}
	return dirCreatable(path)
}
