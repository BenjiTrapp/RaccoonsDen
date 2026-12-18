//go:build windows

package command

// vscodeExtDirWritable is this family's windows half of locate's Feasible
// probe (Important 2 of the review). It answers in two steps, the first of
// which is this family's own and the second of which is a reused
// primitive:
//
//  1. vscodeExtNearestExistingAncestor (persist_apply_vscodeext.go) climbs
//     to the first already-existing component of path and must find it is
//     a DIRECTORY. windowsDirCreatable itself requires an EXISTING
//     directory — its own doc comment states it os.Stats dir and returns
//     false outright when dir does not exist, which is the correct answer
//     for its own two existing call sites (both probe the parent of a
//     genuine library's own position, which by construction already
//     exists). This family's target can be narrower than that: a
//     flavour's extensions root may never have been created at all on a
//     host that has never run that editor, so the climb is needed before
//     the probe can be asked anything.
//  2. That ancestor directory is then handed to windowsDirCreatable
//     (persist_apply_dllproxy_windows.go) unchanged, for the write-
//     permission question its CreateFile GENERIC_WRITE probe answers.
//
// Step 1's "must be a directory" clause is a correction, and an earlier
// version of this comment claimed the opposite: it said this function
// reused windowsDirCreatable UNCHANGED as its leaf check rather than
// inventing a write-permission probe for this family alone, which stopped
// being true the moment the clause was added. The climb it described was
// `for err != nil || !info.IsDir()` — so an ancestor that was a plain FILE
// did not stop it; it kept going to that file's own parent directory and
// probed THAT instead, reporting Feasible: true for a path os.MkdirAll
// (the exact call apply makes) refuses outright, because MkdirAll stats
// each ancestor and returns ENOTDIR for one that exists and is not a
// directory. windowsDirCreatable had the file case right all along — its
// own `!info.IsDir()` returns false for exactly this shape — and the climb
// above it was what walked past the answer.
//
// THE UNIX HALF'S SHARED LEAF STILL HAS THE WIDER HOLE, named here so the
// two halves read as one decision: dirCreatable (persist_access_unix.go)
// stops at the first existing component and tests write permission there
// without checking it is a directory, and it is shared with the
// systemd-unit and shell-profile families, so fixing it there changes
// their behaviour and belongs to whoever owns them. Both halves of this
// family therefore carry step 1 themselves; see
// persist_apply_vscodeext_unix.go for the same note from that side.
func vscodeExtDirWritable(path string) bool {
	ancestor, isDir, found := vscodeExtNearestExistingAncestor(path)
	if !found || !isDir {
		return false
	}
	return windowsDirCreatable(ancestor)
}
