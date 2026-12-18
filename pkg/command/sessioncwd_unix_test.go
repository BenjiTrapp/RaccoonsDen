//go:build unix

package command

import (
	"strings"
	"testing"
)

// TestOperatorPathCommandPeekResolvesAgainstTheSession is the "peek" case
// split out of TestEveryOperatorPathCommandResolvesAgainstTheSession
// (sessioncwd_test.go, untagged — runs on every platform including
// Windows, see that test's own comment).
//
// peek's PRODUCTION code (peek.go, ResolvePath in sessioncwd.go) carries no
// build tag and, by inspection, resolves a relative path against the
// session directory identically on every platform — there is no reason to
// believe peek itself is broken on Windows. The problem is this TEST's own
// assertion: it checks strings.Contains(out, sessionDir) against peek's
// JSON-marshaled PeekResult, where sessionDir is a raw filesystem path
// (e.g. on Windows, C:\Users\...\Temp\...). encoding/json escapes every '\'
// in a JSON string as '\\', so the raw, single-backslash path is NEVER a
// substring of correctly-produced JSON output on Windows — regardless of
// whether peek resolved the right file. Verified directly, not argued:
//
//	type R struct{ Path string `json:"path"` }
//	b, _ := json.Marshal(R{Path: `C:\Users\op\...\marker.txt`})
//	string(b) == `{"path":"C:\\Users\\op\\...\\marker.txt"}`
//	strings.Contains(string(b), `C:\Users\op\...\marker.txt`) == false
//
// So this test is tagged `unix`, not because peek needs Unix to work, but
// because this PARTICULAR comparison only holds where the path separator
// is '/' — which JSON never needs to escape. The other three cases in
// TestEveryOperatorPathCommandResolvesAgainstTheSession (ls, ls-json, hash)
// assert on bare filenames or content digests, never a raw path string, so
// they have no such problem and were left running on every platform rather
// than moved here too — moving the whole parent test, not just this case,
// would have cost Windows three passing regression checks for no reason.
func TestOperatorPathCommandPeekResolvesAgainstTheSession(t *testing.T) {
	sessionDir, processDir, ctx := twoDirs(t, "marker.txt", "FROM-THE-SESSION", "FROM-THE-PROCESS")

	out, err := NewPeekCommand().Execute(ctx, "marker.txt 64")
	if err != nil {
		t.Fatalf("peek: %v", err)
	}

	if !strings.Contains(out, sessionDir) {
		t.Errorf("peek resolved a relative path against the PROCESS directory, not "+
			"the operator's session — it needs ResolvePath(ctx, …). Output:\n%s", out)
	}
	if strings.Contains(out, processDir) {
		t.Errorf("peek read the process directory: %s", out)
	}
}
