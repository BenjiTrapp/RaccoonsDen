//go:build windows

package command

// The ported Windows path rules, against Go's own `path/filepath`.
//
// WHAT THIS TEST IS NOW, AND WHY IT CHANGED SHAPE. It used to compare twenty
// hand-picked paths. On 2026-11-23 it ran on a real Windows host for the first
// time and failed on the first input it was written for, which is the right
// outcome — but twenty hand-picked paths is also how four whole classes of
// divergence survived unseen. On 2026-11-24 Go's real lexical rules were copied
// out of `$(go env GOROOT)/src/internal/filepathlite/` into a throwaway module
// and executed on darwin — calibrated first against ten answers measured on
// that host, 0 of 10 disagreeing — and compared against the then-current
// implementation over a GENERATED corpus: 225 paths, 900 comparisons, 282
// divergences, eleven of them on well-formed UNC paths.
//
// So the implementation is now a verbatim port of filepath's own rules rather
// than an approximation of them, and this test generates the same corpus instead
// of listing paths. A generated corpus cannot be curated down to the cases the
// implementation happens to get right.
//
// THE CORPUS IS THE SAME ONE THE MEASUREMENT USED, deliberately: fifteen volume
// prefixes crossed with fifteen bodies, which is where the four missing rules
// showed up. The realistic console-shaped paths are kept beside it, because a
// corpus of edge cases that loses the ordinary case is its own failure.
//
// IF THIS FAILS: the ported functions diverge from filepath. Fix the functions,
// not this test, then fix persist_dll_paths_test.go's table, then regenerate
// testdata/persist-dll-vectors.json and copy it to core-rs/testdata/ — the
// vectors are computed FROM the functions, so they will agree with a wrong one.
//
// WHAT IT STILL CANNOT DO: run anywhere but Windows. `path/filepath` is
// GOOS-dependent, which is the whole reason the rules are hand-held at all. The
// unconstrained half (persist_dll_paths_test.go, and the vectors) pins the same
// answers on every host from recorded measurements; this is the only thing that
// can re-derive them.

import (
	"path/filepath"
	"strings"
	"testing"
)

// windowsPathCorpus is the generated cross product, plus the console-shaped
// paths. Exported as a function rather than a literal so the count is visible in
// the failure message and a shrunken corpus cannot pass quietly.
func windowsPathCorpus() []string {
	prefixes := []string{
		``, `C:`, `c:`, `1:`, `::`,
		`\\server\share`, `//server/share`, `\\server`, `\\server\`, `\\\share`,
		`\\server\\share`, `\\?\C:`, `\\?\UNC\server\share`, `\??\C:`, `\\.\C:`,
	}
	bodies := []string{
		``, `\`, `\App\x.dll`, `/App/x.dll`, `\App\`, `\.\x`, `\sub\..\x`,
		`\..\x`, `\..\..\x`, `App\x`, `.\x`, `..\x`, `\\App\\x`, `\App\.`, `\App\..`,
	}
	out := make([]string, 0, len(prefixes)*len(bodies)+8)
	for _, p := range prefixes {
		for _, b := range bodies {
			out = append(out, p+b)
		}
	}
	// The ordinary shapes, which an edge-case corpus must not displace.
	return append(out,
		`C:\Windows\System32\version.dll`,
		`C:\Program Files\App\version.dll.rd-0123456789abcdef`,
		`\\server\share\App\x.dll`,
		`//server/share/App/x.dll`,
		`\\?\C:\App\x.dll`,
		`x`,
		`.\x`,
		`..\x`,
	)
}

func TestTheHandRolledWindowsRulesMatchFilepathOnWindows(t *testing.T) {
	paths := windowsPathCorpus()
	// A corpus that shrank to nothing would agree with any implementation.
	if len(paths) < 200 {
		t.Fatalf("the corpus is %d paths; it was 233 when this check was written, and a "+
			"corpus small enough to have been curated is not evidence", len(paths))
	}
	bad := 0
	for _, p := range paths {
		if got, want := cleanWindowsPath(p), filepath.Clean(p); got != want {
			t.Errorf("cleanWindowsPath(%q) = %q, filepath.Clean = %q", p, got, want)
			bad++
		}
		if got, want := dirWindowsPath(p), filepath.Dir(p); got != want {
			t.Errorf("dirWindowsPath(%q) = %q, filepath.Dir = %q", p, got, want)
			bad++
		}
		if got, want := baseWindowsPath(p), filepath.Base(p); got != want {
			t.Errorf("baseWindowsPath(%q) = %q, filepath.Base = %q", p, got, want)
			bad++
		}
		if got, want := windowsVolume(p), filepath.VolumeName(p); got != want {
			t.Errorf("windowsVolume(%q) = %q, filepath.VolumeName = %q", p, got, want)
			bad++
		}
	}
	t.Logf("%d paths, %d comparisons, %d divergences", len(paths), len(paths)*4, bad)
}

// TestTheWindowsRulesAreUsedByTheDecisionsThatMatter is the consequence check.
//
// MATCHING filepath IS NOT THE POINT BY ITSELF — the point is that the family's
// own judgements come out right, and the two divergences that mattered were both
// found through a judgement rather than through a path. A malformed UNC that
// collapsed to a local rooted path made sameWindowsDirPure say a network
// position sat in a local binary's directory; a relative path that became
// drive-absolute did the same. Both are asserted here against filepath directly,
// so the consequence is pinned and not only the rule it rests on.
func TestTheWindowsRulesAreUsedByTheDecisionsThatMatter(t *testing.T) {
	cases := []struct{ a, b string }{
		{`\\server\\share\version.dll`, `\server\share\host.exe`},
		{`sub\..\C:\App\version.dll`, `C:\App\host.exe`},
		{`\\server\..\x\version.dll`, `\x\host.exe`},
		{`C:\App\version.dll`, `C:\APP\host.exe`},
		{`\\server\share\App\version.dll`, `\\SERVER\SHARE\app\host.exe`},
	}
	for _, c := range cases {
		want := filepath.Dir(c.a) == filepath.Dir(c.b) ||
			// filepath has no case-insensitive compare; the family's rule is
			// EqualFold over the cleaned directories, so that is what the
			// expectation has to be built from.
			strings.EqualFold(filepath.Dir(c.a), filepath.Dir(c.b))
		if got := sameWindowsDirPure(c.a, c.b); got != want {
			t.Errorf("sameWindowsDirPure(%q, %q) = %v, but filepath.Dir gives %q and %q (want %v)",
				c.a, c.b, got, filepath.Dir(c.a), filepath.Dir(c.b), want)
		}
	}
}
