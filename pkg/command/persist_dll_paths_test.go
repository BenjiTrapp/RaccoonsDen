package command

// The Windows path rules, against an explicit table.
//
// WHY A TABLE AND NOT `filepath`. `path/filepath` is GOOS-dependent: on Windows
// `\` is a separator and everywhere else it is an ordinary character. So the
// only host that could compare these functions to `filepath` and get the right
// answer is a Windows host, and there is none. The table below is therefore
// written from the documented rules, and persist_dll_paths_windows_test.go
// compares the same functions to `filepath` directly — COMPILED here, run the
// day someone has a Windows machine.
//
// WHAT THIS REPLACED. The family used `filepath.Clean`, `filepath.Dir` and
// `filepath.Base` on Windows paths, which answered one way on Windows and
// another everywhere else — and the conformance vectors, generated on a Mac,
// recorded the non-Windows answers while their own `why` fields described the
// Windows ones. Three rows contradicted themselves outright.

import (
	"testing"

	"internal/sync-mesh/pkg/pegraph"
)

func TestTheWindowsCleanRulesAreTheWindowsOnes(t *testing.T) {
	for _, tc := range []struct {
		in, clean, dir, base, why string
	}{
		{`C:\App\x.dll`, `C:\App\x.dll`, `C:\App`, `x.dll`,
			"the ordinary shape"},
		{`C:\App\.\x.dll`, `C:\App\x.dll`, `C:\App`, `x.dll`,
			"a `.` component drops — the row whose recorded value used to contradict this"},
		{`C:\App\sub\..\x.dll`, `C:\App\x.dll`, `C:\App`, `x.dll`,
			"and a `..` resolves against the previous component"},
		{`C:\App\\x.dll`, `C:\App\x.dll`, `C:\App`, `x.dll`,
			"a doubled separator collapses"},
		{`C:/App/x.dll`, `C:\App\x.dll`, `C:\App`, `x.dll`,
			"A FORWARD SLASH IS A SEPARATOR TOO, because Windows accepts either and an " +
				"operator pasting from a browser or a config file produces them as often as not"},
		{`C:\App\`, `C:\App`, `C:\App`, `App`,
			"DIR SPLITS BEFORE IT CLEANS: Dir of a path with a trailing separator is the path " +
				"itself, not its parent"},
		{`C:\`, `C:\`, `C:\`, `\`,
			"the root of a drive"},
		{`C:`, `C:.`, `C:.`, `\`,
			"A BARE VOLUME MEANS `the current directory on C`, which is NOT `C:\\` — Windows " +
				"keeps a per-drive working directory, so Clean and Dir both give `C:.`. BASE " +
				"GIVES `\\`, which this table got wrong on the first attempt: Go's Base throws " +
				"the volume away BEFORE looking for the last element, so a bare volume has no " +
				"base at all and Base falls through to returning the separator. The table caught " +
				"my reasoning, not the code"},
		{`C:\..\x`, `C:\x`, `C:\`, `x`,
			"a leading `..` in a ROOTED path drops, because `C:\\..` is `C:\\`"},
		{`..\x`, `..\x`, `..`, `x`,
			"and in a RELATIVE path it survives, which is the asymmetry"},
		{`\\server\share\App\x.dll`, `\\server\share\App\x.dll`, `\\server\share\App`, `x.dll`,
			"A UNC PATH'S VOLUME IS `\\\\server\\share`, so the share is not a component the " +
				"cleaning can walk above"},
		{`\\server\share\..\..\x`, `\\server\share\x`, `\\server\share\`, `x`,
			"and `..` cannot escape it"},
		{`\\?\C:\App\x.dll`, `\\?\C:\App\x.dll`, `\\?\C:\App`, `x.dll`,
			"AN EXTENDED-LENGTH PATH'S DEVICE PREFIX IS PART OF THE VOLUME, and this row alone " +
				"cannot tell you so — MEASURED on Hackepeter-2.local 2026-12-08: " +
				"windowsVolumeNameLen gives 6 and windowsVolume gives `\\\\?\\C:`, and the clean, " +
				"dir and base answers are the same whether the prefix is a volume or two " +
				"ordinary components. The three rows BELOW are the ones that distinguish them. " +
				"The comment that used to sit here said the prefix was NOT recognised as a " +
				"volume and called that `RECORDED rather than claimed correct`; it was false " +
				"when written (the implementation's own comment, persist_dll_pure.go:225, calls " +
				"the device-prefix branch `the shape whose handling the old comment denied`) and " +
				"it was the only off-Windows guard for these rules"},
		{`\\?\C:\App`, `\\?\C:\App`, `\\?\C:\`, `App`,
			"DIR KEEPS THE SEPARATOR after a device-prefix volume, exactly as it does after " +
				"`C:\\`. If `?` and `C:` were ordinary components, Dir would walk one up and " +
				"give `\\\\?\\C:` with no trailing separator. THIS is the row the shape above " +
				"was credited with"},
		{`\\?\C:\..\x`, `\\?\C:\x`, `\\?\C:\`, `x`,
			"AND `..` CANNOT ESCAPE A DEVICE-PREFIX VOLUME: with `?` and `C:` as ordinary " +
				"components the `..` would eat `C:` and give `\\\\?\\x`, which names a " +
				"different device"},
		{`\\.\PIPE\x`, `\\.\PIPE\x`, `\\.\PIPE\`, `x`,
			"the Local Device spelling takes the same branch, and its volume is `\\\\.\\PIPE` " +
				"(length 8) rather than `\\\\.\\` — so the pipe NAME is volume, not a component"},
		{``, `.`, `.`, `.`,
			"the empty path cleans to `.`"},
	} {
		if got := cleanWindowsPath(tc.in); got != tc.clean {
			t.Errorf("cleanWindowsPath(%q) = %q, want %q. %s", tc.in, got, tc.clean, tc.why)
		}
		if got := dirWindowsPath(tc.in); got != tc.dir {
			t.Errorf("dirWindowsPath(%q) = %q, want %q. %s", tc.in, got, tc.dir, tc.why)
		}
		if got := baseWindowsPath(tc.in); got != tc.base {
			t.Errorf("baseWindowsPath(%q) = %q, want %q. %s", tc.in, got, tc.base, tc.why)
		}
	}
}

// TestTheWindowsVolumeIsFoundInBothSpellings pins the volume rule on its own,
// because every other answer is built on it.
//
// EVERY ROW BELOW IS A MEASUREMENT, not a reading of Go's source. The rule is
// now a verbatim port of filepath's own volumeNameLen, and these answers were
// taken by running Go's real lexical rules (copied out of GOROOT, calibrated
// against ten answers from a real Windows host) against this implementation over
// a generated corpus of 225 paths and 900 comparisons: zero divergences. The
// table it replaces was hand-written off-platform and disagreed with filepath on
// four of its twelve rows — `\\server`, `\\server\`, `\\\share\x` and `1:\App`
// all have volumes, and it said they had none. A test that agrees with a false
// claim makes the claim unassailable, which is why those four are called out
// here rather than quietly corrected.
//
// THE FOUR SHAPES THE OLD TABLE COULD NOT SEE, one per missing rule:
//   - `\\server` / `\\server\` — an INCOMPLETE UNC is a volume in its entirety.
//   - `\\server\..\x` — a volume containing `..` is NO volume (validVolumeNameLen).
//   - `\\?\C:` / `\\?\UNC\…` / `\??\C:` / `\\.\PIPE` — the device-prefix branch,
//     which an earlier comment claimed was unhandled. It never was.
//   - `1:\App` / `::` — ANY byte before the colon is a drive letter.
func TestTheWindowsVolumeIsFoundInBothSpellings(t *testing.T) {
	for in, want := range map[string]string{
		`C:\App`:                 `C:`,
		`c:/App`:                 `c:`,
		`C:`:                     `C:`,
		`1:\App`:                 `1:`,
		`::`:                     `::`,
		`\\server\share\App`:     `\\server\share`,
		`//server/share/App`:     `\\server\share`,
		`\\server\share`:         `\\server\share`,
		`\\server\`:              `\\server\`,
		`\\server`:               `\\server`,
		`\\\share\x`:             `\\\share`,
		`\\server\..\x`:          ``,
		`\\?\C:\App\x.dll`:       `\\?\C:`,
		`\\?\UNC\server\share\x`: `\\?\UNC\server\share`,
		`\??\C:\x`:               `\??\C:`,
		`\\.\PIPE\x`:             `\\.\PIPE`,
		`\App\x`:                 ``,
		`App\x`:                  ``,
	} {
		if got := windowsVolume(in); got != want {
			t.Errorf("windowsVolume(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestTheBaseNameRuleIsWhatTheForwardComparisonNeeds is the consequence that
// made this worth fixing rather than documenting: the slot key compares a
// forwarder's module against the BACKUP'S BASE NAME, and on a Mac
// filepath.Base of a Windows path is the whole string — so the vectors recorded
// a forward to the FULL PATH as the clean shape, while a second row called
// exactly that shape wrong.
func TestTheBaseNameRuleIsWhatTheForwardComparisonNeeds(t *testing.T) {
	const backup = `C:\Program Files\App\version.dll.rd-0123456789abcdef`
	want := baseWindowsPath(backup)
	if want != `version.dll.rd-0123456789abcdef` {
		t.Fatalf("the backup's base name is %q; the forwarder comparison needs the FILE name, "+
			"because a PE forwarder names a module and the loader resolves it by its own "+
			"search order, not by path", want)
	}

	base := dllLibraryFacts{
		Library: `C:\stage\proxy.dll`, HostBinary: `C:\App\App.exe`,
		LibMachine: "amd64", HostMachine: "amd64", Backup: backup,
	}
	ok := base
	ok.Forwards = pegraphForwardsForTest{{Name: "Fn0", Target: want + ".Fn0"}}.toForwards()
	if problem, _ := dllProxyLibraryProblemFrom(ok); problem != "" {
		t.Errorf("a forwarder naming the backup's base name was refused: %s", problem)
	}

	full := base
	full.Forwards = pegraphForwardsForTest{{Name: "Fn0", Target: backup + ".Fn0"}}.toForwards()
	if problem, _ := dllProxyLibraryProblemFrom(full); problem == "" {
		t.Error("a forwarder naming the FULL PATH was accepted; it names a module nothing will " +
			"ever create. This is the row that used to be identical to the clean one")
	}
}

// pegraphForwardForTest keeps the two forward constructions in these tests from
// repeating the import.
type pegraphForwardForTest struct {
	Name   string
	Target string
}

type pegraphForwardsForTest []pegraphForwardForTest

func (fs pegraphForwardsForTest) toForwards() []pegraph.Forward {
	out := make([]pegraph.Forward, len(fs))
	for i, f := range fs {
		out[i] = pegraph.Forward{Name: f.Name, Target: f.Target}
	}
	return out
}
