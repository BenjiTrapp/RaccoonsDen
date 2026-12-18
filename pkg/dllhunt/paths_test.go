package dllhunt

// Regression tests for the bugs a REAL Windows host found.
//
// Every test in this file corresponds to a defect that shipped, passed every
// synthetic test, and was only visible when the code ran on Windows 11 against
// a live registry and filesystem. They are here — in the portable file — rather
// than behind a `windows` build tag, because none of the logic was
// platform-specific: only the data it was wrong about was.
//
// The measured numbers are in each test's comment, because "this used to be
// broken" is not actionable and "271 task files produced 0 exec actions" is.

import (
	"fmt"
	"strings"
	"testing"
	"unicode/utf16"
)

// BUG 1: 298 of 572 service ImagePaths on a stock Windows 11 host are RELATIVE
// (`system32\drivers\x.sys`), resolved by the service controller against
// %SystemRoot%. The first version returned them unchanged, pegraph.Parse()
// could not open them, and 295 of 343 binaries were reported as "could not be
// parsed" — a parse failure that was really a path this code never resolved.
func TestServiceImagePathResolvesTheFormsWindowsActuallyStores(t *testing.T) {
	t.Setenv("WINDIR", `C:\Windows`)

	for _, tc := range []struct{ name, in, want string }{
		{"plain absolute",
			`C:\Program Files\Acme\svc.exe`, `C:\Program Files\Acme\svc.exe`},
		{"quoted with arguments",
			`"C:\Program Files\Acme\svc.exe" -k netsvcs`, `C:\Program Files\Acme\svc.exe`},
		{"unquoted with spaces and arguments",
			`C:\Program Files\X Y\svc.exe -k arg`, `C:\Program Files\X Y\svc.exe`},
		{"NT object prefix",
			`\??\C:\Windows\System32\drv.sys`, `C:\Windows\System32\drv.sys`},

		// The ones that were broken. A driver records its path relative to
		// %SystemRoot%, with no drive and usually no leading separator.
		{"RELATIVE driver path (the majority case)",
			`system32\drivers\acme.sys`, `C:\Windows\system32\drivers\acme.sys`},
		{"RELATIVE with a leading separator",
			`\system32\drivers\acme.sys`, `C:\Windows\system32\drivers\acme.sys`},
		{"\\SystemRoot\\ device form",
			`\SystemRoot\System32\drivers\acme.sys`, `C:\Windows\System32\drivers\acme.sys`},
		{"RELATIVE with arguments",
			`system32\svchost.exe -k LocalService`, `C:\Windows\system32\svchost.exe`},

		// A .sys suffix has to terminate the token scan too, or a driver path
		// containing a space is truncated at the first word.
		{"RELATIVE driver with a space",
			`system32\drivers\acme usb.sys`, `C:\Windows\system32\drivers\acme usb.sys`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := serviceImagePath(tc.in); got != tc.want {
				t.Errorf("serviceImagePath(%q)\n got %q\nwant %q", tc.in, got, tc.want)
			}
		})
	}

	if got := serviceImagePath("   "); got != "" {
		t.Errorf("blank input produced %q", got)
	}
}

func TestResolveSystemRootLeavesAbsolutePathsAlone(t *testing.T) {
	t.Setenv("WINDIR", `C:\Windows`)
	for _, p := range []string{
		`C:\Program Files\Acme\x.dll`,
		`D:\other\x.dll`,
		`\\server\share\x.dll`,
	} {
		if got := resolveSystemRoot(p); got != p {
			t.Errorf("resolveSystemRoot(%q) rewrote it to %q", p, got)
		}
	}
	// A missing WINDIR must fall back to something usable rather than
	// producing a path rooted at nothing.
	t.Setenv("WINDIR", "")
	if got := resolveSystemRoot(`system32\x.sys`); !strings.HasPrefix(got, `C:\Windows\`) {
		t.Errorf("with no WINDIR, resolveSystemRoot gave %q", got)
	}
}

// BUG 2: Windows writes scheduled-task XML as UTF-16LE with a BOM, and Go's
// encoding/xml refuses a non-UTF-8 encoding unless a CharsetReader is supplied.
// Measured before the fix: 271 task files read, **0 exec actions found**, and
// the error was discarded so nothing reported it. The hunt presented a clean
// result for a source it had never actually parsed.
func TestTaskXMLParsesTheUTF16WindowsActuallyWrites(t *testing.T) {
	const doc = `<?xml version="1.0" encoding="UTF-16"?>
<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers><LogonTrigger><Enabled>true</Enabled></LogonTrigger></Triggers>
  <Principals><Principal id="Author"><UserId>S-1-5-18</UserId></Principal></Principals>
  <Actions Context="Author">
    <Exec><Command>C:\tools\php\php.exe</Command><Arguments>-S</Arguments></Exec>
    <Exec><Command>C:\tools\other.exe</Command></Exec>
  </Actions>
</Task>`

	check := func(t *testing.T, label string, raw []byte) {
		t.Helper()
		var tx taskXML
		if err := unmarshalTaskXML(raw, &tx); err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		if n := len(tx.Actions.Exec); n != 2 {
			t.Fatalf("%s: %d exec actions, want 2 — this is the shape of the bug: the file "+
				"was read and silently produced nothing", label, n)
		}
		if tx.Actions.Exec[0].Command != `C:\tools\php\php.exe` {
			t.Errorf("%s: command = %q", label, tx.Actions.Exec[0].Command)
		}
		if tx.Principals.Principal.UserID != "S-1-5-18" {
			t.Errorf("%s: principal = %q — the SID is what decides whether a hijack is an "+
				"escalation", label, tx.Principals.Principal.UserID)
		}
		if strings.TrimSpace(tx.Triggers.Raw) == "" {
			t.Errorf("%s: no triggers captured, so auto-start would read as false", label)
		}
	}

	t.Run("utf16le with BOM (what Windows writes)", func(t *testing.T) {
		check(t, "utf16le", utf16LE(doc, true))
	})
	t.Run("utf16be with BOM", func(t *testing.T) {
		check(t, "utf16be", utf16BE(doc, true))
	})
	t.Run("utf8 with BOM", func(t *testing.T) {
		check(t, "utf8-bom", append([]byte{0xEF, 0xBB, 0xBF}, []byte(doc)...))
	})
	t.Run("plain utf8", func(t *testing.T) {
		check(t, "utf8", []byte(doc))
	})
}

func TestToUTF8HandlesTheDegenerateCases(t *testing.T) {
	// A lone BOM, an odd trailing byte and empty input must not panic — a task
	// directory on a live host contains whatever has been left there.
	for _, in := range [][]byte{
		nil, {}, {0xFF}, {0xFF, 0xFE}, {0xFF, 0xFE, 0x41}, {0xEF, 0xBB}, {0xEF, 0xBB, 0xBF},
	} {
		_ = toUTF8(in)
	}
	if got := string(toUTF8(utf16LE("hi", true))); got != "hi" {
		t.Errorf("round-trip gave %q", got)
	}
	// Non-UTF-16 input must come back untouched, or a UTF-8 file would be
	// mangled by a decoder that assumed otherwise.
	plain := []byte("<Task/>")
	if got := toUTF8(plain); string(got) != string(plain) {
		t.Errorf("plain UTF-8 was rewritten to %q", got)
	}
}

// BUG 3: kernel-mode drivers were treated as user-mode search-order candidates.
// The kernel resolves a driver's imports from its own loaded-module list and
// does not search the driver's directory, so the mechanism does not exist.
// Measured: mimidrv.sys importing fltmgr.sys and ntoskrnl.exe were reported as
// confident findings in a user-writable directory.
func TestDriversAreRecognisedSoTheyCanBeExcluded(t *testing.T) {
	for _, p := range []string{
		`C:\Windows\System32\drivers\acme.sys`, `acme.SYS`, `C:\x\y.Sys`,
	} {
		if !isDriver(p) {
			t.Errorf("isDriver(%q) = false", p)
		}
	}
	for _, p := range []string{
		`C:\Windows\System32\svchost.exe`, `x.dll`, ``, `driver.sys.exe`,
	} {
		if isDriver(p) {
			t.Errorf("isDriver(%q) = true", p)
		}
	}
}

// BUG 4: the KnownDLLs set must be the UNION of the hive and the assumed list,
// not a replacement. The hive on a real Windows 11 host has 38 entries and does
// NOT include ntdll.dll — because the loader maps it before the KnownDLLs
// section is consulted at all — so replacing the assumption with the hive
// reported `C:\tools\rustinel\ntdll.dll` as a writable hijack position: the
// single least hijackable DLL on Windows.
//
// This test does not need Windows: it pins the SET LOGIC, which is where the
// bug was.
func TestKnownDLLSetIsAUnionNotAReplacement(t *testing.T) {
	var hive map[string]bool

	// With no hive read at all, the assumption must still apply.
	if !knownDLLSet(hive, "ntdll.dll") {
		t.Error("with no hive, ntdll.dll is not treated as a KnownDLL — the assumed set is " +
			"being ignored")
	}

	// With a hive that omits ntdll (exactly what a real host returns), it must
	// STILL be excluded, via the assumed set.
	hive = map[string]bool{"kernel32.dll": true, "user32.dll": true}
	for _, n := range []string{"ntdll.dll", "kernelbase.dll", "kernel32.dll", "user32.dll"} {
		if !knownDLLSet(hive, n) {
			t.Errorf("%s is not excluded; the union of hive and assumption must cover it", n)
		}
	}

	// A name the hive adds and the assumption does not must also be excluded —
	// that is the half where the hive is better information.
	hive = map[string]bool{"xtajit64.dll": true}
	if !knownDLLSet(hive, "xtajit64.dll") {
		t.Error("a hive-only entry is not excluded, so the measurement is being discarded")
	}

	// And a genuinely redirectable name must stay a candidate.
	if knownDLLSet(hive, "vcruntime140.dll") {
		t.Error("vcruntime140.dll was excluded — the union must only ever REMOVE names the " +
			"loader would not search a directory for, never a real candidate")
	}
}

// BUG 5: `runs as` is a SID for scheduled tasks (`S-1-5-18`) and a name for
// services (`LocalSystem`). Matching only the textual forms meant the four best
// findings on the host — SYSTEM scheduled tasks in a user-writable directory —
// did not get their severity raised for running as SYSTEM, and reached high
// only because HijackLibs happened to document them.
func TestSystemAccountIsRecognisedAsASIDAndAsAName(t *testing.T) {
	for _, s := range []string{
		"S-1-5-18", "s-1-5-18", " S-1-5-18 ",
		"LocalSystem", "NT AUTHORITY\\SYSTEM", `NT AUTHORITY\SYSTEM (S-1-5-18)`,
		"TrustedInstaller",
	} {
		if !isSystemAccount(s) {
			t.Errorf("isSystemAccount(%q) = false — a hijack of this trigger IS an escalation", s)
		}
	}
	for _, s := range []string{
		"S-1-5-19", "S-1-5-20", "NT AUTHORITY\\LOCAL SERVICE", "DOMAIN\\alice", "", "Users",
	} {
		if isSystemAccount(s) {
			t.Errorf("isSystemAccount(%q) = true — that would inflate the severity of a "+
				"non-escalation", s)
		}
	}
}

// TestOrderedSearchDirsFollowsTheRealLoaderOrder closes Review Important 5:
// dllSearchDirs (hunt_windows.go) is `//go:build windows` and the previous
// round's tests only proved searchTrail does not reorder a list handed to
// it, which holds by construction and says nothing about whether that
// list is actually System32, then System, then %WINDIR% itself, then the
// machine PATH in PATH's own order — the one claim "which position
// precedes the real one" depends on entirely. orderedSearchDirs is the
// pure half of dllSearchDirs, so this asserts the real order from this
// darwin console.
func TestOrderedSearchDirsFollowsTheRealLoaderOrder(t *testing.T) {
	pathDirs := []string{`C:\Program Files\Acme`, `C:\tools`}
	got, note := orderedSearchDirs(`C:\Windows`, pathDirs)
	want := []string{
		`C:\Windows\System32`,
		`C:\Windows\System`,
		`C:\Windows`,
		`C:\Program Files\Acme`,
		`C:\tools`,
	}
	if len(got) != len(want) {
		t.Fatalf("orderedSearchDirs returned %d entries, want %d: %v", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("position %d = %q, want %q — the loader's own consult order was not "+
				"preserved", i, got[i], want[i])
		}
	}
	if note != "" {
		t.Errorf("note = %q, want empty — %%WINDIR%% was set, nothing was refused", note)
	}
}

// TestOrderedSearchDirsKeepsPathEntriesButRefusesOnlyTheTriadWhenWindirIsUnset
// is a SECOND fix for the %WINDIR%-unset case (review, follow-up round):
// the FIRST fix (Minor 1, previous round) returned nil outright, which
// review found was an honest refusal turned into a confident false claim
// one layer up — nothing in hunt_windows.go checked for an empty dirs
// list, so the trail went empty, `resolved` went "", and analyzeBinary
// classified every such import as KindPhantom/SevHigh with evidence
// saying the DLL "was not found in any directory the loader searches":
// an UNMEASURABLE state (nothing was looked at — %WINDIR% could not be
// read) rendered as a MEASURED one, with no Note and no Gap anywhere to
// say so. It was also a regression in reach: the pre-Task-7 code, for
// this same condition, still walked the machine PATH correctly (only the
// %WINDIR%-derived entries were bogus), so discarding pathDirs along
// with the triad threw away the one part of the list that never
// depended on %WINDIR% at all. This pins the corrected behaviour: the
// PATH entries survive UNCHANGED, and a non-empty note names exactly
// what could not be included and why — see dllhunt_test.go for the test
// pinning that this note actually reaches Report.Gaps from hunt().
func TestOrderedSearchDirsKeepsPathEntriesButRefusesOnlyTheTriadWhenWindirIsUnset(t *testing.T) {
	pathDirs := []string{`C:\tools`, `C:\Program Files\Acme`}
	dirs, note := orderedSearchDirs("", pathDirs)

	if fmt.Sprint(dirs) != fmt.Sprint(pathDirs) {
		t.Errorf("orderedSearchDirs(\"\", %v) dirs = %v, want the PATH entries preserved "+
			"UNCHANGED — a real resolution via the machine PATH does not depend on %%WINDIR%% "+
			"at all and must not be thrown away along with the triad", pathDirs, dirs)
	}
	for _, bogus := range []string{"System32", "System"} {
		for _, d := range dirs {
			if d == bogus {
				t.Errorf("dirs contains the bogus relative entry %q — the triad must be "+
					"refused, not built from a blank %%WINDIR%%", bogus)
			}
		}
	}
	if note == "" {
		t.Error("orderedSearchDirs(\"\", ...) returned no note — an unset %WINDIR% must say " +
			"so SOMEWHERE an operator can see it; silently returning a shortened list that " +
			"looks complete is exactly the defect this fix exists to close")
	}
}

// ── helpers ─────────────────────────────────────────────────────────────────

func utf16Encode(s string) []uint16 { return utf16.Encode([]rune(s)) }

func utf16LE(s string, bom bool) []byte {
	var out []byte
	if bom {
		out = append(out, 0xFF, 0xFE)
	}
	for _, r := range utf16Encode(s) {
		out = append(out, byte(r&0xFF), byte(r>>8))
	}
	return out
}

func utf16BE(s string, bom bool) []byte {
	var out []byte
	if bom {
		out = append(out, 0xFE, 0xFF)
	}
	for _, r := range utf16Encode(s) {
		out = append(out, byte(r>>8), byte(r&0xFF))
	}
	return out
}
