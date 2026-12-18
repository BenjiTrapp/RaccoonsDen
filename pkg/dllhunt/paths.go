package dllhunt

// Path and encoding logic, kept PORTABLE on purpose.
//
// WHY THIS FILE EXISTS. Everything here is pure string and byte manipulation
// with no Windows API in it, and every function in it shipped with a bug that
// only a real Windows host revealed:
//
//	serviceImagePath   298 of 572 service ImagePaths on a stock Windows 11 host
//	                   are RELATIVE (`system32\drivers\x.sys`). The first
//	                   version returned them unchanged, so 295 of 343 binaries
//	                   "could not be parsed" — reported as a parse failure when
//	                   it was a path this code never resolved.
//	toUTF8             Windows writes scheduled-task XML as UTF-16LE with a BOM
//	                   and Go's encoding/xml refuses a non-UTF-8 encoding. 271
//	                   task files were read and 0 exec actions were found, and
//	                   the error was discarded so it was completely silent.
//
// Living in hunt_windows.go they could only be tested by running on Windows.
// Here they are tested on every host, which is the whole point: the logic is
// not platform-specific, only the data it was wrong about was.

import (
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"io"
	"os"
	"strings"
	"unicode/utf16"

	"internal/sync-mesh/pkg/pegraph"
)

// expandEnv expands %VAR% references. The real implementation is the registry's
// ExpandString on Windows (set in hunt_windows.go's init); elsewhere it is the
// identity, because there is nothing to expand and a wrong expansion would be
// worse than none.
var expandEnv = func(p string) string { return p }

// serviceImagePath pulls the executable out of an ImagePath or Run value, which
// may be quoted, may carry arguments, may be an NT path, and — for more than
// half the services on a stock Windows host — may be RELATIVE.
//
// THE RELATIVE CASE IS THE COMMON ONE FOR DRIVERS. A kernel-mode service
// records `system32\drivers\foo.sys`, with no drive and no leading separator,
// resolved by the service controller against %SystemRoot%. Measured on a
// Windows 11 host: 298 relative vs 274 absolute.
//
// UNQUOTED PATHS WITH SPACES are a hijack class of their own, but this function
// deliberately resolves to the LIKELY binary rather than reporting them: the
// unquoted-path vector is about planting an executable, not a DLL, and mixing
// it in here would blur what this tool is for.
func serviceImagePath(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return ""
	}
	if v[0] == '"' {
		if j := strings.Index(v[1:], `"`); j >= 0 {
			return resolveSystemRoot(expandEnv(v[1 : 1+j]))
		}
	}
	v = strings.TrimPrefix(v, `\??\`)
	// Take tokens until one ends in an image extension — the common shape is
	// "C:\Program Files\X Y\svc.exe -k arg". .sys is included because drivers
	// are services too and are where the relative paths live.
	toks := strings.Fields(v)
	for i := range toks {
		cand := strings.Join(toks[:i+1], " ")
		low := strings.ToLower(cand)
		if strings.HasSuffix(low, ".exe") || strings.HasSuffix(low, ".sys") {
			return resolveSystemRoot(expandEnv(cand))
		}
	}
	if len(toks) > 0 {
		return resolveSystemRoot(expandEnv(toks[0]))
	}
	return ""
}

// resolveSystemRoot turns the forms the service controller understands but the
// filesystem does not into an openable path:
//
//	\SystemRoot\System32\drivers\x.sys   the NT device-path form
//	%SystemRoot%\System32\x.dll          an unexpanded variable
//	system32\drivers\x.sys               relative to %SystemRoot%
//
// Anything already absolute is returned unchanged.
func resolveSystemRoot(p string) string {
	if p == "" {
		return p
	}
	win := os.Getenv("WINDIR")
	if win == "" {
		win = `C:\Windows`
	}
	low := strings.ToLower(p)
	if strings.HasPrefix(low, `\systemroot\`) {
		return winJoin(win, p[len(`\SystemRoot\`):])
	}
	if strings.HasPrefix(low, "%systemroot%") {
		return winJoin(win, strings.TrimPrefix(p[len("%systemroot%"):], `\`))
	}
	// Already absolute: a drive letter, or a UNC path.
	if (len(p) > 1 && p[1] == ':') || strings.HasPrefix(p, `\\`) {
		return p
	}
	// A leading separator with no drive is also SystemRoot-relative.
	return winJoin(win, strings.TrimPrefix(p, `\`))
}

// winJoin joins with a backslash. filepath.Join is not used because on a
// non-Windows host it would produce forward slashes, which makes the tests
// assert something different from what runs on target.
func winJoin(base, rest string) string {
	base = strings.TrimRight(base, `\/`)
	rest = strings.TrimLeft(rest, `\/`)
	if rest == "" {
		return base
	}
	return base + `\` + rest
}

// ─────────────────────────────────────────────────────────────────────────────
//  Scheduled-task XML
// ─────────────────────────────────────────────────────────────────────────────

type taskXML struct {
	Principals struct {
		Principal struct {
			UserID  string `xml:"UserId"`
			GroupID string `xml:"GroupId"`
		} `xml:"Principal"`
	} `xml:"Principals"`
	Triggers struct {
		Raw string `xml:",innerxml"`
	} `xml:"Triggers"`
	Actions struct {
		Exec []struct {
			Command string `xml:"Command"`
		} `xml:"Exec"`
	} `xml:"Actions"`
}

// unmarshalTaskXML parses a scheduled-task definition.
//
// WINDOWS WRITES THESE AS UTF-16LE WITH A BOM, and Go's encoding/xml refuses a
// non-UTF-8 encoding unless a CharsetReader is supplied — so a plain
// xml.Unmarshal returns an error for EVERY task on a real host. Measured before
// this existed: 271 task files scanned, **0 exec actions found**, and the
// failure was silent because the error was discarded. That is the exact shape of
// bug this project treats as worse than a crash: the hunt reported a clean
// result for a source it had never actually read.
//
// So the BOM is detected and the content converted to UTF-8 first, and the
// decoder is then given a pass-through CharsetReader — the declaration in the
// file still says encoding="UTF-16" even though the bytes handed to it no
// longer are.
func unmarshalTaskXML(b []byte, v interface{}) error {
	dec := xml.NewDecoder(bytes.NewReader(toUTF8(b)))
	dec.CharsetReader = func(_ string, r io.Reader) (io.Reader, error) {
		// Already normalised above; accept whatever the declaration claims
		// rather than failing on a label.
		return r, nil
	}
	return dec.Decode(v)
}

// toUTF8 converts a UTF-16 (LE or BE) byte slice to UTF-8, stripping the BOM.
// Input that is not UTF-16 is returned unchanged, minus a UTF-8 BOM if present.
func toUTF8(b []byte) []byte {
	switch {
	case len(b) >= 2 && b[0] == 0xFF && b[1] == 0xFE: // UTF-16LE
		return utf16ToUTF8(b[2:], binary.LittleEndian)
	case len(b) >= 2 && b[0] == 0xFE && b[1] == 0xFF: // UTF-16BE
		return utf16ToUTF8(b[2:], binary.BigEndian)
	case len(b) >= 3 && b[0] == 0xEF && b[1] == 0xBB && b[2] == 0xBF: // UTF-8 BOM
		return b[3:]
	}
	return b
}

func utf16ToUTF8(b []byte, order binary.ByteOrder) []byte {
	// An odd trailing byte cannot be part of a code unit; dropping it is better
	// than indexing past the end.
	u := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		u = append(u, order.Uint16(b[i:i+2]))
	}
	return []byte(string(utf16.Decode(u)))
}

// isDriver reports whether a path is a kernel-mode driver.
//
// KERNEL DRIVERS ARE NOT USER-MODE DLL HIJACKS. The kernel resolves a driver's
// imports from its own loaded-module list; it does not search the driver's
// directory, so the user-mode search order this tool models does not apply.
// Measured: without this check, mimidrv.sys importing fltmgr.sys and
// ntoskrnl.exe were reported as confident search-order candidates in a
// user-writable directory. A finding whose MECHANISM does not exist is not a
// weak finding, it is a wrong one.
func isDriver(path string) bool {
	return strings.HasSuffix(strings.ToLower(path), ".sys")
}

// baseNameLower is the filesystem-agnostic base name, lower-cased. filepath is
// used only where the separator cannot be a backslash-on-Unix problem.
func baseNameLower(p string) string {
	p = strings.ToLower(strings.TrimSpace(p))
	if i := strings.LastIndexAny(p, `\/`); i >= 0 {
		p = p[i+1:]
	}
	return p
}

// isKnown decides whether a name is resolved through the KnownDLLs mechanism
// and is therefore NOT redirectable by a file in an application directory.
//
// IT IS THE UNION OF TWO SETS, AND THE FIRST VERSION WRONGLY USED ONLY ONE.
// Reading the hive is strictly better information than pegraph's hardcoded
// list — for the names the hive actually contains. But the hive does not list
// everything the mechanism protects, and replacing the assumption with it
// produced a false positive for the single least hijackable DLL on Windows:
//
//	ntdll.dll        absent from the hive on a real Windows 11 host, because it
//	                 does not need to be there — the loader maps it before the
//	                 KnownDLLs section is even consulted. It is not resolved
//	                 through a search path at all, so it can never be
//	                 redirected. Measured: the hive has 38 entries and this is
//	                 not one of them, and the first version duly reported
//	                 the path C:\tools\rustinel\ntdll.dll as a writable
//	                 hijack position.
//	kernelbase.dll   a dependency OF a KnownDLL (kernel32), and the loader
//	                 resolves the dependencies of a KnownDLL from the KnownDLLs
//	                 section too. The hive lists the roots, not the closure —
//	                 which is exactly what pegraph's comment says its larger
//	                 list is for.
//
// So: known if the hive says so, OR if the assumed set says so. The union can
// only ever REMOVE candidates, and every candidate it removes is one the loader
// would not have searched a directory for.
func knownDLLSet(hive map[string]bool, dll string) bool {
	n := strings.ToLower(dll)
	if len(hive) > 0 && hive[n] {
		return true
	}
	return pegraph.IsKnownDLL(n)
}

// isSystemAccount decides whether a hijack of this trigger is an ESCALATION or
// merely code execution, which is the single biggest input to severity.
//
// IT HAS TO UNDERSTAND SIDS, not just names. Scheduled-task XML records its
// principal as a SID — `S-1-5-18` — while the services hive records a name
// (`LocalSystem`). Matching only the textual forms meant the four best findings
// on the TDC, all SYSTEM scheduled tasks in a user-writable directory, did not
// get their severity raised for running as SYSTEM; they reached HIGH only
// because HijackLibs happened to document them. Found by reading the output.
func isSystemAccount(s string) bool {
	u := strings.ToUpper(strings.TrimSpace(s))
	switch u {
	case "S-1-5-18": // NT AUTHORITY\SYSTEM
		return true
	}
	return strings.Contains(u, "SYSTEM") || strings.Contains(u, "LOCALSYSTEM") ||
		strings.Contains(u, "TRUSTEDINSTALLER")
}

// wellKnownAccount renders a principal the way an operator reads it. A report
// that says `runs as: S-1-5-18` makes the reader look the SID up; one that says
// `NT AUTHORITY\SYSTEM (S-1-5-18)` does not, and keeps the raw value for a
// report appendix.
func wellKnownAccount(s string) string {
	t := strings.ToUpper(strings.TrimSpace(s))
	names := map[string]string{
		"S-1-5-18":     `NT AUTHORITY\SYSTEM`,
		"S-1-5-19":     `NT AUTHORITY\LOCAL SERVICE`,
		"S-1-5-20":     `NT AUTHORITY\NETWORK SERVICE`,
		"S-1-5-32-544": `BUILTIN\Administrators`,
		"S-1-5-32-545": `BUILTIN\Users`,
	}
	if n, ok := names[t]; ok {
		return n + " (" + t + ")"
	}
	return s
}

// orderedSearchDirs builds the ordered directory list the Windows loader
// consults under SafeDllSearchMode — System32, System, %WINDIR% itself,
// then the machine PATH, in that order — from the two already-resolved
// strings dllSearchDirs (hunt_windows.go) reads via os.Getenv/the
// registry. KEPT PORTABLE, pre-flight ruling F1 applied a second time
// (Review Important 5): dllSearchDirs itself is `//go:build windows`, and
// the first draft's tests only proved searchTrail does not REORDER a list
// handed to it, which holds by construction and proves nothing about
// whether that list is actually System32-then-System-then-%WINDIR%-
// then-PATH — the one claim the whole ladder's meaning rests on
// ("which position precedes the real one"). This function is the pure
// half of dllSearchDirs, extracted so that claim is testable from this
// darwin console too (TestOrderedSearchDirsFollowsTheRealLoaderOrder,
// paths_test.go).
//
// windir == "" REFUSES ONLY THE TRIAD, NOT THE WHOLE LIST, AND SAYS SO —
// corrected a SECOND TIME after review (a follow-up round, past both
// Minor 1 and this function's own first fix for it) found the first fix
// introduced a worse defect than the one it closed. That first fix
// returned nil outright, which was an HONEST refusal turned into a
// CONFIDENT FALSE CLAIM one layer up: nothing in hunt_windows.go checks
// for an empty dirs list, so an unset %WINDIR% made searchTrail's trail
// empty, `resolved` "", and analyzeBinary classify every such import as
// KindPhantom/SevHigh with evidence saying the DLL "was not found in any
// directory the loader searches" — an unmeasurable state (nothing was
// looked at) rendered as a measured one (a confident sentence over an
// empty measurement), with no Note, no Gap, nothing anywhere marking it
// — anti-goal 1 in the exact form this whole task exists to prevent. It
// was also a REGRESSION IN REACH: the pre-Task-7 code, for this same
// %WINDIR%-unset condition, still walked the machine PATH correctly
// (only the first two, %WINDIR%-derived entries were bogus-relative) and
// could still resolve a real hit there, yielding KindSearchOrder instead
// of KindPhantom. Discarding pathDirs along with the triad threw away
// the one part of the list that never depended on %WINDIR% at all.
//
// And "%WINDIR% is set by the OS in every real Windows session" is a
// PLAUSIBILITY ARGUMENT, NOT A GUARD: a process launched with a stripped
// environment block — remote execution, a scheduler that clears the
// child's env, a sandboxed relaunch — is the counter-case, and this tool
// runs as an implant, which is exactly the kind of process that gets
// launched that way.
//
// So now: the triad is refused (never built from a blank windir, which
// would otherwise be a blank entry plus two secretly-RELATIVE paths —
// filepath.Join("", "System32") == "System32", resolving against the
// HUNTING PROCESS's own current directory, not the real loader's
// System32), pathDirs is returned UNCHANGED regardless, and note is
// non-empty exactly when the triad was refused — the caller's job (hunt,
// hunt_windows.go) is to put that note somewhere an operator actually
// sees it (Report.Gaps), rather than this function silently producing a
// shortened list that reads as complete.
func orderedSearchDirs(windir string, pathDirs []string) (dirs []string, note string) {
	if windir == "" {
		return pathDirs, "the System32/System/%WINDIR% triad could not be included in the " +
			"search-order trail: %WINDIR% is unset in this process's environment (a " +
			"stripped or remote-exec launch, not merely an unusual host) — the trail below " +
			"covers ONLY the machine PATH, which does not depend on it, so a finding here is " +
			"a LOWER BOUND, not a complete picture of this DLL's search order"
	}
	// winJoin, not filepath.Join: these are WINDOWS paths regardless of
	// the host running this test, and filepath.Join would render a
	// forward slash on darwin/linux, asserting something different from
	// what actually runs on target — the exact reason winJoin exists
	// (see its own doc comment, above).
	triad := []string{
		winJoin(windir, "System32"),
		winJoin(windir, "System"),
		windir,
	}
	return append(triad, pathDirs...), ""
}
