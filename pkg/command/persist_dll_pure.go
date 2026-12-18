package command

// The dll-proxy family's PURE decisions: Windows path comparison, the forward
// module a PE export names, and whether a staged library may be installed.
//
// WHY THIS IS NOT BEHIND //go:build windows WITH THE REST OF THE FAMILY, and
// why it matters more here than anywhere else on this branch. There is NO
// WINDOWS HOST for this work. A declaration behind that tag can be compiled
// from a Mac — `GOOS=windows go vet` does it — but it cannot be RUN, so nothing
// about its behaviour can be established. Everything in this file is string and
// byte work that needs no Windows API, so it is unconstrained and the
// conformance vectors reach it on the hosts that do exist.
//
// WHAT THAT BUYS, MEASURED: of the family's 1,440 lines, 363 are these
// decisions and 918 are file I/O that runs against a scratch directory on any
// host. 109 lines are genuinely Windows-only — the directory-writability probe
// and the scan's trigger enumeration — and those are the only part whose
// behaviour this work cannot establish. The commit says so.
//
// THE THREE WAYS WINDOWS DIFFERS FROM DARWIN HERE:
//
//  1. PATHS COMPARE CASE-INSENSITIVELY. `strings.EqualFold`, not `==`. A port
//     that compared exactly would call C:\Windows\x.dll and C:\WINDOWS\X.DLL
//     different places and refuse an install that is in fact a replacement.
//  2. THERE IS NO `@loader_path` PREFIX. A PE forwarder is `MODULE.Function`,
//     and the module is compared against the backup's BASE NAME directly.
//  3. AN UNREADABLE EXPORT TABLE IS ITS OWN ANSWER, not "forwards nothing".
//     The two look alike and mean opposite things, and the reference says so in
//     as many words.

import (
	"bytes"
	"debug/pe"
	"fmt"
	"slices"
	"strings"

	"internal/sync-mesh/pkg/pegraph"
	"internal/sync-mesh/pkg/persistwire"
)

// ── Windows path rules, spelled out ────────────────────────────────────────
//
// WHY THESE ARE HAND-ROLLED AND NOT `path/filepath`, which is the sharpest
// finding of this port. `filepath` IS GOOS-DEPENDENT: on Windows `\` is a
// separator and on every other platform it is an ordinary character. So the
// family's own comparisons answered one way on the platform it runs on and
// another way everywhere else — and the conformance vectors, generated on a Mac,
// recorded the WRONG answers for the only platform the family can run on.
//
// MEASURED, with the vectors as first generated:
//
//	C:\App\x.dll vs C:\App\.\x.dll    same_path recorded FALSE, on Windows TRUE
//	C:\App\x.dll vs C:\Other\x.dll     same_dir  recorded TRUE,  on Windows FALSE
//	C:\App\x.dll vs C:\App\sub\x.dll  same_dir  recorded TRUE,  on Windows FALSE
//
// The first two rows carried a `why` that CONTRADICTED the value beside it — "a
// `.` component drops", "same name, different directory" — which is this tree's
// worst recorded defect class: a test that agrees with a false claim makes the
// claim unassailable.
//
// It also made the `slot-clean` row's forward target the FULL PATH, because
// filepath.Base of a Windows path on a Mac is the whole string. Another row,
// `slot-forwards-to-the-full-path`, calls exactly that shape WRONG. On a Mac the
// two rows were the same string, so one labelled the other's defect as correct.
//
// IS THIS A BEHAVIOUR CHANGE? On WINDOWS, no: `filepath` already does exactly
// this there, and these functions are only reached by a family gated to
// //go:build windows. On every other host, yes — and that is the point. The
// family cannot run there, so the old answers were never anything but an
// artefact of the test host.
//
// EXTENDED-LENGTH AND DEVICE PATHS ARE HANDLED, and the paragraph that used to
// stand here said otherwise. It read: "Go's own VolumeName treats `\\?\C:` as a
// UNC-style volume and this does not, so such a path compares as a rooted path
// with `?` as its first component. No console path produces one, and a vector
// row records the behaviour so a port does not have to guess."
//
// EVERY PART OF THAT WAS FALSE. Both answered `\\?\C:`; the vector row's own
// `volume` field said so while its `why` text denied it, so the row contradicted
// itself; and TestTheExtendedLengthShapeIsTheOneKnownDivergence, which existed
// to catch exactly this, asserted only `sameWindowsPathPure(p, p)` — a path
// against itself — so it could not fail. On 2026-11-23 the real Windows host
// printed "the known divergence is GONE" inside a PASS and the 57/57 report did
// not read it. A claim with a test that cannot fail is harder to doubt than a
// claim with no test at all.

// ── filepath's own Windows rules, PORTED rather than approximated ──────────
//
// WHAT CHANGED, AND HOW IT WAS ESTABLISHED (2026-11-24). These functions were a
// hand-rolled approximation of Go's lexical Windows rules. Go's real rules were
// copied out of `$(go env GOROOT)/src/internal/filepathlite/{path.go,
// path_windows.go}` into a throwaway module and EXECUTED on darwin — calibrated
// FIRST against ten answers measured on a real Windows host, 0 of 10
// disagreeing — then compared against the approximation over a generated corpus
// of 15 volume prefixes x 15 bodies: 225 paths, 900 comparisons, 282
// DIVERGENCES. Eleven were on WELL-FORMED UNC paths, which is an ordinary
// operator input, and they changed where sameWindowsDirPure said two paths
// lived — and therefore where an install landed.
//
// Four pieces of the real rule were missing, and each absence produced its own
// class of wrong answer: validVolumeNameLen (a volume containing `..` is no
// volume), uncLen's rule that an INCOMPLETE UNC is a volume in its entirety,
// the device-prefix branch with its `UNC` sub-case, and Go's "any byte before
// `:` is a drive letter". Clean was additionally missing postClean.
//
// SO THE APPROXIMATION IS GONE. The names, the structure and the inner comments
// below are Go's, so the next reader can diff them against that file instead of
// re-deriving the reasoning — which is the mistake this replaces. The generated
// corpus is now the test rather than twenty hand-picked rows.
//
// STILL NOT GOOS-DEPENDENT, which is why the port is here and not behind
// //go:build windows: every line is byte work, so the vectors reach it on the
// hosts that exist. That property is the whole reason this file is unconstrained
// and it is unchanged.

// isWindowsSep reports whether c separates path components on Windows.
//
// BOTH SPELLINGS, because Windows accepts either and an operator pasting from a
// browser or a config file produces forward slashes as often as not.
func isWindowsSep(c byte) bool { return c == '\\' || c == '/' }

// windowsSeparator is filepath.Separator under Windows rules.
const windowsSeparator = '\\'

// windowsFromSlash is filepath.FromSlash under Windows rules.
func windowsFromSlash(p string) string { return strings.ReplaceAll(p, "/", `\`) }

func windowsToUpper(c byte) byte {
	if 'a' <= c && c <= 'z' {
		return c - ('a' - 'A')
	}
	return c
}

// windowsCutPath slices a path around the first path separator.
func windowsCutPath(path string) (before, after string, found bool) {
	for i := 0; i < len(path); i++ {
		if isWindowsSep(path[i]) {
			return path[:i], path[i+1:], true
		}
	}
	return path, "", false
}

// windowsPathHasPrefixFold tests whether path starts with prefix, ignoring case
// and treating either separator spelling as equal, and requires that the match
// end on a component boundary.
func windowsPathHasPrefixFold(s, prefix string) bool {
	if len(s) < len(prefix) {
		return false
	}
	for i := 0; i < len(prefix); i++ {
		if isWindowsSep(prefix[i]) {
			if !isWindowsSep(s[i]) {
				return false
			}
		} else if windowsToUpper(prefix[i]) != windowsToUpper(s[i]) {
			return false
		}
	}
	if len(s) > len(prefix) && !isWindowsSep(s[len(prefix)]) {
		return false
	}
	return true
}

// windowsUNCLen returns the length of the volume prefix of a UNC path, counting
// from prefixLen.
//
// AN INCOMPLETE UNC IS A VOLUME IN ITS ENTIRETY: with fewer than two separators
// after the prefix this returns len(path), so `\\server` and `\\server\` are
// whole volumes rather than nothing. Its absence was twelve of the corpus's
// divergences, and it is what let a malformed UNC collapse into a path on the
// current drive.
func windowsUNCLen(path string, prefixLen int) int {
	count := 0
	for i := prefixLen; i < len(path); i++ {
		if isWindowsSep(path[i]) {
			count++
			if count == 2 {
				return i
			}
		}
	}
	return len(path)
}

// windowsValidVolumeNameLen returns n if path[:n] is a valid Windows volume
// name, and 0 if the name contains a `..` component.
//
// THIS IS THE PIECE WHOSE ABSENCE produced the eleven well-formed-UNC
// divergences: `\\server\..` is no volume at all to filepath, and the
// approximation called it one.
func windowsValidVolumeNameLen(path string, n int) int {
	for p := path[:n]; p != ""; {
		var part string
		part, p, _ = windowsCutPath(p)
		if part == ".." {
			return 0
		}
	}
	return n
}

// windowsVolumeNameLen is filepath's own volumeNameLen under Windows rules.
func windowsVolumeNameLen(path string) int {
	switch {
	case len(path) >= 2 && path[1] == ':':
		// Path starts with a drive letter.
		//
		// ANY BYTE, not only A-Z: not all Windows functions enforce that drive
		// letters be alphabetic and filepath does not try to either, which it
		// says in a comment. Requiring ASCII alpha was sixty of the corpus's
		// divergences.
		return 2

	case len(path) == 0 || !isWindowsSep(path[0]):
		// Path does not have a volume component.
		return 0

	case windowsPathHasPrefixFold(path, `\\.`) ||
		windowsPathHasPrefixFold(path, `\\?`) || windowsPathHasPrefixFold(path, `\??`):
		// Path starts with a device prefix: \\.\ for Local Device paths, or
		// \\?\ or \??\ for Root Local Device paths. Sixty-five of the corpus's
		// divergences, and the shape whose handling the old comment denied.
		switch {
		case len(path) == 3:
			return 3 // exactly \\., \\?, or \??
		case windowsPathHasPrefixFold(path[4:], `UNC`):
			// The UNC host and share count as part of the volume prefix for
			// historical reasons, which filepath flags as not really principled.
			return windowsValidVolumeNameLen(path, windowsUNCLen(path, len(`\\.\UNC\`)))
		}
		// The next component after the device prefix is part of the volume
		// name, which is why Clean(`\\?\c:\`) keeps its trailing separator.
		_, rest, ok := windowsCutPath(path[4:])
		if !ok {
			return windowsValidVolumeNameLen(path, len(path))
		}
		return windowsValidVolumeNameLen(path, len(path)-len(rest)-1)

	case len(path) >= 2 && isWindowsSep(path[1]):
		// Path starts with \\, and is a UNC path.
		return windowsValidVolumeNameLen(path, windowsUNCLen(path, 2))
	}
	return 0
}

// windowsVolume is filepath.VolumeName under Windows rules: `C:` for a drive
// path, `\\host\share` for a UNC path, a device prefix for a device path, and
// the empty string otherwise.
//
// SEPARATORS NORMALISED, because VolumeName is `FromSlash(path[:volumeNameLen])`
// — the volume of `//server/share` is `\\server\share`, not itself. The byte
// length is unchanged by that (`/` and `\` are one byte each), which is what
// lets callers go on slicing the original path by it.
func windowsVolume(p string) string {
	return windowsFromSlash(p[:windowsVolumeNameLen(p)])
}

// isWindowsUNCVolume reports whether a volume prefix is long enough to be a UNC
// or device volume rather than a drive.
//
// filepath spells this test `len(vol) > 2` in Dir and calls it "must be UNC";
// the same length test is what distinguishes `Dir("C:")` = `C:.` from
// `Dir("\\server\share")` = `\\server\share`.
func isWindowsUNCVolume(vol string) bool { return len(vol) > 2 }

// windowsLazybuf is filepath's own lazybuf: a byte buffer that is only
// materialised once the output diverges from the input, which is what makes
// Clean return the ORIGINAL bytes when nothing changed.
type windowsLazybuf struct {
	path       string
	buf        []byte
	w          int
	volAndPath string
	volLen     int
}

func (b *windowsLazybuf) index(i int) byte {
	if b.buf != nil {
		return b.buf[i]
	}
	return b.path[i]
}

func (b *windowsLazybuf) append(c byte) {
	if b.buf == nil {
		if b.w < len(b.path) && b.path[b.w] == c {
			b.w++
			return
		}
		b.buf = make([]byte, len(b.path))
		copy(b.buf, b.path[:b.w])
	}
	b.buf[b.w] = c
	b.w++
}

func (b *windowsLazybuf) prepend(prefix ...byte) {
	b.buf = slices.Insert(b.buf, 0, prefix...)
	b.w += len(prefix)
}

func (b *windowsLazybuf) string() string {
	if b.buf == nil {
		return b.volAndPath[:b.volLen+b.w]
	}
	return b.volAndPath[:b.volLen] + string(b.buf[:b.w])
}

// windowsPostClean is filepath's own postClean, which keeps cleaning from
// turning a relative path into an absolute one.
//
// ITS ABSENCE MEANT `sub\..\C:\App\x.dll` CLEANED TO `C:\App\x.dll` — a
// relative position silently became one on the system drive, and
// sameWindowsDirPure then agreed it sat beside a host binary there.
func windowsPostClean(out *windowsLazybuf) {
	if out.volLen != 0 || out.buf == nil {
		return
	}
	// If a ':' appears in the path element at the start of a path, insert a
	// `.\` at the beginning to avoid converting relative paths like a/../c:
	// into c:.
	for _, c := range out.buf {
		if isWindowsSep(c) {
			break
		}
		if c == ':' {
			out.prepend('.', windowsSeparator)
			return
		}
	}
	// If a path begins with `\??\`, insert a `\.` at the beginning to avoid
	// converting paths like \a\..\??\c:\x into \??\c:\x.
	if len(out.buf) >= 3 && isWindowsSep(out.buf[0]) && out.buf[1] == '?' && out.buf[2] == '?' {
		out.prepend(windowsSeparator, '.')
	}
}

// cleanWindowsPath is filepath.Clean under Windows rules, on any host.
func cleanWindowsPath(p string) string {
	originalPath := p
	volLen := windowsVolumeNameLen(p)
	p = p[volLen:]
	if p == "" {
		if volLen > 1 && isWindowsSep(originalPath[0]) && isWindowsSep(originalPath[1]) {
			// should be UNC
			return windowsFromSlash(originalPath)
		}
		// `C:` alone means "the current directory on C", which is not `C:\`.
		return originalPath + "."
	}
	rooted := isWindowsSep(p[0])

	n := len(p)
	out := windowsLazybuf{path: p, volAndPath: originalPath, volLen: volLen}
	r, dotdot := 0, 0
	if rooted {
		out.append(windowsSeparator)
		r, dotdot = 1, 1
	}

	for r < n {
		switch {
		case isWindowsSep(p[r]):
			// empty path element
			r++
		case p[r] == '.' && (r+1 == n || isWindowsSep(p[r+1])):
			// . element
			r++
		case p[r] == '.' && p[r+1] == '.' && (r+2 == n || isWindowsSep(p[r+2])):
			// .. element: remove to last separator
			r += 2
			switch {
			case out.w > dotdot:
				// can backtrack
				out.w--
				for out.w > dotdot && !isWindowsSep(out.index(out.w)) {
					out.w--
				}
			case !rooted:
				// cannot backtrack, but not rooted, so append .. element. THE
				// ASYMMETRY: a leading `..` survives in a relative path and is
				// dropped in a rooted one, because `C:\..` is `C:\`.
				if out.w > 0 {
					out.append(windowsSeparator)
				}
				out.append('.')
				out.append('.')
				dotdot = out.w
			}
		default:
			// real path element; add a separator if needed
			if rooted && out.w != 1 || !rooted && out.w != 0 {
				out.append(windowsSeparator)
			}
			for ; r < n && !isWindowsSep(p[r]); r++ {
				out.append(p[r])
			}
		}
	}

	if out.w == 0 {
		out.append('.')
	}

	windowsPostClean(&out)
	return windowsFromSlash(out.string())
}

// dirWindowsPath is filepath.Dir under Windows rules.
//
// IT SPLITS BEFORE IT CLEANS, which is Go's own order: Dir(`C:\App\`) is
// `C:\App`, not `C:\`.
func dirWindowsPath(p string) string {
	vol := windowsVolume(p)
	i := len(p) - 1
	for i >= len(vol) && !isWindowsSep(p[i]) {
		i--
	}
	dir := cleanWindowsPath(p[len(vol) : i+1])
	if dir == "." && isWindowsUNCVolume(vol) {
		// A UNC volume is its own parent: there is no element above the share.
		return vol
	}
	return vol + dir
}

// baseWindowsPath is filepath.Base under Windows rules.
//
// THE VOLUME IS THROWN AWAY BEFORE THE LAST ELEMENT IS SOUGHT, which is Go's
// own order and is why Base(`C:`) is `\` and not `C:`.
func baseWindowsPath(p string) string {
	if p == "" {
		return "."
	}
	for len(p) > 0 && isWindowsSep(p[len(p)-1]) {
		p = p[:len(p)-1]
	}
	p = p[len(windowsVolume(p)):]
	i := len(p) - 1
	for i >= 0 && !isWindowsSep(p[i]) {
		i--
	}
	if i >= 0 {
		p = p[i+1:]
	}
	if p == "" {
		return string(windowsSeparator)
	}
	return p
}

// sameWindowsDirPure reports whether two paths sit in the same directory.
//
// CASE-INSENSITIVELY, because Windows filenames are.
func sameWindowsDirPure(a, b string) bool {
	return strings.EqualFold(dirWindowsPath(a), dirWindowsPath(b))
}

// sameWindowsPathPure reports whether two paths name the same file.
func sameWindowsPathPure(a, b string) bool {
	return strings.EqualFold(cleanWindowsPath(a), cleanWindowsPath(b))
}

// dllProxyForwardModulePure is the module a forwarded export names.
//
// A PE FORWARDER IS A STRING, not a structured field: `NTDLL.RtlAllocateHeap`
// for a named export, `NTDLL.#42` for an ordinal one. This takes the module off
// the front, and it does so by REMOVING THE KNOWN SUFFIX rather than splitting
// on the first dot — because a module name can contain dots of its own
// (`api-ms-win-core-file-l1-2-0.CreateFileW`), and splitting would truncate it.
//
// It returns false rather than guessing when the shape does not match, and the
// caller reports that as "could not be determined" rather than as a mismatch:
// the two are different facts.
func dllProxyForwardModulePure(f pegraph.Forward) (string, bool) {
	if f.Name != "" {
		// A NAMED EXPORT: the target must end with "." + the export's own name.
		suffix := "." + f.Name
		if !strings.HasSuffix(f.Target, suffix) {
			return "", false
		}
		module := strings.TrimSuffix(f.Target, suffix)
		return module, module != ""
	}
	// AN ORDINAL EXPORT: the target ends with ".#<number>", and the LAST such
	// marker is the separator — a module name may contain a `.` but not a `.#`.
	i := strings.LastIndex(f.Target, ".#")
	if i <= 0 {
		return "", false
	}
	return f.Target[:i], true
}

// ── The library inspection, as a decision over facts ───────────────────────

// dllLibraryFacts is everything the inspection decides on.
//
// IT IS FACTS AND NOT PATHS for the same reason the darwin family's is, and for
// one more: a PE whose export table cannot be read is a shape nobody can
// produce on demand, and without a facts struct that branch would be
// unreachable by any test on any host this project has.
type dllLibraryFacts struct {
	Library    string // for the messages
	HostBinary string // for the messages

	// ExportTableNote is the parse note explaining why the export table could
	// not be read, or empty when it could.
	ExportTableNote string

	// LibMachine and HostMachine are the two PE machine types, as pegraph
	// names them. Either may be empty, which is its own answer.
	LibMachine  string
	HostMachine string

	// Forwards is every forwarded export, in the order the file carries them.
	Forwards []pegraph.Forward

	Payload        string
	PayloadInBytes bool

	// Backup is where the genuine library will be renamed to, or empty for the
	// discrete case where there is no genuine library at all.
	Backup string
}

// dllProxyLibraryProblemFrom is why this library must not be installed, or the
// empty string when it may be.
//
// `readable` SAYS WHETHER THE ANSWER IS ABOUT THE LIBRARY OR ABOUT OUR ABILITY
// TO READ IT, which `locate` needs: a library it could not read is not a reason
// to call a position infeasible, while a library it read and found wrong is.
func dllProxyLibraryProblemFrom(f dllLibraryFacts) (problem string, readable bool) {
	// AN UNREADABLE EXPORT TABLE IS NOT THE SAME FACT AS FORWARDING NOTHING,
	// and the reference refuses to report it as one. Both would look like "no
	// forwarders" to a caller that only counted them.
	if f.ExportTableNote != "" {
		return fmt.Sprintf("dll-proxy: %s's export table could not be read (%s), so what it "+
			"forwards to could not be determined — this is not the same fact as forwarding "+
			"nothing and is not reported as one", f.Library, f.ExportTableNote), false
	}
	if f.LibMachine == "" || f.HostMachine == "" {
		return fmt.Sprintf("dll-proxy: machine type unknown for %s (%q) or host-binary %s (%q), "+
			"so whether they match could not be determined",
			f.Library, f.LibMachine, f.HostBinary, f.HostMachine), false
	}
	// EXACT EQUALITY, unlike darwin's "any slice matches": a PE carries ONE
	// machine type, so there is no universal binary to accommodate.
	if f.LibMachine != f.HostMachine {
		return fmt.Sprintf("dll-proxy: %s is %s but host-binary %s is %s — a wrong-architecture "+
			"proxy is a silent load failure that breaks the host program (spec §8.1 step 2); "+
			"rebuild the proxy against this host binary",
			f.Library, f.LibMachine, f.HostBinary, f.HostMachine), true
	}

	if f.Backup == "" {
		// THE DISCRETE CASE: nothing exists at the position, so there is no
		// renamed-aside original to forward to and the loader would fail every
		// forwarder.
		if len(f.Forwards) != 0 {
			return fmt.Sprintf("dll-proxy: %s forwards %d export(s) (first: %s), but this key "+
				"installs where nothing exists — there is no renamed-aside original to forward "+
				"to, so the loader would fail every one of them; build this one with --mode stub",
				f.Library, len(f.Forwards), f.Forwards[0].Target), true
		}
	} else {
		// THE SLOT CASE: the genuine library is about to be renamed aside, so
		// every forwarder must name its new module.
		want := baseWindowsPath(f.Backup)
		if len(f.Forwards) == 0 {
			return fmt.Sprintf("dll-proxy-slot: %s forwards nothing at all — this is the measured "+
				"zero-forwarder shape (spec §5.1): every symbol the host program resolves through "+
				"%s would be gone the moment the genuine library is renamed aside",
				f.Library, f.Backup), true
		}
		for _, fwd := range f.Forwards {
			module, ok := dllProxyForwardModulePure(fwd)
			if !ok {
				return fmt.Sprintf("dll-proxy-slot: %s has a forwarder (%q -> %q) this family "+
					"could not decompose into a module name, so whether it names %s could not be "+
					"determined", f.Library, fwd.Name, fwd.Target, want), false
			}
			// CASE-INSENSITIVELY, because the loader resolves module names that
			// way and so does the filesystem.
			if !strings.EqualFold(module, want) {
				return fmt.Sprintf("dll-proxy-slot: %s forwards to module %q, but this install "+
					"renames the genuine library to %s, so the proxy must forward to %q — a proxy "+
					"forwarding to a module nothing will ever create breaks the host program on "+
					"its next load; rebuild it with --forward-to %s",
					f.Library, module, f.Backup, want, want), true
			}
		}
	}

	// THE PAYLOAD IS COMPILED INTO THE LIBRARY ON THE CONSOLE, so the param
	// cannot change what a staged library launches.
	if f.Payload != "" && !f.PayloadInBytes {
		return fmt.Sprintf("dll-proxy: %s does not contain the payload path %q anywhere in its "+
			"bytes, so it was not built with the payload this install names — the payload is "+
			"compiled INTO the library on the console, so the param cannot change what a staged "+
			"library launches; rebuild the proxy with --payload %s, or correct the param",
			f.Library, f.Payload, f.Payload), true
	}
	return "", true
}

// dllProxyExportTableNote finds the parse note that says the export table could
// not be read, or the empty string.
//
// A NOTE AND NOT A BOOLEAN, because the note goes into the refusal: an operator
// reading "the export table could not be read" needs to know why before they
// can decide whether to rebuild or to pick a different host.
func dllProxyExportTableNote(notes []string) string {
	for _, note := range notes {
		if strings.HasPrefix(note, "export table: ") {
			return note
		}
	}
	return ""
}

// dllProxyForwardsToModule reports whether any forwarder names the backup's
// base name — the present signal a slot verify looks for.
//
// AN UNREADABLE EXPORT TABLE IS FALSE HERE, deliberately: verify's own table
// treats "does not forward to the backup" as one of its inputs, and a file
// whose exports could not be read has not been shown to forward anywhere. The
// surrounding table then folds that to Unknown rather than to Absent.
func dllProxyForwardsToModule(notes []string, forwards []pegraph.Forward, backup string) bool {
	if dllProxyExportTableNote(notes) != "" {
		return false
	}
	want := baseWindowsPath(backup)
	for _, fwd := range forwards {
		if module, ok := dllProxyForwardModulePure(fwd); ok && strings.EqualFold(module, want) {
			return true
		}
	}
	return false
}

// ── Reading a PE, unconstrained ────────────────────────────────────────────

// dllPEFacts is what one PE says, for the three things this family reads.
type dllPEFacts struct {
	machine  string
	notes    []string
	forwards []pegraph.Forward
}

// peParseBytesForVectors reads a PE already in memory.
//
// UNCONSTRAINED, like everything else here: `pegraph` parses bytes and is
// portable, so a PE copied onto a Mac reads identically. That is what lets the
// hand-built fixtures be checked at all, on a project with no Windows host.
func peParseBytesForVectors(raw []byte) (dllPEFacts, error) {
	lib, err := pegraph.ParseReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return dllPEFacts{}, err
	}
	return dllPEFacts{
		machine:  lib.Machine,
		notes:    lib.ParseNotes,
		forwards: lib.ForwardedExports,
	}, nil
}

// persistwireProxyMarkerSectionName names the marker section, so the vectors
// can record it without a second spelling.
const persistwireProxyMarkerSectionName = persistwire.ProxyMarkerSection

// peMarkerForVectors reads the marker out of a PE already in memory.
//
// UNCONSTRAINED for the same reason as the rest: `debug/pe` reads bytes, so a PE
// copied onto a Mac reads identically — which is the only way the marker read
// can be established on a project with no Windows host.
//
// TRAILING NULs ARE TRIMMED, because a PE section's raw size is rounded up to
// the file alignment and the marker is a fixed-length token inside it. A port
// returning the raw section would compare a 512-byte string against a 16-byte
// one.
func peMarkerForVectors(raw []byte) (string, error) {
	f, err := pe.NewFile(bytes.NewReader(raw))
	if err != nil {
		return "", err
	}
	defer f.Close()
	sec := f.Section(persistwireProxyMarkerSectionName)
	if sec == nil {
		// ABSENT IS THE EMPTY STRING AND NOT AN ERROR — a third party's library,
		// which is what lets a scan pass over the ones that are not ours.
		return "", nil
	}
	data, derr := sec.Data()
	if derr != nil {
		// AND UNREADABLE IS AN ERROR, not an empty marker. Returning "" for
		// both was this helper's first shape, and it let a BROKEN FIXTURE record
		// an empty marker as the correct answer: the builder had written the
		// second section header into a stale backing array, so there was no
		// section at all and the vectors agreed with it.
		return "", fmt.Errorf("reading the %s section: %w",
			persistwireProxyMarkerSectionName, derr)
	}
	return string(bytes.TrimRight(data, "\x00")), nil
}
