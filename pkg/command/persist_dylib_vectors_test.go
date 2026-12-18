package command

// Conformance vectors for the dylib-proxy family's Mach-O reading and its pure
// helpers.
//
// WHY A HAND-BUILT MACH-O FIXTURE. The reading has to be checked against real
// load commands, and every binary on a given host is a different specimen: a
// vector pointing at /bin/ls would record whatever that machine's libc happens
// to carry, and would mean something different on the next one. So the vectors
// carry a MINIMAL Mach-O, built byte by byte here and committed as hex — one
// thin arm64 file with one LC_RPATH and one LC_REEXPORT_DYLIB, plus a universal
// wrapper around two copies of it. Both implementations parse the same bytes.
//
// THE QUESTION THIS LAYER ANSWERS is whether a host binary can load a library
// from a given directory: its own, plus every LC_RPATH it carries with
// @executable_path and @loader_path expanded. Everything here exists to make
// that answer either right or a REFUSAL — never a guess.
//
// WHAT A PORT GETS WRONG HERE:
//
//   - A RELATIVE RPATH IS SKIPPED, NOT GUESSED AT. It resolves against the
//     process's working directory at launch, which this family cannot know. So
//     is one that still carries an `@` token after expansion — `@rpath/x`, say.
//     The skipped ones are RETURNED, so a refusal can say how much it could not
//     see; a port that dropped them would report a shorter list as if it were
//     complete.
//   - filepath.Clean IS LEXICAL, NOT canonicalize. It never touches the
//     filesystem, which is what lets `locate` ask about a path that does not
//     exist yet. Rust's `canonicalize` resolves symlinks and FAILS on a missing
//     path, so a port reaching for it would refuse every prospective position.
//   - THE BACKUP CHECK IS WHAT STOPS A FORGED DESCRIPTOR MOVING AN ARBITRARY
//     FILE over the library. `revert` renames the backup onto the locator, so a
//     `previous` naming any other path overwrites the library with somebody
//     else's file. The suffix may not contain a separator.
//   - A UNIVERSAL BINARY'S HEADER WIDTH IS NOT ITS SLICES' WIDTH. /bin/ls on an
//     Apple Silicon Mac is a 32-bit fat header carrying a 64-bit arm64 slice.
//   - AN LC_REEXPORT_DYLIB WHOSE NAME OFFSET POINTS PAST ITS OWN COMMAND is a
//     malformed file this family refuses rather than reads.
//
// Regenerate with: go test ./pkg/command/ -run TestDylibVectorsFileIsCurrent -update-dylib

import (
	"bytes"
	"debug/macho"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"testing"

	"internal/sync-mesh/pkg/persistwire"
	"internal/sync-mesh/pkg/vectorcount"
)

var updateDylibVectors = flag.Bool("update-dylib", false,
	"rewrite pkg/command/testdata/persist-dylib-vectors.json from this implementation")

const dylibVectorsPath = "testdata/persist-dylib-vectors.json"
const dylibVectorsRustCopy = "../../core-rs/testdata/persist-dylib-vectors.json"

type dylibVectorFile struct {
	Note      string            `json:"note"`
	Constants map[string]any    `json:"constants"`
	Cleans    []cleanVec        `json:"clean_paths"`
	Backups   []backupVec       `json:"backup_checks"`
	Previous  []dylibPrevVec    `json:"previous_values"`
	Cpus      []cpuVec          `json:"cpu_names"`
	Searches  []searchDirsVec   `json:"search_dirs"`
	Fixtures  []machoFixtureVec `json:"macho_fixtures"`
	Reasons   []loadableVec     `json:"loadable_reasons"`
}

type cleanVec struct {
	In   string `json:"in"`
	Out  string `json:"clean"`
	Dir  string `json:"dir"`
	Base string `json:"base"`
	Why  string `json:"why"`
}

type backupVec struct {
	Backup  string `json:"backup"`
	Locator string `json:"locator"`
	OK      bool   `json:"accepted"`
	Why     string `json:"why"`
}

type dylibPrevVec struct {
	Backup  string `json:"backup"`
	Sha     string `json:"sha"`
	Encoded string `json:"encoded"`
	Why     string `json:"why"`
}

type cpuVec struct {
	CPUType uint32 `json:"cputype"`
	Name    string `json:"name"`
	Why     string `json:"why"`
}

type searchDirsVec struct {
	Name    string   `json:"name"`
	HostDir string   `json:"host_dir"`
	Rpaths  []string `json:"rpaths"`
	Dirs    []string `json:"dirs"`
	Skipped []string `json:"skipped"`
	Why     string   `json:"why"`
}

// machoFixtureVec is a complete Mach-O file, as hex, with what its load
// commands say.
type machoFixtureVec struct {
	Name      string   `json:"name"`
	Hex       string   `json:"hex"`
	Machines  []string `json:"machines"`
	Rpaths    []string `json:"rpaths"`
	Reexports []string `json:"reexports"`
	ParseErr  string   `json:"parse_error"`
	Why       string   `json:"why"`
}

type loadableVec struct {
	Name     string   `json:"name"`
	Position string   `json:"position"`
	HostDir  string   `json:"host_dir"`
	Rpaths   []string `json:"rpaths"`
	Reason   string   `json:"reason"`
	Why      string   `json:"why"`
}

// ── A minimal Mach-O, built by hand ─────────────────────────────────────────

const (
	mhMagic64    = 0xfeedfacf
	cpuTypeX8664 = 0x01000007
	cpuTypeArm64 = 0x0100000c
	fatMagic     = 0xcafebabe
)

// padTo rounds a load command's payload to an 8-byte boundary, as the format
// requires.
func padTo8(b []byte) []byte {
	for len(b)%8 != 0 {
		b = append(b, 0)
	}
	return b
}

// rpathCommand is LC_RPATH: cmd, cmdsize, a 4-byte offset to the path, then the
// NUL-terminated path.
func rpathCommand(path string) []byte {
	payload := padTo8(append([]byte(path), 0))
	size := uint32(12 + len(payload))
	out := make([]byte, 0, size)
	out = binary.LittleEndian.AppendUint32(out, dylibProxyRpathCmdValue)
	out = binary.LittleEndian.AppendUint32(out, size)
	out = binary.LittleEndian.AppendUint32(out, 12) // the path starts here
	out = append(out, payload...)
	return out
}

// reexportCommand is LC_REEXPORT_DYLIB: the same header, then timestamp,
// current and compatibility version, then the name.
func reexportCommand(name string, nameOffset uint32) []byte {
	const header = 24
	payload := padTo8(append([]byte(name), 0))
	size := uint32(header + len(payload))
	out := make([]byte, 0, size)
	out = binary.LittleEndian.AppendUint32(out, dylibProxyReexportCmdValue)
	out = binary.LittleEndian.AppendUint32(out, size)
	out = binary.LittleEndian.AppendUint32(out, nameOffset)
	out = binary.LittleEndian.AppendUint32(out, 1) // timestamp
	out = binary.LittleEndian.AppendUint32(out, 0x10000)
	out = binary.LittleEndian.AppendUint32(out, 0x10000)
	out = append(out, payload...)
	return out
}

// thinMachO wraps load commands in a 64-bit Mach-O header.
func thinMachO(cpu uint32, cmds ...[]byte) []byte {
	var body []byte
	for _, c := range cmds {
		body = append(body, c...)
	}
	out := make([]byte, 0, 32+len(body))
	out = binary.LittleEndian.AppendUint32(out, mhMagic64)
	out = binary.LittleEndian.AppendUint32(out, cpu)
	out = binary.LittleEndian.AppendUint32(out, 0) // cpusubtype
	out = binary.LittleEndian.AppendUint32(out, 2) // MH_EXECUTE
	out = binary.LittleEndian.AppendUint32(out, uint32(len(cmds)))
	out = binary.LittleEndian.AppendUint32(out, uint32(len(body)))
	out = binary.LittleEndian.AppendUint32(out, 0) // flags
	out = binary.LittleEndian.AppendUint32(out, 0) // reserved
	return append(out, body...)
}

// fatMachO wraps two thin files in a 32-bit universal header.
//
// THE HEADER IS 32-BIT AND THE SLICES ARE 64-BIT, which is the shape /bin/ls
// has on an Apple Silicon Mac and the one a port misreads.
func fatMachO(slices ...[]byte) []byte {
	const hdr = 8
	const arch = 20
	start := hdr + arch*len(slices)
	// Each slice is aligned to 0x4000, as the linker does.
	const align = 0x4000
	offsets := make([]int, len(slices))
	at := start
	for i := range slices {
		if at%align != 0 {
			at += align - at%align
		}
		offsets[i] = at
		at += len(slices[i])
	}

	out := make([]byte, 0, at)
	out = binary.BigEndian.AppendUint32(out, fatMagic)
	out = binary.BigEndian.AppendUint32(out, uint32(len(slices)))
	for i, s := range slices {
		cpu := binary.LittleEndian.Uint32(s[4:8])
		out = binary.BigEndian.AppendUint32(out, cpu)
		out = binary.BigEndian.AppendUint32(out, 0) // cpusubtype
		out = binary.BigEndian.AppendUint32(out, uint32(offsets[i]))
		out = binary.BigEndian.AppendUint32(out, uint32(len(s)))
		out = binary.BigEndian.AppendUint32(out, 14) // 2^14 = 0x4000
	}
	for i, s := range slices {
		for len(out) < offsets[i] {
			out = append(out, 0)
		}
		out = append(out, s...)
	}
	return out
}

func buildDylibVectors(t *testing.T) dylibVectorFile {
	t.Helper()

	cleans := []cleanVec{
		{In: "/usr/lib/x.dylib", Why: "already clean"},
		{In: "/usr/lib//x.dylib", Why: "a doubled separator collapses"},
		{In: "/usr/lib/./x.dylib", Why: "a `.` component drops"},
		{In: "/usr/lib/sub/../x.dylib", Why: "a `..` resolves against the previous component"},
		{In: "/../x", Why: "A LEADING `..` IN A ROOTED PATH DROPS, because /.. is /"},
		{In: "../x", Why: "and in a RELATIVE path it survives, which is the asymmetry"},
		{In: "x/../..", Why: "and can outlive its own component"},
		{In: "", Why: "the empty path cleans to `.`, not to the empty string"},
		{In: ".", Why: "…"},
		{In: "/", Why: "the root is its own directory and its own base"},
		{In: "/usr/lib/", Why: "a trailing separator drops"},
		{In: "x", Why: "a bare name's directory is `.`"},

		// THE ROWS THAT PIN `Base` AGAINST `Clean`, which is the one place these
		// three functions disagree with each other. `filepath.Dir` CLEANS its
		// result and `filepath.Base` DOES NOT, so a final `.` or `..`
		// component is the last component as written — and a port that cleaned
		// before taking the base answered with the last component of a
		// DIFFERENT path. Measured: 9 of 39 spellings, every one of them one of
		// these two shapes. Nothing in the twelve rows above could see it,
		// because none of them ends in `.` or `..`.
		{In: "/a/b/.", Why: "BASE DOES NOT CLEAN: the last component is `.` as written, " +
			"where cleaning first would answer `b`"},
		{In: "/a/b/..", Why: "and here `..`, where cleaning first would answer `a` — " +
			"note Dir's answer on the same input IS cleaned, which is the asymmetry"},
		{In: "a/.", Why: "the same on a relative path"},
		{In: "a/..", Why: "and here Clean answers `.` while Base answers `..`"},
		{In: ".././.", Why: "a final `.` survives however much precedes it"},
		{In: "/etc/systemd/system/x.service/.", Why: "THE REACHABLE CASE. " +
			"scopeAndNameFromUnitPath reads Base to recover a unit's name, so this gets `.`, " +
			"trims no `.service` and refuses with \"not a .service unit path\" — where " +
			"cleaning first got `x.service` and refused with the OTHER message. Same " +
			"decision, different reason, and the reason is what an operator acts on"},
		{In: "/etc/systemd/system/x.service/..", Why: "its sibling shape"},
		{In: "//", Why: "ALL SEPARATORS: Base answers the separator itself, not the empty string"},
		{In: "///", Why: "however many"},
	}
	for i := range cleans {
		cleans[i].Out = filepath.Clean(cleans[i].In)
		cleans[i].Dir = filepath.Dir(cleans[i].In)
		cleans[i].Base = filepath.Base(cleans[i].In)
	}

	const loc = "/Applications/App.app/Contents/Frameworks/libFoo.dylib"
	backups := []backupVec{
		{Backup: loc + ".orig", Locator: loc, OK: true,
			Why: "the locator plus a suffix, which is what the install writes"},
		{Backup: loc + ".rd-0123456789abcdef", Locator: loc, OK: true,
			Why: "a longer suffix is still a suffix"},
		{Backup: loc, Locator: loc, OK: false,
			Why: "THE BACKUP MAY NOT BE THE LOCATOR ITSELF: renaming it onto itself would" +
				"leave no genuine library at all"},
		{Backup: "/etc/passwd", Locator: loc, OK: false,
			Why: "THE CHECK THIS EXISTS FOR. revert renames the backup ONTO the locator, so a" +
				"forged descriptor naming any other path would overwrite the library with" +
				"somebody else's file"},
		{Backup: loc + "/../../../etc/passwd", Locator: loc, OK: false,
			Why: "and a suffix containing a separator is refused, so a traversal cannot hide" +
				"in one"},
		{Backup: loc + ".orig/x", Locator: loc, OK: false, Why: "nor can a nested path"},
		{Backup: loc[:len(loc)-1], Locator: loc, OK: false,
			Why: "shorter than the locator is not the locator plus anything"},
		{Backup: "/Applications/App.app/Contents/Frameworks/libFoo.dylib2", Locator: loc, OK: true,
			Why: "RECORDED AS ACCEPTED, and it is a real looseness: `2` is a legal suffix, so a" +
				"sibling named that way would be accepted as this library's backup. The" +
				"install only ever writes its own suffix, so nothing produces this — but a" +
				"port must not tighten it unilaterally"},
	}
	for _, b := range backups {
		if got := dylibProxyBackupIsSuffixOf(b.Backup, b.Locator); got != b.OK {
			t.Fatalf("backup %q against %q: %v, the vector says %v", b.Backup, b.Locator, got, b.OK)
		}
	}

	previous := []dylibPrevVec{
		{Backup: loc + ".orig", Sha: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
			Why: "where the genuine library went, and its digest — the two things revert needs"},
		{Backup: loc + ".orig", Sha: "",
			Why: "an empty digest still encodes; the shape is two parts, and what they contain" +
				"is checked where they are used"},
	}
	for i := range previous {
		previous[i].Encoded = previous[i].Backup + dylibProxyPrevSepValue + previous[i].Sha
		b, s, err := dylibProxyDecodePrevious(previous[i].Encoded)
		if err != nil || b != previous[i].Backup || s != previous[i].Sha {
			t.Fatalf("previous %q: round trip gave (%q,%q,%v)", previous[i].Encoded, b, s, err)
		}
	}

	cpus := []cpuVec{
		{CPUType: cpuTypeX8664, Name: "amd64", Why: "Go's own name, not Rust's x86_64"},
		{CPUType: cpuTypeArm64, Name: "arm64", Why: "nor aarch64"},
		{CPUType: 12, Name: "",
			Why: "32-bit ARM is NOT recognised: it contributes nothing rather than an invented" +
				"name, and a file with no recognised slice is an error"},
		{CPUType: 7, Name: "", Why: "nor 32-bit x86"},
	}

	searches := []searchDirsVec{
		{Name: "no-rpaths", HostDir: "/Applications/App.app/Contents/MacOS", Rpaths: nil,
			Why: "the host's own directory is always searchable, so it is always in the list"},
		{Name: "absolute-rpath", HostDir: "/A/MacOS",
			Rpaths: []string{"/usr/local/lib"},
			Why:    "an absolute rpath is taken as it stands"},
		{Name: "executable-path", HostDir: "/A/MacOS",
			Rpaths: []string{"@executable_path/../Frameworks"},
			Why: "@executable_path expands to the host's directory, and the `..` then resolves" +
				"— which is the common shape for an app bundle"},
		{Name: "loader-path", HostDir: "/A/MacOS",
			Rpaths: []string{"@loader_path/../Frameworks"},
			Why:    "@loader_path expands the same way here, because the loader IS the host binary"},
		{Name: "relative-rpath-is-skipped", HostDir: "/A/MacOS",
			Rpaths: []string{"../Frameworks"},
			Why: "SKIPPED, NOT GUESSED AT: a relative rpath resolves against the process's own" +
				"working directory at launch, which this family cannot know"},
		{Name: "unresolved-token-is-skipped", HostDir: "/A/MacOS",
			Rpaths: []string{"@rpath/Foo.framework"},
			Why: "and so is one that still carries an `@` after expansion — @rpath is resolved" +
				"by dyld against OTHER rpaths, which is a question this layer does not answer"},
		{Name: "absolute-but-still-carries-a-token", HostDir: "/A/MacOS",
			Rpaths: []string{"/opt/@rpath/lib"},
			Why: "THE ONLY CASE THAT DISTINGUISHES THE `@` CHECK FROM THE ABSOLUTE ONE. This " +
				"rpath is absolute AND still carries an `@` after expansion, so only the " +
				"token check catches it — without that check it would be kept as a " +
				"searchable directory that does not exist. Measured: every other skipped " +
				"shape is ALSO caught by the final absolute check, so the relative-path guard " +
				"is defence in depth with no distinguishing input, and a mutation removing it " +
				"cannot change an outcome. Stated rather than left as an untested branch"},
		{Name: "duplicates-collapse", HostDir: "/A/MacOS",
			Rpaths: []string{"/usr/local/lib", "/usr/local/lib", "@executable_path"},
			Why: "the same directory twice is listed once, and @executable_path expands to the" +
				"host directory which is already there"},
		{Name: "sorted", HostDir: "/A/MacOS",
			Rpaths: []string{"/z", "/a", "/m"},
			Why: "THE LIST IS SORTED, because it is reported to an operator and a stable order" +
				"is one they can compare between hosts"},
		{Name: "mixed", HostDir: "/A/MacOS",
			Rpaths: []string{"/usr/local/lib", "../rel", "@rpath/x", "@loader_path/../Frameworks"},
			Why:    "two resolved and two skipped, which is the shape a refusal reports"},
	}
	for i := range searches {
		dirs, skipped := dylibProxySearchDirsFrom(searches[i].HostDir, searches[i].Rpaths)
		searches[i].Dirs = dirs
		searches[i].Skipped = skipped
	}

	// The fixtures. One thin arm64 file with one rpath and one re-export, a
	// universal wrapper around two slices, and two malformed ones.
	thin := thinMachO(cpuTypeArm64,
		rpathCommand("@executable_path/../Frameworks"),
		reexportCommand("@loader_path/libFoo.dylib.orig", 24),
	)
	thinX86 := thinMachO(cpuTypeX8664, rpathCommand("/usr/local/lib"))
	fat := fatMachO(thin, thinX86)
	badOffset := thinMachO(cpuTypeArm64, reexportCommand("libFoo.dylib", 9999))
	notMachO := []byte("#!/bin/sh\necho hello\n")

	fixtures := []machoFixtureVec{
		{Name: "thin-arm64", Hex: hex.EncodeToString(thin),
			Machines:  []string{"arm64"},
			Rpaths:    []string{"@executable_path/../Frameworks"},
			Reexports: []string{"@loader_path/libFoo.dylib.orig"},
			Why: "one thin file, built here byte by byte: a 64-bit header, one LC_RPATH and one" +
				"LC_REEXPORT_DYLIB whose name carries the @loader_path/ prefix the generator" +
				"writes"},
		{Name: "universal-two-slices", Hex: hex.EncodeToString(fat),
			Machines:  []string{"arm64", "amd64"},
			Rpaths:    []string{"@executable_path/../Frameworks", "/usr/local/lib"},
			Reexports: []string{"@loader_path/libFoo.dylib.orig"},
			Why: "A 32-BIT FAT HEADER CARRYING 64-BIT SLICES, which is what /bin/ls is on an" +
				"Apple Silicon Mac. EVERY SLICE's load commands are collected, because a" +
				"universal binary's rpaths can differ per architecture and a position only one" +
				"slice can load from is one the family must know about"},
		{Name: "reexport-name-offset-past-the-command", Hex: hex.EncodeToString(badOffset),
			ParseErr: "name offset falls outside the command itself",
			Why: "A MALFORMED FILE IS REFUSED RATHER THAN READ. The name offset is a field" +
				"INSIDE the command, so one pointing past its own bytes would otherwise read" +
				"whatever followed in the file"},
		{Name: "not-macho-at-all", Hex: hex.EncodeToString(notMachO),
			ParseErr: "not a Mach-O file this family can read",
			Why:      "a shell script where a binary was expected"},
	}

	reasons := []loadableVec{
		{Name: "position-in-the-host-directory",
			Position: "/A/MacOS/libFoo.dylib", HostDir: "/A/MacOS", Rpaths: nil,
			Why: "the host's own directory always works, so the reason is EMPTY — which is how" +
				"this function says yes"},
		{Name: "position-in-an-rpath",
			Position: "/A/Frameworks/libFoo.dylib", HostDir: "/A/MacOS",
			Rpaths: []string{"@executable_path/../Frameworks"},
			Why:    "and so does a directory the host declares"},
		{Name: "position-nowhere-the-host-looks",
			Position: "/tmp/libFoo.dylib", HostDir: "/A/MacOS", Rpaths: nil,
			Why: "the refusal lists every directory the host DOES search, so the operator can" +
				"pick one instead of guessing"},
		{Name: "position-nowhere-and-rpaths-skipped",
			Position: "/tmp/libFoo.dylib", HostDir: "/A/MacOS",
			Rpaths: []string{"../rel", "@rpath/x"},
			Why: "AND IT SAYS HOW MUCH IT COULD NOT SEE. Two rpaths were unresolvable, so the" +
				"refusal names them — a port that dropped them would report a shorter list as" +
				"if it were complete"},
	}
	for i := range reasons {
		reasons[i].Reason = dylibProxyLoadableReasonFrom(
			reasons[i].Position, "/A/MacOS/host", reasons[i].HostDir, reasons[i].Rpaths)
	}

	return dylibVectorFile{
		Note: "Conformance vectors for the dylib-proxy family's Mach-O reading and pure helpers " +
			"(pkg/command/persist_apply_dylibproxy_darwin.go). " +
			"NORMATIVE: an implementation is correct when it cleans every `clean_paths` entry " +
			"the same way, accepts exactly the `backup_checks` marked accepted, encodes every " +
			"`previous_values` row the same, names every `cpu_names` type the same, resolves " +
			"every `search_dirs` case to the same two lists, reads every `macho_fixtures` file " +
			"to the same machines, rpaths and re-exports — or refuses it with the recorded " +
			"error — and produces the `loadable_reasons` strings. " +
			"THE FIXTURES ARE BUILT BYTE BY BYTE HERE AND COMMITTED AS HEX, not read from a " +
			"host binary: every machine's /bin/ls is a different specimen, so a vector pointing " +
			"at one would mean something different on the next host. Both implementations parse " +
			"the same bytes. " +
			"THE QUESTION THIS LAYER ANSWERS is whether a host binary can load a library from a " +
			"given directory — its own, plus every LC_RPATH with @executable_path and " +
			"@loader_path expanded — and everything here exists to make that answer either " +
			"right or a REFUSAL, never a guess. " +
			"A RELATIVE RPATH IS SKIPPED, NOT GUESSED AT, because it resolves against the " +
			"process's own working directory at launch; so is one still carrying an `@` token " +
			"after expansion. The skipped ones are RETURNED, so a refusal can say how much it " +
			"could not see. " +
			"filepath.Clean IS LEXICAL AND NEVER TOUCHES THE FILESYSTEM, which is what lets " +
			"`locate` ask about a path that does not exist yet — a port reaching for Rust's " +
			"`canonicalize` would refuse every prospective position, since it resolves symlinks " +
			"and fails on a missing path. " +
			"THE BACKUP CHECK IS WHAT STOPS A FORGED DESCRIPTOR MOVING AN ARBITRARY FILE over " +
			"the library: revert renames the backup ONTO the locator. The suffix may not " +
			"contain a separator, and `libFoo.dylib2` is recorded as ACCEPTED — a real " +
			"looseness nothing produces, which a port must not tighten unilaterally. " +
			"A UNIVERSAL BINARY'S HEADER WIDTH IS NOT ITS SLICES' WIDTH: the fixture is a " +
			"32-bit fat header carrying 64-bit slices, which is what /bin/ls is on an Apple " +
			"Silicon Mac. " +
			"WHAT THIS FILE DOES NOT DEFINE: the entitlement and code-signature checks, the " +
			"install and revert themselves, and the launchd plist scan — all of which need a " +
			"macOS host and get their own coverage. " +
			"Regenerate with: go test ./pkg/command/ -run TestDylibVectorsFileIsCurrent -update-dylib",
		Constants: map[string]any{
			"lc_rpath":              dylibProxyRpathCmdValue,
			"lc_reexport_dylib":     dylibProxyReexportCmdValue,
			"previous_separator":    "NUL",
			"previous_parts":        2,
			"clean_is_lexical":      true,
			"relative_rpath":        "skipped, never guessed at",
			"rpath_guards_overlap":  "the relative-path guard has no input the final absolute check does not also catch; only the @-token guard has one (an absolute rpath still carrying @)",
			"unresolved_at_token":   "skipped",
			"search_dirs_sorted":    true,
			"host_dir_always_first": true,
			"recognised_cpus":       []string{"amd64", "arm64"},
			"forward_prefix":        persistwireDarwinForwardPrefix,
			"marker_section":        persistwire.ProxyMarkerSection,
		},
		Cleans:   cleans,
		Backups:  backups,
		Previous: previous,
		Cpus:     cpus,
		Searches: searches,
		Fixtures: fixtures,
		Reasons:  reasons,
	}
}

func TestDylibVectorsFileIsCurrent(t *testing.T) {
	enc, err := json.MarshalIndent(buildDylibVectors(t), "", "  ")
	if err != nil {
		t.Fatalf("encoding the dylib vectors: %v", err)
	}
	enc = append(enc, '\n')

	if *updateDylibVectors {
		if err := os.MkdirAll(filepath.Dir(dylibVectorsPath), 0o755); err != nil {
			t.Fatalf("mkdir testdata: %v", err)
		}
		if err := os.WriteFile(dylibVectorsPath, enc, 0o644); err != nil {
			t.Fatalf("writing the dylib vectors: %v", err)
		}
		t.Logf("wrote %s (%d bytes); now: cp %s %s",
			dylibVectorsPath, len(enc), dylibVectorsPath, dylibVectorsRustCopy)
		return
	}

	have, err := os.ReadFile(dylibVectorsPath)
	if err != nil {
		t.Fatalf("reading %s: %v — regenerate with -update-dylib", dylibVectorsPath, err)
	}
	if !bytes.Equal(have, enc) {
		t.Errorf("%s is stale. Regenerate with: go test ./pkg/command/ -run TestDylibVectorsFileIsCurrent -update-dylib",
			dylibVectorsPath)
	}
}

// TestDylibVectorsAreSatisfiedByThisImplementation replays the file.
func TestDylibVectorsAreSatisfiedByThisImplementation(t *testing.T) {
	raw, err := os.ReadFile(dylibVectorsPath)
	if err != nil {
		t.Fatalf("reading %s: %v", dylibVectorsPath, err)
	}
	var vf dylibVectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("parsing %s: %v", dylibVectorsPath, err)
	}
	// THE EXPECTATION EXISTS ONCE PER ROW, and the message is generated from
	// the rows that drifted (review A-M7): this guard used to write every
	// count twice, in the condition and in the prose, so the two could
	// disagree -- and in six of twenty-three sites they did.
	if msg := vectorcount.Mismatch(dylibVectorsPath, []vectorcount.Row{
		{What: "clean_paths", Got: len(vf.Cleans), Want: 21},
		{What: "backup_checks", Got: len(vf.Backups), Want: 8},
		{What: "search_dirs", Got: len(vf.Searches), Want: 10},
		{What: "macho_fixtures", Got: len(vf.Fixtures), Want: 4},
		{What: "loadable_reasons", Got: len(vf.Reasons), Want: 4},
	}); msg != "" {
		t.Fatal(msg)
	}

	for _, c := range vf.Cleans {
		if got := filepath.Clean(c.In); got != c.Out {
			t.Errorf("clean_paths/%q: %q, the file says %q. %s", c.In, got, c.Out, c.Why)
		}
		if got := filepath.Dir(c.In); got != c.Dir {
			t.Errorf("clean_paths/%q dir: %q, the file says %q", c.In, got, c.Dir)
		}
		if got := filepath.Base(c.In); got != c.Base {
			t.Errorf("clean_paths/%q base: %q, the file says %q", c.In, got, c.Base)
		}
	}
	for _, b := range vf.Backups {
		if got := dylibProxyBackupIsSuffixOf(b.Backup, b.Locator); got != b.OK {
			t.Errorf("backup_checks/%q: %v, the file says %v. %s", b.Backup, got, b.OK, b.Why)
		}
	}
	for _, p := range vf.Previous {
		bk, sh, err := dylibProxyDecodePrevious(p.Encoded)
		if err != nil || bk != p.Backup || sh != p.Sha {
			t.Errorf("previous_values/%q: (%q,%q,%v). %s", p.Encoded, bk, sh, err, p.Why)
		}
	}
	for _, s := range vf.Searches {
		dirs, skipped := dylibProxySearchDirsFrom(s.HostDir, s.Rpaths)
		if len(dirs) != len(s.Dirs) {
			t.Errorf("search_dirs/%s: %v, the file says %v. %s", s.Name, dirs, s.Dirs, s.Why)
			continue
		}
		for i := range dirs {
			if dirs[i] != s.Dirs[i] {
				t.Errorf("search_dirs/%s[%d]: %q, the file says %q. %s",
					s.Name, i, dirs[i], s.Dirs[i], s.Why)
			}
		}
		if len(skipped) != len(s.Skipped) {
			t.Errorf("search_dirs/%s skipped: %v, the file says %v. %s",
				s.Name, skipped, s.Skipped, s.Why)
		}
	}
	for _, r := range vf.Reasons {
		got := dylibProxyLoadableReasonFrom(r.Position, "/A/MacOS/host", r.HostDir, r.Rpaths)
		if got != r.Reason {
			t.Errorf("loadable_reasons/%s:\n  got  %q\n  file %q\n  %s",
				r.Name, got, r.Reason, r.Why)
		}
	}
}

// TestTheFixturesAreReadableByGosOwnMachoReader is what makes the hand-built
// fixtures worth anything: if Go's own debug/macho cannot read them, they are
// not Mach-O files and neither implementation is being tested on one.
func TestTheFixturesAreReadableByGosOwnMachoReader(t *testing.T) {
	raw, err := os.ReadFile(dylibVectorsPath)
	if err != nil {
		t.Fatalf("reading %s: %v", dylibVectorsPath, err)
	}
	var vf dylibVectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("parsing %s: %v", dylibVectorsPath, err)
	}

	dir := t.TempDir()
	for _, f := range vf.Fixtures {
		data, derr := hex.DecodeString(f.Hex)
		if derr != nil {
			t.Fatalf("macho_fixtures/%s: bad hex: %v", f.Name, derr)
		}
		path := filepath.Join(dir, f.Name)
		if werr := os.WriteFile(path, data, 0o644); werr != nil {
			t.Fatalf("%s: %v", f.Name, werr)
		}
		machines, merr := dylibProxyMachinesFor(path)
		if f.ParseErr != "" {
			// A malformed re-export is only found when the load commands are
			// read, not by the header, so the machines may still come back.
			facts, ferr := dylibProxyFactsForVectors(path)
			if merr == nil && ferr == nil {
				t.Errorf("macho_fixtures/%s was read without error; the file says %q. %s",
					f.Name, f.ParseErr, f.Why)
			}
			_ = facts
			continue
		}
		if merr != nil {
			t.Errorf("macho_fixtures/%s: Go's own reader refused it: %v. %s", f.Name, merr, f.Why)
			continue
		}
		if len(machines) != len(f.Machines) {
			t.Errorf("macho_fixtures/%s machines: %v, the file says %v. %s",
				f.Name, machines, f.Machines, f.Why)
			continue
		}
		for i := range machines {
			if machines[i] != f.Machines[i] {
				t.Errorf("macho_fixtures/%s machines[%d]: %q, the file says %q",
					f.Name, i, machines[i], f.Machines[i])
			}
		}
		facts, ferr := dylibProxyFactsForVectors(path)
		if ferr != nil {
			t.Errorf("macho_fixtures/%s: %v", f.Name, ferr)
			continue
		}
		if len(facts.rpaths) != len(f.Rpaths) {
			t.Errorf("macho_fixtures/%s rpaths: %v, the file says %v. %s",
				f.Name, facts.rpaths, f.Rpaths, f.Why)
		}
		if len(facts.reexports) != len(f.Reexports) {
			t.Errorf("macho_fixtures/%s reexports: %v, the file says %v. %s",
				f.Name, facts.reexports, f.Reexports, f.Why)
		}
	}
}

// The byte-identity guard for this file's Rust copy lives in ONE table now,
// docs/vectorcopies_test.go, together with the twenty-nine others and a check
// that the table names every vectors file the crate carries. Twenty-nine
// hand-written copies of this guard could not notice the thirtieth file, which
// is how persist-facts-vectors.json went unguarded.

// ── A Mach-O carrying a named section ───────────────────────────────────────
//
// The marker lives in a section, not a load command, so the marker fixtures
// need a segment and a section header rather than the bare commands the rpath
// fixtures use. Built here for the same reason those are: a vector pointing at a
// real proxy would need a real generator run, and the bytes would then differ
// per build.

const (
	lcSegment64 = 0x19
	segCmdFixed = 72 // everything in LC_SEGMENT_64 before the section headers
	sectHdrSize = 80
	machHdrSize = 32
)

// thinMachOWithSection builds a 64-bit Mach-O with one segment holding one
// section of the given name and contents.
//
// THE SECTION NAME IS SPLIT ACROSS sectname AND segname as the format requires:
// `.rdmark` goes in sectname and the segment gets `__TEXT`, which is where the
// generator puts it. Both fields are 16 bytes, NUL-padded and NOT
// NUL-terminated when they fill the field — a detail that bites a reader
// expecting a C string.
func thinMachOWithSection(sectName string, contents []byte) []byte {
	const nsects = 1
	cmdsize := uint32(segCmdFixed + sectHdrSize*nsects)
	dataOff := uint32(machHdrSize) + cmdsize

	name16 := func(s string) []byte {
		b := make([]byte, 16)
		copy(b, s)
		return b
	}

	seg := make([]byte, 0, cmdsize)
	seg = binary.LittleEndian.AppendUint32(seg, lcSegment64)
	seg = binary.LittleEndian.AppendUint32(seg, cmdsize)
	seg = append(seg, name16("__TEXT")...)
	seg = binary.LittleEndian.AppendUint64(seg, 0)                     // vmaddr
	seg = binary.LittleEndian.AppendUint64(seg, uint64(len(contents))) // vmsize
	seg = binary.LittleEndian.AppendUint64(seg, uint64(dataOff))       // fileoff
	seg = binary.LittleEndian.AppendUint64(seg, uint64(len(contents))) // filesize
	seg = binary.LittleEndian.AppendUint32(seg, 7)                     // maxprot
	seg = binary.LittleEndian.AppendUint32(seg, 5)                     // initprot
	seg = binary.LittleEndian.AppendUint32(seg, nsects)
	seg = binary.LittleEndian.AppendUint32(seg, 0) // flags

	seg = append(seg, name16(sectName)...)
	seg = append(seg, name16("__TEXT")...)
	seg = binary.LittleEndian.AppendUint64(seg, 0)                     // addr
	seg = binary.LittleEndian.AppendUint64(seg, uint64(len(contents))) // size
	seg = binary.LittleEndian.AppendUint32(seg, dataOff)               // offset
	seg = binary.LittleEndian.AppendUint32(seg, 0)                     // align
	seg = binary.LittleEndian.AppendUint32(seg, 0)                     // reloff
	seg = binary.LittleEndian.AppendUint32(seg, 0)                     // nreloc
	seg = binary.LittleEndian.AppendUint32(seg, 0)                     // flags
	seg = binary.LittleEndian.AppendUint32(seg, 0)                     // reserved1
	seg = binary.LittleEndian.AppendUint32(seg, 0)                     // reserved2
	seg = binary.LittleEndian.AppendUint32(seg, 0)                     // reserved3

	out := thinMachO(cpuTypeArm64, seg)
	return append(out, contents...)
}

func hexOf(b []byte) string { return hex.EncodeToString(b) }

func unhexOf(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex: %v", err)
	}
	return b
}

// readDylibProxyMarkerFrom reads the marker out of bytes rather than a path, so
// the vectors can carry a fixture instead of needing a file.
//
// It writes the bytes to a temporary file because debug/macho reads from a path
// or a ReaderAt and the section lookup wants the whole file; the detour is the
// test's, not production's.
func readDylibProxyMarkerFrom(data []byte) (string, error) {
	f, err := macho.NewFile(bytes.NewReader(data))
	if err != nil {
		return "", err
	}
	defer f.Close()
	sec := f.Section(persistwire.ProxyMarkerSection)
	if sec == nil {
		return "", nil
	}
	raw, derr := sec.Data()
	if derr != nil {
		return "", derr
	}
	return string(bytes.TrimRight(raw, "\x00")), nil
}
