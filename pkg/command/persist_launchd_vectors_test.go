package command

// Conformance vectors for the launchd plist scan: how a dylib-proxy scan finds
// the directories worth looking in.
//
// WHY THE SCAN HAS TWO PHASES, AND WHY THAT SHAPES EVERYTHING HERE. A dylib
// proxy sits next to a binary somebody else launches, so finding proxies means
// finding the binaries launchd starts and then looking in THEIR directories.
// Phase one reads every `.plist` in the launchd directories for its `Program` or
// first `ProgramArguments` entry; phase two reads every `.dylib` in each of
// those directories for a marker.
//
// AN UNMARKED DYLIB IS NOT A HIT HERE, which is the opposite of the systemd-unit
// and shell-profile families. A directory beside a launchd program holds dozens
// of legitimate libraries, so listing them all would drown the report — and
// unlike a unit file or a profile, a dylib's mere presence is not a place this
// family would install. Only a MARKED one is ours.
//
// WHAT A PORT GETS WRONG HERE:
//
//   - `Program` TAKES PRECEDENCE OVER `ProgramArguments`, which is launchd's own
//     order. A plist carrying both and read the other way round would send the
//     scan to a different directory.
//   - A BINARY PLIST IS A REPORTED PROBLEM, not a silent skip. Apple's binary
//     format needs a different reader entirely, and an operator has to know the
//     scan did not cover that file.
//   - "NO Program KEY" AND "A Program KEY IN A SHAPE THIS PATTERN MISSED" ARE
//     DIFFERENT ANSWERS. The first is an ordinary plist; the second is a gap in
//     the scan, and reporting it as the first would hide one.
//   - A RELATIVE PROGRAM PATH IS A PROBLEM, not a directory. `Dir("sh")` is `.`,
//     and scanning the working directory would be a guess about what launchd
//     resolved it against.
//
// Regenerate with: go test ./pkg/command/ -run TestLaunchdVectorsFileIsCurrent -update-launchd

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/persistwire"
	"internal/sync-mesh/pkg/vectorcount"
)

var updateLaunchdVectors = flag.Bool("update-launchd", false,
	"rewrite pkg/command/testdata/persist-launchd-vectors.json from this implementation")

const launchdVectorsPath = "testdata/persist-launchd-vectors.json"
const launchdVectorsRustCopy = "../../core-rs/testdata/persist-launchd-vectors.json"

type launchdVectorFile struct {
	Note      string            `json:"note"`
	Constants map[string]any    `json:"constants"`
	Dirs      []launchdDirVec   `json:"plist_dirs"`
	Plists    []launchdPlistVec `json:"plists"`
	Markers   []markerSecVec    `json:"markers"`
}

type launchdDirVec struct {
	Home string   `json:"home"`
	Dirs []string `json:"dirs"`
	Why  string   `json:"why"`
}

type launchdPlistVec struct {
	Name     string `json:"name"`
	XML      string `json:"xml"`
	Program  string `json:"program"`
	Found    bool   `json:"found"`
	Binary   bool   `json:"binary_plist"`
	Mentions bool   `json:"mentions_a_program_key"`
	Verdict  string `json:"verdict"`
	Why      string `json:"why"`
}

type markerSecVec struct {
	Name   string `json:"name"`
	Hex    string `json:"hex"`
	Marker string `json:"marker"`
	Error  string `json:"error"`
	Why    string `json:"why"`
}

// launchdVerdict is what the scan does with one plist, as a word — so the two
// implementations agree about the three outcomes rather than only about the
// extracted string.
func launchdVerdict(data []byte) string {
	if isDarwinBinaryPlist(data) {
		return "problem: binary plist"
	}
	program, ok := darwinPlistProgramPath(data)
	switch {
	case ok && program != "" && filepath.IsAbs(program):
		return "target dir: " + filepath.Dir(program)
	case ok:
		return "problem: not an absolute path"
	case bytes.Contains(data, []byte("<key>Program")):
		return "problem: unrecognised Program shape"
	default:
		return "ignored"
	}
}

func buildLaunchdVectors(t *testing.T) launchdVectorFile {
	t.Helper()

	dirs := []launchdDirVec{
		{Home: "/Users/op",
			Dirs: []string{"/Users/op/Library/LaunchAgents", "/Library/LaunchAgents", "/Library/LaunchDaemons"},
			Why: "THE USER'S OWN FIRST, because a proxy that needs no root is the one an " +
				"unprivileged operator can install — and the order is the scan's reporting order"},
		{Home: "",
			Dirs: []string{"/Library/LaunchAgents", "/Library/LaunchDaemons"},
			Why: "with no home the two system directories are still searched, so the scan " +
				"returns a partial answer rather than nothing — unlike shell-profile, which " +
				"has no path that does not start at $HOME"},
	}

	wrap := func(body string) string {
		return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
` + body + `</dict>
</plist>
`
	}

	plists := []launchdPlistVec{
		{Name: "program-key",
			XML: wrap("\t<key>Label</key>\n\t<string>com.x</string>\n" +
				"\t<key>Program</key>\n\t<string>/Applications/App.app/Contents/MacOS/App</string>\n"),
			Why: "the ordinary shape: the scan takes the program's DIRECTORY, because that is " +
				"where a proxy would sit"},
		{Name: "program-arguments",
			XML: wrap("\t<key>ProgramArguments</key>\n\t<array>\n" +
				"\t\t<string>/usr/local/bin/helper</string>\n\t\t<string>--daemon</string>\n\t</array>\n"),
			Why: "the FIRST entry is the program; the rest are its arguments"},
		{Name: "both-keys-program-wins",
			XML: wrap("\t<key>ProgramArguments</key>\n\t<array>\n\t\t<string>/from/arguments</string>\n\t</array>\n" +
				"\t<key>Program</key>\n\t<string>/from/program</string>\n"),
			Why: "LAUNCHD'S OWN PRECEDENCE: Program wins. A plist carrying both and read the " +
				"other way round would send the scan to a different directory — and this row " +
				"puts ProgramArguments FIRST in the file, so a reader that simply took the " +
				"earlier key would get it wrong"},
		{Name: "whitespace-in-the-key",
			XML: wrap("\t<key>\n\t\tProgram\n\t</key>\n\t<string>/spaced/prog</string>\n"),
			Why: "the pattern tolerates whitespace inside the key and between the key and its " +
				"value, which plutil's own output carries"},
		{Name: "relative-program",
			XML: wrap("\t<key>Program</key>\n\t<string>sh</string>\n"),
			Why: "A PROBLEM, NOT A DIRECTORY. Dir(\"sh\") is \".\", and scanning the working " +
				"directory would be a guess about what launchd resolved it against"},
		{Name: "empty-program",
			XML: wrap("\t<key>Program</key>\n\t<string></string>\n"),
			Why: "an empty value is found and unusable, which is the same problem"},
		{Name: "no-program-key",
			XML: wrap("\t<key>Label</key>\n\t<string>com.x</string>\n\t<key>RunAtLoad</key>\n\t<true/>\n"),
			Why: "IGNORED, not a problem: a plist with no Program key is an ordinary one — " +
				"launchd has other ways to start things and this scan does not claim to cover " +
				"them"},
		{Name: "program-key-in-an-unrecognised-shape",
			XML: wrap("\t<key>ProgramArguments</key>\n\t<dict>\n\t\t<key>0</key>\n\t\t<string>/x</string>\n\t</dict>\n"),
			Why: "A REPORTED GAP. The key IS there and this pattern did not read it, which is " +
				"different from the key being absent — reporting it as absent would hide a " +
				"hole in the scan"},
		{Name: "comment-inside-the-array",
			XML: wrap("\t<key>ProgramArguments</key>\n\t<array>\n" +
				"\t\t<!-- a note about why this binary and not the script -->\n" +
				"\t\t<string>/Library/Vendor/uninstaller</string>\n\t</array>\n"),
			Why: "A SHAPE THAT REALLY OCCURS, and the reason this outcome is a reported gap " +
				"rather than an absence. Measured on a developer Mac on 2026-11-22: of 28 " +
				"plists in the three launchd directories, 27 read and ONE did not — " +
				"/Library/LaunchAgents/com.citrix.UninstallMonitor.plist, which carries an XML " +
				"comment between <array> and its first <string>. Both implementations agree " +
				"on all 28, which is what the agreement is for. The pattern wants <string> " +
				"directly after <array> with only whitespace between, so a comment breaks it " +
				"— and the scan says so instead of reporting the plist as having no program"},
		{Name: "binary-plist",
			XML: "bplist00\x00\x01\x02binary body",
			Why: "A REPORTED PROBLEM, not a silent skip. Apple's binary format needs a " +
				"different reader entirely, and an operator has to know the scan did not cover " +
				"that file"},
	}
	for i := range plists {
		data := []byte(plists[i].XML)
		program, ok := darwinPlistProgramPath(data)
		plists[i].Program = program
		plists[i].Found = ok
		plists[i].Binary = isDarwinBinaryPlist(data)
		plists[i].Mentions = bytes.Contains(data, []byte("<key>Program"))
		plists[i].Verdict = launchdVerdict(data)
	}

	// Marker sections, in hand-built Mach-O files — the same technique the
	// dylib vectors use, for the same reason.
	withMarker := thinMachOWithSection(persistwire.ProxyMarkerSection, []byte("0123456789abcdef"))
	padded := thinMachOWithSection(persistwire.ProxyMarkerSection,
		append([]byte("0123456789abcdef"), 0, 0, 0, 0, 0, 0, 0, 0))
	noSection := thinMachO(cpuTypeArm64, rpathCommand("/x"))
	universal := fatMachO(withMarker, thinMachOWithSection(persistwire.ProxyMarkerSection,
		[]byte("fedcba9876543210")))
	notMachO := []byte("// not a library at all\n")
	markers := []markerSecVec{
		{Name: "marked", Hex: hexOf(withMarker), Marker: "0123456789abcdef",
			Why: "the marker the GENERATOR wrote. This core never writes one: the console " +
				"builds the library and the implant only ever copies a file it was handed"},
		{Name: "marked-and-padded", Hex: hexOf(padded), Marker: "0123456789abcdef",
			Why: "TRAILING NULs ARE TRIMMED, because the section is padded to its alignment and " +
				"the marker is a fixed-length token inside it. A port that returned the raw " +
				"section would compare a 24-byte string against a 16-byte one"},
		{Name: "universal-library", Hex: hexOf(universal), Error: "bad magic number",
			Why: "A UNIVERSAL LIBRARY IS A REPORTED PROBLEM, NOT AN UNMARKED FILE — and this row " +
				"exists because a mutation that read it as unmarked survived without it. The " +
				"generator never writes one, and reading a single slice's section would be a " +
				"guess about which slice dyld loads. Both slices here DO carry markers, and " +
				"different ones, so an implementation that picked one would have to pick wrong " +
				"half the time. Reported rather than half-read, so the scan says it did not " +
				"cover the file"},
		{Name: "not-macho-at-all", Hex: hexOf(notMachO), Error: "bad magic number",
			Why: "a stray text file with a .dylib name is the same class of answer: unreadable, " +
				"so reported"},
		{Name: "no-marker-section", Hex: hexOf(noSection), Marker: "",
			Why: "A THIRD PARTY'S LIBRARY, and the empty string is the answer rather than an " +
				"error — which is what lets the scan pass over the dozens of legitimate " +
				"dylibs beside a launchd program"},
	}
	for i := range markers {
		got, err := readDylibProxyMarkerFrom([]byte(unhexOf(t, markers[i].Hex)))
		if err != nil {
			if markers[i].Error == "" {
				t.Fatalf("markers/%s: %v", markers[i].Name, err)
			}
			continue
		}
		if got != markers[i].Marker {
			t.Fatalf("markers/%s: %q, the vector says %q", markers[i].Name, got, markers[i].Marker)
		}
	}

	return launchdVectorFile{
		Note: "Conformance vectors for the dylib-proxy launchd scan " +
			"(pkg/command/persist_apply_dylibproxy_darwin.go, persist_dylib_pure.go). " +
			"NORMATIVE: an implementation is correct when it lists the `plist_dirs` for a given " +
			"home, reads every `plists` entry to the same program and the same VERDICT, and " +
			"reads every `markers` fixture to the same marker. " +
			"THE SCAN HAS TWO PHASES and the second is the point: a dylib proxy sits next to a " +
			"binary somebody else launches, so finding proxies means finding the binaries " +
			"launchd starts and then looking in THEIR directories. " +
			"AN UNMARKED DYLIB IS NOT A HIT HERE, which is the OPPOSITE of the systemd-unit and " +
			"shell-profile families. A directory beside a launchd program holds dozens of " +
			"legitimate libraries, so listing them all would drown the report — and unlike a " +
			"unit file or a profile, a dylib's mere presence is not a place this family would " +
			"install. " +
			"`Program` TAKES PRECEDENCE OVER `ProgramArguments`, which is launchd's own order, " +
			"and `both-keys-program-wins` puts ProgramArguments FIRST in the file so a reader " +
			"that simply took the earlier key fails on it. " +
			"THE THREE PROBLEM OUTCOMES ARE DISTINCT, and the `verdict` field carries them so " +
			"the two implementations agree about more than the extracted string: a binary plist, " +
			"a program that is not an absolute path, and a Program key in a shape this pattern " +
			"did not read. The last is a REPORTED GAP — different from the key being absent, " +
			"which is `ignored` and not a problem at all. " +
			"A MARKER'S TRAILING NULs ARE TRIMMED, because the section is padded to its " +
			"alignment; a port returning the raw section would compare a padded string against " +
			"an unpadded one. An ABSENT section is the empty string rather than an error, which " +
			"is what lets the scan pass over a third party's libraries. " +
			"A UNIVERSAL LIBRARY, AND ANYTHING NOT A THIN MACH-O, IS A REPORTED PROBLEM rather " +
			"than an unmarked file. The generator never writes a universal proxy, and reading one " +
			"slice's section would be a guess about which slice dyld loads — the " +
			"`universal-library` fixture carries a DIFFERENT marker in each slice, so an " +
			"implementation that picked one would have to pick wrong half the time. " +
			"WHAT THIS FILE DOES NOT DEFINE: which plists or dylibs exist on any host; the " +
			"binary plist FORMAT, which is detected and deliberately not parsed; and the " +
			"install and revert themselves. " +
			"THE `problem: unrecognised Program shape` OUTCOME IS NOT HYPOTHETICAL: measured on a " +
			"developer Mac on 2026-11-22, 28 plists in the three launchd directories produced 23 " +
			"target directories, 0 binary plists and exactly ONE unrecognised shape — a vendor " +
			"plist carrying an XML comment between <array> and its first <string>. Both " +
			"implementations agreed on all 28. `comment-inside-the-array` is a synthetic plist " +
			"of that shape. " +
			"Regenerate with: go test ./pkg/command/ -run TestLaunchdVectorsFileIsCurrent -update-launchd",
		Constants: map[string]any{
			"marker_section":          persistwire.ProxyMarkerSection,
			"binary_plist_magic":      "bplist00",
			"binary_plist_is_parsed":  false,
			"program_wins_over_args":  true,
			"unmarked_dylib_is_a_hit": false,
			"relative_program":        "a reported problem, never a directory",
			"absent_program_key":      "ignored, not a problem",
			"user_dir_first":          true,
			"plist_extension":         ".plist",
			"library_extension":       ".dylib",
			"extension_match_folded":  true,
		},
		Dirs:    dirs,
		Plists:  plists,
		Markers: markers,
	}
}

func TestLaunchdVectorsFileIsCurrent(t *testing.T) {
	enc, err := json.MarshalIndent(buildLaunchdVectors(t), "", "  ")
	if err != nil {
		t.Fatalf("encoding the launchd vectors: %v", err)
	}
	enc = append(enc, '\n')

	if *updateLaunchdVectors {
		if err := os.MkdirAll(filepath.Dir(launchdVectorsPath), 0o755); err != nil {
			t.Fatalf("mkdir testdata: %v", err)
		}
		if err := os.WriteFile(launchdVectorsPath, enc, 0o644); err != nil {
			t.Fatalf("writing the launchd vectors: %v", err)
		}
		t.Logf("wrote %s (%d bytes); now: cp %s %s",
			launchdVectorsPath, len(enc), launchdVectorsPath, launchdVectorsRustCopy)
		return
	}

	have, err := os.ReadFile(launchdVectorsPath)
	if err != nil {
		t.Fatalf("reading %s: %v — regenerate with -update-launchd", launchdVectorsPath, err)
	}
	if !bytes.Equal(have, enc) {
		t.Errorf("%s is stale. Regenerate with: go test ./pkg/command/ -run TestLaunchdVectorsFileIsCurrent -update-launchd",
			launchdVectorsPath)
	}
}

// TestLaunchdVectorsAreSatisfiedByThisImplementation replays the file.
func TestLaunchdVectorsAreSatisfiedByThisImplementation(t *testing.T) {
	raw, err := os.ReadFile(launchdVectorsPath)
	if err != nil {
		t.Fatalf("reading %s: %v", launchdVectorsPath, err)
	}
	var vf launchdVectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("parsing %s: %v", launchdVectorsPath, err)
	}
	// THE EXPECTATION EXISTS ONCE PER ROW, and the message is generated from
	// the rows that drifted (review A-M7): this guard used to write every
	// count twice, in the condition and in the prose, so the two could
	// disagree -- and in six of twenty-three sites they did.
	if msg := vectorcount.Mismatch(launchdVectorsPath, []vectorcount.Row{
		{What: "plists", Got: len(vf.Plists), Want: 10},
		{What: "markers", Got: len(vf.Markers), Want: 5},
		{What: "dirs", Got: len(vf.Dirs), Want: 2},
	}); msg != "" {
		t.Fatal(msg)
	}

	for _, p := range vf.Plists {
		data := []byte(p.XML)
		program, ok := darwinPlistProgramPath(data)
		if ok != p.Found || program != p.Program {
			t.Errorf("plists/%s: (%q,%v), the file says (%q,%v). %s",
				p.Name, program, ok, p.Program, p.Found, p.Why)
		}
		if got := isDarwinBinaryPlist(data); got != p.Binary {
			t.Errorf("plists/%s binary: %v, the file says %v", p.Name, got, p.Binary)
		}
		if got := launchdVerdict(data); got != p.Verdict {
			t.Errorf("plists/%s verdict: %q, the file says %q. %s", p.Name, got, p.Verdict, p.Why)
		}
	}
	for _, m := range vf.Markers {
		got, err := readDylibProxyMarkerFrom(unhexOf(t, m.Hex))
		if m.Error != "" {
			if err == nil {
				t.Errorf("markers/%s: read %q, the file says it errors. %s", m.Name, got, m.Why)
			}
			continue
		}
		if err != nil {
			t.Errorf("markers/%s: %v. %s", m.Name, err, m.Why)
			continue
		}
		if got != m.Marker {
			t.Errorf("markers/%s: %q, the file says %q. %s", m.Name, got, m.Marker, m.Why)
		}
	}
}

// TestProgramWinsEvenWhenProgramArgumentsComesFirst states launchd's precedence
// as its own claim: the vector puts ProgramArguments earlier in the file, so a
// reader that simply took the first key it saw would fail here and nowhere else.
func TestProgramWinsEvenWhenProgramArgumentsComesFirst(t *testing.T) {
	body := "\t<key>ProgramArguments</key>\n\t<array>\n\t\t<string>/from/arguments</string>\n\t</array>\n" +
		"\t<key>Program</key>\n\t<string>/from/program</string>\n"
	data := []byte("<plist><dict>\n" + body + "</dict></plist>")
	program, ok := darwinPlistProgramPath(data)
	if !ok {
		t.Fatal("neither key was read")
	}
	if program != "/from/program" {
		t.Errorf("read %q; launchd's own precedence is Program over ProgramArguments, and a "+
			"plist carrying both read the other way round sends the scan to a different "+
			"directory", program)
	}
}

// TestAnUnrecognisedProgramKeyIsNotTheSameAsAnAbsentOne pins the distinction
// that decides whether the scan reports a gap in itself.
func TestAnUnrecognisedProgramKeyIsNotTheSameAsAnAbsentOne(t *testing.T) {
	absent := []byte("<plist><dict>\n\t<key>Label</key>\n\t<string>x</string>\n</dict></plist>")
	unrecognised := []byte("<plist><dict>\n\t<key>ProgramArguments</key>\n\t<dict>\n\t\t<key>0</key>\n\t\t<string>/x</string>\n\t</dict>\n</dict></plist>")

	if v := launchdVerdict(absent); v != "ignored" {
		t.Errorf("a plist with no Program key gave %q; it is an ORDINARY plist, because "+
			"launchd has other ways to start things and this scan does not claim to cover "+
			"them", v)
	}
	if v := launchdVerdict(unrecognised); !strings.HasPrefix(v, "problem:") {
		t.Errorf("a plist whose Program key this pattern did not read gave %q; it is a GAP IN "+
			"THE SCAN, and reporting it as an ordinary plist would hide one", v)
	}
}

// The byte-identity guard for this file's Rust copy lives in ONE table now,
// docs/vectorcopies_test.go, together with the twenty-nine others and a check
// that the table names every vectors file the crate carries. Twenty-nine
// hand-written copies of this guard could not notice the thirtieth file, which
// is how persist-facts-vectors.json went unguarded.
