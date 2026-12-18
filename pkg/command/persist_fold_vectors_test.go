package command

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode"
)

// Conformance vectors for Go's `strings.EqualFold`, which `dll_proxy`'s path
// comparisons are defined in terms of.
//
// WHY A FILE AND NOT A READING OF THE RULE. `EqualFold` is not "lowercase both
// and compare". It walks `unicode.SimpleFold`'s ORBIT: SimpleFold(r) is the next
// rune in r's case-equivalence class, wrapping around, and the comparison
// follows that chain. 84 runes sit in an orbit LARGER THAN A PAIR — 'K', 'k' and
// U+212A KELVIN SIGN are one orbit; 's', 'S' and U+017F LATIN SMALL LETTER LONG
// S are another — and for those, folding to lower case gives a different answer
// from EqualFold.
//
// And SimpleFold itself is a TABLE generated from Go's own Unicode tables
// (currently 17.0.0). Nothing about it can be derived, and any other
// implementation of the Unicode case mappings carries its OWN edition, so the
// two would agree today and diverge on the next assigned code point. That is the
// same error as deriving a platform answer off the platform.
//
// THE RUNS ARE EMITTED WHOLE rather than sampled, which is what makes the guard
// complete: a Go update that reclassifies one code point changes this file, and
// the Rust test comparing its embedded copy against it fails. A sample would
// only have caught a change inside the sample.
//
// WHAT THIS CLOSES. `core-rs/src/dll_proxy.rs`'s `equal_fold` was ASCII-only and
// said so — a named gap with its numbers, carried deliberately because the
// direction was safe (the Rust core REFUSED a path the Go core would act on,
// never the reverse). Five measured Windows path pairs differed, among them
// `C:\Users\Jörg\…` against `C:\Users\JÖRG\…`, which is not an exotic shape on a
// German-language host.
var updateFoldVectors = flag.Bool("update-fold", false,
	"rewrite testdata/go-fold-vectors.json from this implementation")

const (
	foldVectorsPath     = "testdata/go-fold-vectors.json"
	foldVectorsRustCopy = "../../core-rs/testdata/go-fold-vectors.json"
)

type foldOrbitVec struct {
	// Codes is one complete case-equivalence orbit, in SimpleFold's own walk
	// order starting from its lowest member.
	Codes []int  `json:"codes"`
	Why   string `json:"why,omitempty"`
}

type equalFoldVec struct {
	A    string `json:"a"`
	B    string `json:"b"`
	Want bool   `json:"want"`
	Why  string `json:"why,omitempty"`
}

type foldVectorFile struct {
	Note           string `json:"note"`
	UnicodeVersion string `json:"unicode_version"`
	// SimpleFoldRuns is [lo, hi, delta]: every maximal run of consecutive code
	// points sharing one SimpleFold(r)-r delta. A rune in no run folds to
	// itself.
	SimpleFoldRuns [][3]int       `json:"simple_fold_runs"`
	Orbits         []foldOrbitVec `json:"orbits"`
	EqualFold      []equalFoldVec `json:"equal_fold"`
}

// simpleFoldRuns is SimpleFold's whole mapping, as constant-delta runs.
//
// RUNS RATHER THAN PAIRS because the mapping is overwhelmingly contiguous: the
// full map is 2994 runes and compresses to 1403 runs, and a run table is what a
// port can binary-search.
func simpleFoldRuns() [][3]int {
	var runs [][3]int
	for r := rune(0); r <= unicode.MaxRune; r++ {
		f := unicode.SimpleFold(r)
		if f == r {
			continue
		}
		d := int(f) - int(r)
		if n := len(runs); n > 0 && runs[n-1][1] == int(r)-1 && runs[n-1][2] == d {
			runs[n-1][1] = int(r)
			continue
		}
		runs = append(runs, [3]int{int(r), int(r), d})
	}
	return runs
}

// orbitsLargerThanAPair is every case-equivalence class with three or more
// members.
//
// THESE ARE THE ROWS THAT DISTINGUISH IMPLEMENTATIONS. A port that lowercases
// both sides agrees with EqualFold on every two-member orbit and disagrees on
// these, so a vectors file without them cannot tell a correct port from the
// obvious wrong one.
func orbitsLargerThanAPair() []foldOrbitVec {
	seen := map[rune]bool{}
	var out []foldOrbitVec
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if seen[r] {
			continue
		}
		orbit := []rune{r}
		for x := unicode.SimpleFold(r); x != r; x = unicode.SimpleFold(x) {
			orbit = append(orbit, x)
			if len(orbit) > 8 {
				break
			}
		}
		for _, x := range orbit {
			seen[x] = true
		}
		if len(orbit) < 3 {
			continue
		}
		codes := make([]int, len(orbit))
		for i, x := range orbit {
			codes[i] = int(x)
		}
		out = append(out, foldOrbitVec{Codes: codes})
	}
	return out
}

func buildFoldVectors() foldVectorFile {
	orbits := orbitsLargerThanAPair()
	for i := range orbits {
		if len(orbits[i].Codes) == 0 {
			continue
		}
		switch orbits[i].Codes[0] {
		case 'K':
			orbits[i].Why = "'K', 'k' and U+212A KELVIN SIGN are ONE orbit: a port that " +
				"lowercases both sides answers false for K against U+212A, EqualFold answers true"
		case 'S':
			orbits[i].Why = "'S', 's' and U+017F LATIN SMALL LETTER LONG S, the other orbit a " +
				"reader is likely to recognise"
		}
	}

	pairs := []equalFoldVec{
		{A: `C:\Users\op\app.dll`, B: `c:\users\op\app.dll`,
			Why: "ASCII only, which the ASCII fast path already got right"},
		{A: `C:\Users\Jörg\app\version.dll`, B: `C:\Users\JÖRG\app\version.dll`,
			Why: "THE REACHABLE SHAPE. A user folder with an umlaut is not exotic, and an " +
				"ASCII-only fold answers false here — so the Rust core REFUSED an install the " +
				"Go core performs"},
		{A: `C:\Program Files\Müller\x.dll`, B: `C:\PROGRAM FILES\MÜLLER\X.DLL`},
		{A: `C:\Ärger\x.dll`, B: `C:\ärger\x.dll`},
		{A: `C:\日本\x.dll`, B: `C:\日本\X.DLL`,
			Why: "CJK has no case, so only the ASCII tail folds — and the CJK must compare " +
				"equal rather than being mangled on the way"},
		{A: "K", B: "\u212a",
			Why: "the KELVIN SIGN orbit, which is the single row that separates a correct " +
				"implementation from one that lowercases both sides"},
		{A: "s", B: "\u017f", Why: "and the LONG S orbit"},
		{A: "\u0130", B: "i",
			Why: "LATIN CAPITAL LETTER I WITH DOT ABOVE is NOT case-equal to 'i' under simple " +
				"folding, however much a locale-aware lowercase wants it to be"},
		{A: "straße", B: "STRASSE",
			Why: "EqualFold is a RUNE-WISE fold, not a full case-folding: ß does not expand " +
				"to ss, so these are NOT equal"},
		{A: "ß", B: "\u1e9e", Why: "but ß and CAPITAL SHARP S are one orbit"},
		{A: "abc", B: "abcd", Why: "different lengths are never equal"},
		{A: "", B: "", Why: "two empty strings are equal"},
		{A: "\u00e9", B: "\u0065\u0301",
			Why: "AND NO NORMALISATION HAPPENS: é as one rune is not equal to e + combining " +
				"acute, which is a thing a filesystem may hand over either way"},
	}
	for i := range pairs {
		pairs[i].Want = strings.EqualFold(pairs[i].A, pairs[i].B)
	}

	return foldVectorFile{
		Note: "Conformance vectors for Go's strings.EqualFold, which core-rs/src/dll_proxy.rs's " +
			"path comparisons are defined in terms of. NORMATIVE: an implementation is correct " +
			"when `simple_fold_runs` is byte-for-byte the mapping it uses for " +
			"unicode.SimpleFold, every `orbits` row walks in that order, and every `equal_fold` " +
			"row answers as given. " +
			"EqualFold IS NOT \"LOWERCASE BOTH AND COMPARE\": it walks SimpleFold's orbit, and " +
			"84 runes sit in an orbit larger than a pair ('K'/'k'/U+212A, 's'/'S'/U+017F), " +
			"where the two rules disagree. SimpleFold is itself a table generated from Go's " +
			"Unicode tables, so nothing about it can be derived, and another implementation of " +
			"the case mappings carries its own Unicode edition — agreeing today and diverging " +
			"on the next assigned code point. The runs are the WHOLE mapping, not a sample, so " +
			"a toolchain update fails a test rather than changing a comparison nobody is " +
			"watching.",
		UnicodeVersion: unicode.Version,
		SimpleFoldRuns: simpleFoldRuns(),
		Orbits:         orbits,
		EqualFold:      pairs,
	}
}

func TestGoFoldVectorsFileIsCurrent(t *testing.T) {
	enc, err := json.MarshalIndent(buildFoldVectors(), "", "  ")
	if err != nil {
		t.Fatalf("encoding the fold vectors: %v", err)
	}
	enc = append(enc, '\n')

	if *updateFoldVectors {
		if err := os.MkdirAll(filepath.Dir(foldVectorsPath), 0o755); err != nil {
			t.Fatalf("mkdir testdata: %v", err)
		}
		if err := os.WriteFile(foldVectorsPath, enc, 0o644); err != nil {
			t.Fatalf("writing the fold vectors: %v", err)
		}
		t.Logf("wrote %s (%d bytes); now: cp %s %s",
			foldVectorsPath, len(enc), foldVectorsPath, foldVectorsRustCopy)
		return
	}

	have, err := os.ReadFile(foldVectorsPath)
	if err != nil {
		t.Fatalf("reading %s: %v — regenerate with -update-fold", foldVectorsPath, err)
	}
	if !bytes.Equal(have, enc) {
		t.Errorf("%s is stale. Regenerate with: go test ./pkg/command/ -run TestGoFoldVectorsFileIsCurrent -update-fold",
			foldVectorsPath)
	}
}

// AND THE ROWS AGREE WITH THIS IMPLEMENTATION, which is the half that makes the
// file a contract rather than a snapshot.
func TestTheFoldVectorsAreSatisfiedByThisImplementation(t *testing.T) {
	vf := buildFoldVectors()

	if len(vf.SimpleFoldRuns) != 1403 {
		t.Fatalf("%d fold runs; the mapping resolves to exactly 1403 under the Go release "+
			"this was measured with, so either this is a measurement of something else or "+
			"Unicode moved — in which case RE-MEASURE and change the number here rather "+
			"than loosening it back to a floor", len(vf.SimpleFoldRuns))
	}
	if len(vf.Orbits) != 27 {
		t.Fatalf("%d orbits larger than a pair where the emitter makes 27; those rows are "+
			"what separate a correct implementation from one that lowercases both sides",
			len(vf.Orbits))
	}

	// THE RUNS REPRODUCE SimpleFold EXACTLY, over every code point rather than
	// over the runs' own endpoints — an off-by-one inside a run would otherwise
	// survive.
	fold := map[rune]rune{}
	for _, r := range vf.SimpleFoldRuns {
		for c := r[0]; c <= r[1]; c++ {
			fold[rune(c)] = rune(c + r[2])
		}
	}
	for c := rune(0); c <= unicode.MaxRune; c++ {
		want := unicode.SimpleFold(c)
		got, ok := fold[c]
		if !ok {
			got = c
		}
		if got != want {
			t.Fatalf("the runs give SimpleFold(U+%04X) = U+%04X, unicode says U+%04X",
				c, got, want)
		}
	}

	for _, p := range vf.EqualFold {
		if got := strings.EqualFold(p.A, p.B); got != p.Want {
			t.Errorf("EqualFold(%q, %q) = %v, the file says %v. %s", p.A, p.B, got, p.Want, p.Why)
		}
	}
}
