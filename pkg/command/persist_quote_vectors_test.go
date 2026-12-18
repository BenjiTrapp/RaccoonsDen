package command

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"unicode"
)

// Conformance vectors for Go's `%q`, which `persist apply`'s refusals render
// their rejected value through.
//
// WHY A FILE AND NOT A READING OF THE RULE. `%q` leaves a rune RAW when
// `strconv.IsPrint` says it is printable and escapes it otherwise, and IsPrint
// is a TABLE generated from Go's own Unicode tables — currently Unicode 17.0.0.
// Nothing about that table can be derived: a port that reimplemented the rule
// as "escape everything non-ASCII" turned 中 into `\u4e2d`, and one that
// reimplemented it as "leave everything non-control raw" printed a zero-width
// space AS a zero-width space, so a refusal reported the rejected value as
// indistinguishable from the accepted one.
//
// A DEPENDENCY WOULD NOT HAVE FIXED IT EITHER. Any other implementation of the
// Unicode general categories carries its OWN Unicode edition, so the two would
// agree today and diverge silently on the next newly-assigned code point. The
// table is emitted here, from this toolchain, and the port is held to the file.
//
// THE RANGES ARE EMITTED WHOLE rather than sampled, which is what makes the
// guard complete: a Go update that changes one code point changes this file,
// and the Rust test comparing its embedded copy against it fails. A sample
// would only have caught a change inside the sample.
var updateQuoteVectors = flag.Bool("update-quote", false,
	"rewrite testdata/go-quote-vectors.json from this implementation")

const (
	quoteVectorsPath     = "testdata/go-quote-vectors.json"
	quoteVectorsRustCopy = "../../core-rs/testdata/go-quote-vectors.json"
)

type quoteRuneVec struct {
	// Decimal, because a JSON number is the one spelling both sides read the
	// same way; hex in a string would need a parser on each side.
	Code  int    `json:"code"`
	Quote string `json:"quote"`
	Why   string `json:"why,omitempty"`
}

type quoteStrVec struct {
	In    string `json:"in"`
	Quote string `json:"quote"`
	Why   string `json:"why,omitempty"`
}

type quoteVectorFile struct {
	Note           string         `json:"note"`
	UnicodeVersion string         `json:"unicode_version"`
	PrintableRuns  [][2]int       `json:"printable_runs"`
	Runes          []quoteRuneVec `json:"runes"`
	Strings        []quoteStrVec  `json:"strings"`
}

// printableRuns is every maximal run of code points strconv.IsPrint accepts.
func printableRuns() [][2]int {
	var runs [][2]int
	start := -1
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if strconv.IsPrint(r) {
			if start < 0 {
				start = int(r)
			}
			continue
		}
		if start >= 0 {
			runs = append(runs, [2]int{start, int(r) - 1})
			start = -1
		}
	}
	if start >= 0 {
		runs = append(runs, [2]int{start, int(unicode.MaxRune)})
	}
	return runs
}

func buildQuoteVectors() quoteVectorFile {
	// THE DOMAIN THE TWO HELPERS ACTUALLY SEE, plus the shapes a port gets
	// wrong. `go_quote_rune`'s callers only ever hand it a control character,
	// U+2028, U+2029 or one of `"\$%'` — so C0, C1 and those are exhaustive for
	// it. `go_quote_str`'s callers hand it arbitrary operator input, so the
	// awkward invisibles are listed by name.
	codes := make([]int, 0, 256)
	for r := 0; r <= 0xA0; r++ {
		codes = append(codes, r)
	}
	codes = append(codes,
		0x00AD, 0x034F, 0x061C, 0x180E, 0x200B, 0x200E, 0x2028, 0x2029,
		0x202F, 0x2060, 0x3000, 0xFEFF, 0xFFF9, 0xFFFD, 0xFFFE,
		0x00E9, 0x4E2D, 0x1F600, 0x2135, 0x10FFFF, 0xE000, 0xD7FF,
	)
	// THE REFUSED SETS ARE ALREADY IN THE RANGE ABOVE, every one of them: they
	// are ASCII punctuation, and the loop walks 0x00..0xA0. Appending them a
	// second time put thirteen duplicate rows in this file -- a row that tests
	// what the row before it tested, which is cost without coverage and the exact
	// shape finding M-G2 names elsewhere.
	//
	// So the membership is ASSERTED instead of re-listed. That keeps the reason
	// the set was named here at all: if the domain above ever shrinks, this fails
	// rather than quietly losing the characters a refusal is most likely to carry.
	for _, r := range `"'\%$` + "`=;|&<>#" {
		if int(r) > 0xA0 {
			panic("a refused-set character outside the 0x00..0xA0 domain: " + string(r))
		}
	}

	why := map[int]string{
		0x07:     "THE NAMED ESCAPES ARE NOT \\x: \\a, \\b, \\f, \\n, \\r, \\t and \\v are spelled by name, and a port using \\x07 for all of them diverges on six of the seven",
		0x7F:     "DELETE is below U+0080, so it takes \\x and not \\u",
		0x80:     "and the C1 range is at or above U+0080, so it takes \\u — the boundary a port tends to put in the wrong place",
		0xA0:     "NO-BREAK SPACE IS NOT PRINTABLE, which is the whole point: rendered raw it is indistinguishable from the ordinary space in the value that was accepted",
		0x200B:   "a zero-width space rendered raw makes a refusal report the rejected value as identical to a legal one",
		0xFEFF:   "the byte-order mark, same shape",
		0x3000:   "an ideographic space is a space, so IsPrint refuses it too — which no simple rule predicts",
		0x4E2D:   "AND THE OPPOSITE DIRECTION: a printable non-ASCII rune stays RAW, so a port escaping everything above ASCII also diverges",
		0x1F600:  "an astral printable rune stays raw as well; the \\U form is only for a NON-printable one",
		0x10FFFF: "the last code point is unassigned, so it escapes — and above U+FFFF that is \\U with eight digits",
		0xFFFD:   "the replacement character IS printable, so it is raw",
		0xD7FF:   "unassigned below the surrogates: escaped",
		0xE000:   "and a private-use code point is not printable either",
	}

	runes := make([]quoteRuneVec, 0, len(codes))
	for _, c := range codes {
		runes = append(runes, quoteRuneVec{Code: c, Quote: strconv.QuoteRune(rune(c)), Why: why[c]})
	}

	strs := []quoteStrVec{
		{In: "user", Why: "the ordinary case, and the one the message is usually about"},
		{In: "a b", Why: "an ASCII space is printable, so it stays raw and unquoted inside the quotes"},
		{In: "a\tb", Why: "a tab is \\t"},
		{In: "a\u200bb", Why: "THE ONE THAT MATTERS: `user` with a zero-width space must not render as `user`"},
		{In: "x\u00a0y"},
		{In: `ok\n`, Why: "a literal backslash-n in the input is escaped to \\\\n, not left as a newline escape"},
		{In: `say "hi"`, Why: "the quote character is escaped inside a quoted string; the apostrophe is NOT"},
		{In: "it's", Why: "an apostrophe is escaped in %q of a RUNE and left alone in %q of a STRING"},
		{In: "中文", Why: "printable non-ASCII stays raw"},
		{In: "", Why: "the empty string is a pair of quotes, which is what an operator sees when they pass nothing"},
	}
	for i := range strs {
		strs[i].Quote = strconv.Quote(strs[i].In)
	}

	return quoteVectorFile{
		Note: "Conformance vectors for Go's %q as `persist apply`'s refusals use it " +
			"(pkg/command/persist_apply.go). NORMATIVE: an implementation is correct when " +
			"`printable_runs` is byte-for-byte the set of code points it treats as printable, " +
			"and every `runes` and `strings` row renders exactly as given. " +
			"THE RUNS ARE THE WHOLE TABLE, not a sample, because strconv.IsPrint is generated " +
			"from Go's Unicode tables and nothing about it can be derived — a port that " +
			"reimplemented the rule escaped printable CJK, and one that inverted the guess " +
			"printed a zero-width space raw, which made a refusal report the rejected value as " +
			"identical to a legal one. Any other Unicode implementation carries its own " +
			"edition, so the two would agree today and diverge on the next assigned code point.",
		UnicodeVersion: unicode.Version,
		PrintableRuns:  printableRuns(),
		Runes:          runes,
		Strings:        strs,
	}
}

// THE VECTORS DESCRIBE THIS TOOLCHAIN, so the guard is a byte comparison and
// the regeneration is one flag.
func TestGoQuoteVectorsFileIsCurrent(t *testing.T) {
	enc, err := json.MarshalIndent(buildQuoteVectors(), "", "  ")
	if err != nil {
		t.Fatalf("encoding the quote vectors: %v", err)
	}
	enc = append(enc, '\n')

	if *updateQuoteVectors {
		if err := os.MkdirAll(filepath.Dir(quoteVectorsPath), 0o755); err != nil {
			t.Fatalf("mkdir testdata: %v", err)
		}
		if err := os.WriteFile(quoteVectorsPath, enc, 0o644); err != nil {
			t.Fatalf("writing the quote vectors: %v", err)
		}
		t.Logf("wrote %s (%d bytes); now: cp %s %s",
			quoteVectorsPath, len(enc), quoteVectorsPath, quoteVectorsRustCopy)
		return
	}

	have, err := os.ReadFile(quoteVectorsPath)
	if err != nil {
		t.Fatalf("reading %s: %v — regenerate with -update-quote", quoteVectorsPath, err)
	}
	if !bytes.Equal(have, enc) {
		t.Errorf("%s is stale. Regenerate with: go test ./pkg/command/ -run TestGoQuoteVectorsFileIsCurrent -update-quote",
			quoteVectorsPath)
	}
}

// The byte-identity guard for this file's Rust copy lives in ONE table now,
// docs/vectorcopies_test.go, together with the twenty-nine others and a check
// that the table names every vectors file the crate carries. Twenty-nine
// hand-written copies of this guard could not notice the thirtieth file, which
// is how persist-facts-vectors.json went unguarded.
