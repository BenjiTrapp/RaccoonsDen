// Package vectorcount reports a conformance-vectors file whose section counts
// have drifted from what its emitter produces.
//
// # Why this package exists
//
// Twenty-five guards across six packages opened with the same shape:
//
//	if len(vf.Rules) != 26 || len(vf.Paths) != 12 || len(vf.Forwards) != 8 {
//	        t.Fatalf("the file carries %d rules, %d paths and %d forwards; the "+
//	                "emitter produces 26, 12 and 8", len(vf.Rules), len(vf.Paths),
//	                len(vf.Forwards))
//	}
//
// Every expected count is written TWICE — once in the condition, once in the
// prose — so the two can disagree. Review A-M7 measured it: of twenty-three
// sites, SIX had a message whose numbers no longer matched its own condition,
// and TWO printed a set of correct numbers with no mention of the field that
// had actually failed. A reader of that failure is told the wrong thing twice:
// a number that is not the expectation, about a field that is not at fault.
//
// Here each expectation exists ONCE, in a row, and the message is GENERATED
// from the rows — so it can only ever name the field that drifted, with the
// count the emitter really produces.
//
// # Why a package and not a helper per package
//
// Six copies of a helper is six places for the message to drift, which is the
// defect one level up. The signature deliberately takes no *testing.T: a
// package under pkg/ that imported testing would pull it into every binary
// that links it. The caller does `if msg := …; msg != "" { t.Fatal(msg) }`.
package vectorcount

import (
	"fmt"
	"strings"
)

// Row is one section of a vectors file: its name as the file spells it, the
// count the file carries, and the count the emitter produces.
type Row struct {
	// What is the section's name in the JSON, not the Go field's name: the
	// reader of a failure has the file open, not the emitter.
	What string
	Got  int
	Want int
}

// Mismatch returns the failure message for `path`, or "" when every row agrees.
//
// IT NAMES ONLY THE ROWS THAT DRIFTED, which is the whole point: a message
// listing every section's count buries the one at fault among the ones that are
// fine, and that is how two of the twenty-three sites came to print six correct
// numbers and never mention the seventh.
func Mismatch(path string, rows []Row) string {
	var bad []string
	for _, r := range rows {
		if r.Got != r.Want {
			bad = append(bad, fmt.Sprintf("%s has %d and the emitter produces %d",
				r.What, r.Got, r.Want))
		}
	}
	if len(bad) == 0 {
		return ""
	}
	return fmt.Sprintf("%s has drifted from its emitter: %s. The replay below would then "+
		"check a different contract from the one this implementation emits; regenerate the "+
		"file, or fix the count here if the emitter really did change.",
		path, strings.Join(bad, "; "))
}

// Total is the number of rows checked, for a caller that wants to assert its
// own guard is not empty.
//
// A GUARD OVER NO ROWS PASSES, which is the one way this shape can go vacuous:
// a refactor that emptied the slice would leave `Mismatch` returning "" for
// every file. Callers that care say `if vectorcount.Total(rows) < n`.
func Total(rows []Row) int { return len(rows) }
