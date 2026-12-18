package vectorcount

import "strings"
import "testing"

// EVERY ROW THAT AGREES IS SILENT, and the message names ONLY the ones that do
// not. That is the defect this package exists for: two of the twenty-three
// sites it replaces printed six correct numbers and never mentioned the
// seventh, which was the one at fault.
func TestOnlyTheDriftedRowsAreNamed(t *testing.T) {
	rows := []Row{
		{"rules", 26, 26},
		{"paths", 11, 12},
		{"forwards", 8, 8},
	}
	msg := Mismatch("testdata/x.json", rows)
	if msg == "" {
		t.Fatal("a drifted row produced no message")
	}
	if !strings.Contains(msg, "paths has 11 and the emitter produces 12") {
		t.Errorf("the message does not name the drifted row and its two counts: %s", msg)
	}
	for _, quiet := range []string{"rules", "forwards"} {
		if strings.Contains(msg, quiet) {
			t.Errorf("the message names %q, which agrees. Listing every section buries the one "+
				"at fault among the ones that are fine: %s", quiet, msg)
		}
	}
	if !strings.Contains(msg, "testdata/x.json") {
		t.Errorf("the message does not name the file: %s", msg)
	}
}

func TestAgreementIsSilent(t *testing.T) {
	if msg := Mismatch("x", []Row{{"a", 1, 1}, {"b", 2, 2}}); msg != "" {
		t.Errorf("rows that all agree produced %q", msg)
	}
}

// AND AN EMPTY SLICE IS THE ONE WAY THIS SHAPE GOES VACUOUS, so `Total` exists
// for the callers that care.
func TestAnEmptySliceIsSilentAndCountable(t *testing.T) {
	if msg := Mismatch("x", nil); msg != "" {
		t.Errorf("no rows produced %q", msg)
	}
	if Total(nil) != 0 {
		t.Error("Total(nil) is not 0, so a caller cannot tell an empty guard from a full one")
	}
	if Total([]Row{{"a", 1, 1}}) != 1 {
		t.Error("Total does not count its rows")
	}
}
