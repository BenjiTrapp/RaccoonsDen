package scanengine

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// The verdict enum is not published by the engine; the three labels below are
// the ones the engine maps to the strings "benign", "suspicious" and "malware"
// in its own telemetry. This test pins the mapping AND the refusal to invent one
// for a value the engine never showed us: an unknown code must read as unknown,
// not be folded into "malware", which is the failure that turns a scanner into a
// false-positive generator.
func TestVerdictLabels(t *testing.T) {
	cases := []struct {
		v    Verdict
		want string
	}{
		{VerdictBenign, "benign"},
		{VerdictSuspicious, "suspicious"},
		{VerdictMalware, "malware"},
		{Verdict(7), "unknown(7)"},
	}
	for _, c := range cases {
		if got := c.v.String(); got != c.want {
			t.Errorf("Verdict(%d).String() = %q, want %q", uint32(c.v), got, c.want)
		}
	}
}

func TestVerdictMarshalsAsLabel(t *testing.T) {
	b, err := json.Marshal(Result{Verdict: VerdictSuspicious, VerdictRaw: 1, Score: 0.5})
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if !strings.Contains(s, `"verdict":"suspicious"`) {
		t.Errorf("verdict should marshal as its label; got %s", s)
	}
	if !strings.Contains(s, `"verdictRaw":1`) {
		t.Errorf("the raw enum must survive alongside the label; got %s", s)
	}
}

// The error-code names are the engine's observed behaviour, and 3/5 are
// deliberately left unnamed. If someone later "tidies" them into named meanings,
// this test is the tripwire: it asserts the unmapped ones stay visibly unmapped.
func TestErrorCodeLabels(t *testing.T) {
	cases := []struct {
		c    DFIErrorCode
		want string
	}{
		{CodeOK, "ok"},
		{CodeNotInitialized, "not-initialized"},
		{CodeInvalidArgument, "invalid-argument"},
		{CodeUnmapped3, "error-3"},
		{CodeFailed, "failed"},
		{CodeUnmapped5, "error-5"},
		{DFIErrorCode(99), "error-99"},
	}
	for _, c := range cases {
		if got := c.c.String(); got != c.want {
			t.Errorf("DFIErrorCode(%d).String() = %q, want %q", int32(c.c), got, c.want)
		}
	}
}

// IsArchiveFileType reproduces the engine's own predicate, read out of
// dfi_is_archive: true in [9,15] and at 22, false at every boundary. The three
// cases just outside the range are the ones an off-by-one would miss.
func TestIsArchiveFileTypeBoundaries(t *testing.T) {
	archive := []uint32{9, 10, 11, 12, 13, 14, 15, 22}
	notArchive := []uint32{0, 8, 16, 21, 23, 100}
	for _, v := range archive {
		if !IsArchiveFileType(v) {
			t.Errorf("IsArchiveFileType(%d) = false, want true", v)
		}
	}
	for _, v := range notArchive {
		if IsArchiveFileType(v) {
			t.Errorf("IsArchiveFileType(%d) = true, want false", v)
		}
	}
}

func TestErrUnsupportedNamesTheHost(t *testing.T) {
	err := unsupported()
	if !strings.Contains(err.Error(), "Windows") {
		t.Errorf("the refusal must say why: %q", err.Error())
	}
	var e ErrUnsupported
	if !errors.As(err, &e) {
		t.Fatalf("unsupported() should return ErrUnsupported, got %T", err)
	}
}
