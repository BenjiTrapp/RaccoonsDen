package inflate

import (
	"bytes"
	"strings"
	"testing"
)

// A bare number means MEGABYTES. That is the one guess in the parser, and it is
// made because an operator who types "10" means 10 MB — building a ten-byte pad
// would look exactly like the option doing nothing.
func TestParseTreatsABareNumberAsMegabytes(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want int64
	}{
		{"", 0},
		{"0", 0},
		{"10", 10 << 20},
		{"10MB", 10 << 20},
		{"10 MiB", 10 << 20},
		{" 10mb ", 10 << 20},
		{"512k", 512 << 10},
		{"512KB", 512 << 10},
		{"1G", 0}, // over the cap — see below
		{"2048b", 2048},
		{"1.5", 1536 << 10},
	} {
		got, err := Parse(tc.in)
		if tc.in == "1G" {
			if err == nil {
				t.Errorf("Parse(%q) accepted a size over the cap", tc.in)
			}
			continue
		}
		if err != nil {
			t.Errorf("Parse(%q): %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("Parse(%q) = %d, want %d", tc.in, got, tc.want)
		}
	}
}

// The cap exists because the artefact is assembled in memory in the operator's
// own console. A typo must not take it down.
func TestParseRefusesWhatWouldExhaustTheConsole(t *testing.T) {
	for _, bad := range []string{"10000", "1TB", "-5", "abc", "10 apples"} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("Parse(%q) was accepted", bad)
		}
	}
	// And the error says why, not just "invalid".
	_, err := Parse("10000")
	if err == nil || !strings.Contains(err.Error(), "cap") {
		t.Errorf("the over-cap error does not mention the cap: %v", err)
	}
}

// Zeros are cheap to transfer; random bytes survive compression. Both are
// legitimate and the difference is the whole reason there are two modes, so
// each has to actually produce what it claims.
func TestZeroPaddingIsZeroAndRandomPaddingIsNot(t *testing.T) {
	z, err := Bytes(4096, ModeZero)
	if err != nil {
		t.Fatal(err)
	}
	if len(z) != 4096 {
		t.Fatalf("zero padding is %d bytes, want 4096", len(z))
	}
	if !bytes.Equal(z, make([]byte, 4096)) {
		t.Error("zero padding is not zeros")
	}

	r, err := Bytes(4096, ModeRandom)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(r, make([]byte, 4096)) {
		t.Fatal("random padding came back all zeros")
	}
	// Incompressible is the point: a run of random bytes must not have the
	// obvious structure a scanner or a transport could collapse. Crude but
	// sufficient — a byte histogram over 4 KiB of CSPRNG output has no value
	// appearing more than a few dozen times.
	var hist [256]int
	for _, b := range r {
		hist[b]++
	}
	for v, n := range hist {
		if n > 80 {
			t.Errorf("byte %#02x appears %d times in 4096 random bytes — that is not random", v, n)
		}
	}

	// An empty mode is the default, not an error: a card that does not send one
	// must still build.
	if _, err := Bytes(16, ""); err != nil {
		t.Errorf("the empty mode was rejected: %v", err)
	}
	if _, err := Bytes(16, "sideways"); err == nil {
		t.Error("an unknown mode was accepted")
	}
}

func TestZeroSizeProducesNothingRatherThanAnError(t *testing.T) {
	for _, n := range []int64{0, -1} {
		b, err := Bytes(n, ModeZero)
		if err != nil || b != nil {
			t.Errorf("Bytes(%d) = %v, %v; want nil, nil — \"no inflation\" is the default state "+
				"of every card and must not be an error", n, b, err)
		}
	}
}

// The honesty surface has to say the thing that is easiest to get wrong about
// this technique: it does not hide anything.
func TestNotesSayThatPaddingHidesNothing(t *testing.T) {
	all := strings.ToLower(strings.Join(Notes(), " "))
	for _, want := range []string{"does not make the payload less detectable", "configuration"} {
		if !strings.Contains(all, want) {
			t.Errorf("the notes do not state %q", want)
		}
	}
	if len(Modes()) != 2 {
		t.Errorf("%d modes offered, want 2", len(Modes()))
	}
	for _, m := range Modes() {
		if strings.TrimSpace(m.Note) == "" {
			t.Errorf("mode %q has no note explaining its trade-off", m.Key)
		}
		if _, err := Bytes(8, Mode(m.Key)); err != nil {
			t.Errorf("the offered mode %q is not implemented: %v", m.Key, err)
		}
	}
}
