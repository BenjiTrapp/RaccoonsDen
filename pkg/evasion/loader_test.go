package evasion

import (
	"strings"
	"testing"
)

// TestLoaderConfigValidateMaskBounds checks that camouflage_mask is fenced to
// the same 0..0x7FFFF range kitgen's randomCamouflageMask() draws from — an
// out-of-range mask means the operator hand-edited a value the loader cannot
// honour, so the profile must fail closed rather than silently truncate.
func TestLoaderConfigValidateMaskBounds(t *testing.T) {
	cases := []struct {
		name string
		mask int
		ok   bool
	}{
		{"zero-random", 0, true},
		{"low", 1, true},
		{"max", 0x7FFFF, true},
		{"over-max", 0x7FFFF + 1, false},
		{"negative", -1, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := &Profile{Name: "t", Loader: LoaderConfig{CamouflageMask: tc.mask}}
			err := p.Validate()
			if tc.ok && err != nil {
				t.Fatalf("mask %d: unexpected error: %v", tc.mask, err)
			}
			if !tc.ok && err == nil {
				t.Fatalf("mask %d: expected validation error, got nil", tc.mask)
			}
			if !tc.ok && err != nil && !strings.Contains(err.Error(), "camouflage_mask") {
				t.Fatalf("mask %d: error should name camouflage_mask, got %q", tc.mask, err)
			}
		})
	}
}

// TestLoaderConfigRoundTripYAMLJSON ensures the loader block survives a full
// serialize/parse cycle through both codecs (kitgen writes YAML, the web-UI
// editor round-trips JSON) with every field preserved.
func TestLoaderConfigRoundTripYAMLJSON(t *testing.T) {
	orig := &Profile{
		Name: "rt",
		Loader: LoaderConfig{
			StrObf:           true,
			IATCamouflage:    true,
			CamouflageMask:   0x1234,
			IndirectSyscalls: true,
		},
	}
	// JSON
	jb, err := orig.Encode()
	if err != nil {
		t.Fatalf("json encode: %v", err)
	}
	pj, err := DecodeProfile(jb)
	if err != nil {
		t.Fatalf("json decode: %v", err)
	}
	if pj.Loader != orig.Loader {
		t.Fatalf("json round-trip mismatch: %+v != %+v", pj.Loader, orig.Loader)
	}
	// YAML
	yb, err := orig.EncodeYAML()
	if err != nil {
		t.Fatalf("yaml encode: %v", err)
	}
	py, err := DecodeProfileYAML(yb)
	if err != nil {
		t.Fatalf("yaml decode: %v", err)
	}
	if py.Loader != orig.Loader {
		t.Fatalf("yaml round-trip mismatch: %+v != %+v", py.Loader, orig.Loader)
	}
}

// TestLoaderConfigOmitEmpty confirms an unset loader block adds no operational
// keys to the serialized profile. Go's encoding/json never treats a struct as
// "empty", so the top-level `loader` key still renders as `{}` (exactly like the
// pre-existing `network: {}`); what matters for backward-compat is that none of
// the inner strobf/iat_camouflage/indirect_syscalls knobs leak in — they carry
// omitempty and must collapse when unset.
func TestLoaderConfigOmitEmpty(t *testing.T) {
	p := &Profile{Name: "empty"}
	jb, err := p.Encode()
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	for _, leak := range []string{"strobf", "iat_camouflage", "camouflage_mask", "indirect_syscalls"} {
		if strings.Contains(string(jb), leak) {
			t.Fatalf("unset loader knob %q leaked into JSON:\n%s", leak, jb)
		}
	}
}

// TestLoaderRestGapsReported verifies each loader knob emits an honest rest-gap
// naming itself and the "nim-loader BUILD-TIME only" scope, so an operator who
// sets a loader knob on a non-nim-loader profile is told it did nothing. The
// gaps must appear regardless of target OS (the loader PE is always Windows).
func TestLoaderRestGapsReported(t *testing.T) {
	p := &Profile{
		Name: "gaps",
		Loader: LoaderConfig{
			StrObf:           true,
			IATCamouflage:    true,
			IndirectSyscalls: true,
		},
	}
	for _, goos := range []string{"windows", "linux", "darwin"} {
		gaps := strings.Join(p.RestGaps(goos), "\n")
		for _, want := range []string{"loader.strobf", "loader.iat_camouflage", "loader.indirect_syscalls"} {
			if !strings.Contains(gaps, want) {
				t.Errorf("goos=%s: rest-gaps missing %q", goos, want)
			}
		}
		if !strings.Contains(gaps, "nim-loader") {
			t.Errorf("goos=%s: rest-gaps should scope loader knobs to nim-loader", goos)
		}
		if !strings.Contains(gaps, "COMPILE-VERIFIED ONLY") {
			t.Errorf("goos=%s: indirect_syscalls must be flagged COMPILE-VERIFIED ONLY", goos)
		}
	}
	// No loader knobs set → no loader gaps.
	clean := strings.Join((&Profile{Name: "clean"}).RestGaps("windows"), "\n")
	if strings.Contains(clean, "loader.") {
		t.Errorf("unset loader config should emit no loader rest-gaps, got:\n%s", clean)
	}
}
