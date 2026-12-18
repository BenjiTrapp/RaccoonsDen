package main

// THE TRANSPORT NAME `info` REPORTS IS THE TOKEN -transport ACCEPTS.
//
// transportNameOf reverses transportNamesByFlag instead of carrying a second
// list, because a second list drifts and the symptom is nasty: `info` would
// name a transport that -transport then rejects — a report that reads
// authoritative and is wrong, which is worse than no report.
//
// Reversing a map is only well-defined while the forward table is injective.
// It is, today; the first test here is what makes that a guarantee rather than
// a coincidence, because map iteration order would otherwise make the answer
// vary from run to run.

import "testing"

func TestEveryTransportModeHasExactlyOneName(t *testing.T) {
	seen := map[int]string{}
	for name, mode := range transportNamesByFlag {
		if prev, dup := seen[int(mode)]; dup {
			t.Errorf("mode %v is named both %q and %q; transportNameOf would then "+
				"answer whichever the map happened to yield first", mode, prev, name)
		}
		seen[int(mode)] = name
	}
}

func TestTheReportedNameRoundTripsThroughTheFlagParser(t *testing.T) {
	for name := range transportNamesByFlag {
		mode, err := parseTransport(name)
		if err != nil {
			t.Fatalf("parseTransport(%q): %v", name, err)
		}
		got := transportNameOf(mode)
		if got == "" {
			t.Errorf("mode for %q has no reported name", name)
			continue
		}
		// The round trip has to land on the SAME mode. It need not land on the
		// same spelling — nothing promises that — but a name that parses to a
		// different transport would be a lie in the report.
		back, err := parseTransport(got)
		if err != nil {
			t.Errorf("info would report %q, which -transport rejects: %v", got, err)
			continue
		}
		if back != mode {
			t.Errorf("%q is reported as %q, which parses back to a different transport", name, got)
		}
	}
}

// An unknown mode must come back EMPTY, not as a plausible-looking default:
// linkLines() drops both lines on an empty transport, which is the honest
// answer for a mode nobody named.
func TestAnUnknownModeIsReportedAsNothing(t *testing.T) {
	if got := transportNameOf(^0); got != "" {
		t.Errorf("an unknown transport mode reported itself as %q", got)
	}
}
