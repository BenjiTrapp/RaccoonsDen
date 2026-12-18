// Package inflate sizes an initial-access artefact past a scanner's file-size
// cap (T1027.001, Obfuscated/Compressed Files: Binary Padding).
//
// WHY THIS IS A REAL TECHNIQUE AND NOT A TRICK. Many scanners — mail gateways,
// proxies, and some EDR on-access paths — skip files above a configured size,
// because hashing and unpacking a 300 MB attachment on every open is a
// performance decision somebody had to make. An artefact that is otherwise
// identical but larger than that threshold is simply not looked at. Nothing
// about the payload changes, which is exactly why it is cheap and why it is
// worth having as an OPTION on artefacts this project already builds rather
// than as a new artefact of its own.
//
// WHERE THE PADDING GOES IS THE FORMAT'S DECISION, NOT THIS PACKAGE'S. A filler
// FILE inside a container is visible to the victim, who is about to look at a
// mounted drive — so the containers grow their declared VOLUME instead, and the
// slack is unallocated space. This package only answers the two questions both
// of them share: how many bytes, and what the bytes are.
//
// HONEST LIMITS, and they decide which mode to pick:
//
//   - Padding does NOT make a payload less detectable. A scanner that looks at
//     the file still sees everything it saw before. This buys the chance of not
//     being looked at, and nothing else.
//   - A size cap is a CONFIGURATION. It differs per product and per tenant, and
//     a threshold nobody told you is a guess. 10 MB is a common default in the
//     tools whose docs state one; it is not a law.
//   - Zero padding is nearly free to transfer (every transport compresses it
//     away) and is still large on disk — but a gateway that DECOMPRESSES an
//     archive to scan it will reconstitute the whole thing, so against an
//     unpacking scanner the saving is the attacker's bandwidth, not the
//     detection surface.
//   - Random padding is large everywhere, including on the wire and in the
//     operator's own upload. It defeats the unpacking case at that cost.
package inflate

import (
	"crypto/rand"
	"fmt"
	"strconv"
	"strings"
)

// Mode is what the padding bytes are.
type Mode string

const (
	// ModeZero pads with 0x00. Cheap to transfer, large on disk. The default,
	// because an operator who has not thought about compression is better served
	// by the small upload than by the stronger-but-costly option.
	ModeZero Mode = "zero"
	// ModeRandom pads with cryptographically random bytes, which no transport or
	// archive can compress away — so the artefact is large on the wire too.
	ModeRandom Mode = "random"
)

// MaxBytes caps a single inflation at 512 MiB.
//
// Not a technical limit: the artefact is assembled IN MEMORY in this process,
// which is the operator's own console. A typo of "10000" instead of "10" should
// not take the console down, and a cap with a number in it is easier to argue
// with than an out-of-memory kill.
const MaxBytes int64 = 512 << 20

// Modes lists the padding kinds for a UI, with the reason each exists.
func Modes() []struct{ Key, Label, Note string } {
	return []struct{ Key, Label, Note string }{
		{string(ModeZero), "zeros — cheap to transfer",
			"Nearly free on the wire: every transport and archive compresses a run of zeros away, " +
				"while the artefact is still full size on disk. The catch is a gateway that UNPACKS " +
				"an archive to scan it — that reconstitutes the whole thing, so against an unpacking " +
				"scanner this saves your bandwidth rather than the detection surface."},
		{string(ModeRandom), "random — large everywhere",
			"Incompressible, so the size survives archiving and HTTP compression and the unpacking " +
				"case is covered too. Paid for in full by the operator: a 100 MB artefact is a " +
				"100 MB upload and a 100 MB download for the victim, which is itself conspicuous " +
				"on a slow link."},
	}
}

// Notes is the honesty surface, for a card's rest-gaps list.
func Notes() []string {
	return []string{
		"Padding does NOT make the payload less detectable — a scanner that still looks at the file sees exactly what it saw before. The only thing bought is the chance of not being looked at.",
		"A size cap is a CONFIGURATION, not a property of a product: it differs per vendor and per tenant, and a threshold nobody told you is a guess. 10 MB is a common documented default; it is not a law.",
		"An artefact large enough to be skipped by a scanner is also large enough to be noticed by a person. A 200 MB 'invoice' is its own tell.",
		"Zero padding is compressed away in transit, so against a gateway that unpacks and scans, only the operator's bandwidth is saved. Random padding covers that case and costs the victim the download.",
	}
}

// Parse reads a human size: "10", "10MB", "10 MiB", "512k".
//
// A BARE NUMBER MEANS MEGABYTES, which is the one guess in here and is made
// because every published write-up of this technique states its thresholds in
// megabytes. An operator who types "10" means 10 MB, not ten bytes, and
// silently building a ten-byte pad would look like the option did nothing.
func Parse(s string) (int64, error) {
	s = strings.TrimSpace(strings.ToLower(s))
	if s == "" || s == "0" {
		return 0, nil
	}
	mult := int64(1 << 20) // bare number => MiB
	for _, suf := range []struct {
		s string
		m int64
	}{
		{"gib", 1 << 30}, {"gb", 1 << 30}, {"g", 1 << 30},
		{"mib", 1 << 20}, {"mb", 1 << 20}, {"m", 1 << 20},
		{"kib", 1 << 10}, {"kb", 1 << 10}, {"k", 1 << 10},
		{"b", 1},
	} {
		if strings.HasSuffix(s, suf.s) {
			s, mult = strings.TrimSpace(strings.TrimSuffix(s, suf.s)), suf.m
			break
		}
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return 0, fmt.Errorf("inflate: %q is not a size", s)
	}
	if v < 0 {
		return 0, fmt.Errorf("inflate: negative size %q", s)
	}
	n := int64(v * float64(mult))
	if n > MaxBytes {
		return 0, fmt.Errorf("inflate: %s is over the %d MiB cap — the artefact is assembled in "+
			"memory in the console process", s, MaxBytes>>20)
	}
	return n, nil
}

// Bytes returns n padding bytes of the given mode.
//
// Allocated in one slice on purpose: every caller writes it into an image it is
// already holding whole, so streaming would add a second code path for no
// benefit while the first one is the one that has to be right.
func Bytes(n int64, m Mode) ([]byte, error) {
	if n <= 0 {
		return nil, nil
	}
	if n > MaxBytes {
		return nil, fmt.Errorf("inflate: %d bytes is over the %d MiB cap", n, MaxBytes>>20)
	}
	b := make([]byte, n)
	switch Mode(strings.ToLower(string(m))) {
	case ModeRandom:
		if _, err := rand.Read(b); err != nil {
			return nil, fmt.Errorf("inflate: random padding: %w", err)
		}
	case ModeZero, "":
		// make() already zeroed it.
	default:
		return nil, fmt.Errorf("inflate: unknown padding mode %q", m)
	}
	return b, nil
}
