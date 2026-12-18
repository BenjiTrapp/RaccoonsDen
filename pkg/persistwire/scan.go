package persistwire

import (
	"fmt"
	"strings"
)

// ScanHit is one locator `persist scan` found on a host, with any
// engagement marker recovered from it. It is the WIRE shape both ends of
// that verb agree on — the implant's scan renders it, the console's
// discover reads it back — kept here rather than as two private copies for
// the same reason Artefact is: pkg/persist must never be imported from
// pkg/command, so one codec has to serve both sides (the R30 precedent
// EncodeArtefactLine/ParseArtefactLine already set for apply's artefact
// line).
type ScanHit struct {
	Locator string
	Marker  string // "" when no marker was found on the artefact
}

// EncodeScanLines renders hits the way `persist scan`'s reply does: one
// "locator=... marker=..." line per hit, newline-joined with no trailing
// newline, "-" standing in for an absent marker so the line never has a
// blank trailing field. It is the ONE renderer persistScanVerb's two reply
// shapes use — the plain success body, and the error text when a
// family's scan partially failed (Ruling R48; persistScanVerb carries the
// full reasoning) — so those two shapes cannot drift apart from each
// other.
func EncodeScanLines(hits []ScanHit) string {
	lines := make([]string, len(hits))
	for i, h := range hits {
		marker := h.Marker
		if marker == "" {
			marker = "-"
		}
		lines[i] = fmt.Sprintf("locator=%s marker=%s", h.Locator, marker)
	}
	return strings.Join(lines, "\n")
}

// scanLinePrefix and scanLineMarkerSep delimit one such line: "locator="
// up to " marker=". Plain string operations read them, rather than a
// regexp, which keeps this file's one format string free of a backslash
// and is simpler code besides.
const (
	scanLinePrefix    = "locator="
	scanLineMarkerSep = " marker="
)

// ParseScanLines is EncodeScanLines' inverse, built to recover hits from
// EITHER of persistScanVerb's reply shapes — ParseArtefactLine's own
// reasoning (R30): the plain success body, or an error's text with R48's
// folded hits. It walks every line, because folded hits are not
// necessarily the only line in the string, and returns every line that
// parses. ok is false only when none do — "no hit could be recovered from
// this text", not a parse error to paper over.
//
// Locator and marker are read up to the next space, which is also how the
// renderer leaves them: a locator holding a literal space is not
// something either producer of a scan hit (a unit path, a dotfile path)
// has reason to use, and this format would not round-trip one if it did —
// a deliberate tradeoff, unlike Artefact's own base64-wrapped Locator,
// because a scan line is read by eye on an operator's screen far more
// often than an artefact descriptor ever is.
func ParseScanLines(s string) (hits []ScanHit, ok bool) {
	for _, line := range strings.Split(s, "\n") {
		rest, hasLocator := strings.CutPrefix(strings.TrimSpace(line), scanLinePrefix)
		if !hasLocator {
			continue
		}
		locator, marker, hasMarker := strings.Cut(rest, scanLineMarkerSep)
		if !hasMarker || locator == "" || marker == "" || strings.Contains(marker, " ") {
			continue
		}
		if marker == "-" {
			marker = ""
		}
		hits = append(hits, ScanHit{Locator: locator, Marker: marker})
	}
	return hits, len(hits) > 0
}

// NoLocatorsFoundReply is the reply `persist scan` gives for a family
// with nothing to report — the one success-path reply that carries no
// "locator=" line at all, so it has to be recognised by its own exact
// text rather than by ParseScanLines. It lives here, beside the codec,
// for the same reason EncodeScanLines/ParseScanLines do: a sentinel kept
// as a separate hardcoded copy on each side of the wire is exactly how
// the two sides come to disagree (R30), and if they ever did, a clean
// family would stop being recognised as clean and start reading as a
// scan this reader could not understand.
func NoLocatorsFoundReply(family string) string {
	return "no " + family + " locators found"
}
