package persistwire

// Conformance vectors for the persistence wire protocol: the descriptors and
// replies both sides of an install agree on.
//
// WHY THIS PACKAGE GETS VECTORS AT ALL. Everything here is pure — no host
// state, no filesystem, no clock — so a second implementation can be held to it
// completely, on any platform, including the Windows rows no host on this branch
// can run. And it has to be: an artefact descriptor is the ONLY record of where
// an install put something. A descriptor the two sides read differently is a
// `remove` that deletes the wrong thing or finds nothing at all.
//
// WHAT A PORT GETS WRONG HERE, which is what these vectors are chosen to catch:
//
//   - THE ARTEFACT CODEC IS DOUBLE BASE64, in a specific dialect: each string
//     field is base64url-encoded, the JSON array of those is marshalled, and
//     the result is base64url-encoded again. The alphabet is URL-safe (`-_`,
//     never `+/`), the encoding is RAW (no `=` padding) and it is STRICT
//     (non-zero trailing bits are refused on decode). A port using standard
//     base64 produces a descriptor that looks right and decodes to nothing.
//   - TWO FIELDS ARE `omitempty`. An empty `previous` and a false
//     `previous_existed` are ABSENT from the JSON, not present-and-empty — and
//     since the decoder refuses unknown fields, it does not refuse absent
//     ones. A port that always emitted them produces different bytes for the
//     same artefact.
//   - THE DECODER REFUSES UNKNOWN FIELDS AND TRAILING DATA. A descriptor that
//     arrived half-understood must never be acted on as if it were fully
//     understood, because what it is understood to say is where to delete.
//   - `validate` IS A THREE-STATE DISCIPLINE, not a pair of booleans. A slot
//     carrying a previous value but claiming nothing existed is REFUSED,
//     because revert could not then tell whether to delete the slot or restore
//     an empty value into it.
//   - EncodeProbeReply'S FIELD ORDER IS NOT ProbeLine'S. The struct declares
//     Name, Feasible, Reason, Risk; the wire carries name, feasible, RISK,
//     reason. A port that followed the declaration would swap RISK AND REASON,
//     and both are free-text, so nothing would fail loudly — an operator would
//     read a risk level where the reason should be.
//     (Named rather than "the last two": a positional reference into the list
//     above goes silently wrong the moment the list is reordered, which is
//     what `guardb_counts_test.go` on main exists to catch.)
//   - AN EMPTY SCAN MARKER TRAVELS AS `-`, and `-` decodes back to empty. A
//     port that sent the empty string would produce `marker=` with nothing
//     after it, which the reference's parser SKIPS — silently dropping the hit.
//
// Regenerate with: go test ./pkg/persistwire/ -run TestWireVectorsFileIsCurrent -update-wire

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"internal/sync-mesh/pkg/vectorcount"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
)

var updateWireVectors = flag.Bool("update-wire", false,
	"rewrite pkg/persistwire/testdata/persistwire-vectors.json from this implementation")

const wireVectorsPath = "testdata/persistwire-vectors.json"
const wireVectorsRustCopy = "../../core-rs/testdata/persistwire-vectors.json"

type wireVectorFile struct {
	Note       string            `json:"note"`
	Constants  map[string]any    `json:"constants"`
	Artefacts  []artefactVec     `json:"artefacts"`
	BadDecodes []badDecodeVec    `json:"artefact_decode_refusals"`
	Lines      []artefactLineVec `json:"artefact_lines"`
	Verdicts   []verdictVec      `json:"verdicts"`
	Locates    []locateVec       `json:"locate_replies"`
	Reverteds  []revertedVec     `json:"reverted_replies"`
	Probes     []probeReplyVec   `json:"probe_replies"`
	Scans      []scanLinesVec    `json:"scan_lines"`
	NoLocators []noLocatorsVec   `json:"no_locators_replies"`
}

// artefactVec pins one descriptor's exact wire string AND the JSON inside it,
// so a port that produced the right JSON with the wrong base64 dialect — or the
// reverse — fails on the half it got wrong.
type artefactVec struct {
	Name  string         `json:"name"`
	Items []artefactItem `json:"items"`
	JSON  string         `json:"inner_json"`
	Wire  string         `json:"wire"`
	Why   string         `json:"why"`
}

type artefactItem struct {
	Kind            string `json:"kind"`
	Locator         string `json:"locator"`
	Previous        string `json:"previous"`
	PreviousExisted bool   `json:"previous_existed"`
}

type badDecodeVec struct {
	Name string `json:"name"`
	Wire string `json:"wire"`
	Why  string `json:"why"`
}

type artefactLineVec struct {
	Name  string `json:"name"`
	Text  string `json:"text"`
	Found bool   `json:"found"`
	Why   string `json:"why"`
}

type verdictVec struct {
	Text    string `json:"text"`
	Verdict string `json:"verdict"`
	OK      bool   `json:"ok"`
	Why     string `json:"why"`
}

type locateVec struct {
	Name     string `json:"name"`
	Feasible bool   `json:"feasible"`
	Occupied bool   `json:"occupied"`
	Reason   string `json:"reason"`
	Wire     string `json:"wire"`
	Why      string `json:"why"`
}

type revertedVec struct {
	Key  string `json:"key"`
	Wire string `json:"wire"`
	Why  string `json:"why"`
}

type probeReplyVec struct {
	Name     string         `json:"name"`
	Platform string         `json:"platform"`
	Lines    []probeLineVec `json:"lines"`
	Wire     string         `json:"wire"`
	Why      string         `json:"why"`
}

type probeLineVec struct {
	Name     string `json:"name"`
	Feasible bool   `json:"feasible"`
	Reason   string `json:"reason"`
	Risk     string `json:"risk"`
}

type scanLinesVec struct {
	Name string       `json:"name"`
	Hits []scanHitVec `json:"hits"`
	Wire string       `json:"wire"`
	Back []scanHitVec `json:"parsed_back"`
	OK   bool         `json:"parsed_ok"`
	Why  string       `json:"why"`
}

type scanHitVec struct {
	Locator string `json:"locator"`
	Marker  string `json:"marker"`
}

type noLocatorsVec struct {
	Family string `json:"family"`
	Wire   string `json:"wire"`
	Why    string `json:"why"`
}

func toArtefacts(in []artefactItem) Artefacts {
	out := make(Artefacts, 0, len(in))
	for _, i := range in {
		out = append(out, Artefact{
			Kind:            ArtefactKind(i.Kind),
			Locator:         i.Locator,
			Previous:        i.Previous,
			PreviousExisted: i.PreviousExisted,
		})
	}
	return out
}

func buildWireVectors(t *testing.T) wireVectorFile {
	t.Helper()

	arts := []artefactVec{
		{
			Name:  "one-discrete",
			Items: []artefactItem{{Kind: "discrete", Locator: "/etc/x/y.service"}},
			Why: "the ordinary unit-file case. `previous` and `previous_existed` are ABSENT " +
				"from the inner JSON, not present-and-empty, because both carry omitempty",
		},
		{
			Name: "one-slot-with-previous",
			Items: []artefactItem{{
				Kind: "slot", Locator: "/home/op/.bashrc",
				Previous: "1\x00abc\x00'/x' &", PreviousExisted: true,
			}},
			Why: "a slot carrying what it replaced. THE PREVIOUS VALUE CONTAINS NUL BYTES — " +
				"the shell-profile family separates its own three fields with one — which " +
				"survives only because the field is base64url-encoded before it reaches JSON",
		},
		{
			Name: "slot-that-held-nothing",
			Items: []artefactItem{{
				Kind: "slot", Locator: "/k/v", PreviousExisted: true,
			}},
			Why: "THE DISTINCTION sha256 CANNOT CARRY: the slot existed and was empty. " +
				"`previous` is omitted and `previous_existed` is true, which is a legal " +
				"combination and tells revert to restore an empty value rather than delete",
		},
		{
			Name: "two-artefacts",
			Items: []artefactItem{
				{Kind: "discrete", Locator: "/a"},
				{Kind: "slot", Locator: "/b", Previous: "p", PreviousExisted: true},
			},
			Why: "one install can leave several things; the ORDER is preserved, because revert " +
				"acts on them in it",
		},
		{
			Name:  "locator-with-awkward-bytes",
			Items: []artefactItem{{Kind: "discrete", Locator: "/tmp/a b&c<d>\n\"e\""}},
			Why: "a locator is OPAQUE to this package: spaces, HTML characters, a newline and " +
				"quotes all survive, because it is base64url-encoded rather than escaped",
		},
		{
			Name:  "non-ascii-locator",
			Items: []artefactItem{{Kind: "discrete", Locator: "/tmp/Übergabe/ユニット.service"}},
			Why:   "and non-ASCII, for the same reason",
		},
	}
	for i := range arts {
		a := toArtefacts(arts[i].Items)
		arts[i].Wire = a.Encode()
		// The inner JSON, recovered by decoding the outer layer, so the vector
		// pins both halves of the double encoding independently.
		raw, err := bytesEnc.DecodeString(arts[i].Wire)
		if err != nil {
			t.Fatalf("%s: the encoder's own output is not base64url: %v", arts[i].Name, err)
		}
		arts[i].JSON = string(raw)

		// And it round-trips, which is the claim that matters most.
		back, err := DecodeArtefacts(arts[i].Wire)
		if err != nil {
			t.Fatalf("%s: round trip failed: %v", arts[i].Name, err)
		}
		if len(back) != len(a) {
			t.Fatalf("%s: round trip gave %d artefacts, not %d", arts[i].Name, len(back), len(a))
		}
		for j := range a {
			if back[j] != a[j] {
				t.Fatalf("%s: artefact %d round-tripped to %+v, not %+v",
					arts[i].Name, j, back[j], a[j])
			}
		}
	}

	bad := []badDecodeVec{
		{Name: "empty", Wire: "",
			Why: "an empty descriptor is an error, never an empty list: \"nothing to remove\" " +
				"and \"I could not read what to remove\" are different answers"},
		{Name: "not-base64url", Wire: "!!!!",
			Why: "outside the alphabet"},
		{Name: "standard-base64-alphabet", Wire: "W3sia2luZCI6ImRpc2NyZXRlIn1d+/==",
			Why: "THE DIALECT TRAP: `+`, `/` and `=` are standard base64 and are NOT in the " +
				"URL-safe raw alphabet. A port using encoding/base64's StdEncoding produces " +
				"a string shaped like this, which the reference refuses outright"},
		{Name: "padded", Wire: "W3sia2luZCI6ImRpc2NyZXRlIn1d=",
			Why: "RAW means no padding; a `=` is refused even with the right alphabet"},
		{Name: "not-json", Wire: "aGVsbG8",
			Why: "valid base64url over bytes that are not a JSON array"},
		{Name: "unknown-field", Wire: "",
			Why: "FILLED IN BELOW from a real encode, because the point is a descriptor that " +
				"is valid base64url AND valid JSON and still refused: the decoder disallows " +
				"unknown fields, so a newer sender's extra key is an error rather than " +
				"something quietly ignored"},
		{Name: "trailing-data", Wire: "",
			Why: "also filled in below: two JSON arrays back to back. The decoder requires EOF " +
				"after the list, so a descriptor with anything after it is refused"},
		{Name: "discrete-with-previous", Wire: "",
			Why: "a discrete artefact was CREATED, so it has nothing to restore; carrying a " +
				"previous value means the sender and this reader disagree about what it is"},
		{Name: "discrete-claiming-previous-existed", Wire: "",
			Why: "the same disagreement, in the boolean"},
		{Name: "slot-with-previous-but-not-existed", Wire: "",
			Why: "THE THREE-STATE RULE: revert could not tell whether to delete the slot or " +
				"restore an empty value into it, so the descriptor is refused rather than " +
				"guessed at"},
		{Name: "unknown-kind", Wire: "",
			Why: "neither discrete nor slot: the two are removed differently, so an unknown " +
				"kind has no safe default"},
		{Name: "no-locator", Wire: "",
			Why: "a descriptor with nothing to find is not a handle to anything"},
	}
	// The rows that need a real encode behind them, built by hand so the
	// refusals can be exercised at all — Encode cannot produce an invalid one.
	handBuilt := map[string]string{
		"unknown-field":                      `[{"kind":"discrete","locator":"L3g","surprise":1}]`,
		"trailing-data":                      `[{"kind":"discrete","locator":"L3g"}][]`,
		"discrete-with-previous":             `[{"kind":"discrete","locator":"L3g","previous":"cA"}]`,
		"discrete-claiming-previous-existed": `[{"kind":"discrete","locator":"L3g","previous_existed":true}]`,
		"slot-with-previous-but-not-existed": `[{"kind":"slot","locator":"L3g","previous":"cA"}]`,
		"unknown-kind":                       `[{"kind":"sideways","locator":"L3g"}]`,
		"no-locator":                         `[{"kind":"discrete","locator":""}]`,
	}
	for i := range bad {
		if inner, ok := handBuilt[bad[i].Name]; ok {
			bad[i].Wire = bytesEnc.EncodeToString([]byte(inner))
		}
		if _, err := DecodeArtefacts(bad[i].Wire); err == nil {
			t.Fatalf("decode refusal %q was ACCEPTED; the vector claims it is refused", bad[i].Name)
		}
	}

	good := Artefacts{{Kind: KindDiscrete, Locator: "/etc/x/y.service"}}
	lines := []artefactLineVec{
		{Name: "the-line-alone", Text: EncodeArtefactLine(good), Found: true,
			Why: "the ordinary success body's last line"},
		{Name: "after-a-success-sentence",
			Text:  "applied systemd-unit\n" + EncodeArtefactLine(good),
			Found: true,
			Why: "EVERY LINE IS SCANNED, so a caller that reads only the last line still gets " +
				"the descriptor and one that scans gets it too"},
		{Name: "folded-into-an-error",
			Text:  "persist apply systemd-unit: systemctl refused it\n" + EncodeArtefactLine(good),
			Found: true,
			Why: "THE REASON THE SCAN IS NOT ANCHORED. When apply fails AFTER writing " +
				"something real, the descriptor rides in the ERROR text — it is the only " +
				"record of what landed, and discarding it would leave an artefact nothing " +
				"will ever remove"},
		{Name: "indented", Text: "  " + EncodeArtefactLine(good), Found: true,
			Why: "each line is trimmed before the prefix is tested"},
		{Name: "no-line-at-all", Text: "applied systemd-unit", Found: false,
			Why: "and absence is reported rather than guessed"},
		{Name: "prefix-with-rubbish", Text: ArtefactLinePrefix + "!!!!", Found: false,
			Why: "a line that carries the prefix but does not decode is NOT a find: the scan " +
				"continues, so a malformed line cannot mask a good one later in the text"},
		{Name: "rubbish-then-good",
			Text:  ArtefactLinePrefix + "!!!!\n" + EncodeArtefactLine(good),
			Found: true,
			Why:   "which this row proves"},
	}
	for _, l := range lines {
		if _, ok := ParseArtefactLine(l.Text); ok != l.Found {
			t.Fatalf("artefact line %q: found=%v, the vector says %v", l.Name, ok, l.Found)
		}
	}

	verdicts := []verdictVec{
		{Verdict: string(VerdictPresent), OK: true, Why: "the artefact is still there"},
		{Verdict: string(VerdictAbsent), OK: true, Why: "it is gone"},
		{Verdict: string(VerdictUnknown), OK: true,
			Why: "A REAL ANSWER, not an error: a probe that could not look must not be read " +
				"as \"it is gone\", which would send the operator away believing a cleanup " +
				"succeeded"},
		{Text: "verdict=maybe", OK: false,
			Why: "a fourth word is refused rather than passed through"},
		{Text: "verdict=", OK: false, Why: "and so is an empty one"},
		{Text: "present", OK: false, Why: "the prefix is required"},
	}
	for i := range verdicts {
		if verdicts[i].Text == "" {
			verdicts[i].Text = EncodeVerdictReply(Verdict(verdicts[i].Verdict))
		}
		v, ok := ParseVerdictReply(verdicts[i].Text)
		if ok != verdicts[i].OK || (ok && string(v) != verdicts[i].Verdict) {
			t.Fatalf("verdict %q: got (%q,%v), the vector says (%q,%v)",
				verdicts[i].Text, v, ok, verdicts[i].Verdict, verdicts[i].OK)
		}
	}

	locates := []locateVec{
		{Name: "feasible-and-free", Feasible: true, Occupied: false, Reason: "unit dir creatable",
			Why: "the case an install may proceed in"},
		{Name: "feasible-but-taken", Feasible: true, Occupied: true, Reason: "a unit of that name exists",
			Why: "THE TWO FACTS ARE INDEPENDENT and never collapsed: a mechanism can be " +
				"available at a name that is already taken, and overwriting something " +
				"already on the host and then deleting it during cleanup is the worst " +
				"outcome this tool can produce"},
		{Name: "not-feasible", Feasible: false, Occupied: false, Reason: "requires root",
			Why: "…"},
		{Name: "empty-reason", Feasible: true, Occupied: false, Reason: "",
			Why: "the reason may be empty, and the line then ends with `reason=`"},
		{Name: "reason-with-spaces-and-equals", Feasible: true, Occupied: false,
			Reason: "because x=1 and occupied=maybe",
			Why: "THE REASON IS THE REST OF THE LINE and is never escaped, so it may contain " +
				"spaces and even the other fields' own prefixes — the parser cuts on the " +
				"FIRST occurrence of each separator, so this still reads back correctly"},
	}
	for i := range locates {
		locates[i].Wire = EncodeLocateReply(locates[i].Feasible, locates[i].Occupied, locates[i].Reason)
		f, o, r, ok := ParseLocateReply(locates[i].Wire)
		if !ok || f != locates[i].Feasible || o != locates[i].Occupied || r != locates[i].Reason {
			t.Fatalf("locate %q: round trip gave (%v,%v,%q,%v)", locates[i].Name, f, o, r, ok)
		}
	}

	reverteds := []revertedVec{
		{Key: "systemd-unit", Why: "the ordinary reply"},
		{Key: "shell-profile", Why: "…"},
	}
	for i := range reverteds {
		reverteds[i].Wire = EncodeRevertedReply(reverteds[i].Key)
		k, ok := ParseRevertedReply(reverteds[i].Wire)
		if !ok || k != reverteds[i].Key {
			t.Fatalf("reverted %q: round trip gave (%q,%v)", reverteds[i].Key, k, ok)
		}
	}

	probes := []probeReplyVec{
		{
			Name: "platform-and-two-lines", Platform: "linux",
			Lines: []probeLineVec{
				{Name: "systemd-user", Feasible: true, Reason: "unit dir creatable", Risk: "low"},
				{Name: "rc-local", Feasible: false, Reason: "requires root", Risk: "high"},
			},
			Why: "THE FIELD ORDER ON THE WIRE IS name, feasible, RISK, reason — NOT the " +
				"struct's Name, Feasible, Reason, Risk. Both of the last two are free text, " +
				"so a port that followed the declaration would fail nothing loudly and an " +
				"operator would read a risk level where the reason belongs. Tab-separated",
		},
		{
			Name: "no-platform", Platform: "",
			Lines: []probeLineVec{{Name: "x", Feasible: true, Reason: "r", Risk: "low"}},
			Why:   "an empty platform OMITS the `platform=` line entirely rather than sending an empty one",
		},
		{
			Name: "no-lines", Platform: "linux", Lines: nil,
			Why: "a platform with no techniques is the platform line alone",
		},
		{
			Name: "reason-with-a-tab", Platform: "linux",
			Lines: []probeLineVec{{Name: "x", Feasible: true, Reason: "a\tb", Risk: "low"}},
			Why: "A KNOWN HAZARD, recorded rather than hidden: the separator is a TAB and the " +
				"reason is not escaped, so a reason containing one produces a line with more " +
				"fields than the format has. Measured here so a port knows the reference does " +
				"not escape it either — the catalogue's own reasons contain none",
		},
	}
	for i := range probes {
		pl := make([]ProbeLine, 0, len(probes[i].Lines))
		for _, l := range probes[i].Lines {
			pl = append(pl, ProbeLine{Name: l.Name, Feasible: l.Feasible, Reason: l.Reason, Risk: l.Risk})
		}
		probes[i].Wire = EncodeProbeReply(probes[i].Platform, pl)
	}

	scans := []scanLinesVec{
		{
			Name: "two-hits-one-marked",
			Hits: []scanHitVec{
				{Locator: "/etc/systemd/system/a.service", Marker: "0123456789abcdef"},
				{Locator: "/etc/systemd/system/b.service", Marker: ""},
			},
			Why: "AN EMPTY MARKER TRAVELS AS `-`, and decodes back to empty. A port that sent " +
				"the empty string would produce `marker=` with nothing after it, which the " +
				"reference's parser SKIPS — silently dropping the hit, so a third party's " +
				"artefact would vanish from the report rather than being listed as unmarked",
		},
		{
			Name: "no-hits", Hits: nil,
			Why: "an empty list encodes to the empty string, and parses back as not-ok — which " +
				"is why a family with nothing to report sends NoLocatorsFoundReply instead",
		},
		{
			Name: "marker-with-a-space",
			Hits: []scanHitVec{{Locator: "/x", Marker: "not a marker"}},
			Why: "A KNOWN ASYMMETRY, measured: the encoder writes it and the PARSER SKIPS it, " +
				"because a marker containing a space cannot be told from the start of another " +
				"field. The round trip therefore loses this hit. Recorded rather than " +
				"smoothed over, because real markers are 16 hex characters and a port that " +
				"made the parser lenient would read a corrupted line as a hit",
		},
	}
	for i := range scans {
		hits := make([]ScanHit, 0, len(scans[i].Hits))
		for _, h := range scans[i].Hits {
			hits = append(hits, ScanHit{Locator: h.Locator, Marker: h.Marker})
		}
		scans[i].Wire = EncodeScanLines(hits)
		back, ok := ParseScanLines(scans[i].Wire)
		scans[i].OK = ok
		scans[i].Back = nil
		for _, h := range back {
			scans[i].Back = append(scans[i].Back, scanHitVec{Locator: h.Locator, Marker: h.Marker})
		}
	}

	noLocators := []noLocatorsVec{
		{Family: "systemd-unit", Why: "the reply when a scan found nothing at all"},
		{Family: "shell-profile", Why: "…"},
	}
	for i := range noLocators {
		noLocators[i].Wire = NoLocatorsFoundReply(noLocators[i].Family)
	}

	return wireVectorFile{
		Note: "Conformance vectors for pkg/persistwire: the artefact descriptors and replies " +
			"both sides of a persistence install agree on. " +
			"NORMATIVE: an implementation is correct when it encodes every `artefacts` row to " +
			"the same `wire` string with the same `inner_json` inside it, REFUSES every " +
			"`artefact_decode_refusals` row, finds a descriptor in exactly the " +
			"`artefact_lines` rows marked found, and renders every `verdicts`, " +
			"`locate_replies`, `reverted_replies`, `probe_replies`, `scan_lines` and " +
			"`no_locators_replies` row byte for byte. " +
			"EVERYTHING HERE IS PURE — no host state, no filesystem, no clock — so it is " +
			"checkable on any platform, which is why this file carries its own full coverage " +
			"rather than relying on a live run. " +
			"AN ARTEFACT DESCRIPTOR IS THE ONLY RECORD of where an install put something, so " +
			"a descriptor the two sides read differently is a `remove` that deletes the wrong " +
			"thing or finds nothing. " +
			"THE CODEC IS DOUBLE BASE64: each string field is base64url-encoded, the JSON " +
			"array of those is marshalled, and the result is base64url-encoded again. The " +
			"alphabet is URL-safe (`-_`, never `+/`), the encoding is RAW (no `=` padding) " +
			"and STRICT (non-zero trailing bits refused). A port using StdEncoding produces " +
			"a descriptor shaped like `standard-base64-alphabet`, which is refused outright. " +
			"TWO FIELDS CARRY omitempty: an empty `previous` and a false `previous_existed` " +
			"are ABSENT from the inner JSON, not present-and-empty. " +
			"THE DECODER REFUSES UNKNOWN FIELDS AND ANY DATA AFTER THE LIST, because a " +
			"descriptor that arrived half-understood must never be acted on as if it were " +
			"fully understood — what it is understood to say is where to delete. " +
			"`validate` IS A THREE-STATE DISCIPLINE: a slot carrying a previous value while " +
			"claiming nothing existed is refused, since revert could not tell whether to " +
			"delete the slot or restore an empty value into it. `slot-that-held-nothing` is " +
			"the legal shape of that distinction. " +
			"EncodeProbeReply'S WIRE ORDER IS name, feasible, RISK, reason — NOT ProbeLine's " +
			"declaration order of Name, Feasible, Reason, Risk. Both of the last two are free " +
			"text, so a port that followed the declaration would fail nothing loudly and an " +
			"operator would read a risk level where the reason belongs. " +
			"AN EMPTY SCAN MARKER TRAVELS AS `-`: sending the empty string produces `marker=` " +
			"with nothing after it, which the reference's parser SKIPS, dropping the hit. " +
			"TWO KNOWN HAZARDS ARE MEASURED RATHER THAN HIDDEN — a probe reason containing a " +
			"TAB produces a line with more fields than the format has, and a scan marker " +
			"containing a SPACE is written by the encoder and skipped by the parser, so that " +
			"round trip loses the hit. Neither is escaped by the reference, and a port that " +
			"tightened either would diverge. " +
			"ONE KNOWN DIVERGENCE IS DISCLOSED RATHER THAN HIDDEN: a locator whose decoded " +
			"bytes are NOT VALID UTF-8. A Go string is a byte string, so this reference " +
			"ACCEPTS it and carries the bytes through — measured 2026-12-08: " +
			"`/tmp/` + 0xFF 0xFE decodes to a seven-byte locator. The Rust core REFUSES the " +
			"descriptor instead, because a `String` cannot hold those bytes and the " +
			"alternative it had was `from_utf8_lossy`, which replaces the byte with U+FFFD " +
			"and says nothing — and the locator IS THE PATH REVERT DELETES, so a mangled one " +
			"produced NotFound, was ignored, and `revert` reported success with the artefact " +
			"still on disk. Refusing is the direction `wireArtefact`'s own doc demands (\"a " +
			"lossy encoding would have revert restore a mangled value and report success\"), " +
			"and it is still a divergence: a Rust peer will refuse a descriptor a Go peer " +
			"wrote. No `artefact_decode_refusals` row can express it, because this side does " +
			"not refuse it. " +
			"WHAT THIS FILE DOES NOT DEFINE: what any locator MEANS, which is opaque to this " +
			"package by design; the technique catalogue, which lives console-side and must " +
			"never be imported here; and the parse side of the probe reply, which the console " +
			"owns. " +
			"Regenerate with: go test ./pkg/persistwire/ -run TestWireVectorsFileIsCurrent -update-wire",
		Constants: map[string]any{
			"base64_alphabet":         "url-safe (-_)",
			"base64_padding":          false,
			"base64_strict":           true,
			"double_encoded":          true,
			"decoder_allows_unknown":  false,
			"decoder_allows_trailing": false,
			"artefact_line_prefix":    ArtefactLinePrefix,
			"kinds":                   []string{string(KindDiscrete), string(KindSlot)},
			"verdicts":                []string{string(VerdictPresent), string(VerdictAbsent), string(VerdictUnknown)},
			"verdict_prefix":          "verdict=",
			"reverted_prefix":         "reverted ",
			"probe_line_prefix":       probeLinePrefix,
			"probe_platform_prefix":   probePlatformPrefix,
			"probe_wire_field_order":  []string{"name", "feasible", "risk", "reason"},
			"probe_field_separator":   "\t",
			"scan_line_prefix":        scanLinePrefix,
			"scan_marker_separator":   scanLineMarkerSep,
			"scan_empty_marker":       "-",
			"proxy_marker_section":    ProxyMarkerSection,
			"darwin_forward_prefix":   DarwinForwardPrefix,
			"omitempty_fields":        []string{"previous", "previous_existed"},
		},
		Artefacts:  arts,
		BadDecodes: bad,
		Lines:      lines,
		Verdicts:   verdicts,
		Locates:    locates,
		Reverteds:  reverteds,
		Probes:     probes,
		Scans:      scans,
		NoLocators: noLocators,
	}
}

func TestWireVectorsFileIsCurrent(t *testing.T) {
	enc, err := json.MarshalIndent(buildWireVectors(t), "", "  ")
	if err != nil {
		t.Fatalf("encoding the wire vectors: %v", err)
	}
	enc = append(enc, '\n')

	if *updateWireVectors {
		if err := os.MkdirAll(filepath.Dir(wireVectorsPath), 0o755); err != nil {
			t.Fatalf("mkdir testdata: %v", err)
		}
		if err := os.WriteFile(wireVectorsPath, enc, 0o644); err != nil {
			t.Fatalf("writing the wire vectors: %v", err)
		}
		t.Logf("wrote %s (%d bytes); now: cp %s %s",
			wireVectorsPath, len(enc), wireVectorsPath, wireVectorsRustCopy)
		return
	}

	have, err := os.ReadFile(wireVectorsPath)
	if err != nil {
		t.Fatalf("reading %s: %v — regenerate with -update-wire", wireVectorsPath, err)
	}
	if !bytes.Equal(have, enc) {
		t.Errorf("%s is stale. Regenerate with: go test ./pkg/persistwire/ -run TestWireVectorsFileIsCurrent -update-wire",
			wireVectorsPath)
	}
}

// TestWireVectorsAreSatisfiedByThisImplementation replays the committed file.
func TestWireVectorsAreSatisfiedByThisImplementation(t *testing.T) {
	raw, err := os.ReadFile(wireVectorsPath)
	if err != nil {
		t.Fatalf("reading %s: %v", wireVectorsPath, err)
	}
	var vf wireVectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("parsing %s: %v", wireVectorsPath, err)
	}
	// THE EXPECTATION EXISTS ONCE PER ROW, and the message is generated from
	// the rows that drifted (review A-M7): this guard used to write every
	// count twice, in the condition and in the prose, so the two could
	// disagree -- and in six of twenty-three sites they did.
	if msg := vectorcount.Mismatch(wireVectorsPath, []vectorcount.Row{
		{What: "artefacts", Got: len(vf.Artefacts), Want: 6},
		{What: "artefact_decode_refusals", Got: len(vf.BadDecodes), Want: 12},
		{What: "lines", Got: len(vf.Lines), Want: 7},
		{What: "verdicts", Got: len(vf.Verdicts), Want: 6},
		{What: "locate_replies", Got: len(vf.Locates), Want: 5},
		{What: "probe_replies", Got: len(vf.Probes), Want: 4},
		{What: "scan_lines", Got: len(vf.Scans), Want: 3},
	}); msg != "" {
		t.Fatal(msg)
	}

	for _, a := range vf.Artefacts {
		got := toArtefacts(a.Items).Encode()
		if got != a.Wire {
			t.Errorf("artefacts/%s: %q, the file says %q. %s", a.Name, got, a.Wire, a.Why)
			continue
		}
		inner, err := bytesEnc.DecodeString(got)
		if err != nil {
			t.Errorf("artefacts/%s: own output not base64url: %v", a.Name, err)
			continue
		}
		if string(inner) != a.JSON {
			t.Errorf("artefacts/%s inner JSON: %s, the file says %s. %s",
				a.Name, inner, a.JSON, a.Why)
		}
	}

	for _, b := range vf.BadDecodes {
		if _, err := DecodeArtefacts(b.Wire); err == nil {
			t.Errorf("artefact_decode_refusals/%s was ACCEPTED. %s", b.Name, b.Why)
		}
	}

	for _, l := range vf.Lines {
		if _, ok := ParseArtefactLine(l.Text); ok != l.Found {
			t.Errorf("artefact_lines/%s: found=%v, the file says %v. %s", l.Name, ok, l.Found, l.Why)
		}
	}

	for _, v := range vf.Verdicts {
		got, ok := ParseVerdictReply(v.Text)
		if ok != v.OK || (ok && string(got) != v.Verdict) {
			t.Errorf("verdicts/%q: (%q,%v), the file says (%q,%v). %s",
				v.Text, got, ok, v.Verdict, v.OK, v.Why)
		}
	}

	for _, l := range vf.Locates {
		if got := EncodeLocateReply(l.Feasible, l.Occupied, l.Reason); got != l.Wire {
			t.Errorf("locate_replies/%s: %q, the file says %q. %s", l.Name, got, l.Wire, l.Why)
		}
	}

	for _, r := range vf.Reverteds {
		if got := EncodeRevertedReply(r.Key); got != r.Wire {
			t.Errorf("reverted_replies/%s: %q, the file says %q", r.Key, got, r.Wire)
		}
	}

	for _, p := range vf.Probes {
		pl := make([]ProbeLine, 0, len(p.Lines))
		for _, l := range p.Lines {
			pl = append(pl, ProbeLine{Name: l.Name, Feasible: l.Feasible, Reason: l.Reason, Risk: l.Risk})
		}
		if got := EncodeProbeReply(p.Platform, pl); got != p.Wire {
			t.Errorf("probe_replies/%s:\n  got  %q\n  file %q\n  %s", p.Name, got, p.Wire, p.Why)
		}
	}

	for _, s := range vf.Scans {
		hits := make([]ScanHit, 0, len(s.Hits))
		for _, h := range s.Hits {
			hits = append(hits, ScanHit{Locator: h.Locator, Marker: h.Marker})
		}
		got := EncodeScanLines(hits)
		if got != s.Wire {
			t.Errorf("scan_lines/%s: %q, the file says %q. %s", s.Name, got, s.Wire, s.Why)
			continue
		}
		back, ok := ParseScanLines(got)
		if ok != s.OK {
			t.Errorf("scan_lines/%s: parsed_ok=%v, the file says %v. %s", s.Name, ok, s.OK, s.Why)
		}
		if len(back) != len(s.Back) {
			t.Errorf("scan_lines/%s: parsed back %d hits, the file says %d. %s",
				s.Name, len(back), len(s.Back), s.Why)
			continue
		}
		for i := range back {
			if back[i].Locator != s.Back[i].Locator || back[i].Marker != s.Back[i].Marker {
				t.Errorf("scan_lines/%s hit %d: %+v, the file says %+v", s.Name, i, back[i], s.Back[i])
			}
		}
	}

	for _, n := range vf.NoLocators {
		if got := NoLocatorsFoundReply(n.Family); got != n.Wire {
			t.Errorf("no_locators_replies/%s: %q, the file says %q", n.Family, got, n.Wire)
		}
	}
}

// TestTheProbeWireOrderIsNotTheStructOrder states the trap as its own claim.
// Both of the last two fields are free text, so a port that followed the
// declaration would produce a line that parses and means something else.
func TestTheProbeWireOrderIsNotTheStructOrder(t *testing.T) {
	line := EncodeProbeReply("", []ProbeLine{{
		Name: "n", Feasible: true, Reason: "REASON", Risk: "RISK",
	}})
	fields := strings.Split(strings.TrimPrefix(line, probeLinePrefix), "\t")
	if len(fields) != 4 {
		t.Fatalf("a probe line has %d tab-separated fields, not 4: %q", len(fields), line)
	}
	if fields[2] != "RISK" || fields[3] != "REASON" {
		t.Errorf("the wire order is name, feasible, %q, %q; it must be name, feasible, "+
			"RISK, reason — ProbeLine declares Reason BEFORE Risk, and following the "+
			"declaration swaps two free-text fields with nothing failing",
			fields[2], fields[3])
	}
}

// The byte-identity guard for this file's Rust copy lives in ONE table now,
// docs/vectorcopies_test.go, together with the twenty-nine others and a check
// that the table names every vectors file the crate carries. Twenty-nine
// hand-written copies of this guard could not notice the thirtieth file, which
// is how persist-facts-vectors.json went unguarded.

// THE ONE DIVERGENCE THE VECTORS CANNOT CARRY AS A ROW, tied to both halves.
//
// A locator whose decoded bytes are not valid UTF-8: this side ACCEPTS it,
// because a Go string is a byte string, and the Rust core REFUSES the whole
// descriptor, because a `String` cannot hold those bytes and its only
// alternative was `from_utf8_lossy` — which replaces the byte with U+FFFD and
// says nothing, while the locator IS THE PATH REVERT DELETES. A mangled one
// produced NotFound, was ignored, and `revert` reported success with the
// artefact still on disk.
//
// NO `artefact_decode_refusals` ROW CAN EXPRESS IT, because the row would assert
// that this reference refuses, and it does not. So the disclosure is in the
// note, and this test is what keeps the note true: it measures what this side
// actually does and requires the note to say so. The Rust half has its own
// reader, `a_locator_that_is_not_utf8_is_refused_rather_than_mangled`.
//
// If this side is ever changed to refuse as well, the first assertion fails and
// the note has to be rewritten rather than left standing — a stale "the two
// sides diverge here" would send someone hunting an interop bug that is gone.
// Review A-I9, 2026-12-08.
func TestTheNonUTF8LocatorDivergenceIsMeasuredAndDisclosed(t *testing.T) {
	b64 := base64.RawURLEncoding
	bad := b64.EncodeToString([]byte{'/', 't', 'm', 'p', '/', 0xFF, 0xFE})
	inner := fmt.Sprintf(
		`[{"kind":"discrete","locator":%q,"previous":"","previous_existed":false}]`, bad)
	wire := b64.EncodeToString([]byte(inner))

	arts, err := DecodeArtefacts(wire)
	if err != nil {
		t.Fatalf("this reference now REFUSES a non-UTF-8 locator (%v). That is very likely an "+
			"improvement, and the vectors' note still tells a reader the two sides diverge "+
			"here — rewrite it, or someone will hunt an interop bug that no longer exists", err)
	}
	if len(arts) != 1 {
		t.Fatalf("decoded %d artefacts, want 1", len(arts))
	}
	got := []byte(arts[0].Locator)
	want := []byte{'/', 't', 'm', 'p', '/', 0xFF, 0xFE}
	if !bytes.Equal(got, want) {
		t.Errorf("the locator came back as %v, want %v. The point of the double base64 is "+
			"that the bytes survive; if they do not, the divergence the note describes is "+
			"not the one that exists", got, want)
	}
	if utf8.Valid(got) {
		t.Errorf("the probe's own fixture is valid UTF-8 (%q), so this test is measuring "+
			"nothing", got)
	}

	raw, rerr := os.ReadFile(wireVectorsPath)
	if rerr != nil {
		t.Fatalf("reading %s: %v", wireVectorsPath, rerr)
	}
	var vf struct {
		Note string `json:"note"`
	}
	if uerr := json.Unmarshal(raw, &vf); uerr != nil {
		t.Fatalf("parsing %s: %v", wireVectorsPath, uerr)
	}
	for _, want := range []string{"NOT VALID UTF-8", "ACCEPTS it", "Rust core REFUSES"} {
		if !strings.Contains(vf.Note, want) {
			t.Errorf("the note no longer says %q. It is the only channel this divergence has: "+
				"no row can carry it, because a row would assert that this side refuses", want)
		}
	}
}
