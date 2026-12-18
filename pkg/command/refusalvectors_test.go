package command

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/buildtag"
	"slices"
)

// The conformance vectors for the capability refusal.
//
// WHY THEY EXIST BEFORE THE SECOND IMPLEMENTATION DOES. A Rust core refuses the
// commands it does not carry, and an operator has to be able to tell "this core
// does not have it" from "you typed it wrong". That only holds if the words are
// the same words: scripts/full-live-demo.sh matches the stable prefix and the
// `profile=… build=` shape, and a near-miss in the rest of the text passes some
// patterns and fails others. The Go side emits the vectors and both sides are
// checked against the FILE, never against each other — the shape
// pkg/corecfg/vectors_test.go and pkg/capmod/conformance_test.go established.
//
// Regenerate with: go test ./pkg/command/ -run TestRefusalVectorsFileIsCurrent -update

var updateRefusalVectors = flag.Bool("update", false, "rewrite testdata/refusal-vectors.json from this implementation")

const refusalVectorsPath = "testdata/refusal-vectors.json"

type refusalVectorFile struct {
	Note      string            `json:"note"`
	Constants map[string]any    `json:"constants"`
	Ungrouped []ungroupedVector `json:"ungrouped_core_commands"`
	Vectors   []refusalVector   `json:"vectors"`
	// NotCarried are the commands a core that lacks them refuses with
	// NotCarriedRefusal's text rather than a group-naming one.
	NotCarried []notCarriedVector `json:"not_carried_vectors"`
	// CompleteTable is EVERY name this core classifies, not only the refusable
	// ones. See completeTableRow.
	CompleteTable []completeTableRow `json:"complete_table"`
}

// completeTableRow is one row of the whole classification: a command, its tier,
// and the capability group that gates it, if any.
//
// WHY THE WHOLE TABLE AND NOT JUST THE REFUSABLE NAMES. A second core has to
// carry this classification at RUNTIME — it is what decides, for a name its own
// dispatch did not claim, between a capability refusal, a not-carried refusal
// and an honest "unknown command". The vectors above pin the 47 refusable names
// as a side effect of pinning their text, which left the 20 Tier A rows checked
// by nothing: a second core could classify a Tier A name into the wrong tier,
// or omit it, and every test would stay green until an operator typed it.
type completeTableRow struct {
	Command string `json:"command"`
	Tier    string `json:"tier"`
	// Group is "" when no capability group gates the command: the ungrouped
	// Tier C core commands, and every Tier A command.
	Group string `json:"group"`
}

// notCarriedVector has no group on purpose: these commands belong to none, and
// the text names the tier instead.
type notCarriedVector struct {
	Command string `json:"command"`
	Tier    string `json:"tier"`
	Cause   string `json:"cause"`
	Profile string `json:"profile"`
	BuildID string `json:"build_id"`
	Text    string `json:"text"`
}

// ungroupedVector is a Tier C command no capability group gates. It has no
// group-naming refusal vector because the Go side never refuses it; it is listed
// so the second core can tell "ungrouped on purpose" from "missing from the
// table". All but `info` also have a not_carried vector.
type ungroupedVector struct {
	Command string `json:"command"`
	Tier    string `json:"tier"`
}

type refusalVector struct {
	Command string `json:"command"`
	Tier    string `json:"tier"`
	Group   string `json:"group"`
	Cause   string `json:"cause"`
	// Profile is the RAW value of buildtag.Profile, which may be empty; empty
	// renders as "full" in the text.
	Profile string `json:"profile"`
	// BuildID is the RAW value of buildtag.BuildID, which may be empty (renders
	// "-") or longer than 12 bytes (truncated to the first 12).
	BuildID string `json:"build_id"`
	Text    string `json:"text"`
}

// refuseAs produces the text the way production does: through a capStub's
// Execute, with the build-time stamps set the way a linker -X would set them.
func refuseAs(t *testing.T, command, group, cause, profile, buildID string) string {
	t.Helper()
	oldP, oldB := buildtag.Profile, buildtag.BuildID
	buildtag.Profile, buildtag.BuildID = profile, buildID
	t.Cleanup(func() { buildtag.Profile, buildtag.BuildID = oldP, oldB })

	_, err := capStub{name: command, group: group, cause: cause}.Execute(context.Background(), "")
	if err == nil {
		t.Fatalf("capStub %q refused with no error: a stub that does not refuse would run the command it is standing in for", command)
	}
	return err.Error()
}

// implementedBySecondCore is the ungrouped commands the Rust core ANSWERS, so
// they are never refused and carry no not-carried vector.
//
// A RULE WITH TWO NAMES, NOT A SPECIAL CASE FOR ONE. It was `if n != "info"`,
// and the file's note gave the reason — "the second core implements it, so it is
// never refused". When `tunnel` was carried on 2026-11-27 the rule still held
// and the exception did not move, so the file shipped a not-carried vector for a
// command the second core answers, and `core-rs/tests/refusal.rs` asserted the
// crate reproduces it. Two green assertions saying opposite things about one
// command — found by review 2026-11-28.
//
// THE PAIR MATCHES `core-rs/tests/refusal.rs`'s NAMED_EXCEPTIONS, deliberately:
// the Rust guard pins which Tier C names the dispatch may carry, and this pins
// which ones have no refusal to reproduce. They are the same question from the
// two sides, so a name added to one and not the other fails here.
var implementedBySecondCore = []string{
	// Never refused: a peer that could not answer `info` would be a peer the
	// controller cannot identify at all.
	"info",
	// Carried 2026-11-27 by the operator's decision, against the spec's
	// non-goal. Only the pure layer, held to tunnel-vectors.json; the Chrome
	// work is refused by name with its own sentence, which is not this one.
	"tunnel",
}

func notCarriedByASecondCore() []string {
	var out []string
	for _, n := range ungroupedCore {
		if !slices.Contains(implementedBySecondCore, n) {
			out = append(out, n)
		}
	}
	return out
}

// notCarriedAs produces the text through the exported helper, with the
// build-time stamps set the way a linker -X would set them.
func notCarriedAs(t *testing.T, command string, tier Tier, profile, buildID string) string {
	t.Helper()
	oldP, oldB := buildtag.Profile, buildtag.BuildID
	buildtag.Profile, buildtag.BuildID = profile, buildID
	t.Cleanup(func() { buildtag.Profile, buildtag.BuildID = oldP, oldB })
	return NotCarriedRefusal(command, tier)
}

func buildRefusalVectors(t *testing.T) refusalVectorFile {
	t.Helper()

	const (
		baseProfile = "minimal"
		baseBuild   = "a1b2c3d4e5f6" // exactly 12: the boundary that is NOT truncated
	)

	var names []string
	for n := range groupTable {
		names = append(names, n)
	}
	sort.Strings(names)

	var vs []refusalVector
	// A ROW THIS GENERATOR ALREADY EMITTED IS REFUSED, rather than appended.
	// The `relay` row below the loop was exactly the loop's own row written out
	// again, so the committed file carried it twice -- cost without coverage,
	// and invisible because a vector file is read by index and nobody counts.
	// Catching it here rather than only in the committed file means the
	// generator cannot reintroduce it.
	added := map[string]bool{}
	add := func(command, cause, profile, buildID string) {
		tier, ok := TierOf(command)
		if !ok {
			t.Fatalf("%q is not in the tier table", command)
		}
		group, ok := GroupOf(command)
		if !ok {
			t.Fatalf("%q has no group, so it has no refusal to pin", command)
		}
		key := strings.Join([]string{command, cause, profile, buildID}, "\x00")
		if added[key] {
			t.Fatalf("add(%q, %q, %q, %q) repeats a row this generator already emitted; "+
				"the loop over every refusable command above may already cover it",
				command, cause, profile, buildID)
		}
		added[key] = true
		vs = append(vs, refusalVector{
			Command: command, Tier: string(tier), Group: group, Cause: cause,
			Profile: profile, BuildID: buildID,
			Text: refuseAs(t, command, group, cause, profile, buildID),
		})
	}

	// Every refusable command once, so the command -> group mapping is pinned by
	// the file and not only by prose.
	for _, n := range names {
		add(n, CauseNotBakedNoSource, baseProfile, baseBuild)
	}

	// The other three causes, one command each where the cause is real for it.
	add("spray", CauseModuleUnavailable, baseProfile, baseBuild)  // Tier B: deliverable, source missing
	add("harvest", CauseSignatureInvalid, baseProfile, baseBuild) // Tier B: a module arrived and failed
	add("screen", CauseBakedOnly, baseProfile, baseBuild)         // Tier C: needs the core's own session
	add("bloodhound", CauseBakedOnly, baseProfile, baseBuild)     // Tier C inside a deliverable group
	// `relay` with the default cause is NOT added here: the loop above walks
	// every command in groupTable with exactly this cause, profile and build id,
	// so this line was its own row a second time. The intent it carried -- a
	// Tier C command with the default cause -- is covered by that loop, and the
	// duplicate check in `add` now says so if anyone writes it again.

	// The build id's three shapes besides the 12-byte baseline. The demo asserts
	// `profile=… build=`, which an empty id and a truncated id both satisfy, so a
	// divergence in either is invisible to it.
	add("spray", CauseNotBakedNoSource, baseProfile, "")                 // unstamped plain `go build`: build=-
	add("relay", CauseNotBakedNoSource, baseProfile, "")                 // the same, on a Tier C command
	add("spray", CauseNotBakedNoSource, baseProfile, "abc")              // shorter than 12: kept whole
	add("spray", CauseNotBakedNoSource, baseProfile, "0123456789abcdef") // longer than 12: first 12 only

	// An unset profile renders as "full", and combined with an unset build id it
	// is what a plain `go build` actually says.
	add("spray", CauseNotBakedNoSource, "", baseBuild)
	add("spray", CauseNotBakedNoSource, "", "")

	var ung []ungroupedVector
	for _, n := range ungroupedCore {
		tier, _ := TierOf(n)
		ung = append(ung, ungroupedVector{Command: n, Tier: string(tier)})
	}

	var nc []notCarriedVector
	for _, n := range notCarriedByASecondCore() {
		tier, ok := TierOf(n)
		if !ok {
			t.Fatalf("%q is not in the tier table", n)
		}
		nc = append(nc, notCarriedVector{
			Command: n, Tier: string(tier), Cause: CauseNotBakedNoSource,
			Profile: baseProfile, BuildID: baseBuild,
			Text: notCarriedAs(t, n, tier, baseProfile, baseBuild),
		})
	}

	var tableNames []string
	for n := range tierTable {
		tableNames = append(tableNames, n)
	}
	sort.Strings(tableNames)
	var complete []completeTableRow
	for _, n := range tableNames {
		tier, _ := TierOf(n)
		group, _ := GroupOf(n) // "" when none gates it
		complete = append(complete, completeTableRow{Command: n, Tier: string(tier), Group: group})
	}

	return refusalVectorFile{
		Note: "Conformance vectors for the capability refusal (pkg/command/capstub.go). NORMATIVE: an " +
			"implementation is correct when, for every vector, it produces `text` byte for byte from " +
			"command, group, cause, profile and build_id, and when its command -> group mapping and tier " +
			"agree with the vectors. Compare whole strings: the live demo asserts six separate patterns " +
			"against this text and a near-miss passes five of them. " +
			"`profile` and `build_id` are the RAW stamped values. An empty profile renders as `full`. " +
			"An empty build_id renders as `-`; a longer one is cut to its first 12 bytes; both rules " +
			"have vectors. " +
			"The text is everything a peer may see: it carries no path, errno, hostname or module " +
			"detail, and the four causes are coarse on purpose (anything finer is a PSK-correctness " +
			"oracle). `ungrouped_core_commands` are Tier C commands no capability group gates: the Go " +
			"core carries them all and never refuses one. A core that lacks one refuses it with the " +
			"`not_carried_template` text, which names the command and its tier and NO capability " +
			"(the peer's own `info` reports `core` as a capability it has); `not_carried_vectors` " +
			"pin that text for each. A COMMAND THE SECOND CORE IMPLEMENTS HAS NO " +
			"NOT-CARRIED VECTOR, because a peer never refuses it and the words would be a " +
			"refusal nobody can provoke: `info` (never refused, or the controller cannot " +
			"identify the peer) and `tunnel` (carried 2026-11-27, pure layer only, held to " +
			"tunnel-vectors.json). The list is DERIVED from that rule — see " +
			"implementedBySecondCore — so widening the dispatch cannot leave it behind, " +
			"which is exactly what happened once. " +
			"`template` and `not_carried_template` are checked against every `text` by a test that " +
			"fills them from the vector's own fields. " +
			"Tier A commands are carried by the core and have no refusal vector, but they ARE in " +
			"`complete_table`: that field is every name this core classifies, with its tier and the " +
			"capability group that gates it (empty for the ungrouped Tier C commands and for all of " +
			"Tier A). A second core carries that classification at runtime to decide, for a name its " +
			"own dispatch did not claim, between a capability refusal, a not-carried refusal and an " +
			"honest unknown command — so the rows it needs are pinned here rather than left to the " +
			"47 names that happen to have a text. " +
			"Regenerate (Go only) with: go test ./pkg/command/ -run TestRefusalVectorsFileIsCurrent -update",
		Constants: map[string]any{
			"prefix": CapUnavailablePrefix,
			// THE ENVELOPE, not the text. handler.go sends
			// ErrorReplyPrefix+err.Error() for every command whose handler
			// returned an error, and a capability refusal IS an error here — so
			// what actually travels to the operator is
			// `error: capability-unavailable: …`. It is in this file because
			// the Rust core answers the same commands on the same mesh and was
			// omitting it: measured live 2026-12-08, the controller's nine
			// `HasPrefix(resp, "error:")` branches read a Rust peer's failures
			// as data.
			"error_reply_prefix": ErrorReplyPrefix,
			"causes":             []string{CauseNotBakedNoSource, CauseModuleUnavailable, CauseSignatureInvalid, CauseBakedOnly},
			"template": "<prefix> <cause>: \"<command>\" needs capability \"<group>\", which is not compiled " +
				"into this build (profile=<profile> build=<build>) — run it from a peer that has it " +
				"(--via), or deploy a wider profile",
			"not_carried_template": "<prefix> <cause>: \"<command>\" is a Tier <tier> command that this core " +
				"does not carry (profile=<profile> build=<build>) — run it from a peer that has it (--via)",
			"unset_profile_renders_as":  "full",
			"unset_build_id_renders_as": "-",
			"build_id_max_bytes":        12,
		},
		Ungrouped:     ung,
		Vectors:       vs,
		NotCarried:    nc,
		CompleteTable: complete,
	}
}

func encodeRefusalVectors(t *testing.T, vf refusalVectorFile) []byte {
	t.Helper()
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false) // the template and the text carry no <>&, but the file must read as the text does
	enc.SetIndent("", "  ")
	if err := enc.Encode(vf); err != nil {
		t.Fatalf("encoding the refusal vectors: %v", err)
	}
	return buf.Bytes()
}

func TestRefusalVectorsFileIsCurrent(t *testing.T) {
	enc := encodeRefusalVectors(t, buildRefusalVectors(t))

	if *updateRefusalVectors {
		if err := os.MkdirAll(filepath.Dir(refusalVectorsPath), 0o755); err != nil {
			t.Fatalf("mkdir testdata: %v", err)
		}
		if err := os.WriteFile(refusalVectorsPath, enc, 0o644); err != nil {
			t.Fatalf("writing the refusal vectors: %v", err)
		}
		t.Logf("wrote %s (%d bytes)", refusalVectorsPath, len(enc))
		return
	}

	have, err := os.ReadFile(refusalVectorsPath)
	if err != nil {
		t.Fatalf("reading %s: %v — regenerate with -update", refusalVectorsPath, err)
	}
	if !bytes.Equal(have, enc) {
		t.Errorf("%s is stale: it no longer matches the refusal this implementation produces, so a "+
			"second-language core built against it would refuse in words the operator's scripts "+
			"do not match. Regenerate with: go test ./pkg/command/ -run TestRefusalVectorsFileIsCurrent -update",
			refusalVectorsPath)
	}
}

func readRefusalVectors(t *testing.T) refusalVectorFile {
	t.Helper()
	raw, err := os.ReadFile(refusalVectorsPath)
	if err != nil {
		t.Fatalf("reading %s: %v", refusalVectorsPath, err)
	}
	var vf refusalVectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("parsing %s: %v", refusalVectorsPath, err)
	}
	if len(vf.Vectors) == 0 {
		t.Fatalf("%s has no vectors: replaying it would check nothing", refusalVectorsPath)
	}
	return vf
}

// TestRefusalVectorsAreSatisfiedByThisImplementation replays the FILE against
// the production path, so the vectors are checked against the refusal rather
// than only against the emitter that wrote them. Without this, a bug in the
// emitter would be pinned as the contract.
func TestRefusalVectorsAreSatisfiedByThisImplementation(t *testing.T) {
	for i, v := range readRefusalVectors(t).Vectors {
		got := refuseAs(t, v.Command, v.Group, v.Cause, v.Profile, v.BuildID)
		if got != v.Text {
			t.Errorf("vector %d (%s, cause %s, profile %q, build_id %q): the Go refusal and the file disagree, "+
				"so the file is not the contract it claims to be.\n  file: %s\n  go:   %s",
				i, v.Command, v.Cause, v.Profile, v.BuildID, v.Text, got)
		}
		if g, ok := GroupOf(v.Command); !ok || g != v.Group {
			t.Errorf("vector %d: %q is in group %q in the file but GroupOf says (%q, %v): a second core would name the wrong capability", i, v.Command, v.Group, g, ok)
		}
		if tier, ok := TierOf(v.Command); !ok || string(tier) != v.Tier {
			t.Errorf("vector %d: %q is Tier %s in the file but the tier table says (%q, %v)", i, v.Command, v.Tier, tier, ok)
		}
	}
}

func TestNotCarriedVectorsAreSatisfiedByThisImplementation(t *testing.T) {
	for i, v := range readRefusalVectors(t).NotCarried {
		tier, ok := TierOf(v.Command)
		if !ok || string(tier) != v.Tier {
			t.Errorf("not-carried vector %d: %q is Tier %s in the file but the tier table says (%q, %v)", i, v.Command, v.Tier, tier, ok)
		}
		if got := notCarriedAs(t, v.Command, Tier(v.Tier), v.Profile, v.BuildID); got != v.Text {
			t.Errorf("not-carried vector %d (%s): NotCarriedRefusal and the file disagree, so the file is not the contract it claims to be.\n  file: %s\n  go:   %s", i, v.Command, v.Text, got)
		}
	}
}

// TestRefusalTemplatesReproduceEveryText is the one check on the WORDING that
// does not go through the code that produces it. The emitter and the replay both
// call the Go refusal, so once the file is current the replay is green by
// construction: reword refusal(), run -update, and everything agrees. A Rust
// author works from the template in the file, so this fills that template from
// each vector's own fields, by the rules the file's constants state, and
// compares it to text. It must not call refusal, refuseAs or NotCarriedRefusal.
func TestRefusalTemplatesReproduceEveryText(t *testing.T) {
	vf := readRefusalVectors(t)
	str := func(k string) string {
		s, ok := vf.Constants[k].(string)
		if !ok || s == "" {
			t.Fatalf("constants.%s is missing from %s: a template cannot be filled without it", k, refusalVectorsPath)
		}
		return s
	}
	prefix, tmpl, tmplNC := str("prefix"), str("template"), str("not_carried_template")
	unsetProfile, unsetBuild := str("unset_profile_renders_as"), str("unset_build_id_renders_as")
	maxF, ok := vf.Constants["build_id_max_bytes"].(float64)
	if !ok || maxF < 1 {
		t.Fatalf("constants.build_id_max_bytes is missing or not a positive number")
	}
	maxBuild := int(maxF)

	render := func(tmpl, cause, command, group, tier, profile, buildID string) string {
		if profile == "" {
			profile = unsetProfile
		}
		if buildID == "" {
			buildID = unsetBuild
		} else if len(buildID) > maxBuild {
			buildID = buildID[:maxBuild]
		}
		pairs := []string{"<prefix>", prefix, "<cause>", cause, "<command>", command, "<tier>", tier,
			"<profile>", profile, "<build>", buildID}
		if group != "" {
			pairs = append(pairs, "<group>", group)
		}
		out := strings.NewReplacer(pairs...).Replace(tmpl)
		if strings.ContainsAny(out, "<>") {
			t.Fatalf("the template still has an unfilled placeholder after filling it from the file's own fields: %s", out)
		}
		return out
	}

	for i, v := range vf.Vectors {
		if want := render(tmpl, v.Cause, v.Command, v.Group, v.Tier, v.Profile, v.BuildID); want != v.Text {
			t.Errorf("vector %d (%s): the file's own `template` does not reproduce its `text`, so a core written from the template would diverge from the vectors without any test saying so.\n  template: %s\n  text:     %s", i, v.Command, want, v.Text)
		}
	}
	for i, v := range vf.NotCarried {
		if want := render(tmplNC, v.Cause, v.Command, "", v.Tier, v.Profile, v.BuildID); want != v.Text {
			t.Errorf("not-carried vector %d (%s): the file's own `not_carried_template` does not reproduce its `text`, so a core written from the template would diverge from the vectors without any test saying so.\n  template: %s\n  text:     %s", i, v.Command, want, v.Text)
		}
	}
	if len(vf.NotCarried) == 0 {
		t.Error("no not-carried vectors: the second template was checked against nothing")
	}
}

// The cases the file exists to carry. Checked against the committed FILE, not
// the emitter: an emitter edit that quietly dropped one would otherwise
// regenerate cleanly and every replay would still pass.
func TestRefusalVectorsCarryTheCasesNoHappyPathExercises(t *testing.T) {
	vf := readRefusalVectors(t)

	causes := map[string]bool{}
	tiers := map[string]bool{}
	var emptyBuild, truncated, shortBuild, emptyProfile int
	grouped := map[string]bool{}
	for _, v := range vf.Vectors {
		causes[v.Cause] = true
		tiers[v.Tier+"/"+v.Cause] = true
		grouped[v.Command] = true
		switch {
		case v.BuildID == "":
			emptyBuild++
			if !strings.Contains(v.Text, "build=-)") {
				t.Errorf("an empty build_id for %q does not render build=-: %s", v.Command, v.Text)
			}
		case len(v.BuildID) > 12:
			truncated++
			if !strings.Contains(v.Text, "build="+v.BuildID[:12]+")") || strings.Contains(v.Text, v.BuildID) {
				t.Errorf("a %d-byte build_id for %q is not cut to 12: %s", len(v.BuildID), v.Command, v.Text)
			}
		case len(v.BuildID) < 12:
			shortBuild++
		}
		if v.Profile == "" {
			emptyProfile++
			if !strings.Contains(v.Text, "profile=full ") {
				t.Errorf("an empty profile for %q does not render as full: %s", v.Command, v.Text)
			}
		}
		if !strings.HasPrefix(v.Text, CapUnavailablePrefix+" "+v.Cause+": ") {
			t.Errorf("%q: the text does not begin with the stable prefix and its cause token, which the demo and any prefix matcher rely on: %s", v.Command, v.Text)
		}
	}

	for _, c := range []string{CauseNotBakedNoSource, CauseModuleUnavailable, CauseSignatureInvalid, CauseBakedOnly} {
		if !causes[c] {
			t.Errorf("no vector carries cause %q: a second core could get that cause's text wrong and the file would never say", c)
		}
	}
	for _, k := range []string{"B/" + CauseModuleUnavailable, "C/" + CauseNotBakedNoSource, "C/" + CauseBakedOnly} {
		if !tiers[k] {
			t.Errorf("no vector pairs tier/cause %s", k)
		}
	}
	if emptyBuild == 0 {
		t.Error("no vector has an empty build_id: the demo asserts `profile=… build=`, which passes whether or not build=- is right, so a divergence there is invisible without this one")
	}
	if truncated == 0 || shortBuild == 0 {
		t.Errorf("build id lengths not covered both sides of the 12-byte cut (truncated=%d, short=%d)", truncated, shortBuild)
	}
	if emptyProfile == 0 {
		t.Error("no vector has an empty profile: a plain `go build` says profile=full and nothing else here would pin it")
	}

	for name := range groupTable {
		if !grouped[name] {
			t.Errorf("%q has a group but no vector: the command -> group mapping is only normative where the file carries it", name)
		}
	}
	if len(vf.Ungrouped) != len(ungroupedCore) {
		t.Errorf("the file lists %d ungrouped core commands, the tier table has %d", len(vf.Ungrouped), len(ungroupedCore))
	}

	have := map[string]notCarriedVector{}
	for _, v := range vf.NotCarried {
		have[v.Command] = v
	}
	// DERIVED, so widening the dispatch cannot leave this list behind — which is
	// exactly what happened when `tunnel` was carried.
	for _, n := range notCarriedByASecondCore() {
		v, ok := have[n]
		if !ok {
			t.Errorf("no not-carried vector for %q: a core that lacks it would have to invent the words, defeating the byte-identical goal", n)
			continue
		}
		if v.Tier != "C" || v.Cause != CauseNotBakedNoSource {
			t.Errorf("%q: not-carried vector has tier %q cause %q, want C / %s", n, v.Tier, v.Cause, CauseNotBakedNoSource)
		}
		if strings.Contains(v.Text, `capability ""`) || strings.Contains(strings.TrimPrefix(v.Text, CapUnavailablePrefix), "capability") {
			t.Errorf("%q: the not-carried text names a capability (%s): the peer's own `info` answer would contradict it", n, v.Text)
		}
		if !strings.HasPrefix(v.Text, CapUnavailablePrefix+" "+CauseNotBakedNoSource+": ") || !strings.Contains(v.Text, "(--via)") {
			t.Errorf("%q: the not-carried text lacks the stable prefix/cause or the --via pointer: %s", n, v.Text)
		}
	}
	for _, n := range implementedBySecondCore {
		if _, bad := have[n]; bad {
			t.Errorf("there is a not-carried vector for %q, which the Rust core ANSWERS: a peer "+
				"never refuses it, so the words would be a refusal nobody can provoke — and "+
				"core-rs/tests/refusal.rs would assert the crate reproduces them. See "+
				"implementedBySecondCore for why it is in that list.", n)
		}
	}
	if len(have) != len(notCarriedByASecondCore()) {
		t.Errorf("%d not-carried vectors for %d ungrouped commands the second core does not "+
			"implement; the two must match or one of them is a guess",
			len(have), len(notCarriedByASecondCore()))
	}
}

// What travels to a peer is the text and nothing else: the host-only detail
// lives in capRefusal.local, reachable through errors.Is, never through Error().
func TestRefusalTextCarriesNoHostDetail(t *testing.T) {
	local := errors.New(`open /home/operator/.cache/modules/capmod-recon.sig: permission denied (errno 13) on host WS-0042`)
	err := refusal(CauseSignatureInvalid, "spray", "recon", local)
	if !errors.Is(err, local) {
		t.Fatal("the host-only detail is no longer reachable through errors.Is: the host lost its diagnostic")
	}
	for _, leak := range []string{"/home", "operator", ".sig", "errno", "WS-0042", "permission denied"} {
		if strings.Contains(err.Error(), leak) {
			t.Errorf("the refusal text a peer sees contains %q: host detail would leave the machine", leak)
		}
	}
}

// The byte-identity guard for this file's Rust copy lives in ONE table now,
// docs/vectorcopies_test.go, together with the twenty-nine others and a check
// that the table names every vectors file the crate carries. Twenty-nine
// hand-written copies of this guard could not notice the thirtieth file, which
// is how persist-facts-vectors.json went unguarded.
