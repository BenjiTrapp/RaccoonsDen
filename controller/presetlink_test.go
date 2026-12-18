package main

// THE PRESET LINK, held to the four properties that make it safe to hand to
// somebody else: it carries no authority, it carries only the posture, it
// refuses rather than trims, and its payload cannot leave the browser.
//
// The page half — that the Evasion Builder reads the fragment, refuses before
// it applies, and carries the posture through to its own outputs — is pinned in
// static/presetlink_test.go, where those bytes live. What is here is everything
// that needs the authority beside it: the allowlist, the refusals (which belong
// to pkg/evasion), the wire format, and the two surfaces that offer the link.

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/evasion"
)

// presetLinkValidPosture is a posture the /rly sequence can actually produce:
// the four answers TestFourStepsInOrder's own walk gives.
func presetLinkValidPosture() PresetLink {
	return PresetLink{
		V:           presetLinkVersion,
		Transport:   "rly",
		RlySignal:   "site",
		RlyLifetime: "burst",
		Preset:      "gjallarhorn-burst",
	}
}

// presetLinkRawObj turns a literal object into the key map the encoder and the
// decoder both work on. It exists so a test can hand the encoder an object the
// PresetLink struct CANNOT express — a psk, a token, a peer id — which is the
// only way to show that the allowlist refuses one instead of dropping it.
func presetLinkRawObj(t *testing.T, fields map[string]any) map[string]json.RawMessage {
	t.Helper()
	b, err := json.Marshal(fields)
	if err != nil {
		t.Fatalf("marshalling the fixture: %v", err)
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(b, &obj); err != nil {
		t.Fatalf("unmarshalling the fixture: %v", err)
	}
	return obj
}

// presetLinkValidFields is the valid posture as a literal object, so a test can
// mutate ONE field and leave the rest answerable.
func presetLinkValidFields() map[string]any {
	return map[string]any{
		"v":            presetLinkVersion,
		"transport":    "rly",
		"rly_signal":   "site",
		"rly_lifetime": "burst",
		"preset":       "gjallarhorn-burst",
	}
}

// presetLinkForge builds the fragment a HOSTILE or NEWER build would write. It
// goes through presetLinkPack and NOT through EncodePresetLink, deliberately:
// the encoder refuses these payloads, and the question these tests ask is what
// the decoder does when one arrives anyway.
func presetLinkForge(t *testing.T, fields map[string]any) string {
	t.Helper()
	b, err := json.Marshal(fields)
	if err != nil {
		t.Fatalf("marshalling the fixture: %v", err)
	}
	payload, err := presetLinkPack(b)
	if err != nil {
		t.Fatalf("packing the fixture: %v", err)
	}
	return "#" + presetLinkPrefix + payload
}

// ---------------------------------------------------------------------------

// TestTheAllowlistIsPinnedLiterally. The list is the whole security argument of
// this feature, so adding to it must be a deliberate act that shows up in a
// diff and in this test — not a side effect of adding a field to a struct.
//
// THREE CLAIMS, and they are different:
//
//   - The literal list, so a new entry fails here.
//   - The STRUCT's json names are exactly the list, by reflection over the
//     encoder's own output, so a field added to PresetLink without being added
//     here fails too (and EncodePresetLink refuses it at runtime, which
//     TestEncodingRefusesAFieldOutsideTheAllowlist shows).
//   - No entry is secret-shaped. This one is aimed at the diff that DOES update
//     the list: an author who adds `psk` in both places passes the literal-list
//     and reflection claims and fails this.
func TestTheAllowlistIsPinnedLiterally(t *testing.T) {
	want := []string{"v", "transport", "rly_signal", "rly_lifetime", "preset"}
	if !slices.Equal(presetLinkFields, want) {
		t.Errorf("presetLinkFields = %q, want %q — a preset link's field set is its whole safety "+
			"argument, so changing it is meant to fail this test and be argued for in the diff",
			presetLinkFields, want)
	}

	// The struct cannot carry a field the list does not name.
	b, err := json.Marshal(presetLinkValidPosture())
	if err != nil {
		t.Fatalf("marshalling a posture: %v", err)
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(b, &obj); err != nil {
		t.Fatalf("unmarshalling a posture: %v", err)
	}
	got := slices.Sorted(maps.Keys(obj))
	if !slices.Equal(got, slices.Sorted(slices.Values(presetLinkFields))) {
		t.Errorf("PresetLink marshals to %q, the allowlist is %q — a field on the struct that the "+
			"allowlist does not name would be refused at runtime by EncodePresetLink, which is a "+
			"crash-the-feature way to find out", got, presetLinkFields)
	}

	for _, f := range presetLinkFields {
		if why := presetLinkSecretShaped(f); why != "" {
			t.Errorf("the allowlist names %q: %s", f, why)
		}
	}
}

// TestEncodingRefusesAFieldOutsideTheAllowlist is the anti-goal, as a refusal
// and not as a strip.
//
// WHY THE DIFFERENCE IS THE POINT. A silent strip leaves the operator believing
// they shared something they did not — or that they did not share something
// they did. Both readings are wrong in a way they cannot check, so the only
// honest answer to "this struct carries a PSK" is to refuse the link and name
// the field.
func TestEncodingRefusesAFieldOutsideTheAllowlist(t *testing.T) {
	for _, bad := range []struct{ field, value string }{
		{"psk", "6f2b9c1d4e8a"},
		{"lotsToken", "eyJhbGciOiJIUzI1NiJ9.e30."},
		{"signingKey", "-----BEGIN PRIVATE KEY-----"},
		{"meetingID", "19:meeting_NzQ1@thread.v2"},
		{"peer", testPeer},
		{"rly_host", "relay.example.com"},
	} {
		fields := presetLinkValidFields()
		fields[bad.field] = bad.value
		link, err := encodePresetLinkObject(presetLinkPage, presetLinkRawObj(t, fields))
		if err == nil {
			t.Errorf("a posture carrying %s encoded to %s instead of being refused", bad.field, link)
			continue
		}
		if link != "" {
			t.Errorf("the refusal of %s still returned a link (%s)", bad.field, link)
		}
		if !strings.Contains(err.Error(), bad.field) {
			t.Errorf("the refusal of %s does not name the field, so the operator cannot tell what was "+
				"wrong with their link: %v", bad.field, err)
		}
		if strings.Contains(err.Error(), bad.value) {
			t.Errorf("the refusal of %s quotes its VALUE (%q), which puts it in whatever log or "+
				"transcript the refusal lands in: %v", bad.field, bad.value, err)
		}
	}
}

// TestEveryFieldInTheLinkIsAClosedVocabulary is the structural half of "no
// credential can ride in a preset link", and it is stronger than the deny-list
// above: a field whose value comes from a closed set has nowhere to put a
// secret, whatever the field is called.
//
// It walks the allowlist, so a free-text field added later fails it even if the
// author never thought about credentials — which is the case this is for. `v`
// is excluded because it is the schema number and its closed set is {1}, which
// presetLinkCheckValues enforces separately.
func TestEveryFieldInTheLinkIsAClosedVocabulary(t *testing.T) {
	const credential = "psk-6f2b9c1d4e8a-not-a-vocabulary-member"
	for _, f := range presetLinkFields {
		if f == "v" {
			continue
		}
		fields := presetLinkValidFields()
		fields[f] = credential
		if _, err := encodePresetLinkObject(presetLinkPage, presetLinkRawObj(t, fields)); err == nil {
			t.Errorf("field %q accepted the free-text value %q, so a preset link has a field a "+
				"credential, a peer id or a hostname can ride in. Every value in a link must belong "+
				"to a closed vocabulary pkg/evasion owns", f, credential)
		}
	}
}

// TestTheRoundTripThroughTheFragment. Both relay postures, through the link and
// back, byte for byte.
func TestTheRoundTripThroughTheFragment(t *testing.T) {
	for _, cfg := range []PresetLink{
		presetLinkValidPosture(),
		{V: presetLinkVersion, Transport: "rly+tcp", RlySignal: "mesh", RlyLifetime: "persistent", Preset: "gjallarhorn-hub"},
	} {
		link, err := EncodePresetLink(presetLinkPage, cfg)
		if err != nil {
			t.Fatalf("encoding %+v: %v", cfg, err)
		}
		got, err := DecodePresetLink(link)
		if err != nil {
			t.Fatalf("decoding %s: %v", link, err)
		}
		if got != cfg {
			t.Errorf("round trip changed the posture:\n  in  %+v\n  out %+v", cfg, got)
		}
		// And from the fragment alone, which is what a browser hands over.
		frag := link[strings.Index(link, "#"):]
		if got, err := DecodePresetLink(frag); err != nil || got != cfg {
			t.Errorf("decoding the bare fragment %s: %+v, %v", frag, got, err)
		}
	}
}

// TestAnUnknownFieldIsRefusedNotIgnored. A link a NEWER build wrote carries a
// field this one does not know, and the fail-closed requirement is that it
// applies none of the posture rather than the part it recognises: a half-applied
// posture is how an operator ends up with a kit they did not intend.
func TestAnUnknownFieldIsRefusedNotIgnored(t *testing.T) {
	fields := presetLinkValidFields()
	fields["rly_idle_ms"] = 120000
	got, err := DecodePresetLink(presetLinkForge(t, fields))
	if err == nil {
		t.Fatalf("a link carrying a field this build does not know decoded to %+v instead of being "+
			"refused", got)
	}
	if got != (PresetLink{}) {
		t.Errorf("the refusal still returned a partial posture (%+v); a caller that ignores the error "+
			"would apply three of five fields", got)
	}
	if !strings.Contains(err.Error(), "rly_idle_ms") {
		t.Errorf("the refusal does not name the unknown field: %v", err)
	}
}

// TestAMissingRequiredFieldIsRefused is the same reasoning in the other
// direction, and it is checked field by field so a shrinking schema cannot pass
// on the strength of the four fields that survived.
func TestAMissingRequiredFieldIsRefused(t *testing.T) {
	for _, drop := range presetLinkFields {
		fields := presetLinkValidFields()
		delete(fields, drop)
		got, err := DecodePresetLink(presetLinkForge(t, fields))
		if err == nil {
			t.Errorf("a link with no %q decoded to %+v instead of being refused", drop, got)
			continue
		}
		if got != (PresetLink{}) {
			t.Errorf("dropping %q still returned a partial posture: %+v", drop, got)
		}
		if !strings.Contains(err.Error(), drop) {
			t.Errorf("the refusal for a missing %q does not name it: %v", drop, err)
		}
	}
}

// TestALinkFromANewerSchemaFailsWhole. The version is checked before the values
// are, because a v2 link's fields may MEAN something else — reading them with
// v1 semantics is the half-applied posture wearing a valid-looking disguise.
func TestALinkFromANewerSchemaFailsWhole(t *testing.T) {
	fields := presetLinkValidFields()
	fields["v"] = presetLinkVersion + 1
	got, err := DecodePresetLink(presetLinkForge(t, fields))
	if err == nil {
		t.Fatalf("a v%d link decoded to %+v under a v%d reader", presetLinkVersion+1, got, presetLinkVersion)
	}
	if got != (PresetLink{}) {
		t.Errorf("the refusal returned a posture anyway: %+v", got)
	}
}

// ---------------------------------------------------------------------------
// The payload cannot reach a server.

// TestTheFragmentNeverBecomesAQueryString is the property the whole encoding
// exists for: a fragment is not part of the request line a server logs and not
// part of a Referer, and a query string is both.
//
// It is asserted rather than documented, and the checker is a function over the
// link text so it can be run on a link that is WRONG — see the falsification in
// the same test.
func TestTheFragmentNeverBecomesAQueryString(t *testing.T) {
	link, err := EncodePresetLink(presetLinkPage, presetLinkValidPosture())
	if err != nil {
		t.Fatalf("encoding: %v", err)
	}
	for _, c := range presetLinkQueryLeaks(link) {
		t.Errorf("%s: %s", link, c)
	}

	// THE FALSIFICATION. Each of these is a real way the payload would end up
	// somewhere it can be logged, and the checker has to complain about every
	// one of them or the test above means nothing.
	payload := link[strings.Index(link, "#")+1:]
	for _, bad := range []struct{ what, link string }{
		{"the payload as a query string", presetLinkPage + "?" + payload},
		{"a query string beside the fragment", presetLinkPage + "?ref=rly#" + payload},
		{"a second fragment", link + "#" + payload},
		{"a query string inside the payload", link + "?ref=rly"},
		{"an off-origin target", "https://paste.example/evasion#" + payload},
	} {
		if c := presetLinkQueryLeaks(bad.link); len(c) == 0 {
			t.Errorf("the leak checker passes %s (%s), which is exactly the shape it exists to refuse",
				bad.what, bad.link)
		} else {
			t.Logf("falsified as expected (%s): %s", bad.what, strings.Join(c, " / "))
		}
	}
}

// TestTheDecoderRefusesAPayloadHandedOverAsAQueryString. The checker above
// guards what the ENCODER emits; this is the other half, because a link an
// operator edited by hand is the realistic way a payload becomes a query
// string, and accepting one would make the property above a convention rather
// than a rule.
func TestTheDecoderRefusesAPayloadHandedOverAsAQueryString(t *testing.T) {
	link, err := EncodePresetLink(presetLinkPage, presetLinkValidPosture())
	if err != nil {
		t.Fatalf("encoding: %v", err)
	}
	payload := link[strings.Index(link, "#")+1:]
	for _, bad := range []string{
		presetLinkPage + "?" + payload,
		"?" + payload,
		payload + "&utm=1",
	} {
		if got, err := DecodePresetLink(bad); err == nil {
			t.Errorf("the decoder accepted %s, which puts the posture in a request line: %+v", bad, got)
		}
	}
}

// ---------------------------------------------------------------------------
// The refusals belong to pkg/evasion.

// TestThePostureIsRefusedByTheRascalsOwnValidator. A second validator for this
// vocabulary is how one surface comes to accept what another rejects, so the
// link's refusal for a bad enum value is compared BYTE FOR BYTE against the
// sentence `rly step` and /api/rly/plan answer with.
func TestThePostureIsRefusedByTheRascalsOwnValidator(t *testing.T) {
	for _, c := range []struct{ field, value, step string }{
		{"rly_signal", "smtp", "signal"},
		{"rly_lifetime", "persistant", "lifetime"},
	} {
		fields := presetLinkValidFields()
		fields[c.field] = c.value
		_, err := encodePresetLinkObject(presetLinkPage, presetLinkRawObj(t, fields))
		if err == nil {
			t.Errorf("%s=%q was accepted; the rascal would refuse it at startup", c.field, c.value)
			continue
		}
		want := rlyEnumRefusal(c.step, c.value)
		if want == "" {
			t.Fatalf("test premise: rlyEnumRefusal(%q, %q) is empty", c.step, c.value)
		}
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the link's refusal for %s=%q is not pkg/evasion's own sentence:\n  got  %v\n  want %s",
				c.field, c.value, err, want)
		}
	}

	// And the preset, whose refusal carries the reason the relay presets are
	// the only ones that can appear here.
	fields := presetLinkValidFields()
	fields["preset"] = "stealth"
	_, err := encodePresetLinkObject(presetLinkPage, presetLinkRawObj(t, fields))
	if err == nil {
		t.Fatal("a preset that cannot carry this transport was accepted")
	}
	if want := rlyPresetRefusal("stealth"); !strings.Contains(err.Error(), want) {
		t.Errorf("the preset refusal is not rlyPresetRefusal's:\n  got  %v\n  want %s", err, want)
	}

	// A non-relay transport, refused through the same predicate `rly step` uses.
	for _, tr := range evasion.KnownTransports() {
		fields := presetLinkValidFields()
		fields["transport"] = tr
		_, err := encodePresetLinkObject(presetLinkPage, presetLinkRawObj(t, fields))
		relay := rlyRelayCapOf(tr) == rlyRelayPresent
		if relay && err != nil {
			t.Errorf("transport %q is relay-capable and was refused: %v", tr, err)
		}
		if !relay && err == nil {
			t.Errorf("transport %q cannot carry a relay posture and was accepted", tr)
		}
	}
}

// ---------------------------------------------------------------------------
// The two surfaces that offer the link.

// TestTheLinkCarriesThePostureAndNotTheTarget. The /rly sequence's first answer
// is a PEER ID, and it is deliberately not in the link: a posture is a decision
// about a kit and a peer id is a victim. The plan endpoint is given one and the
// link it answers with must not contain it anywhere — not in a field, and not
// in the compressed bytes.
func TestTheLinkCarriesThePostureAndNotTheTarget(t *testing.T) {
	rec := rlyPlanPost(t, `{"peer":"`+testPeer+`","signal":"site","lifetime":"burst","preset":"gjallarhorn-burst"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("the plan endpoint answered %d:\n%s", rec.Code, rec.Body.String())
	}
	var got struct {
		Peer     string `json:"peer"`
		Link     string `json:"link"`
		LinkNote string `json:"link_note"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decoding the plan: %v\n%s", err, rec.Body.String())
	}
	if got.Link == "" {
		t.Fatal("the plan carries no preset link, so the page has nothing to offer the operator")
	}
	if got.Peer != testPeer {
		t.Fatalf("test premise: the plan did not echo the peer back (%q), so the check below cannot "+
			"show the link excludes it", got.Peer)
	}
	if strings.Contains(got.Link, testPeer) {
		t.Errorf("the link contains the peer id verbatim: %s", got.Link)
	}
	// The compressed payload, decompressed: a peer id that survived compression
	// would not be visible in the link text.
	raw := presetLinkUnpackForTest(t, got.Link)
	if strings.Contains(raw, testPeer) {
		t.Errorf("the link's payload carries the peer id: %s", raw)
	}
	for _, shape := range []string{"peer", "psk", "token", "key", "secret", "password"} {
		if strings.Contains(strings.ToLower(raw), shape) {
			t.Errorf("the link's payload contains %q: %s", shape, raw)
		}
	}
	if got.LinkNote == "" {
		t.Error("the plan carries no note for the link, so the page would have to write its own " +
			"account of what the link does and does not carry")
	}
}

// TestTheREPLAndThePageOfferTheSameLink. One encoder, two surfaces: an operator
// who reads the posture in the console and sends the link from the browser must
// be sending the same posture. Byte equality, because a second renderer here
// would be a link that looks right and prefills something else.
func TestTheREPLAndThePageOfferTheSameLink(t *testing.T) {
	p := newRlyStepPlan()
	walk(t, p, relayCapableInfo)
	summary := stripANSI(p.posture())

	rec := rlyPlanPost(t, `{"peer":"`+testPeer+`","signal":"site","lifetime":"burst","preset":"gjallarhorn-burst"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("the plan endpoint answered %d:\n%s", rec.Code, rec.Body.String())
	}
	var got struct {
		Link string `json:"link"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decoding the plan: %v", err)
	}
	if got.Link == "" {
		t.Fatal("the plan carries no link")
	}
	if !strings.Contains(squash(summary), got.Link) {
		t.Errorf("the console's posture does not carry the link the page offers (%s):\n%s",
			got.Link, summary)
	}
}

// TestThePresetLinkSpecIsServedFromTheAuthority. The Evasion Builder must not
// keep its own copy of the allowlist, the schema version or the two relay
// enums: it reads them from here. So this endpoint is the one that has to agree
// with the Go authority, field by field — and with rlyStepChoices, which is
// where the /rly page's own vocabularies come from.
func TestThePresetLinkSpecIsServedFromTheAuthority(t *testing.T) {
	mux := http.NewServeMux()
	registerPresetLinkHandlers(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/presetlink", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("/api/presetlink answered %d", rec.Code)
	}
	var spec struct {
		Version   int                 `json:"version"`
		Fields    []string            `json:"fields"`
		Note      string              `json:"note"`
		Page      string              `json:"page"`
		Prefix    string              `json:"prefix"`
		Choices   map[string][]string `json:"choices"`
		Transport []string            `json:"transports"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &spec); err != nil {
		t.Fatalf("decoding the spec: %v\n%s", err, rec.Body.String())
	}
	if spec.Version != presetLinkVersion {
		t.Errorf("the spec serves version %d, the authority is %d", spec.Version, presetLinkVersion)
	}
	if !slices.Equal(spec.Fields, presetLinkFields) {
		t.Errorf("the spec serves fields %q, the allowlist is %q", spec.Fields, presetLinkFields)
	}
	if spec.Page != presetLinkPage {
		t.Errorf("the spec names page %q, the encoder emits %q", spec.Page, presetLinkPage)
	}
	if spec.Prefix != presetLinkPrefix {
		t.Errorf("the spec names prefix %q, the encoder emits %q — the page reads the fragment with "+
			"the served prefix, so a mismatch means every link reads as 'not a preset link'",
			spec.Prefix, presetLinkPrefix)
	}
	if spec.Note != PresetLinkNote() {
		t.Errorf("the spec's note differs from the authority's:\n  spec %q\n  go   %q", spec.Note, PresetLinkNote())
	}
	for _, step := range []string{"signal", "lifetime", "preset"} {
		if !slices.Equal(spec.Choices[step], rlyStepChoices(step)) {
			t.Errorf("the spec's %s vocabulary is %q, rlyStepChoices says %q — a second copy of an "+
				"enum is one that stops offering a value the rascal gained",
				step, spec.Choices[step], rlyStepChoices(step))
		}
	}
	// The transports a link may carry, derived rather than listed: every
	// relay-capable member of the rascal's own set.
	var wantTransports []string
	for _, tr := range evasion.KnownTransports() {
		if rlyRelayCapOf(tr) == rlyRelayPresent {
			wantTransports = append(wantTransports, tr)
		}
	}
	if !slices.Equal(spec.Transport, wantTransports) {
		t.Errorf("the spec offers transports %q, the relay-capable members of KnownTransports() are %q",
			spec.Transport, wantTransports)
	}
}

// TestThePresetLinkSurfaceHasOneWiringPath. Same reasoning as
// TestTheRlySurfaceHasOneWiringPath, and it reuses that test's scanner: two
// registrations of one route is either a mux panic or a route whose behaviour
// depends on which file was read first.
func TestThePresetLinkSurfaceHasOneWiringPath(t *testing.T) {
	sources := rlyPackageSources(t)
	if n, where := rlyRegistrationsOf(sources, "/api/presetlink"); n != 1 {
		t.Errorf("%q is registered %d times (%s), want exactly 1", "/api/presetlink", n, strings.Join(where, ", "))
	}
	var calls int
	for _, src := range sources {
		n := len(presetLinkCallSiteRE.FindAllString(src, -1))
		if strings.Contains(src, "func registerPresetLinkHandlers(") {
			n--
		}
		calls += n
	}
	if calls != 1 {
		t.Errorf("registerPresetLinkHandlers is called %d times, want exactly 1", calls)
	}
}

var presetLinkCallSiteRE = regexp.MustCompile(`(^|[^\w.])registerPresetLinkHandlers\(`)

// ---------------------------------------------------------------------------
// The preview and the build must agree.

// TestThePreviewedCommandCarriesTheFlagsTheBuildActuallyPasses is the guard on
// the second correction this task forced, and it is pinned HERE rather than in
// static/ because the authority is kitgenArgs: the function the Execute
// button's build really runs.
//
// THE MEASURED GAP IT CLOSES. static/evasion.gohtml's renderKitgen emitted no
// --transport and no --ovl-* at all, while the page's build request has carried
// the transport to the build API since the overlay transport landed. So a kit
// built with the page's own button got the transport and a kit built from the
// command an operator COPIED did not — the two surfaces disagreed, and the
// preview was the one that was wrong.
//
// SCOPE, STATED. This compares the FLAG NAMES the two surfaces emit for the
// transport settings, not their values or their order: the preview is a shell
// command with line continuations and the build is an argv, so a value-level
// comparison would be a reimplementation of both. A preview that printed
// `--transport` with the wrong value would pass this and is covered by
// TestRenderKitgenEmitsTheTransportFlags in static/, which reads the element
// the value comes from.
// THE PREVIEW AND THE BUILD MUST CARRY THE SAME TRANSPORT FLAGS.
//
// THE FIRST VERSION OF THIS TEST COULD NOT CATCH THE DRIFT IT NAMES. It built a
// buildRequest literal by hand, derived `want` from whatever kitgenArgs emitted
// FOR THAT LITERAL, and checked the preview mentioned each. So the set it
// checked was bounded by the fields someone remembered to set here — and the
// next field added to kitgenArgs and to the page is exactly the field this
// literal would not set, which is the drift the test exists to stop. Measured:
// with RlyHost, RlyIdle and RlyAnytime unset, `want` held five flags while
// kitgenArgs can emit eight, and the three it never asked about are the three
// the preview does not render.
//
// IT NOW SETS EVERY TRANSPORT-RELATED FIELD, so `want` is the full set
// kitgenArgs can produce, and the flags the page legitimately cannot preview are
// named in ONE list with a reason each. A new flag is in neither place, so it
// fails here until someone decides which it is.
func TestThePreviewedCommandCarriesTheFlagsTheBuildActuallyPasses(t *testing.T) {
	args, _ := kitgenArgs(&buildRequest{
		Mode:        modeStagelessName,
		GOOS:        "linux",
		GOARCH:      "amd64",
		Transport:   "rly+tcp",
		OvlPeers:    "tls://hub.example:443?key=ab",
		OvlListen:   "tls://0.0.0.0:443",
		OvlAllow:    "ab12",
		RlyLifetime: "burst",
		RlySignal:   "site",
		RlyIdle:     "90s",
		RlyHost:     "relay.example",
		RlyAnytime:  true,
	}, "operator.pub", "profile.json", "out", "")

	// The flags the PAGE cannot preview because the page cannot SET them: there
	// is no input for them, so the request it posts never carries them either
	// and a preview line would promise a value the button does not send. Each
	// entry is a statement that the UI deliberately does not offer the setting —
	// not that the preview may quietly omit one it does offer.
	noInputOnThePage := map[string]string{
		"--rly-host":    "no b-rly-host field: the hostname is the transport's strongest YARA material and empty means the compiled-in one",
		"--rly-idle":    "no b-rly-idle field: burst idle is left at kitgen's default",
		"--rly-anytime": "no b-rly-anytime field: the work-hours gate is not operator-overridable from the page",
	}
	for flag, why := range noInputOnThePage {
		id := "b" + strings.TrimPrefix(flag, "-") // --rly-host -> b-rly-host
		if strings.Contains(presetLinkReadPage(t), `id="`+id+`"`) {
			t.Errorf("the page now has an input %q, so %s is settable and MUST appear in the "+
				"previewed command; remove it from noInputOnThePage (reason given was: %s)", id, flag, why)
		}
	}

	var want []string
	for _, a := range args {
		if !strings.HasPrefix(a, "--transport") && !strings.HasPrefix(a, "--ovl-") && !strings.HasPrefix(a, "--rly-") {
			continue
		}
		if _, skip := noInputOnThePage[a]; skip {
			continue
		}
		if !slices.Contains(want, a) {
			want = append(want, a)
		}
	}
	if len(want) == 0 {
		t.Fatal("test premise: kitgenArgs emitted no transport flags for a relay request")
	}
	// THE PREMISE IS PINNED TO A NUMBER, because the failure mode of the old
	// version was a `want` that was quietly too small rather than empty.
	if len(want) != 6 {
		t.Errorf("want has %d flags (%v); kitgenArgs' transport flag set changed — add the new "+
			"flag to the page's kitgenTransportFlags, or to noInputOnThePage with the reason "+
			"the page does not offer it", len(want), want)
	}

	page := presetLinkReadPage(t)
	preview := presetLinkJSFunc(t, page, "renderKitgen") + presetLinkJSFunc(t, page, "kitgenTransportFlags")
	for _, flag := range want {
		if !strings.Contains(preview, flag) {
			t.Errorf("the previewed kitgen command never emits %s, which the build this page starts "+
				"does pass — so a kit built from the copied command is not the kit the button builds", flag)
		}
	}
}

// presetLinkReadPage reads the Evasion Builder's bytes from the repository, not
// from the static embed, because this package cannot import a test helper from
// there. The file is the same one static/ embeds.
func presetLinkReadPage(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "static", "evasion.gohtml"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// presetLinkUnpackForTest returns the JSON a link's payload decompresses to, so
// a test can look for a string that would not be visible in the link text.
func presetLinkUnpackForTest(t *testing.T, link string) string {
	t.Helper()
	at := strings.Index(link, "#"+presetLinkPrefix)
	if at < 0 {
		t.Fatalf("%s is not a preset link", link)
	}
	raw, err := presetLinkUnpack(link[at+1+len(presetLinkPrefix):])
	if err != nil {
		t.Fatalf("unpacking %s: %v", link, err)
	}
	return string(raw)
}

// presetLinkJSFunc extracts one JS function body from the page. The end is
// found by INDENTATION: the page's functions are indented, so a regex ending at
// the first `^\}` stops inside the first nested block and a check over that
// fragment reads as "missing" when the line is simply further down.
func presetLinkJSFunc(t *testing.T, page, name string) string {
	t.Helper()
	re := regexp.MustCompile(`(?m)^([ \t]*)(?:async )?function ` + regexp.QuoteMeta(name) + `\s*\(`)
	m := re.FindStringSubmatchIndex(page)
	if m == nil {
		t.Fatalf("function %s() not found in static/evasion.gohtml", name)
	}
	indent := page[m[2]:m[3]]
	rest := page[m[0]:]
	end := strings.Index(rest, "\n"+indent+"}")
	if end < 0 {
		t.Fatalf("could not find the end of %s() at indentation %q", name, indent)
	}
	return rest[:end+len("\n"+indent+"}")]
}

// ---------------------------------------------------------------------------
// The one property that spans both languages.

// TestThePagesOwnDecoderReadsALinkThisGoCodeWROTE is the only test that checks
// the wire across the language boundary: Go deflates and base64urls the
// posture, and the Evasion Builder's own JavaScript has to get it back.
//
// WHY IT NEEDS A RUNTIME. Everything else about this feature is pinned by
// reading text, which is deliberate — the browser tests on this plan are
// Chrome-gated and CI skips them, so a property pinned only there is unverified
// on every push. But "compress/flate's output is what
// DecompressionStream('deflate-raw') reads" is not a property of any text; it
// is a property of two implementations, and the only honest way to assert it is
// to run both. So this runs the PAGE'S OWN functions in node.
//
// WHAT IT SKIPS ON, STATED, because a skip is a gap: no node on PATH, or a node
// without DecompressionStream('deflate-raw') (added in v21.2). On a machine
// where it skips, the cross-language agreement is upheld only by the two format
// choices being named in both files — which is a claim about comments, not
// about bytes. GitHub's ubuntu and windows runners ship a node new enough, so
// it does run in CI; if that ever changes, this comment is where to look.
func TestThePagesOwnDecoderReadsALinkThisGoCodeWROTE(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH: the Go→browser wire agreement is unverified on this machine")
	}
	cfg := presetLinkValidPosture()
	link, err := EncodePresetLink(presetLinkPage, cfg)
	if err != nil {
		t.Fatalf("encoding: %v", err)
	}

	page := presetLinkReadPage(t)
	var js strings.Builder
	// A DOM stub: four selects whose option lists are what the real page's
	// feeds fill them with, so the representability check has something real to
	// answer against.
	js.WriteString(`
const sel = (vals) => ({ options: vals.map(v => ({ value: v })), value: '' });
const CONTROLS = {
  'b-transport': sel(['', 'tcp', 'ws', 'both', 'ovl', 'ovl+tcp', 'rly', 'rly+tcp']),
  'b-rly-signal': sel(['', 'mesh', 'site', 'poll', 'log']),
  'b-rly-lifetime': sel(['', 'burst', 'persistent']),
  'preset': sel(['stealth', 'gjallarhorn-burst', 'gjallarhorn-hub'])
};
function $(id) { return CONTROLS[id] || null; }
globalThis.location = { hash: '' };
`)
	for _, fn := range []string{"plB64urlToBytes", "plInflate", "presetLinkDecode", "presetLinkRefusals", "plOffers", "presetLinkFragment"} {
		js.WriteString(presetLinkJSFunc(t, page, fn))
		js.WriteString("\n")
	}
	// PL_CONTROLS is a var, not a function, so it is lifted by name.
	at := strings.Index(page, "var PL_CONTROLS = {")
	if at < 0 {
		t.Fatal("PL_CONTROLS is gone from the page, so the refusal check has no field→control map")
	}
	end := strings.Index(page[at:], "};")
	js.WriteString(page[at : at+end+2])
	js.WriteString("\n")

	spec := presetLinkSpec()
	specJSON, err := json.Marshal(spec)
	if err != nil {
		t.Fatal(err)
	}
	js.WriteString(`
const SPEC = ` + string(specJSON) + `;
const LINK = ` + strconv.Quote(link) + `;
(async () => {
  if (typeof DecompressionStream !== 'function') { console.log('SKIP no DecompressionStream'); return; }
  try { new DecompressionStream('deflate-raw'); } catch (e) { console.log('SKIP no deflate-raw'); return; }
  globalThis.location = { hash: LINK.slice(LINK.indexOf('#')) };
  const payload = presetLinkFragment(SPEC);
  if (!payload) { console.log('FAIL the page did not recognise the fragment as a preset link'); return; }
  const obj = await presetLinkDecode(payload);
  console.log('ROUNDTRIP ' + JSON.stringify(obj));
  console.log('CLEAN ' + JSON.stringify(presetLinkRefusals(obj, SPEC)));
  const hazards = {
    'a psk field': Object.assign({}, obj, { psk: '6f2b9c' }),
    'a peer id': Object.assign({}, obj, { peer: '12D3KooW' }),
    'a newer schema': Object.assign({}, obj, { v: SPEC.version + 1 }),
    'an unrepresentable transport': Object.assign({}, obj, { transport: 'carrier-pigeon' }),
    'an unrepresentable preset': Object.assign({}, obj, { preset: 'not-a-preset' })
  };
  const missing = Object.assign({}, obj); delete missing.rly_lifetime;
  hazards['a missing field'] = missing;
  for (const [what, o] of Object.entries(hazards)) {
    console.log('HAZARD ' + what + ' => ' + presetLinkRefusals(o, SPEC).length);
  }
})();
`)

	cmd := exec.Command(node, "--input-type=module", "-")
	cmd.Stdin = strings.NewReader(js.String())
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("running the page's decoder in node: %v\n%s", err, out)
	}
	got := string(out)
	if strings.Contains(got, "SKIP ") {
		t.Skipf("this node has no raw-deflate DecompressionStream, so the wire agreement is "+
			"unverified here: %s", strings.TrimSpace(got))
	}
	want, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	// The round trip: the page's decoder produced the posture Go encoded.
	var round map[string]any
	line := presetLinkLineAfter(t, got, "ROUNDTRIP ")
	if err := json.Unmarshal([]byte(line), &round); err != nil {
		t.Fatalf("the page's decoder did not produce an object: %v\n%s", err, got)
	}
	var wantMap map[string]any
	_ = json.Unmarshal(want, &wantMap)
	for k, v := range wantMap {
		if fmt.Sprint(round[k]) != fmt.Sprint(v) {
			t.Errorf("the page's decoder read %s=%v, Go encoded %v", k, round[k], v)
		}
	}
	if len(round) != len(wantMap) {
		t.Errorf("the page's decoder read %d fields, Go encoded %d: %s", len(round), len(wantMap), line)
	}
	// A well-formed link is applied: a refusal check that refused everything
	// would pass every hazard below for the wrong reason.
	if c := presetLinkLineAfter(t, got, "CLEAN "); c != "[]" {
		t.Errorf("the page refuses a link Go produced: %s", c)
	}
	// And every hazard is refused.
	for _, want := range []string{"a psk field", "a peer id", "a newer schema",
		"an unrepresentable transport", "an unrepresentable preset", "a missing field"} {
		line := presetLinkLineAfter(t, got, "HAZARD "+want+" => ")
		if line == "0" {
			t.Errorf("the page's refusal check accepts %s, so that posture would be applied to the "+
				"form", want)
		}
	}
	t.Logf("node output:\n%s", strings.TrimSpace(got))
}

// presetLinkLineAfter returns the remainder of the first line carrying prefix.
func presetLinkLineAfter(t *testing.T, out, prefix string) string {
	t.Helper()
	for _, line := range strings.Split(out, "\n") {
		if rest, ok := strings.CutPrefix(line, prefix); ok {
			return strings.TrimSpace(rest)
		}
	}
	t.Fatalf("the node run printed no %q line:\n%s", prefix, out)
	return ""
}

// TestTheNoteAboutTheLinkExistsOnceInTheTree. PresetLinkNote() is rendered by
// three surfaces — `rly step`'s posture summary, the /rly page's posture pane
// and the Evasion Builder's prefill banner — and it is the one CLAIM this
// feature makes that its reader cannot check: nobody looking at a banner can
// see the payload. This plan has had an honesty surface drift optimistic four
// times, so the sentence may exist verbatim in exactly one file, and the other
// two surfaces must fetch it.
//
// SCOPE, STATED, and it is the same scope the step table's probe has: this
// catches a PASTE, not a paraphrase. A page that reworded the note into its own
// HTML would pass this and still be a second copy; nothing here or anywhere
// else can catch that, and saying so is the point. Planning artefacts are
// skipped because a design record quoting a sentence is what a design record
// is for.
func TestTheNoteAboutTheLinkExistsOnceInTheTree(t *testing.T) {
	note := squash(PresetLinkNote())
	if len(strings.Fields(note)) < 60 {
		t.Fatalf("the note is %d words, too short to carry what it has to say",
			len(strings.Fields(note)))
	}
	owners := map[string]bool{
		filepath.Join("controller", "presetlink.go"):      true,
		filepath.Join("controller", "presetlink_test.go"): true,
	}
	var scanned int
	err := filepath.Walk("..", func(path string, fi os.FileInfo, err error) error {
		if err != nil {
			return nil //nolint:nilerr // an unreadable tree entry is not this guard's business
		}
		if fi.IsDir() {
			switch fi.Name() {
			case ".git", ".superpowers", "vendor", "node_modules", "assets", "toolchain-cache", ".worktrees":
				return filepath.SkipDir
			case "superpowers":
				if filepath.Base(filepath.Dir(path)) == "docs" {
					return filepath.SkipDir
				}
			}
			return nil
		}
		switch filepath.Ext(path) {
		case ".go", ".gohtml", ".js", ".html", ".md":
		default:
			return nil
		}
		rel, rerr := filepath.Rel("..", path)
		if rerr != nil || owners[rel] || fi.Size() > 8<<20 {
			return nil
		}
		b, rerr := os.ReadFile(path)
		if rerr != nil {
			return nil
		}
		scanned++
		// Both normalisations the step table's probe uses, because the likeliest
		// paste into a template is interleaved with markup.
		body := string(b)
		for _, form := range []string{squash(body), rlyFlatten(body), rlyFlattenSpaced(body)} {
			if strings.Contains(form, note) {
				t.Errorf("%s carries a verbatim second copy of the preset link's note. It is owned by "+
					"controller/presetlink.go and travels in /api/presetlink and /api/rly/plan; a "+
					"surface that pastes it can soften it with every test green", rel)
				break
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walking the tree: %v", err)
	}
	if scanned < 200 {
		t.Fatalf("only %d files scanned — the walk is not reaching the tree, so this guard would "+
			"pass vacuously", scanned)
	}
	// And the falsification, in the same test: the note pasted into a template,
	// markup and all, must be caught.
	pasted := `<p class="note">` + strings.Join(strings.Fields(PresetLinkNote())[:20], " ") +
		"</p>\n<p>" + strings.Join(strings.Fields(PresetLinkNote())[20:], " ") + "</p>"
	if !strings.Contains(rlyFlattenSpaced(pasted), note) && !strings.Contains(rlyFlatten(pasted), note) {
		t.Error("neither normalisation finds the note in a realistic template paste, so the scan " +
			"above would not catch one either")
	}
	t.Logf("NOTE: %d files scanned; this catches a paste and not a paraphrase.", scanned)
}
