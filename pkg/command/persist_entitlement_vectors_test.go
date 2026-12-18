package command

// Conformance vectors for the entitlement read that decides whether a dylib
// proxy is feasible at all.
//
// WHY THIS ONE MATTERS MORE THAN IT LOOKS. Permissions and rpaths are the
// questions an operator thinks of; this is the one that actually decides. With
// Library Validation enforced — the default for any signed app that does not opt
// out — dyld refuses a library not signed by Apple or by the app's own team,
// whatever the directory permissions say. So a proxy is only feasible against a
// host carrying com.apple.security.cs.disable-library-validation set to true.
//
// A VALUE THAT IS NEITHER <true/> NOR <false/> IS AN ERROR, NOT A FALSE. The
// wrong direction of error here is reporting a position dyld will actually
// refuse, so anything unreadable is refused exactly like Library Validation
// being enforced. Every row below that returns an error is there to pin that
// direction.
//
// THE SHAPE IT LOOKS FOR is a <key>NAME</key> followed by the NEXT start
// element. A plist is an ordered key-then-value sequence, so the next element IS
// the value — which is why a <key> with nothing after it is an error rather than
// an absent entitlement, and why a key buried in a nested <dict> can still be
// found.
//
// Regenerate with: go test ./pkg/command/ -run TestEntitlementVectorsFileIsCurrent -update-ent

import (
	"bytes"
	"encoding/json"
	"flag"
	"internal/sync-mesh/pkg/vectorcount"
	"os"
	"path/filepath"
	"testing"
)

var updateEntVectors = flag.Bool("update-ent", false,
	"rewrite pkg/command/testdata/persist-entitlement-vectors.json from this implementation")

const entVectorsPath = "testdata/persist-entitlement-vectors.json"
const entVectorsRustCopy = "../../core-rs/testdata/persist-entitlement-vectors.json"

type entVectorFile struct {
	Note      string         `json:"note"`
	Constants map[string]any `json:"constants"`
	Plists    []entPlistVec  `json:"plists"`
	Reasons   []entReasonVec `json:"reasons"`
}

type entPlistVec struct {
	Name    string `json:"name"`
	XML     string `json:"xml"`
	Present bool   `json:"present"`
	Value   bool   `json:"value"`
	Error   string `json:"error"`
	Why     string `json:"why"`
}

type entReasonVec struct {
	HostBinary string `json:"host_binary"`
	Allowed    bool   `json:"allowed"`
	Text       string `json:"text"`
	Why        string `json:"why"`
}

const entKey = disableLibraryValidationEntitlementKey

func plistWrap(body string) string {
	return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
` + body + `</dict>
</plist>
`
}

func buildEntVectors(t *testing.T) entVectorFile {
	t.Helper()

	plists := []entPlistVec{
		{Name: "present-true",
			XML:     plistWrap("\t<key>" + entKey + "</key>\n\t<true/>\n"),
			Present: true, Value: true,
			Why: "THE ONLY ANSWER THAT MAKES THE TECHNIQUE FEASIBLE: the host opted out of " +
				"Library Validation, so a proxy signed by somebody else can load"},
		{Name: "present-false",
			XML:     plistWrap("\t<key>" + entKey + "</key>\n\t<false/>\n"),
			Present: true, Value: false,
			Why: "an EXPLICIT opt-out that was switched back off. Present and false is not the " +
				"same as absent, and the reason an operator reads is the same either way — but " +
				"the distinction is carried because a port that collapsed them would report " +
				"`present` wrongly"},
		{Name: "absent",
			XML:     plistWrap("\t<key>com.apple.security.cs.allow-jit</key>\n\t<true/>\n"),
			Present: false, Value: false,
			Why: "the ordinary case for an app that never opted out: NOT an error, because a " +
				"missing entitlement is a definite answer"},
		{Name: "empty-dict", XML: plistWrap(""),
			Present: false, Value: false,
			Why: "no entitlements at all is the same definite answer"},
		{Name: "key-among-others",
			XML: plistWrap("\t<key>com.apple.security.cs.allow-jit</key>\n\t<true/>\n" +
				"\t<key>" + entKey + "</key>\n\t<true/>\n" +
				"\t<key>com.apple.security.get-task-allow</key>\n\t<false/>\n"),
			Present: true, Value: true,
			Why: "a real entitlements dump carries several keys; the scan does not stop at the " +
				"first one"},
		{Name: "key-inside-a-nested-dict",
			XML: plistWrap("\t<key>com.apple.security.application-groups</key>\n\t<dict>\n" +
				"\t\t<key>" + entKey + "</key>\n\t\t<true/>\n\t</dict>\n"),
			Present: true, Value: true,
			Why: "RECORDED AS FOUND, and it is a known looseness: the reader walks every start " +
				"element rather than tracking nesting, so a key with this name inside another " +
				"dictionary is read as the top-level one. Nothing Apple emits has that shape, " +
				"and a port must not tighten it unilaterally — but it is stated rather than " +
				"left to be discovered"},
		{Name: "value-is-a-string",
			XML:   plistWrap("\t<key>" + entKey + "</key>\n\t<string>yes</string>\n"),
			Error: "entitlement " + entKey + " has a non-boolean value (<string>), refusing to guess",
			Why: "AN ERROR, NOT A FALSE. `yes` plainly means true to a human and nothing to " +
				"this reader, and the wrong direction of error here is reporting a position " +
				"dyld will refuse"},
		{Name: "value-is-an-integer",
			XML:   plistWrap("\t<key>" + entKey + "</key>\n\t<integer>1</integer>\n"),
			Error: "entitlement " + entKey + " has a non-boolean value (<integer>), refusing to guess",
			Why:   "same, for the shape a hand-edited plist most often carries"},
		{Name: "key-with-no-value",
			XML:   plistWrap("\t<key>" + entKey + "</key>\n"),
			Error: "entitlement " + entKey + " has a <key> with no value following it",
			Why: "THE KEY IS THERE AND THE DOCUMENT DOES NOT SAY WHAT IT IS. Reading that as " +
				"absent would turn a truncated dump into a confident `not opted out`"},
		{Name: "not-xml-at-all", XML: "bplist00\x00\x01\x02not xml",
			Error: "parsing entitlements plist",
			Why: "A BINARY PLIST, which is what `codesign -d --entitlements :-` emits on some " +
				"macOS versions — and this reader is an XML one. Refused rather than " +
				"misparsed, so the caller reports `could not determine` rather than `not " +
				"opted out`"},
		{Name: "truncated-xml",
			XML:   "<?xml version=\"1.0\"?>\n<plist><dict><key>" + entKey + "</key><tru",
			Error: "parsing entitlements plist",
			Why:   "a dump cut short mid-element"},
	}
	for i := range plists {
		present, value, err := darwinEntitlementBoolFrom([]byte(plists[i].XML), entKey)
		if plists[i].Error != "" {
			if err == nil {
				t.Fatalf("plists/%s: accepted (present=%v value=%v), the vector says it errors",
					plists[i].Name, present, value)
			}
			// The parse errors carry Go's own XML message, which is not pinned;
			// the PREFIX is the contract.
			if !bytes.HasPrefix([]byte(err.Error()), []byte(plists[i].Error)) {
				t.Fatalf("plists/%s: %q, the vector says it starts with %q",
					plists[i].Name, err, plists[i].Error)
			}
			continue
		}
		if err != nil {
			t.Fatalf("plists/%s: %v", plists[i].Name, err)
		}
		if present != plists[i].Present || value != plists[i].Value {
			t.Fatalf("plists/%s: (present=%v value=%v), the vector says (%v,%v)",
				plists[i].Name, present, value, plists[i].Present, plists[i].Value)
		}
	}

	reasons := []entReasonVec{
		{HostBinary: "/Applications/App.app/Contents/MacOS/App", Allowed: true,
			Why: "the operator can proceed, and the sentence says WHY it is allowed rather than " +
				"just saying yes"},
		{HostBinary: "/Applications/App.app/Contents/MacOS/App", Allowed: false,
			Why: "and here it names what is missing AND closes the door on the obvious next " +
				"thought — `whatever the directory permissions say` — because a writable " +
				"Frameworks directory is exactly what would make an operator try anyway"},
	}
	for i := range reasons {
		reasons[i].Text = darwinLibraryValidationReason(reasons[i].HostBinary, reasons[i].Allowed)
	}

	return entVectorFile{
		Note: "Conformance vectors for the entitlement read that decides whether a dylib proxy " +
			"is feasible at all (pkg/command/persist_entitlement_pure.go). " +
			"NORMATIVE: an implementation is correct when it reads every `plists` entry to the " +
			"same (present, value) — or refuses it with an error whose text starts with the " +
			"recorded prefix — and produces the `reasons` strings. " +
			"WHY THIS MATTERS MORE THAN IT LOOKS: permissions and rpaths are the questions an " +
			"operator thinks of, and this is the one that actually decides. With Library " +
			"Validation enforced — the default for any signed app that does not opt out — dyld " +
			"refuses a library not signed by Apple or by the app's own team, WHATEVER THE " +
			"DIRECTORY PERMISSIONS SAY. " +
			"A VALUE THAT IS NEITHER <true/> NOR <false/> IS AN ERROR, NOT A FALSE, and so is a " +
			"<key> with nothing after it, and so is a document that does not parse as XML. The " +
			"wrong direction of error here is reporting a position dyld will actually refuse, so " +
			"anything unreadable is refused exactly like Library Validation being enforced. " +
			"PRESENT-AND-FALSE IS NOT THE SAME AS ABSENT. Both mean the technique is " +
			"unavailable and both produce the same operator-facing sentence, but the two are " +
			"carried separately because a port that collapsed them would report `present` " +
			"wrongly to anything that reads it. " +
			"THE READER WALKS EVERY START ELEMENT rather than tracking nesting, so a key with " +
			"this name inside another dictionary is read as the top-level one. " +
			"`key-inside-a-nested-dict` records that as a known looseness: nothing Apple emits " +
			"has that shape, and a port must not tighten it unilaterally. " +
			"A BINARY PLIST IS REFUSED, NOT MISPARSED. `codesign -d --entitlements :-` emits one " +
			"on some macOS versions and this reader is an XML one, so the caller reports `could " +
			"not determine` rather than `not opted out`. " +
			"WHAT THIS FILE DOES NOT DEFINE: the codesign invocation that produces the plist, " +
			"which needs a macOS host; whether any real host carries the entitlement; and the " +
			"code-signature check on the proxy itself. " +
			"Regenerate with: go test ./pkg/command/ -run TestEntitlementVectorsFileIsCurrent -update-ent",
		Constants: map[string]any{
			"entitlement_key":           entKey,
			"non_boolean_is_an_error":   true,
			"missing_value_is_an_error": true,
			"unparseable_is_an_error":   true,
			"absent_is_a_definite_no":   true,
			"present_false_distinct":    true,
			"reader_is_xml_only":        true,
			"reader_tracks_nesting":     false,
		},
		Plists:  plists,
		Reasons: reasons,
	}
}

func TestEntitlementVectorsFileIsCurrent(t *testing.T) {
	enc, err := json.MarshalIndent(buildEntVectors(t), "", "  ")
	if err != nil {
		t.Fatalf("encoding the entitlement vectors: %v", err)
	}
	enc = append(enc, '\n')

	if *updateEntVectors {
		if err := os.MkdirAll(filepath.Dir(entVectorsPath), 0o755); err != nil {
			t.Fatalf("mkdir testdata: %v", err)
		}
		if err := os.WriteFile(entVectorsPath, enc, 0o644); err != nil {
			t.Fatalf("writing the entitlement vectors: %v", err)
		}
		t.Logf("wrote %s (%d bytes); now: cp %s %s",
			entVectorsPath, len(enc), entVectorsPath, entVectorsRustCopy)
		return
	}

	have, err := os.ReadFile(entVectorsPath)
	if err != nil {
		t.Fatalf("reading %s: %v — regenerate with -update-ent", entVectorsPath, err)
	}
	if !bytes.Equal(have, enc) {
		t.Errorf("%s is stale. Regenerate with: go test ./pkg/command/ -run TestEntitlementVectorsFileIsCurrent -update-ent",
			entVectorsPath)
	}
}

// TestEntitlementVectorsAreSatisfiedByThisImplementation replays the file.
func TestEntitlementVectorsAreSatisfiedByThisImplementation(t *testing.T) {
	raw, err := os.ReadFile(entVectorsPath)
	if err != nil {
		t.Fatalf("reading %s: %v", entVectorsPath, err)
	}
	var vf entVectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("parsing %s: %v", entVectorsPath, err)
	}
	// THE EXPECTATION EXISTS ONCE PER ROW, and the message is generated from
	// the rows that drifted (review A-M7): this guard used to write every
	// count twice, in the condition and in the prose, so the two could
	// disagree -- and in six of twenty-three sites they did.
	if msg := vectorcount.Mismatch(entVectorsPath, []vectorcount.Row{
		{What: "plists", Got: len(vf.Plists), Want: 11},
		{What: "reasons", Got: len(vf.Reasons), Want: 2},
	}); msg != "" {
		t.Fatal(msg)
	}

	for _, p := range vf.Plists {
		present, value, err := darwinEntitlementBoolFrom([]byte(p.XML), entKey)
		if p.Error != "" {
			if err == nil {
				t.Errorf("plists/%s: accepted (%v,%v), the file says it errors. %s",
					p.Name, present, value, p.Why)
				continue
			}
			if !bytes.HasPrefix([]byte(err.Error()), []byte(p.Error)) {
				t.Errorf("plists/%s: %q, the file says it starts with %q. %s",
					p.Name, err, p.Error, p.Why)
			}
			continue
		}
		if err != nil {
			t.Errorf("plists/%s: %v. %s", p.Name, err, p.Why)
			continue
		}
		if present != p.Present || value != p.Value {
			t.Errorf("plists/%s: (%v,%v), the file says (%v,%v). %s",
				p.Name, present, value, p.Present, p.Value, p.Why)
		}
	}
	for _, r := range vf.Reasons {
		if got := darwinLibraryValidationReason(r.HostBinary, r.Allowed); got != r.Text {
			t.Errorf("reasons/allowed=%v:\n  got  %q\n  file %q\n  %s",
				r.Allowed, got, r.Text, r.Why)
		}
	}
}

// TestEveryUnreadableEntitlementIsAnErrorAndNotAFalse states the safety
// direction as its own claim. A false here would report a position dyld
// refuses as feasible, and an operator would install a proxy that never loads
// — leaving an artefact behind for nothing.
func TestEveryUnreadableEntitlementIsAnErrorAndNotAFalse(t *testing.T) {
	for _, body := range []string{
		"\t<key>" + entKey + "</key>\n\t<string>true</string>\n",
		"\t<key>" + entKey + "</key>\n\t<integer>1</integer>\n",
		"\t<key>" + entKey + "</key>\n\t<array><true/></array>\n",
		"\t<key>" + entKey + "</key>\n\t<data>AQ==</data>\n",
		"\t<key>" + entKey + "</key>\n",
	} {
		_, _, err := darwinEntitlementBoolFrom([]byte(plistWrap(body)), entKey)
		if err == nil {
			t.Errorf("a plist whose entitlement reads %q was accepted; anything this reader "+
				"cannot read must be refused exactly like Library Validation being enforced",
				body)
		}
	}
	// And the two it CAN read, so this cannot pass by refusing everything.
	for body, want := range map[string]bool{
		"\t<key>" + entKey + "</key>\n\t<true/>\n":  true,
		"\t<key>" + entKey + "</key>\n\t<false/>\n": false,
	} {
		present, value, err := darwinEntitlementBoolFrom([]byte(plistWrap(body)), entKey)
		if err != nil || !present || value != want {
			t.Errorf("%q: (%v,%v,%v), expected present with value %v", body, present, value, err, want)
		}
	}
}

// TestTheRefusalReasonClosesTheObviousNextThought is a content guard: the
// sentence an operator reads when the entitlement is missing has to say that
// permissions do not help, because a writable Frameworks directory is exactly
// what would make them try anyway.
func TestTheRefusalReasonClosesTheObviousNextThought(t *testing.T) {
	reason := darwinLibraryValidationReason("/A/App", false)
	for _, phrase := range []string{
		disableLibraryValidationEntitlementKey,
		"whatever the directory permissions say",
		"dyld will refuse",
	} {
		if !bytes.Contains([]byte(reason), []byte(phrase)) {
			t.Errorf("the refusal no longer says %q:\n%s", phrase, reason)
		}
	}
}

// The byte-identity guard for this file's Rust copy lives in ONE table now,
// docs/vectorcopies_test.go, together with the twenty-nine others and a check
// that the table names every vectors file the crate carries. Twenty-nine
// hand-written copies of this guard could not notice the thirtieth file, which
// is how persist-facts-vectors.json went unguarded.
