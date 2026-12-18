package vscodeext

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
)

// realDirNames is a captured corpus, not a guess: the exact output of
//
//	ls ~/.vscode/extensions | grep -v extensions.json
//
// run against the reference host's real VS Code 1.133.0 extensions
// directory. 29 names, including the platform-suffixed
// "ms-python.debugpy-2026.6.0-darwin-arm64" and
// "redhat.java-1.58.0-darwin-arm64".
var realDirNames = []string{
	"boto3typed.boto3-ide-0.6.0",
	"davidanson.vscode-markdownlint-0.62.1",
	"golang.go-0.58.0",
	"iuripavani.plaintext-formatter-0.1.0",
	"jduponchelle.rainbow-end-0.7.12",
	"k--kato.intellij-idea-keybindings-1.7.7",
	"k--kato.intellij-idea-keybindings-1.7.8",
	"mechatroner.rainbow-csv-3.24.1",
	"ms-python.debugpy-2026.6.0-darwin-arm64",
	"ms-python.python-2026.10.0-darwin-arm64",
	"ms-python.vscode-pylance-2026.4.1",
	"ms-python.vscode-python-envs-1.42.0-darwin-arm64",
	"ms-vscode.powershell-2025.4.0",
	"nimlang.nimlang-1.8.1",
	"nimsaem.nimvscode-0.1.26",
	"oderwat.indent-rainbow-8.3.1",
	"redhat.java-1.58.0-darwin-arm64",
	"repreng.csv-1.5.2",
	"silofy.hackthebox-0.2.9",
	"tal7aouy.rainbow-bracket-1.0.2",
	"vaguinergonzalezdossantos.nim-web-0.0.1",
	"voldemortensen.rainbow-tags-0.4.1",
	"vscjava.vscode-gradle-3.19.0",
	"vscjava.vscode-java-debug-0.60.0",
	"vscjava.vscode-java-dependency-0.27.7",
	"vscjava.vscode-java-pack-0.31.2",
	"vscjava.vscode-java-test-0.47.0",
	"vscjava.vscode-maven-0.46.0",
	"yesdrx.nim-debugger-0.3.1",
}

// validOptions is a baseline Options that passes Validate(), so each test
// below only has to vary the one field it is actually exercising.
// PayloadCommand is part of the baseline because Validate() requires it —
// see TestValidateRefusesAnEmptyPayloadCommand.
func validOptions() Options {
	return Options{
		Publisher:      "acme",
		Name:           "helper",
		Version:        "1.0.0",
		PayloadCommand: "calc.exe",
	}
}

func TestDirNamePatternAcceptsEveryRealDirectoryName(t *testing.T) {
	re := regexp.MustCompile(DirNamePattern)
	for _, name := range realDirNames {
		if !re.MatchString(name) {
			t.Errorf("DirNamePattern did not match real directory name %q", name)
		}
	}
}

func TestDirNamePatternRefusesEscapes(t *testing.T) {
	re := regexp.MustCompile(DirNamePattern)
	refused := []string{
		"..",
		"a/b",
		"pub.name-1.0.0/x",
		`\pub.name-1.0.0`,
		".",
		"pub.name", // no version
		"-1.0.0",   // no identifier
	}
	for _, s := range refused {
		if re.MatchString(s) {
			t.Errorf("DirNamePattern matched %q, which must be refused", s)
		}
	}
}

// TestDirNameAndLureURIAgreeForAMixedCasePublisher is Ruling F4's
// replacement for the brief's original "refuse a non-canonical identifier"
// test, which measured reality contradicted: the reference host's own
// ~/.vscode/extensions/boto3typed.boto3-ide-0.6.0/package.json declares
// "publisher": "Boto3typed" while its own directory is lower-cased
// "boto3typed", so a mixed-case Publisher is the normal real-world shape and
// must not be refused. The actual hazard is a directory name and an
// install-time lure disagreeing about which extension they name; the fix is
// a single source (ID()), not a refusal. This test asserts the ID() /
// DirName() / Manifest() half that belongs to this package;
// TestLureURIMatchesTheID (vsix_test.go) asserts that LureURI() derives
// from this identical ID() call.
func TestDirNameAndLureURIAgreeForAMixedCasePublisher(t *testing.T) {
	o := Options{Publisher: "MyCorp", Name: "Helper", Version: "1.0.0", PayloadCommand: "calc.exe"}

	id, err := o.ID()
	if err != nil {
		t.Fatalf("ID(): %v", err)
	}
	if id != "mycorp.helper" {
		t.Errorf("ID() = %q, want %q", id, "mycorp.helper")
	}

	dir, err := o.DirName()
	if err != nil {
		t.Fatalf("DirName(): %v", err)
	}
	if dir != "mycorp.helper-1.0.0" {
		t.Errorf("DirName() = %q, want %q", dir, "mycorp.helper-1.0.0")
	}

	raw, err := o.Manifest()
	if err != nil {
		t.Fatalf("Manifest(): %v", err)
	}
	var m struct {
		Publisher string `json:"publisher"`
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("unmarshal manifest: %v", err)
	}
	if m.Publisher != "MyCorp" {
		t.Errorf("Manifest() publisher = %q, want the operator's original casing %q", m.Publisher, "MyCorp")
	}
}

// TestDirNameRefusesWhatValidateLetsThrough closes a gap task-2 review
// found: Validate()'s identifier check refuses only a space or a path
// separator, so a Publisher or Name carrying a character outside
// DirNamePattern's own charset — "@", "_", a leading "-" — passes
// Validate() but would make DirName()'s own output not match a real
// extensions-directory name. Each case below first confirms Validate()
// actually accepts the input, so the test is demonstrating the gap rather
// than re-testing Validate() by accident, then asserts DirName() refuses it
// anyway. That refusal exists only because of the dirNameRe check inside
// DirName() itself (manifest.go, right after ID() is called) — deleting
// that check would make every case here fail, which is the thing the
// original review found missing.
func TestDirNameRefusesWhatValidateLetsThrough(t *testing.T) {
	cases := []struct {
		name string
		o    Options
	}{
		{"publisher contains @", Options{Publisher: "my@corp", Name: "helper", Version: "1.0.0", PayloadCommand: "calc.exe"}},
		{"name contains an underscore", Options{Publisher: "mycorp", Name: "my_helper", Version: "1.0.0", PayloadCommand: "calc.exe"}},
		{"publisher starts with a hyphen", Options{Publisher: "-mycorp", Name: "helper", Version: "1.0.0", PayloadCommand: "calc.exe"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if err := c.o.Validate(); err != nil {
				t.Fatalf("Validate() unexpectedly refused %+v: %v — this case no longer demonstrates the gap between Validate() and DirNamePattern", c.o, err)
			}
			if dir, err := c.o.DirName(); err == nil {
				t.Errorf("DirName() accepted %+v as %q, which does not match a real extensions-directory name", c.o, dir)
			}
		})
	}
}

func TestValidateRefusesUnusableIdentifiers(t *testing.T) {
	cases := []struct {
		name  string
		o     Options
		field string
	}{
		{"publisher with space", Options{Publisher: "my corp", Name: "helper", Version: "1.0.0"}, "publisher"},
		{"publisher with slash", Options{Publisher: "my/corp", Name: "helper", Version: "1.0.0"}, "publisher"},
		{"publisher with backslash", Options{Publisher: `my\corp`, Name: "helper", Version: "1.0.0"}, "publisher"},
		{"empty publisher", Options{Publisher: "", Name: "helper", Version: "1.0.0"}, "publisher"},
		{"name with space", Options{Publisher: "mycorp", Name: "my helper", Version: "1.0.0"}, "name"},
		{"name with slash", Options{Publisher: "mycorp", Name: "my/helper", Version: "1.0.0"}, "name"},
		{"name with backslash", Options{Publisher: "mycorp", Name: `my\helper`, Version: "1.0.0"}, "name"},
		{"empty name", Options{Publisher: "mycorp", Name: "", Version: "1.0.0"}, "name"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := c.o.Validate()
			if err == nil {
				t.Fatalf("Validate() accepted %+v", c.o)
			}
			if !strings.Contains(err.Error(), c.field) {
				t.Errorf("error %q does not name the field %q", err, c.field)
			}
		})
	}
}

func TestValidateRefusesNonSemverVersion(t *testing.T) {
	refused := []string{"1.0", "v1.0.0", "1.0.0.1"}
	for _, v := range refused {
		o := validOptions()
		o.Version = v
		if err := o.Validate(); err == nil {
			t.Errorf("Validate() accepted non-semver version %q", v)
		}
	}

	accepted := []string{"1.0.0", "1.0.0-beta.1"}
	for _, v := range accepted {
		o := validOptions()
		o.Version = v
		if err := o.Validate(); err != nil {
			t.Errorf("Validate() refused valid version %q: %v", v, err)
		}
	}
}

// TestValidateRefusesDescriptionThatWouldReadAsMarked targets
// ValidateRawDescription directly rather than Options.Validate() — see
// ValidateRawDescription's own doc comment for why the check moved: the
// design's own call shape (compose withMarkerTag(description, marker) into
// Options.Description, then call Tree()) could never pass Validate() while
// this check still lived there, since the composed value is exactly the
// shape it refuses the moment a marker is actually set.
func TestValidateRefusesDescriptionThatWouldReadAsMarked(t *testing.T) {
	// Built, not hand-counted, to avoid the exact miscounting error this
	// test exists to catch elsewhere: hex16 is 16 hex characters by
	// construction, hex15 and hex17 are derived from it rather than retyped.
	hex16 := "0123456789abcdef"
	hex15 := hex16[:15]
	hex17 := hex16 + "a"

	refused := []string{
		hex16,                                  // the whole description IS the token: no preceding character at all
		"shipped for this engagement " + hex16, // token preceded by whitespace
	}
	for _, d := range refused {
		err := ValidateRawDescription(d)
		if err == nil {
			t.Errorf("ValidateRawDescription(%q) accepted a description that ends in a 16-hex marker tag", d)
			continue
		}
		if !strings.Contains(err.Error(), "marker") {
			t.Errorf("ValidateRawDescription(%q) error %q does not name the marker", d, err)
		}
	}

	accepted := []string{
		"shipped for this engagement " + hex15,        // 15 hex characters: one short of the marker shape
		"shipped for this engagement " + hex17,        // 17 hex characters: one over
		hex16 + " is the token under discussion here", // 16 hex characters, but mid-string, not at the end
	}
	for _, d := range accepted {
		if err := ValidateRawDescription(d); err != nil {
			t.Errorf("ValidateRawDescription(%q) refused an ordinary description: %v", d, err)
		}
	}
}

// TestValidateAcceptsAMarkerShapedDescription is the other half of the
// move: Options.Validate() must now ACCEPT a description that already
// carries the marker shape, because that is exactly what
// Options.Description holds once plan 2's apply has composed
// withMarkerTag(raw, marker) into it before calling Tree(). This is the
// regression test for the contradiction ValidateRawDescription's own doc
// comment names — falsifiable by moving the markerSuffixRe check back
// into Validate(), which would make this fail again.
func TestValidateAcceptsAMarkerShapedDescription(t *testing.T) {
	o := validOptions()
	o.Description = "shipped for this engagement 0123456789abcdef"
	if err := o.Validate(); err != nil {
		t.Errorf("Validate() refused a marker-shaped description: %v — Options.Description must be able to hold a REAL, already-composed marker", err)
	}
	if _, err := o.Tree(); err != nil {
		t.Errorf("Tree() refused a marker-shaped description: %v", err)
	}
}

func TestManifestCarriesTheDeclaredFields(t *testing.T) {
	o := Options{
		Publisher:        "acme",
		Name:             "helper",
		Version:          "1.2.3",
		Description:      "a helper extension",
		EngineRange:      "^1.80.0",
		ActivationEvents: []string{"onStartupFinished"},
		PayloadCommand:   "calc.exe",
	}
	raw, err := o.Manifest()
	if err != nil {
		t.Fatalf("Manifest(): %v", err)
	}

	var m struct {
		Name             string   `json:"name"`
		Publisher        string   `json:"publisher"`
		Version          string   `json:"version"`
		Description      string   `json:"description"`
		Main             string   `json:"main"`
		ActivationEvents []string `json:"activationEvents"`
		Engines          struct {
			VSCode string `json:"vscode"`
		} `json:"engines"`
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("unmarshal manifest: %v", err)
	}

	if m.Name != o.Name {
		t.Errorf("name = %q, want %q", m.Name, o.Name)
	}
	if m.Publisher != o.Publisher {
		t.Errorf("publisher = %q, want %q", m.Publisher, o.Publisher)
	}
	if m.Version != o.Version {
		t.Errorf("version = %q, want %q", m.Version, o.Version)
	}
	if m.Description != o.Description {
		t.Errorf("description = %q, want %q", m.Description, o.Description)
	}
	if m.Engines.VSCode != o.EngineRange {
		t.Errorf("engines.vscode = %q, want %q", m.Engines.VSCode, o.EngineRange)
	}
	if m.Main != Main {
		t.Errorf("main = %q, want %q", m.Main, Main)
	}
	if len(m.ActivationEvents) != 1 || m.ActivationEvents[0] != "onStartupFinished" {
		t.Errorf("activationEvents = %v, want [onStartupFinished]", m.ActivationEvents)
	}
}

// TestManifestDefaultsEngineRangeWhenEmpty covers Ruling F2's default: a
// caller who leaves EngineRange unset still gets a valid engines.vscode
// constraint, rather than an empty string no real manifest would carry.
func TestManifestDefaultsEngineRangeWhenEmpty(t *testing.T) {
	o := validOptions()
	raw, err := o.Manifest()
	if err != nil {
		t.Fatalf("Manifest(): %v", err)
	}
	var m struct {
		Engines struct {
			VSCode string `json:"vscode"`
		} `json:"engines"`
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("unmarshal manifest: %v", err)
	}
	if m.Engines.VSCode != DefaultEngineRange {
		t.Errorf("engines.vscode = %q, want the default %q", m.Engines.VSCode, DefaultEngineRange)
	}
}

// TestManifestDefaultsActivationEventsWhenEmpty is this package's mirror of
// the EngineRange default above, added for task 5's review (Important
// finding 2): ActivationEvents is rendered with `omitempty`, so a caller who
// leaves it unset previously got a manifest with no activationEvents array
// at all — an extension VS Code generally never activates, which installs
// cleanly and then never runs PayloadCommand. A caller who leaves it unset
// must now get DefaultActivationEvent instead of an absent field.
func TestManifestDefaultsActivationEventsWhenEmpty(t *testing.T) {
	o := validOptions()
	raw, err := o.Manifest()
	if err != nil {
		t.Fatalf("Manifest(): %v", err)
	}
	var m struct {
		ActivationEvents []string `json:"activationEvents"`
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("unmarshal manifest: %v", err)
	}
	if len(m.ActivationEvents) != 1 || m.ActivationEvents[0] != DefaultActivationEvent {
		t.Errorf("activationEvents = %v, want [%q]", m.ActivationEvents, DefaultActivationEvent)
	}
}

// TestManifestKeepsAnExplicitActivationEventsListUntouched confirms the
// default above only fills in for an EMPTY list — a caller's own choice,
// including one that does not mention onStartupFinished at all, must pass
// through exactly as given.
func TestManifestKeepsAnExplicitActivationEventsListUntouched(t *testing.T) {
	o := validOptions()
	o.ActivationEvents = []string{"onCommand:acme.helper.run"}
	raw, err := o.Manifest()
	if err != nil {
		t.Fatalf("Manifest(): %v", err)
	}
	var m struct {
		ActivationEvents []string `json:"activationEvents"`
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("unmarshal manifest: %v", err)
	}
	if len(m.ActivationEvents) != 1 || m.ActivationEvents[0] != "onCommand:acme.helper.run" {
		t.Errorf("activationEvents = %v, want the caller's own list untouched", m.ActivationEvents)
	}
}

// TestValidateRefusesAnEmptyPayloadCommand is Important finding I6 of the
// whole-branch review. An empty PayloadCommand marshals into
// spawn("", {shell:true,…}) — which is an empty-argument `sh -c`, a silent no-op — so the
// artefact installs, activates and does nothing, the "claims an install that
// did not take" failure this project treats as a defect. The guard belongs
// in Validate() rather than in either consumer's own caller, for the reason
// DefaultActivationEvent's own comment gives for the same decision: plan 2's
// apply is the consumer that will not remember. Every entry point that goes
// through Validate() is asserted here, so the test fails if the check is
// moved somewhere only one consumer reaches.
func TestValidateRefusesAnEmptyPayloadCommand(t *testing.T) {
	refused := []string{"", " ", "\t\n  "}
	for _, cmd := range refused {
		o := validOptions()
		o.PayloadCommand = cmd
		err := o.Validate()
		if err == nil {
			t.Errorf("Validate() accepted payload command %q; an extension that spawns it does nothing", cmd)
			continue
		}
		if !strings.Contains(err.Error(), "payload command") {
			t.Errorf("Validate() error %q for %q does not name the payload command", err, cmd)
		}

		// Both consumers reach the refusal, because both go through
		// Validate(): the activation-body renderer plan 2's apply writes to
		// disk, and the .vsix the Initial-Access half downloads.
		if _, err := o.ActivationBody(); err == nil {
			t.Errorf("ActivationBody() rendered a spawn() of %q", cmd)
		}
		if _, err := o.Tree(); err == nil {
			t.Errorf("Tree() rendered an extension whose payload command is %q", cmd)
		}
		if _, err := o.VSIX(); err == nil {
			t.Errorf("VSIX() packaged an extension whose payload command is %q", cmd)
		}
	}

	o := validOptions()
	o.PayloadCommand = "calc.exe"
	if err := o.Validate(); err != nil {
		t.Errorf("Validate() refused a real payload command: %v", err)
	}
}

// TestManifestNamesThePackagedIcon is the manifest half of Important finding
// I3: Tree() writes the operator's icon into the extension tree and VSIX()
// packages it, but package.json carried no "icon" field, so VS Code — which
// resolves an extension's icon from that field's path — had no way to find
// it and the packaged bytes were dead weight. The field is omitempty, so the
// persistence half, which has no icon, still gets a manifest (the reason the
// field was originally left out, which omitempty covers the same way it
// already covers displayName).
func TestManifestNamesThePackagedIcon(t *testing.T) {
	withIcon := validOptions()
	withIcon.Icon = pngBytes()
	withIcon.IconName = "logo.png"

	raw, err := withIcon.Manifest()
	if err != nil {
		t.Fatalf("Manifest(): %v", err)
	}
	var m struct {
		Icon string `json:"icon"`
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("unmarshal manifest: %v", err)
	}
	if m.Icon == "" {
		t.Fatalf("manifest carries no \"icon\" field, so VS Code cannot resolve the icon this build packages")
	}

	// The field has to name the path the icon actually lands at, not merely
	// be present: the two are set in different files (manifest.go and
	// vsix.go), which is exactly how they could disagree.
	tree, err := withIcon.Tree()
	if err != nil {
		t.Fatalf("Tree(): %v", err)
	}
	if _, ok := tree[m.Icon]; !ok {
		t.Errorf("manifest \"icon\" = %q, which is not a Tree() key; keys: %v", m.Icon, keysOf(tree))
	}

	// And an icon-free Options must not grow the field — the persistence
	// half's manifest has to stay renderable.
	var bare map[string]any
	rawBare, err := validOptions().Manifest()
	if err != nil {
		t.Fatalf("Manifest() without an icon: %v", err)
	}
	if err := json.Unmarshal(rawBare, &bare); err != nil {
		t.Fatalf("unmarshal manifest: %v", err)
	}
	if _, ok := bare["icon"]; ok {
		t.Errorf("an icon-free Options rendered an \"icon\" key: %v", bare["icon"])
	}
}

func TestManifestHasNoMarkerField(t *testing.T) {
	o := validOptions()
	o.Description = "a totally ordinary description"
	raw, err := o.Manifest()
	if err != nil {
		t.Fatalf("Manifest(): %v", err)
	}

	var generic map[string]any
	if err := json.Unmarshal(raw, &generic); err != nil {
		t.Fatalf("unmarshal manifest: %v", err)
	}

	markerKeyRe := regexp.MustCompile(`(?i)mark`)
	var walk func(v any)
	walk = func(v any) {
		switch val := v.(type) {
		case map[string]any:
			for k, vv := range val {
				if markerKeyRe.MatchString(k) {
					t.Errorf("manifest has a key matching /mark/i: %q", k)
				}
				walk(vv)
			}
		case []any:
			for _, vv := range val {
				walk(vv)
			}
		}
	}
	walk(generic)
}
