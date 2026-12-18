package persist

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

var testKey = []byte("engagement-key-one")

func mustTechnique(t *testing.T, id string) Technique {
	t.Helper()
	tq, ok := ByID(id)
	if !ok {
		t.Fatalf("technique %q not in catalogue", id)
	}
	return tq
}

func TestRandomizedParamsDifferAcrossCalls(t *testing.T) {
	tq := mustTechnique(t, "systemd-user")
	in := map[string]string{"payload": "/opt/agent/run"}

	seen := map[string]bool{}
	for i := 0; i < 20; i++ {
		r, err := Resolve(tq, in, testKey)
		if err != nil {
			t.Fatalf("Resolve: %v", err)
		}
		name := r.Values["name"]
		if name == "" {
			t.Fatal("randomised name was left empty")
		}
		seen[name] = true
	}
	if len(seen) < 2 {
		t.Fatalf("20 resolutions produced %d distinct names; a fixed name is a correlation IOC", len(seen))
	}
}

func TestOperatorSuppliedValueBeatsTheDefault(t *testing.T) {
	tq := Technique{
		ID: "x", Executor: "x-exec", Scope: ScopeRoot,
		Params: []Param{
			{Name: "label", Kind: KindName, Default: "fromdefault"},
			{Name: "gen", Kind: KindName, Randomize: true},
		},
	}
	r, err := Resolve(tq, map[string]string{"label": "operator", "gen": "chosen"}, testKey)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if r.Values["label"] != "operator" {
		t.Errorf("label = %q, want the operator's value over the default", r.Values["label"])
	}
	if r.Values["gen"] != "chosen" {
		t.Errorf("gen = %q, want the operator's value over randomisation", r.Values["gen"])
	}

	r, err = Resolve(tq, nil, testKey)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if r.Values["label"] != "fromdefault" {
		t.Errorf("label = %q, want the default when nothing is supplied", r.Values["label"])
	}
}

func TestResolvedCarriesTheTechniqueIdentityAndExecutorKey(t *testing.T) {
	tq := mustTechnique(t, "systemd-system")
	r, err := Resolve(tq, map[string]string{"payload": "/opt/agent/run"}, testKey)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if r.TechniqueID != "systemd-system" || r.ExecutorKey != "systemd-unit" {
		t.Errorf("got ID %q executor %q", r.TechniqueID, r.ExecutorKey)
	}
	if r.Values["scope"] != "system" {
		t.Errorf("scope = %q, want the technique's defaulted identity param", r.Values["scope"])
	}
}

func TestMissingRequiredParamIsAnError(t *testing.T) {
	tq := mustTechnique(t, "systemd-user")
	_, err := Resolve(tq, map[string]string{}, testKey)
	if err == nil || !strings.Contains(err.Error(), "payload") {
		t.Fatalf("err = %v, want an error naming the missing %q param", err, "payload")
	}
	_, err = Resolve(tq, map[string]string{"payload": ""}, testKey)
	if err == nil {
		t.Fatal("an empty value must not satisfy a required param")
	}
}

func TestUnknownInputIsAnError(t *testing.T) {
	// A mistyped key that is silently dropped would install with the default
	// the operator thought they had overridden.
	tq := mustTechnique(t, "systemd-user")
	_, err := Resolve(tq, map[string]string{"payload": "/opt/a", "paylod": "/opt/b"}, testKey)
	if err == nil || !strings.Contains(err.Error(), "paylod") {
		t.Fatalf("err = %v, want an error naming the unknown input", err)
	}
}

func TestSecretParamIsNeverPlacedInValues(t *testing.T) {
	tq := Technique{
		ID: "x", Executor: "x-exec", Scope: ScopeRoot,
		Params: []Param{
			{Name: "payload", Kind: KindPath, Required: true},
			{Name: "token", Kind: KindName, Required: true, Secret: true},
		},
	}
	r, err := Resolve(tq, map[string]string{"payload": "/opt/a", "token": "hunter2"}, testKey)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if _, present := r.Values["token"]; present {
		t.Error("secret param token is in Values")
	}
	for k, v := range r.Values {
		if strings.Contains(v, "hunter2") {
			t.Errorf("secret leaked into Values[%q]", k)
		}
	}
	if _, err := Resolve(tq, map[string]string{"payload": "/opt/a"}, testKey); err == nil {
		t.Error("a required secret that is absent must still be an error")
	}
}

func mustMarker(t *testing.T, key []byte, techniqueID, target string) string {
	t.Helper()
	m, err := Marker(key, techniqueID, target)
	if err != nil {
		t.Fatalf("Marker(%q, %q, %q): %v", key, techniqueID, target, err)
	}
	return m
}

func TestMarkerIsStableForTheSameInputsAndDiffersAcrossEngagements(t *testing.T) {
	a := mustMarker(t, testKey, "systemd-user", "unit-a")
	if a != mustMarker(t, testKey, "systemd-user", "unit-a") {
		t.Error("marker is not stable for identical inputs")
	}
	if len(a) != 16 {
		t.Errorf("marker %q has length %d, want 16", a, len(a))
	}
	if strings.Trim(a, "0123456789abcdef") != "" {
		t.Errorf("marker %q is not lowercase hex", a)
	}
	if a == mustMarker(t, []byte("engagement-key-two"), "systemd-user", "unit-a") {
		t.Error("marker is the same under a different engagement key")
	}
	if a == mustMarker(t, testKey, "systemd-system", "unit-a") {
		t.Error("marker is the same for a different technique")
	}
	if a == mustMarker(t, testKey, "systemd-user", "unit-b") {
		t.Error("marker is the same for a different target")
	}
	// The NUL separator is what keeps ("ab","c") and ("a","bc") apart.
	if mustMarker(t, testKey, "ab", "c") == mustMarker(t, testKey, "a", "bc") {
		t.Error("technique/target boundary is ambiguous")
	}
}

func TestEmptyEngagementKeyCannotYieldAMarker(t *testing.T) {
	// An HMAC under an empty key is computable by anyone, so a tag made with
	// one would mark nothing as ours.
	for _, key := range [][]byte{nil, {}} {
		m, err := Marker(key, "systemd-user", "unit-a")
		if err == nil {
			t.Errorf("Marker(%#v) returned %q with no error", key, m)
		}
		if m != "" {
			t.Errorf("Marker(%#v) returned a tag %q alongside its error", key, m)
		}
	}
}

func TestEmptyEngagementKeyIsRefused(t *testing.T) {
	// Resolve does not derive a marker, but the key is needed by the install
	// step that does; a missing one is caught at the operator's entry point.
	tq := mustTechnique(t, "systemd-user")
	if _, err := Resolve(tq, map[string]string{"payload": "/opt/a"}, nil); err == nil {
		t.Fatal("expected an error for an empty engagement key")
	}
}

// Review Focus 2
func TestValueWithQuoteNewlineOrMetacharacterIsRefused(t *testing.T) {
	cases := []struct {
		value string
		char  string // what the error must name
	}{
		{`a"b`, `"`},
		{"a\nb", `\n`},
		{"a\rb", `\r`},
		{"$(id)", "$"},
		{"`id`", "`"},
		{"a;b", ";"},
		{"a|b", "|"},
		{"a&b", "&"},
		{"a%nb", "%"},
		{`a\b`, `\`},
		{"a'b", "'"},
	}
	for _, param := range []string{"payload", "name"} {
		for _, c := range cases {
			in := map[string]string{"payload": "/opt/a", "name": "okname"}
			in[param] = c.value
			if param == "payload" {
				in[param] = "/opt/" + c.value
			}
			_, err := Resolve(mustTechnique(t, "systemd-user"), in, testKey)
			if err == nil {
				t.Errorf("%s=%q was accepted", param, in[param])
				continue
			}
			if !strings.Contains(err.Error(), param) || !strings.Contains(err.Error(), c.char) {
				t.Errorf("%s=%q: error %q does not name the param and the character %s", param, in[param], err, c.char)
			}
		}
	}
}

func TestRefusedValueIsNotReturnedInPartialForm(t *testing.T) {
	tq := mustTechnique(t, "systemd-user")
	r, err := Resolve(tq, map[string]string{"payload": "/opt/a;b"}, testKey)
	if err == nil {
		t.Fatal("expected an error")
	}
	if !reflect.DeepEqual(r, Resolved{}) {
		t.Errorf("a failed resolution returned %+v, want the zero Resolved", r)
	}
}

func TestNameWithPathSeparatorIsRefused(t *testing.T) {
	// A name becomes a file name; a slash would walk out of the target directory.
	tq := mustTechnique(t, "systemd-user")
	_, err := Resolve(tq, map[string]string{"payload": "/opt/a", "name": "x/../evil"}, testKey)
	if err == nil || !strings.Contains(err.Error(), "/") {
		t.Fatalf("err = %v, want an error naming %q", err, "/")
	}
}

func TestOrdinaryPathsAndNamesAreAccepted(t *testing.T) {
	tq := mustTechnique(t, "systemd-user")
	_, err := Resolve(tq, map[string]string{"payload": "/opt/agent-1/run_me.bin", "name": "dbus-helper@1.x"}, testKey)
	if err != nil {
		t.Fatalf("Resolve rejected ordinary values: %v", err)
	}
}

// The unset-home refusal belongs to the implant executor, not here: Resolve
// runs on the console, and the artefact lands under the implant host's home,
// so only the implant can say whether that home exists. Resolve therefore must
// not expand a home-relative path, and must not substitute the console's HOME
// or a /root fallback for it.
func TestHomeRelativePathIsLeftSymbolicForTheImplantToExpand(t *testing.T) {
	t.Setenv("HOME", "/console/home")
	tq := mustTechnique(t, "systemd-user")
	for _, p := range []string{"~/bin/agent", "$HOME/bin/agent"} {
		r, err := Resolve(tq, map[string]string{"payload": p}, testKey)
		if err != nil {
			t.Errorf("payload %q refused: %v", p, err)
			continue
		}
		if r.Values["payload"] != p {
			t.Errorf("payload %q came back as %q; it must stay symbolic", p, r.Values["payload"])
		}
	}

	t.Setenv("HOME", "")
	r, err := Resolve(tq, map[string]string{"payload": "~/bin/agent"}, testKey)
	if err != nil {
		t.Fatalf("an unset console HOME must not matter: %v", err)
	}
	if r.Values["payload"] != "~/bin/agent" {
		t.Errorf("payload = %q, want it untouched", r.Values["payload"])
	}
}

func TestDollarIsRefusedEverywhereExceptTheHomePrefix(t *testing.T) {
	tq := mustTechnique(t, "systemd-user")
	for _, p := range []string{
		"/opt/$HOME/agent", "/opt/$x", "$HOME", "$HOMEX/agent", "${HOME}/agent",
		"$HOME/$HOME/agent", "~/$(id)",
	} {
		_, err := Resolve(tq, map[string]string{"payload": p}, testKey)
		if err == nil || !strings.Contains(err.Error(), "$") {
			t.Errorf("payload %q: err = %v, want a refusal naming %q", p, err, "$")
		}
	}
}

func TestPathContainingASpaceIsAccepted(t *testing.T) {
	// A space is not injection, and /home/user/My Documents is a real path.
	tq := mustTechnique(t, "systemd-user")
	for _, p := range []string{"/home/user/My Documents/agent", "~/My Documents/agent", "$HOME/My Documents/agent"} {
		r, err := Resolve(tq, map[string]string{"payload": p}, testKey)
		if err != nil {
			t.Errorf("payload %q refused: %v", p, err)
		} else if r.Values["payload"] != p {
			t.Errorf("payload %q came back as %q", p, r.Values["payload"])
		}
	}
}

func TestNameContainingASpaceIsRefused(t *testing.T) {
	// A name becomes a unit or file name, where a space is not legal.
	tq := mustTechnique(t, "systemd-user")
	_, err := Resolve(tq, map[string]string{"payload": "/opt/a", "name": "a b"}, testKey)
	if err == nil || !strings.Contains(err.Error(), "' '") {
		t.Fatalf("err = %v, want a refusal naming the space", err)
	}
}

// No catalogue technique uses KindWinPath yet (that is Tasks 6-12's job), so
// these call validate() directly, as TestAnUnhandledKindIsRefusedByName
// already does for the kinds Resolve cannot reach through a Technique.

// C12: KindPath refuses '\' and '(' ')', so no real Windows path resolves.
// KindWinPath exists to accept exactly this path.
func TestWinPathAcceptsARealWindowsPath(t *testing.T) {
	v := `C:\Users\tdc\AppData\Local\App\dxgi.dll`
	if err := validate(Param{Name: "payload", Kind: KindWinPath}, v); err != nil {
		t.Fatalf("validate(%q) = %v, want nil", v, err)
	}
}

func TestWinPathAcceptsAProgramFilesPathWithParentheses(t *testing.T) {
	v := `C:\Program Files (x86)\App\version.dll`
	if err := validate(Param{Name: "payload", Kind: KindWinPath}, v); err != nil {
		t.Fatalf("validate(%q) = %v, want nil", v, err)
	}
}

func TestWinPathStillRefusesPercentForEnvironmentExpansion(t *testing.T) {
	// %APPDATA% expansion is real on Windows; a value that reaches a
	// registry value or a task argument must not carry it.
	v := `C:\Users\tdc\%APPDATA%\App\dxgi.dll`
	err := validate(Param{Name: "payload", Kind: KindWinPath}, v)
	if err == nil || !strings.Contains(err.Error(), "%") {
		t.Fatalf("validate(%q) = %v, want a refusal naming %q", v, err, "%")
	}
}

func TestWinPathStillRefusesQuotesSemicolonsAndControlCharacters(t *testing.T) {
	cases := []struct {
		value string
		char  string
	}{
		{`C:\a"b`, `"`},
		{"C:\\a'b", "'"},
		{"C:\\a`b", "`"},
		{"C:\\a$b", "$"},
		{"C:\\a;b", ";"},
		{"C:\\a|b", "|"},
		{"C:\\a&b", "&"},
		{"C:\\a<b", "<"},
		{"C:\\a>b", ">"},
		{"C:\\a*b", "*"},
		{"C:\\a?b", "?"},
		{"C:\\a!b", "!"},
		{"C:\\a#b", "#"},
		{"C:\\a{b", "{"},
		{"C:\\a}b", "}"},
		{"C:\\a[b", "["},
		{"C:\\a]b", "]"},
		{"C:\\a\nb", `\n`},
		{"C:\\a\rb", `\r`},
		{"C:\\a\tb", `\t`},
	}
	for _, c := range cases {
		err := validate(Param{Name: "payload", Kind: KindWinPath}, c.value)
		if err == nil || !strings.Contains(err.Error(), "payload") || !strings.Contains(err.Error(), c.char) {
			t.Errorf("value %q: err = %v, want a refusal naming the param and %s", c.value, err, c.char)
		}
	}
}

// Review Focus 5: revert compares the resolved value against the ledger's
// recorded path exactly. A UNC path collapses leading separators under
// filepath.Clean, and a trailing separator survives install only to vanish
// on the next comparison — either way the comparison can never round-trip,
// so a refusal here is the honest answer, not an over-eager rejection.
func TestWinPathRefusesAUNCPathAndATrailingSeparatorByName(t *testing.T) {
	cases := []string{
		`\\server\share\App\dxgi.dll`,
		`C:\Users\tdc\AppData\Local\App\`,
		// D4 of the final review: the two refusals above tested the
		// BACKSLASH spellings only, and the Windows APIs accept either
		// separator — so these two named the same two refused shapes and
		// passed validation anyway, becoming the refused forms later
		// under the implant's own filepath.Clean (which folds "/" to "\"
		// on a windows GOOS build). An advertised refusal a different
		// spelling of the same path walks past is not a refusal.
		`//server/share/App/dxgi.dll`,
		`C:/Users/tdc/AppData/Local/App/`,
		// Mixed spellings, since nothing stops an operator from pasting
		// one: a UNC prefix written one way and separators the other.
		`\/server/share/App/dxgi.dll`,
		`C:\Users\tdc\App/`,
	}
	for _, v := range cases {
		err := validate(Param{Name: "payload", Kind: KindWinPath}, v)
		// The refusal has to name the param and WHICH of the two shapes
		// it is, not merely fail: the message is what tells an operator
		// whether to drop a trailing separator or stop using a UNC path.
		// Deliberately NOT asserting on a literal backslash the way an
		// earlier version did — the forward-slash spellings below are
		// echoed back as the operator typed them, and there is no
		// backslash in them to find.
		if err == nil {
			t.Errorf("validate(%q) = nil, want a refusal", v)
			continue
		}
		if !strings.Contains(err.Error(), "payload") ||
			(!strings.Contains(err.Error(), "UNC") && !strings.Contains(err.Error(), "trailing")) {
			t.Errorf("validate(%q) = %v, want a refusal naming the param and which shape it is", v, err)
		}
	}
	// The normalisation must not start refusing ordinary forward-slash
	// paths that are neither UNC nor trailing-separator: Windows resolves
	// "C:/App/x.dll" perfectly well, and refusing it would be a new
	// refusal invented by this fix rather than the two it is widening.
	for _, v := range []string{`C:/App/x.dll`, `C:\App\x.dll`, `App/x.dll`} {
		if err := validate(Param{Name: "payload", Kind: KindWinPath}, v); err != nil {
			t.Errorf("validate(%q) = %v, want it accepted — only UNC and a trailing separator "+
				"are refused, in either spelling", v, err)
		}
	}
}

// TestKindTextAcceptsOrdinaryProseAndRefusesInjectionChars is I-7, final
// review: KindText exists so an operator can write a plausible systemd
// Description= sentence — spaces and ordinary punctuation have to pass —
// while the characters that would change what a RENDERED FIELD says,
// rather than how it reads, still do not.
func TestKindTextAcceptsOrdinaryProseAndRefusesInjectionChars(t *testing.T) {
	accepted := []string{
		"Backup synchronization helper, runs hourly.",
		"Automatic update daemon (internal use only) - do not disable!",
		"operator's own notes: see ticket #4471?",
	}
	for _, v := range accepted {
		if err := validate(Param{Name: "description", Kind: KindText}, v); err != nil {
			t.Errorf("validate(%q) = %v, want ordinary prose accepted", v, err)
		}
	}
	refused := []string{
		`says "hello"`,      // closes a quoted value
		"uses `backticks`",  // escape-adjacent
		`a\backslash`,       // systemd quoted-string escape
		"$HOME expansion",   // substitution
		"100%done",          // specifier expansion
		"a;b", "a|b", "a&b", // shell-adjacent, defensive
		"line one\rline two", // control character
	}
	for _, v := range refused {
		if err := validate(Param{Name: "description", Kind: KindText}, v); err == nil {
			t.Errorf("validate(%q) = nil, want a refusal", v)
		}
	}
}

// TestSystemdUnitDescriptionIsOperatorSettableAndOptional is I-7, final
// review: description is now a declared catalogue Param (unitParams,
// technique.go), so Resolve must stop refusing it as an unknown key, must
// carry an operator-supplied value through to Resolved.Values, and must
// leave it OUT of Values entirely when the operator supplies nothing —
// Default is deliberately "" (not the implant's own fallback sentence),
// so the catalogue never ships a second copy of
// pkg/command/persist_apply.go's systemdUnitDefaultDescription that could
// drift from it.
func TestSystemdUnitDescriptionIsOperatorSettableAndOptional(t *testing.T) {
	tq := mustTechnique(t, "systemd-user")

	r, err := Resolve(tq, map[string]string{
		"payload":     "/opt/agent/run",
		"description": "Backup synchronization helper",
	}, testKey)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if r.Values["description"] != "Backup synchronization helper" {
		t.Errorf("description = %q, want the operator's own sentence carried through", r.Values["description"])
	}

	r, err = Resolve(tq, map[string]string{"payload": "/opt/agent/run"}, testKey)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if _, present := r.Values["description"]; present {
		t.Errorf("Values = %#v, want no \"description\" key when the operator supplied none — "+
			"the implant's own default must take over, not a second copy of it in the catalogue", r.Values)
	}
}

// Ruling R1
func TestEnumValueOutsideTheAllowedSetIsRefused(t *testing.T) {
	tq := mustTechnique(t, "systemd-user")
	_, err := Resolve(tq, map[string]string{"payload": "/opt/a", "scope": "system"}, testKey)
	if err == nil {
		t.Fatal("systemd-user accepted scope=system, contradicting its own ID")
	}
	for _, want := range []string{"scope", "system", "user"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %q", err, want)
		}
	}

	prof := mustTechnique(t, "bashrc")
	if _, err := Resolve(prof, map[string]string{"payload": "/opt/a", "profile": "zshrc"}, testKey); err == nil {
		t.Error("bashrc accepted profile=zshrc")
	}
	if _, err := Resolve(prof, map[string]string{"payload": "/opt/a", "profile": "bashrc"}, testKey); err != nil {
		t.Errorf("bashrc rejected its own profile value: %v", err)
	}
}

func TestEveryEnumParamDeclaresItsAllowedValues(t *testing.T) {
	// Without this, a new enum param with no Enum silently loses validation.
	for _, tq := range Catalogue() {
		for _, p := range tq.Params {
			if p.Kind != KindEnum {
				continue
			}
			if len(p.Enum) == 0 {
				t.Errorf("%s: enum param %q declares no Enum", tq.ID, p.Name)
				continue
			}
			if p.Default != "" {
				found := false
				for _, v := range p.Enum {
					found = found || v == p.Default
				}
				if !found {
					t.Errorf("%s: default %q of %q is not in its Enum %v", tq.ID, p.Default, p.Name, p.Enum)
				}
			}
		}
	}
}

func TestAnUnhandledKindIsRefusedByName(t *testing.T) {
	// Falling through to success would let a value of an unvalidated kind
	// reach an artefact unchecked, and report that it had been resolved.
	for _, k := range []Kind{KindBool, KindDuration, KindTrigger, KindSchedule, Kind("bogus")} {
		err := validate(Param{Name: "p", Kind: k}, "anything")
		if !errors.Is(err, errUnvalidatedKind) || !strings.Contains(err.Error(), string(k)) {
			t.Errorf("kind %q: err = %v, want errUnvalidatedKind naming the kind", k, err)
		}
	}
}

func TestEveryKindTheCatalogueUsesHasAValidationBranch(t *testing.T) {
	// Adding a technique with a bool or duration param must fail here, not
	// silently resolve with its value unchecked.
	for _, tq := range Catalogue() {
		for _, p := range tq.Params {
			if err := validate(p, "x"); errors.Is(err, errUnvalidatedKind) {
				t.Errorf("%s: param %q has kind %q with no validation branch", tq.ID, p.Name, p.Kind)
			}
		}
	}
}
