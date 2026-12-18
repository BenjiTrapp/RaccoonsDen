package webweapon

import (
	"strings"
	"testing"
)

// The live mode exists for exactly one caller (the browser-hook overlay), and its whole
// value is that what the victim types can actually be read back. These tests pin the
// three properties that carry that: the inputs are typeable, the secret one is masked,
// and the default stays inert for everybody else.

func TestLiveFieldsAreTypeableAndTheSecretOneIsMasked(t *testing.T) {
	page := LurePresetPage("vpn-portal", LocaleFor("de"))
	page.Live = true
	html, err := RenderLure(page, false)
	if err != nil {
		t.Fatal(err)
	}

	for _, bad := range []string{"readonly", `tabindex="-1" aria-hidden="true">`} {
		if strings.Contains(html, bad) && strings.Contains(html, `name="username"`) {
			// readonly may legitimately appear nowhere; the pairing is what matters.
			if strings.Contains(html, `readonly`) {
				t.Errorf("a live field is still inert (%q present)", bad)
			}
		}
	}
	for _, want := range []string{
		`name="username"`,
		`name="password"`,
		`type="password"`,
		`placeholder="Passwort"`,     // the victim still reads their own language
		`placeholder="Benutzername"`, // …
		`<form class="lp-fields" id="lp-f"`,
		`type="submit" form="lp-f"`, // the call-to-action submits it from outside the form
	} {
		if !strings.Contains(html, want) {
			t.Errorf("live render is missing %q", want)
		}
	}
	if strings.Contains(html, "data-bitb-open") {
		t.Error("a live overlay must not carry the BITB trigger marker: there is no fake " +
			"window behind it, so it is a dead attribute and a free string to detect on")
	}
}

func TestInertIsStillTheDefault(t *testing.T) {
	page := LurePresetPage("vpn-portal", LocaleFor("en"))
	html, err := RenderLure(page, false)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(html, "readonly") {
		t.Error("without Live the fields must stay inert decoration — the BITB flow captures " +
			"in the fake window, and a form that drops what it collects traps the operator")
	}
	if strings.Contains(html, `name="password"`) || strings.Contains(html, "<form") {
		t.Error("the inert render grew a real form")
	}
}

func TestEveryLocaleDeclaresAPasswordLabelItActuallyUses(t *testing.T) {
	for _, code := range LocaleKeys() {
		lt := LureTextFor(code)
		if strings.TrimSpace(lt.PasswordLabel) == "" {
			t.Errorf("%s declares no PasswordLabel, so a live overlay in that language would "+
				"show the victim their own password in clear", code)
			continue
		}
		for name, fields := range map[string][]string{
			"PortalFields": lt.PortalFields, "SignupFields": lt.SignupFields,
		} {
			found := false
			for _, f := range fields {
				if IsPasswordLabel(f) {
					found = true
					break
				}
			}
			if !found {
				t.Errorf("%s: no entry of %s matches PasswordLabel %q — the two have drifted apart",
					code, name, lt.PasswordLabel)
			}
		}
	}
}

func TestEveryLocaleRendersItsLiveSecretFieldMasked(t *testing.T) {
	// The end-to-end version of the check above: render, then count masked inputs.
	for _, code := range LocaleKeys() {
		page := LurePresetPage("vpn-portal", LocaleFor(code))
		page.Live = true
		html, err := RenderLure(page, false)
		if err != nil {
			t.Fatalf("%s: %v", code, err)
		}
		if n := strings.Count(html, `type="password"`); n != 1 {
			t.Errorf("%s: %d masked inputs in the live overlay, want exactly 1", code, n)
		}
	}
}

func TestOnlyPresetsWithFieldsAreOfferedForAnOverlay(t *testing.T) {
	got := LureFieldPresets()
	if len(got) == 0 {
		t.Fatal("no preset carries a fields block — an overlay would have nothing to harvest")
	}
	for _, pr := range got {
		page := LurePresetPage(pr.Key, LocaleFor("en"))
		page.Live = true
		html, err := RenderLure(page, false)
		if err != nil {
			t.Fatalf("%s: %v", pr.Key, err)
		}
		if !strings.Contains(html, `name="password"`) {
			t.Errorf("%s is offered for overlays but renders no password field", pr.Key)
		}
	}
	// And the inverse: a preset whose only action opens a fake window must NOT be offered,
	// because an overlay built from it harvests nothing at all.
	for _, pr := range got {
		if pr.Key == "session-expired" {
			t.Error("session-expired has no fields block and must not be offered for overlays")
		}
	}
}
