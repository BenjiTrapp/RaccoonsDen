package htaweapon

import (
	"encoding/xml"
	"strings"
	"testing"
)

// The escaping is the only part of an HTA that can be got wrong silently: a
// quote that closes the literal early turns the command into script, and the
// symptom on the target is "nothing happened".
func TestJScriptEscapingSurvivesHostileCommands(t *testing.T) {
	cases := []struct {
		name string
		cmd  string
		// want is a fragment that must appear in the generated literal.
		want string
		// absent is a fragment that must NOT appear, i.e. the unescaped form.
		absent string
	}{
		{"double quote", `echo "hi"`, `echo \"hi\"`, `+ "echo "hi""`},
		{"backslash", `C:\Windows\x`, `C:\\Windows\\x`, ""},
		{"both", `"C:\a b\x.exe"`, `\"C:\\a b\\x.exe\"`, ""},
		{"newline", "a\nb", `a\nb`, ""},
		{"script break", `x"); alert(1); ("`, `x\"); alert(1); (\"`, `x"); alert(1); ("`},
	}
	for _, c := range cases {
		res, err := HTA(HTASpec{Command: c.cmd, Engine: EngineJScript})
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if !strings.Contains(res.HTML, c.want) {
			t.Errorf("%s: the escaped command %q is not in the output", c.name, c.want)
		}
		if c.absent != "" && strings.Contains(res.HTML, c.absent) {
			t.Errorf("%s: the UNESCAPED form %q is in the output — the literal closes early",
				c.name, c.absent)
		}
	}
}

// VBScript has only one escape (doubled quotes) and no way to put a newline in
// a literal at all, so a newline must be spliced rather than dropped.
func TestVBScriptEscapingDoublesQuotesAndSplicesNewlines(t *testing.T) {
	res, err := HTA(HTASpec{Command: `echo "a"`, Engine: EngineVBScript})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.HTML, `echo ""a""`) {
		t.Error("quotes were not doubled for VBScript")
	}
	res, err = HTA(HTASpec{Command: "a\nb", Engine: EngineVBScript})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.HTML, `chr(10)`) {
		t.Error("a newline was not spliced with chr(10); VBScript cannot express it in a literal, " +
			"so it would have been silently lost")
	}
	if strings.Contains(res.HTML, "\"a\nb\"") {
		t.Error("a raw newline is inside a VBScript literal, which will not parse")
	}
}

// The title goes into HTML, not into script, and needs HTML escaping.
func TestTheTitleIsHTMLEscaped(t *testing.T) {
	res, err := HTA(HTASpec{Command: "x", Title: `</title><script>alert(1)</script>`})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(res.HTML, "<script>alert(1)</script>") {
		t.Error("the title was injected as markup")
	}
	if !strings.Contains(res.HTML, "&lt;/title&gt;") {
		t.Error("the title was not HTML-escaped")
	}
}

// HTA:APPLICATION is what makes mshta grant the script local trust. Without it
// ActiveXObject is blocked and the artefact does nothing — a failure mode that
// looks identical to being detected.
func TestTheApplicationElementIsAlwaysPresent(t *testing.T) {
	for _, hidden := range []bool{false, true} {
		res, err := HTA(HTASpec{Command: "x", Hidden: hidden})
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(res.HTML, "hta:application") {
			t.Errorf("hidden=%v: no hta:application element, so the script runs in the Internet "+
				"zone and ActiveXObject is blocked", hidden)
		}
	}
}

// Hidden must close the window, and must NOT be described as hiding the process.
func TestHiddenClosesTheWindowAndSaysWhatItDoesNotHide(t *testing.T) {
	res, err := HTA(HTASpec{Command: "x", Hidden: true})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.HTML, "window.close()") {
		t.Error("a hidden HTA does not close its window")
	}
	gaps := strings.Join(res.RestGaps, " ")
	if !strings.Contains(gaps, "HIDES A WINDOW, NOT A PROCESS") {
		t.Error("the rest-gaps do not say that mshta.exe stays visible")
	}
}

// The package's defining honesty: an HTA cannot carry shellcode, and the output
// has to say so where an operator will read it.
func TestTheOutputSaysItCannotCarryShellcode(t *testing.T) {
	res, err := HTA(HTASpec{Command: "x"})
	if err != nil {
		t.Fatal(err)
	}
	gaps := strings.Join(res.RestGaps, " ")
	for _, want := range []string{"NOT SHELLCODE", "launcher", "pkg/scwrap"} {
		if !strings.Contains(gaps, want) {
			t.Errorf("the rest-gaps do not mention %q", want)
		}
	}
	if res.ATTACK != "T1218.005" {
		t.Errorf("ATT&CK id is %q, want T1218.005", res.ATTACK)
	}
}

func TestAnEmptyCommandIsRefused(t *testing.T) {
	if _, err := HTA(HTASpec{Command: "   "}); err == nil {
		t.Fatal("an empty command produced an HTA that does nothing")
	}
	if _, err := HTA(HTASpec{Command: "x", Engine: "powershell"}); err == nil {
		t.Fatal("an unknown engine was accepted")
	}
}

// The WiX source must be well-formed XML. It cannot be compiled here, so
// parsing it is the strongest check available — and saying that out loud is the
// point.
func TestWiXSourceIsWellFormedXML(t *testing.T) {
	res, err := WiXSource(WiXSpec{
		ProductName: `Acme & Co "Updater"`, PayloadName: "payload.exe",
		RunCommand: `cmd.exe /c "echo <hi>"`,
	})
	if err != nil {
		t.Fatal(err)
	}
	var v any
	if err := xml.Unmarshal([]byte(res.Source), &v); err != nil {
		t.Fatalf("the generated WiX source is not well-formed XML: %v\n%s", err, res.Source)
	}
	// The hostile strings must be escaped, not present raw.
	if strings.Contains(res.Source, `Acme & Co`) {
		t.Error("an ampersand was not escaped")
	}
	if strings.Contains(res.Source, `echo <hi>`) {
		t.Error("angle brackets in the custom action were not escaped")
	}
	if !strings.Contains(res.Source, "&amp;") || !strings.Contains(res.Source, "&lt;") {
		t.Error("nothing was escaped at all")
	}
}

// The custom action is the offensive point, and it must be the documented
// combination rather than a guess.
func TestTheCustomActionRunsDeferredAndNonImpersonating(t *testing.T) {
	res, err := WiXSource(WiXSpec{PayloadName: "p.exe", RunCommand: "p.exe"})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`Execute="deferred"`, `Impersonate="no"`, "InstallExecuteSequence"} {
		if !strings.Contains(res.Source, want) {
			t.Errorf("the custom action is missing %s, so it would not run as SYSTEM", want)
		}
	}
	// And no custom action at all when none was asked for.
	res2, err := WiXSource(WiXSpec{PayloadName: "p.exe"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(res2.Source, "CustomAction") {
		t.Error("a custom action appeared without a command")
	}
}

// The WiX output must refuse to be mistaken for an MSI.
func TestWiXOutputDeniesBeingAnMSI(t *testing.T) {
	res, err := WiXSource(WiXSpec{PayloadName: "p.exe"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Source, "NOT AN MSI") {
		t.Error("the generated file does not say it is source rather than an MSI")
	}
	gaps := strings.Join(res.RestGaps, " ")
	if !strings.Contains(gaps, "NO MSI IS PRODUCED") {
		t.Error("the rest-gaps do not say no MSI is produced")
	}
	if !strings.Contains(res.BuildWith, "wixl") {
		t.Error("the output does not say how to compile it")
	}
	// The placeholder GUID must be flagged, because a forgotten one produces two
	// packages that consider each other upgrades.
	if !strings.Contains(res.Source, "PUT-A-FRESH-GUID-HERE") {
		t.Error("the UpgradeCode placeholder is not obvious")
	}
	if !strings.Contains(gaps, "UpgradeCode IS A PLACEHOLDER") {
		t.Error("the rest-gaps do not mention the placeholder GUID")
	}
}

func TestWiXRefusesWithoutAPayloadName(t *testing.T) {
	if _, err := WiXSource(WiXSpec{}); err == nil {
		t.Fatal("WiX source was generated with no file to install")
	}
}
