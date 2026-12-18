package persistwire

import (
	"encoding/base64"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

func sample() Artefacts {
	return Artefacts{
		{Kind: KindDiscrete, Locator: "/etc/systemd/system/My Unit.service"},
		{
			Kind:            KindSlot,
			Locator:         `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Userinit`,
			Previous:        `C:\Windows\system32\userinit.exe,`,
			PreviousExisted: true,
		},
		{
			Kind:            KindSlot,
			Locator:         "/home/u/.bashrc",
			Previous:        `export PATH="a=b:c" # it's "quoted"`,
			PreviousExisted: true,
		},
	}
}

func TestArtefactsRoundTripThroughEncode(t *testing.T) {
	in := sample()
	got, err := DecodeArtefacts(in.Encode())
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !reflect.DeepEqual(got, in) {
		t.Fatalf("round trip changed the artefacts:\n got %#v\nwant %#v", got, in)
	}
}

func TestEmptyArtefactsRoundTrip(t *testing.T) {
	got, err := DecodeArtefacts(Artefacts(nil).Encode())
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("got %#v, want none", got)
	}
}

func TestSlotArtefactCarriesItsPreviousValue(t *testing.T) {
	// A slot is edited in place, so Previous is the only copy of what to put
	// back. A codec that dropped it would make revert destroy the original.
	in := Artefacts{{Kind: KindSlot, Locator: "k", Previous: "a=b:c", PreviousExisted: true}}
	got, err := DecodeArtefacts(in.Encode())
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(got) != 1 || got[0].Kind != KindSlot || got[0].Previous != "a=b:c" {
		t.Fatalf("slot lost its previous value: %#v", got)
	}
}

func TestNonUTF8BytesSurviveByteForByte(t *testing.T) {
	// Previous is the only copy of a value that may genuinely hold non-UTF-8:
	// a Latin-1 comment in authorized_keys, an unpaired UTF-16 surrogate.
	// JSON strings cannot carry those, and encoding/json would replace them
	// with U+FFFD without reporting an error.
	in := Artefacts{
		{Kind: KindDiscrete, Locator: "/tmp/a\xffb"},
		{Kind: KindSlot, Locator: "k\xc0\xaf", Previous: "ssh-rsa AAAA caf\xe9\xff\x00", PreviousExisted: true},
	}
	got, err := DecodeArtefacts(in.Encode())
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !reflect.DeepEqual(got, in) {
		t.Fatalf("bytes changed in transit:\n got %#v\nwant %#v", got, in)
	}
}

func TestSlotThatDidNotExistIsDistinguishableFromOneHoldingEmpty(t *testing.T) {
	// Revert deletes the first and restores the second to "". Both have an
	// empty Previous, so only PreviousExisted tells them apart across the wire.
	absent := Artefact{Kind: KindSlot, Locator: "k", PreviousExisted: false}
	empty := Artefact{Kind: KindSlot, Locator: "k", PreviousExisted: true}

	if (Artefacts{absent}).Encode() == (Artefacts{empty}).Encode() {
		t.Fatal("the two slot cases encode identically")
	}
	for _, want := range []Artefact{absent, empty} {
		got, err := DecodeArtefacts(Artefacts{want}.Encode())
		if err != nil {
			t.Fatalf("decode %#v: %v", want, err)
		}
		if len(got) != 1 || got[0] != want {
			t.Fatalf("round trip changed the artefact:\n got %#v\nwant %#v", got, want)
		}
	}
}

func TestDecodeRejectsMalformedInput(t *testing.T) {
	enc := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	// Fields are base64 too: "eA" is "x" and "eQ" is "y".
	cases := map[string]string{
		"empty":                         "",
		"not base64":                    "!!!not base64!!!",
		"padded base64":                 base64.URLEncoding.EncodeToString([]byte(`[]`)) + "=",
		"not json":                      enc("hello"),
		"json but not a list":           enc(`{"kind":"slot"}`),
		"unknown kind":                  enc(`[{"kind":"other","locator":"eA"}]`),
		"missing kind":                  enc(`[{"locator":"eA"}]`),
		"empty locator":                 enc(`[{"kind":"discrete","locator":""}]`),
		"unknown field":                 enc(`[{"kind":"discrete","locator":"eA","extra":"eQ"}]`),
		"locator not base64":            enc(`[{"kind":"discrete","locator":"not base64!"}]`),
		"previous not base64":           enc(`[{"kind":"slot","locator":"eA","previous":"not base64!","previous_existed":true}]`),
		"locator not canonical":         enc(`[{"kind":"discrete","locator":"eB"}]`),
		"descriptor not canonical":      "W11",
		"trailing data":                 enc(`[] []`),
		"discrete previous":             enc(`[{"kind":"discrete","locator":"eA","previous":"eQ"}]`),
		"discrete previous existed":     enc(`[{"kind":"discrete","locator":"eA","previous_existed":true}]`),
		"slot previous but not existed": enc(`[{"kind":"slot","locator":"eA","previous":"eQ"}]`),
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			if got, err := DecodeArtefacts(in); err == nil {
				t.Fatalf("accepted %q as %#v", in, got)
			}
		})
	}
}

func TestEncodingSurvivesACommandLineRoundTrip(t *testing.T) {
	// The descriptor is passed as `persist revert --artefact=<descriptor>`.
	// The sample locators hold spaces, quotes, backslashes and "=", so this
	// checks the output itself: every character must be one that no shell or
	// argument parser treats specially, "=" padding included, as an "="
	// inside the value would be ambiguous next to the flag's own.
	const safe = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	// Padding only appears for some input lengths, so vary the length.
	for pad := 0; pad < 3; pad++ {
		in := append(sample(), Artefact{Kind: KindDiscrete, Locator: strings.Repeat("x", pad)})
		got := in.Encode()
		if strings.HasPrefix(got, "-") {
			t.Fatalf("encoded form %q starts with '-' and could be read as a flag", got)
		}
		for _, r := range got {
			if !strings.ContainsRune(safe, r) {
				t.Fatalf("encoded form contains %q, which a command line may mangle: %s", r, got)
			}
		}
	}
}

func TestArtefactLineRoundTripsThroughEncodeAndParse(t *testing.T) {
	in := sample()
	line := EncodeArtefactLine(in)
	if !strings.HasPrefix(line, "artefact=") {
		t.Fatalf("line %q does not carry the artefact= prefix", line)
	}
	got, ok := ParseArtefactLine(line)
	if !ok {
		t.Fatalf("ParseArtefactLine(%q) = false, want true", line)
	}
	if !reflect.DeepEqual(got, in) {
		t.Fatalf("round trip changed the artefacts:\n got %#v\nwant %#v", got, in)
	}
}

// TestParseArtefactLineFindsTheLineWhereverItSitsInLargerText pins the R30
// reading: once an artefact line is folded into error text (persist apply's
// error path) it is not necessarily the trailing line, and the console-side
// reader must still find it.
func TestParseArtefactLineFindsTheLineWhereverItSitsInLargerText(t *testing.T) {
	in := sample()
	text := "persist apply systemd-unit: systemctl enable --now failed\n" + EncodeArtefactLine(in) + "\n"
	got, ok := ParseArtefactLine(text)
	if !ok {
		t.Fatalf("ParseArtefactLine did not find the line inside %q", text)
	}
	if !reflect.DeepEqual(got, in) {
		t.Fatalf("round trip changed the artefacts:\n got %#v\nwant %#v", got, in)
	}
}

// TestParseArtefactLineReportsFalseWhenThereIsNoLineToFind also pins Ruling
// R32: a line that decodes successfully but names NOTHING (an encoded empty
// list) must read the same as no line at all, not as ok=true for a
// descriptor with nothing in it.
func TestParseArtefactLineReportsFalseWhenThereIsNoLineToFind(t *testing.T) {
	cases := []string{
		"",
		"persist apply systemd-unit: no such executor",
		"artefact=not valid base64 at all!!!",
		EncodeArtefactLine(nil),
		EncodeArtefactLine(Artefacts{}),
	}
	for _, s := range cases {
		if got, ok := ParseArtefactLine(s); ok {
			t.Errorf("ParseArtefactLine(%q) = %#v, true; want false", s, got)
		}
	}
}

func TestPackageCarriesNoTechniqueData(t *testing.T) {
	// pkg/command imports this package precisely because it holds none of the
	// catalogue. If it ever grows technique strings, the import boundary has
	// bought nothing.
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, ".", func(fi fs.FileInfo) bool {
		return !strings.HasSuffix(fi.Name(), "_test.go")
	}, parser.ParseComments)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	pkg, ok := pkgs["persistwire"]
	if !ok {
		t.Fatal("package persistwire not found")
	}

	denied := []string{
		"detection/", "hkey", "hklm", "hkcu", "winlogon", "appinit", "systemd",
		"bashrc", "zshrc", "authorized_keys", "crontab", "profile.d", "launchd",
		"mitre",
	}
	// allowedPathish is the one narrow exception to the "no path-looking
	// string" rule below, by exact value rather than by pattern.
	//
	// DarwinForwardPrefix is "@loader_path/", and it is not a LOCATION:
	// it names no directory, no file and no technique. It is a dyld
	// resolution placeholder — the same category of format constant as
	// ProxyMarkerSection (".rdmark"), which this check only lets through
	// because it happens to contain no slash. It lives in this package
	// for exactly the reason the package exists: the generator
	// (pkg/proxylib, console-side) writes it into the proxy and the
	// implant-side family reads it back to check the two agree, and those
	// two packages must not see each other. A copy in both is drift
	// nothing in this tree would catch — which is how the wrong prefix
	// survived to the plan's final review once already.
	//
	// Exact-value, not "any string starting with @" and not "any string
	// with a slash": the point of the check is that a future edit cannot
	// quietly add a catalogue path here, and a pattern exception would
	// reopen that for a whole class instead of one measured constant.
	allowedPathish := map[string]bool{"@loader_path/": true}
	for name, file := range pkg.Files {
		for _, imp := range file.Imports {
			p, _ := strconv.Unquote(imp.Path.Value)
			if p == "pkg/persist" || strings.HasSuffix(p, "/pkg/persist") || strings.Contains(p, "/pkg/persist/") {
				t.Errorf("%s imports the catalogue package %s", name, p)
			}
			if strings.Contains(p, ".") || strings.HasPrefix(p, "internal/") {
				t.Errorf("%s imports %s; this package is standard library only", name, p)
			}
		}
		ast.Inspect(file, func(n ast.Node) bool {
			if _, isImport := n.(*ast.ImportSpec); isImport {
				return false // import paths were checked above
			}
			lit, ok := n.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			s, err := strconv.Unquote(lit.Value)
			if err != nil {
				return true
			}
			if strings.ContainsAny(s, `/\`) && !allowedPathish[s] {
				t.Errorf("%s: string %s looks like a path", name, lit.Value)
			}
			lower := strings.ToLower(s)
			for _, d := range denied {
				if strings.Contains(lower, strings.ToLower(d)) {
					t.Errorf("%s: string %s names technique data (%q)", name, lit.Value, d)
				}
			}
			return true
		})
	}
}
