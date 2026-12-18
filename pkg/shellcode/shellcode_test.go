package shellcode

import (
	"bytes"
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

var sc = []byte{0xFC, 0x48, 0x83, 0xE4, 0xF0, 0xE8, 0xCC, 0x00, 0x00, 0x00, 0x41, 0x51, 0x41, 0x50, 0x52}

func targetFacts() map[FactKind]string {
	return map[FactKind]string{
		FactDomain:   "contoso.com",
		FactHostname: "WS01",
		FactUsername: "a.schmidt",
		FactProcess:  "explorer.exe",
	}
}

// The round trip, and the thing that makes the whole claim meaningful: the same
// facts open it and DIFFERENT facts cannot.
func TestSealOpensOnlyWithTheSameFacts(t *testing.T) {
	kinds := []FactKind{FactDomain, FactHostname}
	s, err := Seal(sc, kinds, targetFacts())
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(s.Blob, sc) {
		t.Fatal("the plaintext shellcode is present in the sealed blob")
	}

	got, err := Open(s.Blob, targetFacts())
	if err != nil {
		t.Fatalf("the target's own facts did not open it: %v", err)
	}
	if !bytes.Equal(got, sc) {
		t.Fatalf("round trip returned %d bytes, want %d", len(got), len(sc))
	}

	// One fact wrong is enough — that is the point of the technique.
	for _, bad := range []map[FactKind]string{
		{FactDomain: "contoso.com", FactHostname: "WS02"},
		{FactDomain: "fabrikam.com", FactHostname: "WS01"},
		{FactDomain: "contoso.com", FactHostname: ""},
	} {
		if _, err := Open(s.Blob, bad); err == nil {
			t.Errorf("the blob opened with the wrong facts %v", bad)
		}
	}

	// A sandbox supplies nothing at all.
	if _, err := Open(s.Blob, map[FactKind]string{}); err == nil {
		t.Error("the blob opened with no facts supplied")
	}
}

// Normalisation is the contract, not a convenience: the operator types a value
// at build time and the loader reads one from a different API at run time, and
// the two must agree exactly or there is no payload and no useful error.
func TestNormalisationAbsorbsTheShapesWindowsActuallyReports(t *testing.T) {
	for _, tc := range []struct {
		kind       FactKind
		a, b, want string
	}{
		{FactDomain, "CONTOSO.COM", "contoso.com.", "contoso.com"},
		{FactDomain, " contoso.com ", "Contoso.Com", "contoso.com"},
		{FactHostname, "WS01", "ws01.contoso.com", "ws01"},
		{FactHostname, "ws01.ad.contoso.com", "WS01", "ws01"},
		{FactUsername, `CONTOSO\a.schmidt`, "a.schmidt@contoso.com", "a.schmidt"},
		{FactUsername, "A.Schmidt", `contoso\A.SCHMIDT`, "a.schmidt"},
		{FactProcess, "explorer.exe", `C:\Windows\explorer.EXE`, "explorer"},
		{FactProcess, "/usr/bin/explorer.exe", "EXPLORER", "explorer"},
	} {
		ga, gb := NormaliseFact(tc.kind, tc.a), NormaliseFact(tc.kind, tc.b)
		if ga != tc.want || gb != tc.want {
			t.Errorf("%s: %q→%q and %q→%q, both should be %q",
				tc.kind, tc.a, ga, tc.b, gb, tc.want)
		}
	}

	// And the whole point: two spellings of the same host derive the SAME key,
	// so a long-vs-short hostname does not lose the delivery.
	s, err := Seal(sc, []FactKind{FactHostname, FactUsername}, map[FactKind]string{
		FactHostname: "WS01", FactUsername: `CONTOSO\a.schmidt`,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(s.Blob, map[FactKind]string{
		FactHostname: "ws01.contoso.com", FactUsername: "a.schmidt@contoso.com",
	}); err != nil {
		t.Errorf("the same host spelled the other way did not open it: %v", err)
	}
}

// The facts are joined with their KIND and a NUL, so neither moving a value
// between fields nor a concatenation collision derives the same key.
func TestFactsCannotCollideAcrossFieldsOrBoundaries(t *testing.T) {
	// ("ab","c") must not equal ("a","bc").
	s1, err := Seal(sc, []FactKind{FactHostname, FactUsername},
		map[FactKind]string{FactHostname: "ab", FactUsername: "c"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(s1.Blob, map[FactKind]string{FactHostname: "a", FactUsername: "bc"}); err == nil {
		t.Error("a concatenation collision opened the blob")
	}

	// The same value in a different field must not work either.
	s2, err := Seal(sc, []FactKind{FactHostname}, map[FactKind]string{FactHostname: "ws01"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(s2.Blob, map[FactKind]string{FactUsername: "ws01"}); err == nil {
		t.Error("the value moved to another field still opened the blob")
	}
}

// The recipe is authenticated, so it cannot be downgraded: swapping a two-fact
// header for a one-fact one must not let an analyst re-derive from the easier
// half.
func TestTheRecipeCannotBeDowngraded(t *testing.T) {
	s, err := Seal(sc, []FactKind{FactDomain, FactHostname}, targetFacts())
	if err != nil {
		t.Fatal(err)
	}
	// Rewrite the header to claim one fact, keeping the rest of the blob.
	tampered := append([]byte(nil), s.Blob...)
	tampered[5] = 1 // nfacts
	if _, err := Open(tampered, map[FactKind]string{FactDomain: "contoso.com"}); err == nil {
		t.Error("a downgraded recipe opened the blob; the header is not authenticated")
	}
	// A flipped ciphertext byte must fail too, not produce garbage shellcode
	// that a loader jumps into.
	flipped := append([]byte(nil), s.Blob...)
	flipped[len(flipped)-1] ^= 0xFF
	if _, err := Open(flipped, targetFacts()); err == nil {
		t.Error("a flipped ciphertext byte opened; the AEAD tag is not being checked")
	}
}

// What must be refused at build time, because each one is a delivery that
// silently does not work.
func TestUnusableSealRequestsAreRefusedWithAReason(t *testing.T) {
	for _, tc := range []struct {
		name   string
		sc     []byte
		kinds  []FactKind
		values map[FactKind]string
		want   string
	}{
		{"no shellcode", nil, []FactKind{FactDomain}, targetFacts(), "nothing to seal"},
		{"no facts", sc, nil, targetFacts(), "at least one fact"},
		{"repeated fact", sc, []FactKind{FactDomain, FactDomain}, targetFacts(), "twice"},
		{"missing value", sc, []FactKind{FactProcess}, map[FactKind]string{}, "not supplied"},
		{"blank value", sc, []FactKind{FactHostname}, map[FactKind]string{FactHostname: "  "}, "empty"},
	} {
		_, err := Seal(tc.sc, tc.kinds, tc.values)
		if err == nil {
			t.Errorf("%s was accepted", tc.name)
			continue
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error %q does not mention %q", tc.name, err, tc.want)
		}
	}
}

// A malformed blob must be reported, not walked off the end of.
func TestTruncatedAndForeignBlobsAreRejected(t *testing.T) {
	s, err := Seal(sc, []FactKind{FactDomain}, targetFacts())
	if err != nil {
		t.Fatal(err)
	}
	for n := 0; n < len(s.Blob); n += 3 {
		if _, err := Open(s.Blob[:n], targetFacts()); err == nil {
			t.Fatalf("a blob truncated to %d bytes was accepted", n)
		}
	}
	if _, err := Open([]byte("not a sealed blob at all, just text"), targetFacts()); err == nil {
		t.Error("foreign bytes were accepted as a sealed blob")
	}
}

// Every format the catalogue offers must render, and the bytes must be
// recoverable from the text ones — a format that mangles the payload is worse
// than a missing one.
func TestEveryOfferedFormatRendersAndRoundTrips(t *testing.T) {
	for _, f := range Formats() {
		out, err := Render(sc, Format(f.Key), "buf")
		if err != nil {
			t.Errorf("%s: %v", f.Key, err)
			continue
		}
		if out == "" {
			t.Errorf("%s rendered nothing", f.Key)
		}
		if f.Fritter < 1 || f.Fritter > 8 {
			t.Errorf("%s claims Fritter -f %d, which is outside 1-8", f.Key, f.Fritter)
		}

		switch Format(f.Key) {
		case FormatBin:
			if out != string(sc) {
				t.Error("bin changed the bytes")
			}
		case FormatBase64:
			got, err := base64.StdEncoding.DecodeString(out)
			if err != nil || !bytes.Equal(got, sc) {
				t.Errorf("base64 does not decode back: %v", err)
			}
		case FormatHex:
			if len(out) != len(sc)*2 || !strings.HasPrefix(out, "fc4883") {
				t.Errorf("hex = %q", out)
			}
		case FormatPython:
			// Python bytes literals are \xNN, not 0xNN — the one format whose
			// byte syntax differs, which the first version of this test did not
			// allow for and reported as a missing byte.
			for _, b := range sc {
				if !strings.Contains(out, pyHex(b)) {
					t.Errorf("python is missing byte %#02x:\n%s", b, out)
					break
				}
			}
		default:
			// The array formats must contain every byte in order.
			for _, b := range sc {
				if !strings.Contains(strings.ToLower(out), hex2(b)) {
					t.Errorf("%s is missing byte %#02x:\n%s", f.Key, b, out)
					break
				}
			}
		}
	}
	// A 16-byte-per-line wrap, because one 200 KB line breaks editors and
	// exceeds PowerShell's own limits.
	big := bytes.Repeat([]byte{0x90}, 300)
	out, err := Render(big, FormatCSharp, "buf")
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(out, "\n"); n < 300/16 {
		t.Errorf("a 300-byte array rendered on %d lines; it must wrap", n)
	}
}

// A variable name goes straight into generated source, so it has to be an
// identifier and not an injection point.
func TestVariableNamesAreValidatedBeforeTheyReachGeneratedSource(t *testing.T) {
	for _, bad := range []string{
		"buf; system(\"id\")", "0buf", "", strings.Repeat("a", 100), "my buf", "buf-1", "$buf",
	} {
		if bad == "" {
			continue // empty means "use the default", which is deliberate
		}
		if _, err := Render(sc, FormatCSharp, bad); err == nil {
			t.Errorf("%q was accepted as a variable name", bad)
		}
	}
	// The default is used when none is given.
	out, err := Render(sc, FormatCSharp, "")
	if err != nil || !strings.Contains(out, "buf") {
		t.Errorf("an empty name did not fall back to the default: %v", err)
	}
	if _, err := Render(sc, "sideways", "buf"); err == nil {
		t.Error("an unknown format was accepted")
	}
}

// Strength is reported as a GUESS and has to read like one. A bit count here
// would invite exactly the trust this cannot support.
func TestStrengthReportsAGuessAndNamesTheWeakLinks(t *testing.T) {
	s := Strength([]FactKind{FactDomain}, targetFacts())
	if !strings.Contains(s, "public") {
		t.Errorf("a domain-only key does not say the domain is public: %q", s)
	}
	s = Strength([]FactKind{FactHostname}, map[FactKind]string{FactHostname: "ws01"})
	if !strings.Contains(s, "scheme") {
		t.Errorf("a short hostname does not say it is probably schematic: %q", s)
	}
	if s := Strength(nil, nil); !strings.Contains(s, "opens anywhere") {
		t.Errorf("no keying is not reported as no keying: %q", s)
	}
	for _, s := range []string{
		Strength([]FactKind{FactUsername}, map[FactKind]string{FactUsername: "a.schmidt"}),
	} {
		if !strings.Contains(s, "argon2id") {
			t.Errorf("the estimate does not mention the work factor: %q", s)
		}
	}
	// And no bit count anywhere, because there is no honest one.
	for _, k := range [][]FactKind{{FactDomain}, {FactHostname}, {FactDomain, FactHostname}} {
		if strings.Contains(Strength(k, targetFacts()), "bits") {
			t.Error("the strength estimate claims a bit count, which it cannot support")
		}
	}
}

// The notes must state the two things an operator would otherwise assume.
func TestNotesSayWhatThisIsNot(t *testing.T) {
	all := strings.ToLower(strings.Join(Notes(), " "))
	for _, want := range []string{
		"does not generate position-independent",
		"unguessable",
		"recipe travels with the ciphertext",
		"no recovery",
		"nim loader path is unchanged",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("the notes do not state %q", want)
		}
	}
	if len(Facts()) != 4 {
		t.Errorf("%d facts offered, want 4", len(Facts()))
	}
	for _, f := range Facts() {
		if strings.TrimSpace(f.Note) == "" {
			t.Errorf("the fact %q has no note saying what it is worth", f.Key)
		}
		// Every offered fact must be implemented in the normaliser.
		if NormaliseFact(FactKind(f.Key), " Value.Example ") == "" {
			t.Errorf("the offered fact %q normalises everything to empty", f.Key)
		}
	}
}

func hex2(b byte) string {
	const d = "0123456789abcdef"
	return string([]byte{'0', 'x', d[b>>4], d[b&0xF]})
}

func pyHex(b byte) string {
	const d = "0123456789abcdef"
	return string([]byte{'\\', 'x', d[b>>4], d[b&0xF]})
}

// The paired YARA rule has to MATCH what this package produces, or it is
// coverage on a spreadsheet and nothing else.
//
// Run against a real sealed blob rather than a hand-written fixture, so a change
// to the header format breaks the rule here instead of in an engagement.
func TestThePairedYaraRuleMatchesASealedBlob(t *testing.T) {
	bin, err := exec.LookPath("yara")
	if err != nil {
		t.Skip("yara not on PATH")
	}
	s, err := Seal(bytes.Repeat([]byte{0x90}, 512), []FactKind{FactDomain, FactHostname}, targetFacts())
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	blob := filepath.Join(dir, "sealed.bin")
	if err := os.WriteFile(blob, s.Blob, 0o600); err != nil {
		t.Fatal(err)
	}
	rule := "../../detection/yara/keyed_shellcode_blob.yar"

	out, _ := exec.Command(bin, "-w", rule, blob).CombinedOutput()
	if !strings.Contains(string(out), "rd_keyed_shellcode_header") {
		t.Errorf("the paired rule does not match a sealed blob:\n%s", out)
	}

	// And it must not fire on the plaintext it was built from, or it is matching
	// shellcode rather than the seal.
	plain := filepath.Join(dir, "plain.bin")
	if err := os.WriteFile(plain, bytes.Repeat([]byte{0x90}, 512), 0o600); err != nil {
		t.Fatal(err)
	}
	out, _ = exec.Command(bin, "-w", rule, plain).CombinedOutput()
	if strings.Contains(string(out), "rd_keyed_shellcode_header") {
		t.Errorf("the rule fires on unsealed shellcode:\n%s", out)
	}

	// Embedded in a larger carrier, which is the case that matters: the blob
	// inside a loader, a container or a document.
	carrier := filepath.Join(dir, "carrier.bin")
	buf := append(bytes.Repeat([]byte("filler"), 2000), s.Blob...)
	buf = append(buf, bytes.Repeat([]byte("more"), 2000)...)
	if err := os.WriteFile(carrier, buf, 0o600); err != nil {
		t.Fatal(err)
	}
	out, _ = exec.Command(bin, "-w", rule, carrier).CombinedOutput()
	if !strings.Contains(string(out), "rd_keyed_shellcode_header") {
		t.Errorf("the rule misses a blob embedded in a carrier:\n%s", out)
	}
}
