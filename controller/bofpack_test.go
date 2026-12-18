package main

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"

	"internal/sync-mesh/pkg/bof"
)

// decodePacked mirrors the rascal side: base64 -> BeaconData buffer -> parser,
// so these tests prove the controller packs exactly what BeaconDataParse reads.
func decodePacked(t *testing.T, b64 string) *bof.DataParser {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		t.Fatalf("packed output not valid base64: %v", err)
	}
	return bof.NewDataParser(raw)
}

func extractStr(p *bof.DataParser) string {
	b, n := p.Extract()
	if n == 0 {
		return ""
	}
	// PackArgs appends a NUL and counts it in the length; drop it for comparison.
	if n > 0 && b[n-1] == 0 {
		b = b[:n-1]
	}
	return string(b)
}

// The gporoll generic-set vector: every token is a bare string and must survive
// verbatim — including the subkey that contains a space.
func TestPackBeaconArgs_GporollSet(t *testing.T) {
	toks := []string{
		"set", "HKLM",
		`SOFTWARE\Policies\Microsoft\Windows Defender`,
		"DisableAntiSpyware", "dword", "1",
	}
	b64, err := packBeaconArgs(toks)
	if err != nil {
		t.Fatalf("pack: %v", err)
	}
	p := decodePacked(t, b64)
	for i, want := range toks {
		if got := extractStr(p); got != want {
			t.Fatalf("field %d: got %q want %q", i, got, want)
		}
	}
}

func TestPackBeaconArgs_TypedMix(t *testing.T) {
	blob := []byte{0xDE, 0xAD, 0xBE, 0xEF}
	toks := []string{
		"i:1234",
		"z:hello",
		"s:7",
		"b64:" + base64.StdEncoding.EncodeToString(blob),
		"0x10", // bare, no prefix -> string "0x10", NOT an int
	}
	b64, err := packBeaconArgs(toks)
	if err != nil {
		t.Fatalf("pack: %v", err)
	}
	p := decodePacked(t, b64)

	if got := p.Int(); got != 1234 {
		t.Fatalf("i: got %d want 1234", got)
	}
	if got := extractStr(p); got != "hello" {
		t.Fatalf("z: got %q want hello", got)
	}
	if got := p.Short(); got != 7 {
		t.Fatalf("s: got %d want 7", got)
	}
	if b, n := p.Extract(); n != len(blob) || string(b) != string(blob) {
		t.Fatalf("b64: got %x (n=%d) want %x", b, n, blob)
	}
	if got := extractStr(p); got != "0x10" {
		t.Fatalf("bare: got %q want literal string 0x10", got)
	}
}

func TestPackBeaconArgs_HexAndNegativeInt(t *testing.T) {
	b64, err := packBeaconArgs([]string{"i:0xFF", "i:-1"})
	if err != nil {
		t.Fatalf("pack: %v", err)
	}
	p := decodePacked(t, b64)
	if got := p.Int(); got != 255 {
		t.Fatalf("0xFF: got %d want 255", got)
	}
	if got := p.Int(); got != -1 {
		t.Fatalf("-1: got %d want -1", got)
	}
}

func TestPackBeaconArgs_FileBlob(t *testing.T) {
	dir := t.TempDir()
	fp := filepath.Join(dir, "payload.bin")
	content := []byte("MZ\x90\x00fake-pe-bytes")
	if err := os.WriteFile(fp, content, 0o600); err != nil {
		t.Fatal(err)
	}
	b64, err := packBeaconArgs([]string{"file:" + fp})
	if err != nil {
		t.Fatalf("pack: %v", err)
	}
	p := decodePacked(t, b64)
	if b, n := p.Extract(); n != len(content) || string(b) != string(content) {
		t.Fatalf("file blob: got %q (n=%d) want %q", b, n, content)
	}
}

func TestPackBeaconArgs_Errors(t *testing.T) {
	cases := [][]string{
		{"i:notanint"},
		{"s:99999"},            // overflows int16
		{"b64:@@notbase64@@"},  // invalid base64
		{"file:/no/such/file"}, // unreadable
	}
	for _, c := range cases {
		if _, err := packBeaconArgs(c); err == nil {
			t.Fatalf("expected error for %v", c)
		}
	}
}

func TestSplitPackToken(t *testing.T) {
	cases := []struct{ in, typ, val string }{
		{"HKLM", "z", "HKLM"},
		{"z:foo:bar", "z", "foo:bar"},
		{`C:\Windows`, "z", `C:\Windows`}, // unknown "C" prefix -> whole string
		{"i:5", "i", "5"},
		{"b64:AAAA", "b64", "AAAA"},
		{"file:/tmp/x", "file", "/tmp/x"},
		{":leadingcolon", "z", ":leadingcolon"}, // colon at index 0 -> bare
	}
	for _, c := range cases {
		typ, val := splitPackToken(c.in)
		if typ != c.typ || val != c.val {
			t.Fatalf("splitPackToken(%q) = (%q,%q) want (%q,%q)", c.in, typ, val, c.typ, c.val)
		}
	}
}

func TestSplitEntryAndPackArgs(t *testing.T) {
	// Legacy positional: no "--", not packed.
	entry, raw, packed, err := splitEntryAndPackArgs([]string{"go", "QUFBQQ=="}, "go")
	if err != nil || packed || entry != "go" || raw != "QUFBQQ==" {
		t.Fatalf("legacy: entry=%q raw=%q packed=%v err=%v", entry, raw, packed, err)
	}

	// Pack with no entry token before "--": default entry, packed blob.
	entry, raw, packed, err = splitEntryAndPackArgs([]string{"--", "HKLM"}, "go")
	if err != nil || !packed || entry != "go" || raw == "" {
		t.Fatalf("pack-default: entry=%q packed=%v err=%v", entry, packed, err)
	}

	// Pack with an explicit entry before "--".
	entry, _, packed, err = splitEntryAndPackArgs([]string{"custom", "--", "x"}, "go")
	if err != nil || !packed || entry != "custom" {
		t.Fatalf("pack-entry: entry=%q packed=%v err=%v", entry, packed, err)
	}

	// More than one token before "--" is an error.
	if _, _, _, err = splitEntryAndPackArgs([]string{"a", "b", "--", "x"}, "go"); err == nil {
		t.Fatal("expected error for two tokens before --")
	}
}
