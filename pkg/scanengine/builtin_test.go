package scanengine

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"encoding/binary"
	"hash/crc32"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The score is the whole point of Builtin, so its two halves are pinned: the
// weight -> score curve, and the score -> verdict bands. A change to either
// changes every verdict the tool prints.
func TestScoreCurveAndVerdictBands(t *testing.T) {
	if got := scoreOf(nil); got != 0 {
		t.Errorf("scoreOf(nil) = %v, want 0", got)
	}
	// One strong signal lands in the suspicious band, not malware: a single
	// heuristic is not enough on its own.
	one := scoreOf([]Finding{{Weight: 2.0}})
	if v := ScoreToVerdict(one); v != VerdictSuspicious {
		t.Errorf("a lone weight-2.0 finding scored %.3f -> %s, want suspicious", one, v)
	}
	// A cluster crosses into malware.
	cluster := scoreOf([]Finding{{Weight: 2.0}, {Weight: 2.0}, {Weight: 1.5}})
	if v := ScoreToVerdict(cluster); v != VerdictMalware {
		t.Errorf("a 5.5-weight cluster scored %.3f -> %s, want malware", cluster, v)
	}
	// A negative (whitelisting) weight cannot push the score below zero.
	if got := scoreOf([]Finding{{Weight: -100}}); got != 0 {
		t.Errorf("scoreOf with a large negative weight = %v, want clamped to 0", got)
	}
	// Band boundaries.
	if ScoreToVerdict(0.349) != VerdictBenign || ScoreToVerdict(0.35) != VerdictSuspicious {
		t.Error("the suspicious boundary is not at SuspiciousThreshold")
	}
	if ScoreToVerdict(0.699) != VerdictSuspicious || ScoreToVerdict(0.70) != VerdictMalware {
		t.Error("the malware boundary is not at MalwareThreshold")
	}
}

// The interface is what cmd/scanengine drives; a compile-time assertion keeps a
// future edit from dropping a method and only failing at the call site.
var _ Scanner = (*Builtin)(nil)

func TestBuiltinPlainTextIsBenignAndHashed(t *testing.T) {
	b := NewBuiltin()
	res, err := b.Scan([]byte("the quick brown fox jumps over the lazy dog\n"), Options{})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if res.Format != "text" {
		t.Errorf("format = %q, want text", res.Format)
	}
	if res.Verdict != VerdictBenign {
		t.Errorf("plain text scored %.3f -> %s, want benign", res.Score, res.Verdict)
	}
	if res.SHA256 == "" || res.MD5 == "" || res.SHA1 == "" {
		t.Error("hashes were not filled")
	}
	if res.FuzzyHash == "" {
		t.Error("fuzzy hash was not filled")
	}
	if res.ScanResult != CodeOK {
		t.Errorf("ScanResult = %v, want ok", res.ScanResult)
	}
}

func TestBuiltinIdenticalBuffersHashIdentically(t *testing.T) {
	b := NewBuiltin()
	a, _ := b.Scan([]byte("same bytes here"), Options{})
	c, _ := b.Scan([]byte("same bytes here"), Options{})
	if a.SHA256 != c.SHA256 || a.FuzzyHash != c.FuzzyHash {
		t.Errorf("identical input produced different hashes: %s/%s vs %s/%s",
			a.SHA256, a.FuzzyHash, c.SHA256, c.FuzzyHash)
	}
}

// buildZip builds an in-memory zip from name -> content, so the recursion test
// does not depend on a file on disk.
func buildZip(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for name, content := range files {
		f, err := w.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// A benign container with a flagged member must read as flagged: the parent's
// score is the worst member's, so an operator scanning one archive is not lulled
// by the container.
func TestBuiltinArchiveRecursesAndAggregates(t *testing.T) {
	b := NewBuiltin()
	if err := b.SetCustomYARARules([]byte(`
rule marker {
  meta:
    weight = 6.0
  strings:
    $a = "MALICIOUS-MARKER"
  condition:
    $a
}`)); err != nil {
		t.Fatalf("install rules: %v", err)
	}

	zipData := buildZip(t, map[string]string{
		"readme.txt":  "nothing to see here\n",
		"payload.txt": "prefix MALICIOUS-MARKER suffix\n",
	})
	res, err := b.Scan(zipData, Options{})
	if err != nil {
		t.Fatalf("scan archive: %v", err)
	}
	if !res.IsArchive || res.Format != "zip" {
		t.Fatalf("archive not detected: format=%q isArchive=%v", res.Format, res.IsArchive)
	}
	if len(res.Children) != 2 {
		t.Fatalf("scanned %d members, want 2", len(res.Children))
	}
	var flagged *Result
	for i := range res.Children {
		if res.Children[i].PathInArchive == "payload.txt" {
			flagged = &res.Children[i]
		}
	}
	if flagged == nil {
		t.Fatal("payload.txt was not among the children")
	}
	if flagged.Verdict != VerdictMalware {
		t.Errorf("flagged member scored %.3f -> %s, want malware", flagged.Score, flagged.Verdict)
	}
	if res.Score != flagged.Score || res.Verdict != flagged.Verdict {
		t.Errorf("parent score %.3f/%s did not aggregate the member's %.3f/%s",
			res.Score, res.Verdict, flagged.Score, flagged.Verdict)
	}
}

// buildLyingZip hand-assembles a one-entry ZIP whose UncompressedSize64 field is
// off by delta from the entry's REAL decompressed length. Go's own zip.Writer
// will not let a caller lie about this, so the bytes are built by hand — the
// same way a real evasion artifact would be. The CRC-32 is the correct one for
// payload, so real unzip/7-Zip/Explorer accept and extract this file untouched;
// only Go's archive/zip (and, through it, Builtin) refuses to read the entry.
func buildLyingZip(t *testing.T, name string, payload []byte, delta int64) []byte {
	t.Helper()
	var comp bytes.Buffer
	fw, err := flate.NewWriter(&comp, flate.BestCompression)
	if err != nil {
		t.Fatalf("flate.NewWriter: %v", err)
	}
	if _, err := fw.Write(payload); err != nil {
		t.Fatalf("flate write: %v", err)
	}
	if err := fw.Close(); err != nil {
		t.Fatalf("flate close: %v", err)
	}
	crc := crc32.ChecksumIEEE(payload)
	nameB := []byte(name)
	lie := uint32(int64(len(payload)) + delta)

	le := binary.LittleEndian
	var local bytes.Buffer
	lfh := make([]byte, 30)
	le.PutUint32(lfh[0:], 0x04034b50)
	le.PutUint16(lfh[4:], 20)
	le.PutUint16(lfh[6:], 0)
	le.PutUint16(lfh[8:], 8) // method: deflate
	le.PutUint32(lfh[14:], crc)
	le.PutUint32(lfh[18:], uint32(comp.Len()))
	le.PutUint32(lfh[22:], lie) // the lie
	le.PutUint16(lfh[26:], uint16(len(nameB)))
	local.Write(lfh)
	local.Write(nameB)
	local.Write(comp.Bytes())

	cdOff := uint32(local.Len())
	var cd bytes.Buffer
	cdh := make([]byte, 46)
	le.PutUint32(cdh[0:], 0x02014b50)
	le.PutUint16(cdh[4:], 20)
	le.PutUint16(cdh[6:], 20)
	le.PutUint16(cdh[10:], 8)
	le.PutUint32(cdh[16:], crc)
	le.PutUint32(cdh[20:], uint32(comp.Len()))
	le.PutUint32(cdh[24:], lie) // the lie, same place
	le.PutUint16(cdh[28:], uint16(len(nameB)))
	cd.Write(cdh)
	cd.Write(nameB)

	eocd := make([]byte, 22)
	le.PutUint32(eocd[0:], 0x06054b50)
	le.PutUint16(eocd[8:], 1)
	le.PutUint16(eocd[10:], 1)
	le.PutUint32(eocd[12:], uint32(cd.Len()))
	le.PutUint32(eocd[16:], cdOff)

	var out bytes.Buffer
	out.Write(local.Bytes())
	out.Write(cd.Bytes())
	out.Write(eocd)
	return out.Bytes()
}

// A one-byte lie in a ZIP entry's declared UncompressedSize64 makes Go's own
// archive/zip refuse to read the entry (its own zip-bomb guard), even though
// real unzip/7-Zip/Explorer extract the identical bytes without complaint. That
// used to make the member vanish from the scan with NO finding at all, so a
// payload wrapped this way scored a clean 0.0 "benign" with zero children —
// verified against this exact construction before the fix. It must now surface
// as an archive.entry_unreadable finding instead of a silent empty archive.
func TestBuiltinFlagsUnreadableArchiveMemberInsteadOfGoingSilent(t *testing.T) {
	payload := []byte("prefix MALICIOUS-MARKER suffix, repeated so deflate has something to do, " +
		strings.Repeat("filler ", 200))
	zipData := buildLyingZip(t, "payload.txt", payload, -1) // off by exactly one byte

	b := NewBuiltin()
	res, err := b.Scan(zipData, Options{})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if !res.IsArchive || res.Format != "zip" {
		t.Fatalf("archive not detected: format=%q isArchive=%v", res.Format, res.IsArchive)
	}
	if len(res.Children) != 0 {
		t.Fatalf("got %d children from an entry Go's own zip reader refuses to open, want 0", len(res.Children))
	}
	var got *Finding
	for i := range res.Findings {
		if res.Findings[i].ID == "archive.entry_unreadable" {
			got = &res.Findings[i]
		}
	}
	if got == nil {
		t.Fatalf("no archive.entry_unreadable finding; findings=%v (the member silently vanished)", res.Findings)
	}
	if res.Score == 0 {
		t.Error("score is 0 for an archive that could not read one of its own members; it must not look clean")
	}
}

// -no-archives is a policy the caller sets; when set, the container is scanned but
// its members are not.
func TestBuiltinArchivesCanBeDisabled(t *testing.T) {
	b := NewBuiltin()
	zipData := buildZip(t, map[string]string{"a.txt": "hello\n"})
	off := false
	res, err := b.Scan(zipData, Options{ScanArchives: &off})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if len(res.Children) != 0 {
		t.Errorf("ScanArchives=false still produced %d children", len(res.Children))
	}
}

// A bad rule file must fail loudly AND leave the previously installed set alone;
// silently dropping rules would make a scan look cleaner than it is.
func TestBuiltinRuleInstallRejectsAndKeepsPrevious(t *testing.T) {
	b := NewBuiltin()
	if err := b.SetCustomYARARules([]byte(`rule good { strings: $a = "keepme" condition: $a }`)); err != nil {
		t.Fatalf("install good rules: %v", err)
	}
	if err := b.SetCustomYARARules([]byte(`rule bad { strings: $a = "x" xor condition: $a }`)); err == nil {
		t.Fatal("installing an unsupported rule did not fail")
	}
	res, _ := b.Scan([]byte("keepme"), Options{})
	if len(res.Findings) == 0 {
		t.Error("the previously installed rule was lost after a failed install")
	}
}

func TestBuiltinScanFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "s.txt")
	if err := os.WriteFile(p, []byte("some printable content\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	b := NewBuiltin()
	res, err := b.ScanFile(p, Options{})
	if err != nil {
		t.Fatalf("ScanFile: %v", err)
	}
	if res.Format != "text" {
		t.Errorf("format = %q, want text", res.Format)
	}
}

func TestBuiltinIntrospection(t *testing.T) {
	b := NewBuiltin()
	info := b.Info()
	if info.Source != "builtin" {
		t.Errorf("Info().Source = %q, want builtin", info.Source)
	}
	if m, err := b.MaxFeatures(); err != nil || m != 0 {
		t.Errorf("MaxFeatures() = %d, %v; want 0, nil", m, err)
	}
	if _, err := b.Scan([]byte("x"), Options{}); err != nil {
		t.Fatal(err)
	}
	tel, err := b.Telemetry()
	if err != nil {
		t.Fatalf("Telemetry: %v", err)
	}
	if tel == "" {
		t.Error("Telemetry returned an empty string")
	}
	if err := b.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
}

func TestBuiltinEmptyInput(t *testing.T) {
	b := NewBuiltin()
	res, err := b.Scan(nil, Options{})
	if err != nil {
		t.Fatalf("scan empty: %v", err)
	}
	if res.Format != "empty" {
		t.Errorf("empty input format = %q, want empty", res.Format)
	}
}
