package mutate

// Tests for the classifier-facing goal. Three of them exist because of what
// this feature is NOT: it cannot be verified against a model (there is none in
// this tree), so what is verified is the only thing that can be — that the
// fields moved, that the checksum is genuinely correct, and that the two goals
// still disagree about it on purpose.

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// refChecksum is a deliberately SEPARATE implementation of the PE checksum,
// written the obvious way. peChecksum is folded and reads the checksum field as
// zero in place; this one copies, blanks and sums with a wide accumulator. If
// they agree, the value is not an artefact of one of them being clever.
func refChecksum(d []byte, off int) uint32 {
	b := append([]byte(nil), d...)
	for i := off; i < off+4 && i < len(b); i++ {
		b[i] = 0
	}
	var sum uint64
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint64(binary.LittleEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		sum += uint64(b[len(b)-1])
	}
	for sum>>16 != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return uint32(sum) + uint32(len(b))
}

// peFields reads the three header fields this goal is about.
func peFields(t *testing.T, d []byte) (major, minor byte, checksum, timestamp uint32, checksumOff int) {
	t.Helper()
	if len(d) < 0x40 {
		t.Fatal("too short to be a PE")
	}
	e := int(binary.LittleEndian.Uint32(d[0x3c:]))
	opt := e + peSigSize + coffSize
	if opt+checkSumOff+4 > len(d) {
		t.Fatal("optional header out of bounds")
	}
	return d[opt+2], d[opt+3],
		binary.LittleEndian.Uint32(d[opt+checkSumOff:]),
		binary.LittleEndian.Uint32(d[e+peSigSize+4:]),
		opt + checkSumOff
}

func TestConformityWritesAValidChecksumAndLeavesTheHarmfulFieldsAlone(t *testing.T) {
	raw := buildTiny(t, "windows", "amd64")
	beforeLen := len(raw)
	majBefore, minBefore, chkBefore, _, _ := peFields(t, raw)

	// Measured on a real Go PE: linker 3.0 and checksum 0. Both are exactly the
	// fields this goal is about, so if the toolchain ever changes them the test
	// should say so rather than silently testing nothing.
	if majBefore == 0 && minBefore == 0 {
		t.Skip("this toolchain already emits linker version 0.0; nothing to move")
	}
	if chkBefore != 0 {
		t.Logf("note: this toolchain emits a non-zero checksum (0x%x)", chkBefore)
	}

	out, rep, err := BytesWith(append([]byte(nil), raw...), FormatPE, Conformity())
	if err != nil {
		t.Fatalf("BytesWith: %v", err)
	}
	maj, min, chk, _, chkOff := peFields(t, out)

	// THE PRESET MUST NOT ZERO THIS, and that is a regression guard rather than
	// a detail. It used to, under the name ml-hygiene, and the measurement said
	// no twice over: both classifiers asked penalised 0.0 more than any other
	// field, and 0 of 171 System32 PEs carry it, so the edit writes a value with
	// no false positives for whoever hunts it. Anybody re-adding it to the
	// preset has to delete this test and read why first.
	if maj != majBefore || min != minBefore {
		t.Errorf("linker version moved %d.%d → %d.%d; the conformity preset must leave it "+
			"alone, because 0.0 is emitted by no compiler at all", majBefore, minBefore, maj, min)
	}
	if want := refChecksum(out, chkOff); chk != want {
		t.Errorf("checksum = 0x%x, want 0x%x from an independent implementation", chk, want)
	}
	if chk == 0 {
		t.Error("checksum is 0 under the conformity goal — that is the value this goal exists to replace")
	}
	if len(out) != beforeLen {
		t.Errorf("length changed %d → %d; this pass edits fields in place and must not resize",
			beforeLen, len(out))
	}
	// Still a PE the loader (and debug/pe) accepts.
	if _, err := pe.NewFile(bytes.NewReader(out)); err != nil {
		t.Errorf("mutated image no longer parses as a PE: %v", err)
	}
	if rep.Goal != "conformity" {
		t.Errorf("report goal = %q, want conformity", rep.Goal)
	}

	applied := rep.String()
	for _, want := range []string{"checksum(", "valid"} {
		if !bytes.Contains([]byte(applied), []byte(want)) {
			t.Errorf("report %q does not mention %q — the before/after of each field is "+
				"this pass's only honest output", applied, want)
		}
	}
	if bytes.Contains([]byte(applied), []byte("linker-version(")) {
		t.Errorf("report %q claims a linker-version change the preset no longer makes", applied)
	}
	if bytes.Contains([]byte(applied), []byte("section-names(")) {
		t.Errorf("report %q claims a section-name wipe the preset no longer makes", applied)
	}
	// And the honesty fix: a Go PE already has TimeDateStamp 0, so the pass must
	// not claim it changed one.
	for _, a := range rep.Applied {
		if a == "timestamp" {
			t.Error("report claims the timestamp was changed, but Go already emits 0 — " +
				"Applied is documented as mutations that CHANGED bytes")
		}
	}
}

// The two goals disagree about the checksum ON PURPOSE. Pinned here so nobody
// later "harmonises" them and quietly breaks one of the two.
func TestTheTwoGoalsStillDisagreeAboutTheChecksum(t *testing.T) {
	raw := buildTiny(t, "windows", "amd64")

	defOut, defRep, err := Bytes(append([]byte(nil), raw...), FormatPE)
	if err != nil {
		t.Fatalf("default: %v", err)
	}
	mlOut, _, err := BytesWith(append([]byte(nil), raw...), FormatPE, Conformity())
	if err != nil {
		t.Fatalf("ml: %v", err)
	}

	_, _, defChk, _, _ := peFields(t, defOut)
	_, _, mlChk, _, mlOff := peFields(t, mlOut)

	if defChk != 0 {
		t.Errorf("default goal left checksum 0x%x, want 0 — it exists so the field cannot "+
			"be compared with a known-good value", defChk)
	}
	if mlChk != refChecksum(mlOut, mlOff) || mlChk == 0 {
		t.Errorf("ml goal left checksum 0x%x, want a correct one", mlChk)
	}
	if defRep.Goal != "fingerprint-removal" {
		t.Errorf("default report goal = %q, want fingerprint-removal", defRep.Goal)
	}
	// The default must also leave the linker version alone: it is a feature for
	// a model, not something matching cares about.
	maj, min, _, _, _ := peFields(t, defOut)
	origMaj, origMin, _, _, _ := peFields(t, raw)
	if maj != origMaj || min != origMin {
		t.Errorf("default goal changed the linker version %d.%d → %d.%d; that belongs to "+
			"the other goal", origMaj, origMin, maj, min)
	}
}

// The trailing byte of an odd-length image counts as the low half of a final
// word. Dropping it (by truncating to an even length) yields a checksum that is
// wrong for exactly those files, which is the failure that looks like success.
func TestChecksumCountsTheTrailingByteOfAnOddLengthImage(t *testing.T) {
	// A buffer with a non-zero final byte, so dropping it must change the sum.
	buf := make([]byte, 101)
	for i := range buf {
		buf[i] = byte(i*7 + 1)
	}
	const off = 8
	got := peChecksum(buf, off)
	want := refChecksum(buf, off)
	if got != want {
		t.Errorf("peChecksum = 0x%x, want 0x%x on an odd-length buffer", got, want)
	}
	// Falsification: the same buffer with the last byte removed must differ, or
	// the test above would pass even for an implementation that drops it.
	if even := peChecksum(buf[:100], off); even == got {
		t.Error("dropping the trailing byte produced the same checksum; this test cannot " +
			"tell a correct implementation from one that truncates")
	}
}

// Any edit here invalidates an Authenticode signature. Refusing is the default
// because a mutated signed image still advertises a certificate, and one that
// no longer verifies is louder than none at all.
func TestASignedImageIsRefusedUnlessTheCallerSaysOtherwise(t *testing.T) {
	raw := buildTiny(t, "windows", "amd64")
	e := int(binary.LittleEndian.Uint32(raw[0x3c:]))
	opt := e + peSigSize + coffSize
	magic := binary.LittleEndian.Uint16(raw[opt:])
	ddOff := opt + ddArrayOffPE32
	if magic == optMagicPE32p {
		ddOff = opt + ddArrayOffPE32p
	}
	secOff := ddOff + peSecurityDirIndex*ddEntrySize

	// Give the image a certificate table (size is what makes it signed).
	signed := append([]byte(nil), raw...)
	binary.LittleEndian.PutUint32(signed[secOff:], 0x1000)   // VirtualAddress
	binary.LittleEndian.PutUint32(signed[secOff+4:], 0x1800) // Size

	if _, _, err := BytesWith(append([]byte(nil), signed...), FormatPE, Conformity()); err == nil {
		t.Error("a signed image was mutated without complaint — the certificate it still " +
			"carries would no longer verify")
	}
	// The default goal must refuse too: it zeroes the checksum, which breaks the
	// signature just as thoroughly.
	if _, _, err := Bytes(append([]byte(nil), signed...), FormatPE); err == nil {
		t.Error("the default goal mutated a signed image without complaint")
	}

	o := Conformity()
	o.AllowSigned = true
	if _, _, err := BytesWith(append([]byte(nil), signed...), FormatPE, o); err != nil {
		t.Errorf("AllowSigned still refused: %v", err)
	}
}

// FileWith must write what BytesWith computed: a checksum that is correct for
// the bytes on disk, not for an intermediate state.
func TestFileWithWritesAChecksumThatIsCorrectOnDisk(t *testing.T) {
	raw := buildTiny(t, "windows", "amd64")
	path := filepath.Join(t.TempDir(), "t.exe")
	if err := os.WriteFile(path, raw, 0o755); err != nil {
		t.Fatal(err)
	}

	// The dry run must predict the same value it later writes.
	prev, err := PreviewWith(path, Conformity())
	if err != nil {
		t.Fatalf("PreviewWith: %v", err)
	}
	if !bytes.Contains([]byte(prev.String()), []byte("valid")) {
		t.Errorf("dry run does not report the checksum it would write: %s", prev)
	}

	if _, err := FileWith(path, Conformity()); err != nil {
		t.Fatalf("FileWith: %v", err)
	}
	onDisk, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	_, _, chk, _, off := peFields(t, onDisk)
	if want := refChecksum(onDisk, off); chk != want {
		t.Errorf("checksum on disk = 0x%x, want 0x%x — it was computed over bytes that are "+
			"not the ones that shipped", chk, want)
	}
	if len(onDisk) != len(raw) {
		t.Errorf("file length changed %d → %d", len(raw), len(onDisk))
	}
}

// Running the pass twice must be a no-op the second time, and must SAY so
// rather than reporting work it did not do. This is the path an operator hits
// by accident — re-running binmutate on an already-mutated artefact — and it is
// also where "already correct" has to be distinguished from "changed".
func TestConformityIsIdempotentAndReportsWhyItDidNothing(t *testing.T) {
	raw := buildTiny(t, "windows", "amd64")

	once, rep1, err := BytesWith(append([]byte(nil), raw...), FormatPE, Conformity())
	if err != nil {
		t.Fatalf("first pass: %v", err)
	}
	if len(rep1.Applied) == 0 {
		t.Fatal("the first pass changed nothing; the rest of this test proves nothing")
	}

	twice, rep2, err := BytesWith(append([]byte(nil), once...), FormatPE, Conformity())
	if err != nil {
		t.Fatalf("second pass: %v", err)
	}
	if len(rep2.Applied) != 0 {
		t.Errorf("second pass reported changes %v, want none", rep2.Applied)
	}
	if !bytes.Equal(once, twice) {
		t.Error("the second pass altered bytes while reporting nothing")
	}
	skips := rep2.Skipped
	var sawChecksum, sawNames, sawTimestamp bool
	for _, sk := range skips {
		if bytes.Contains([]byte(sk), []byte("checksum: already correct")) {
			sawChecksum = true
		}
		if bytes.Contains([]byte(sk), []byte("section-names: kept")) {
			sawNames = true
		}
		// The one the random timestamp forced: "already a plausible date" is
		// what keeps a re-run from producing different bytes.
		if bytes.Contains([]byte(sk), []byte("timestamp: already a plausible date")) {
			sawTimestamp = true
		}
	}
	if !sawChecksum || !sawNames || !sawTimestamp {
		t.Errorf("the second pass does not explain why it did nothing: %v", skips)
	}
}

// ChecksumKeep exists for a caller that wants neither goal's opinion about the
// field. It must leave the bytes alone and say that it did.
func TestChecksumKeepLeavesTheFieldAndSaysSo(t *testing.T) {
	raw := buildTiny(t, "windows", "amd64")
	_, _, before, _, _ := peFields(t, raw)

	out, rep, err := BytesWith(append([]byte(nil), raw...), FormatPE,
		Options{Checksum: ChecksumKeep})
	if err != nil {
		t.Fatalf("BytesWith: %v", err)
	}
	_, _, after, _, _ := peFields(t, out)
	if after != before {
		t.Errorf("checksum moved 0x%x → 0x%x under ChecksumKeep", before, after)
	}
	var said bool
	for _, sk := range rep.Skipped {
		if bytes.Contains([]byte(sk), []byte("checksum: kept")) {
			said = true
		}
	}
	if !said {
		t.Errorf("ChecksumKeep did not report that it kept the field: %v", rep.Skipped)
	}
}

// Every knob is individually reachable now, so the report label has to describe
// what actually ran. Calling a mixture "conformity" because one of its four
// fields matches the preset would be the report lying about the pass — which is
// what Report exists to prevent.
func TestGoalLabelDescribesMixturesRatherThanClaimingAPreset(t *testing.T) {
	ml := Conformity()
	mlNoChecksum := ml
	mlNoChecksum.Checksum = ChecksumZero

	cases := []struct {
		o    Options
		want string
	}{
		{Options{}, "fingerprint-removal"},
		{ml, "conformity"},
		// One field away from the preset is NOT the preset.
		{mlNoChecksum, "mixed(timestamp=plausible,keep-section-names,keep-structure,strip-symtab,resign)"},
		{Options{Checksum: ChecksumKeep, LinkerVersion: true}, "mixed(checksum=keep,zero-linker)"},
		{Options{Checksum: ChecksumRecompute}, "mixed(checksum=valid)"},
		{Options{AllowSigned: true}, "mixed(allow-signed)"},
	}
	for _, c := range cases {
		if got := goalName(c.o); got != c.want {
			t.Errorf("goalName(%+v) = %q, want %q", c.o, got, c.want)
		}
	}
}

// A mixture must actually behave as the mixture says: the ELF structure kept
// while the PE checksum is still wiped is a legitimate combination (the two
// goals disagree per field, not wholesale), and it has to do both things.
func TestAMixtureAppliesExactlyWhatItNames(t *testing.T) {
	o := Conformity()
	o.Checksum = ChecksumZero
	// Explicitly on: the preset dropped it after the measurement, so asking for
	// it by name is now the ONLY way to get it — which is the behaviour this
	// test is here to pin.
	o.LinkerVersion = true

	pe := buildTiny(t, "windows", "amd64")
	out, rep, err := BytesWith(append([]byte(nil), pe...), FormatPE, o)
	if err != nil {
		t.Fatalf("pe: %v", err)
	}
	maj, min, chk, _, _ := peFields(t, out)
	if maj != 0 || min != 0 {
		t.Errorf("linker version = %d.%d, want 0.0 — the mixture keeps that knob on", maj, min)
	}
	if chk != 0 {
		t.Errorf("checksum = 0x%x, want 0: the mixture turned that knob back off", chk)
	}
	if rep.Goal != "mixed(timestamp=plausible,zero-linker,keep-section-names,keep-structure,strip-symtab,resign)" {
		t.Errorf("goal = %q, want the mixture spelled out", rep.Goal)
	}
}

// KeepSectionNames exists because of a measurement, so the measurement is what
// the test states: an all-zero section name occurs in 0 of 171 PEs in
// C:\Windows\System32, and on EMBER2024 the wipes alone took this tree's rascal
// build from 0.093 to 0.251. The wipe is still the DEFAULT, because defeating a
// signature is the default goal's actual job and names are what signatures key
// on. Both halves of that trade are asserted here — a knob that silently did
// nothing, or one that changed the default, would both pass a weaker test.
func TestSectionNamesAreWipedByDefaultAndKeptWhenAsked(t *testing.T) {
	raw := buildTiny(t, "windows", "amd64")

	names := func(t *testing.T, img []byte) []string {
		t.Helper()
		f, err := pe.NewFile(bytes.NewReader(img))
		if err != nil {
			t.Fatalf("not a PE: %v", err)
		}
		defer f.Close()
		var out []string
		for _, s := range f.Sections {
			out = append(out, strings.TrimRight(s.Name, "\x00 "))
		}
		return out
	}

	before := names(t, raw)
	if len(before) == 0 {
		t.Fatal("the test binary has no sections; nothing to assert")
	}
	var namedBefore int
	for _, n := range before {
		if n != "" {
			namedBefore++
		}
	}
	if namedBefore == 0 {
		t.Fatal("this toolchain emits no section names; the test would prove nothing")
	}

	// Default goal: wiped, and the report says how many.
	def, defRep, err := Bytes(append([]byte(nil), raw...), FormatPE)
	if err != nil {
		t.Fatalf("default: %v", err)
	}
	for i, n := range names(t, def) {
		if n != "" {
			t.Errorf("default goal left section %d named %q; the anti-matching pass wipes "+
				"names because that is what a signature keys on", i, n)
		}
	}
	if !bytes.Contains([]byte(defRep.String()), []byte("section-names(")) {
		t.Errorf("default goal wiped names without reporting it: %s", defRep)
	}

	// Conformity goal: kept, byte for byte, and the skip says why.
	kept, keptRep, err := BytesWith(append([]byte(nil), raw...), FormatPE, Conformity())
	if err != nil {
		t.Fatalf("conformity: %v", err)
	}
	after := names(t, kept)
	if len(after) != len(before) {
		t.Fatalf("section count changed %d → %d", len(before), len(after))
	}
	for i := range before {
		if after[i] != before[i] {
			t.Errorf("section %d renamed %q → %q under the conformity goal; an all-zero "+
				"name occurs in no ordinary PE, which is the whole reason this knob exists",
				i, before[i], after[i])
		}
	}
	var saidWhy bool
	for _, sk := range keptRep.Skipped {
		if strings.Contains(sk, "section-names: kept") {
			saidWhy = true
		}
	}
	if !saidWhy {
		t.Errorf("the conformity goal kept the names without saying so: %v", keptRep.Skipped)
	}
}

// The timestamp mode, and the property that cost it a redesign. Zero is the one
// value every measured population rejects (0 of 171 System32 PEs, 4 of 364
// under Program Files), so the conformity goal replaces it — but with a value
// that is stable across re-runs, because the goal is HAVING a plausible build
// time, not a fresh one. The first version rewrote it unconditionally and the
// idempotence test caught that an accidental second run produced a different
// file hash every time.
func TestTimestampIsReplacedOnceAndThenLeftAlone(t *testing.T) {
	raw := buildTiny(t, "windows", "amd64")

	ts := func(t *testing.T, img []byte) uint32 {
		t.Helper()
		e := int(binary.LittleEndian.Uint32(img[0x3c:]))
		return binary.LittleEndian.Uint32(img[e+4+4:])
	}

	if got := ts(t, raw); got != 0 {
		t.Logf("note: this toolchain emits timestamp %d, not 0", got)
	}

	// Default goal: zeroed (or already zero), never a date.
	def, _, err := Bytes(append([]byte(nil), raw...), FormatPE)
	if err != nil {
		t.Fatalf("default: %v", err)
	}
	if got := ts(t, def); got != 0 {
		t.Errorf("default goal left timestamp %d, want 0: a build time is a correlator "+
			"and the anti-matching goal removes it", got)
	}

	// Conformity goal: a value that reads as a date.
	once, rep1, err := BytesWith(append([]byte(nil), raw...), FormatPE, Conformity())
	if err != nil {
		t.Fatalf("conformity: %v", err)
	}
	first := ts(t, once)
	if first == 0 {
		t.Fatal("the conformity goal left the timestamp at 0, the one value no measured " +
			"population carries")
	}
	if !PlausibleTimestamp(first) {
		t.Errorf("timestamp %d does not read as a date; /Brepro-style hashes are what "+
			"this mode exists to avoid writing", first)
	}
	if !bytes.Contains([]byte(rep1.String()), []byte("timestamp(")) {
		t.Errorf("the pass changed the timestamp without reporting it: %s", rep1)
	}

	// And again: the SAME value, because it is already plausible.
	twice, rep2, err := BytesWith(append([]byte(nil), once...), FormatPE, Conformity())
	if err != nil {
		t.Fatalf("second pass: %v", err)
	}
	if second := ts(t, twice); second != first {
		t.Errorf("a second pass moved the timestamp %d → %d; re-running binmutate must "+
			"not change the artefact's hash", first, second)
	}
	if !bytes.Equal(once, twice) {
		t.Error("the second pass altered bytes; the timestamp cascades into the checksum, " +
			"so a non-idempotent timestamp makes the whole image non-idempotent")
	}
	var said bool
	for _, sk := range rep2.Skipped {
		if strings.Contains(sk, "timestamp: already a plausible date") {
			said = true
		}
	}
	if !said {
		t.Errorf("the second pass kept the timestamp without saying why: %v", rep2.Skipped)
	}

	// TimestampKeep leaves whatever was there and says so.
	kept, rep3, err := BytesWith(append([]byte(nil), raw...), FormatPE,
		Options{Timestamp: TimestampKeep})
	if err != nil {
		t.Fatalf("keep: %v", err)
	}
	if got, want := ts(t, kept), ts(t, raw); got != want {
		t.Errorf("TimestampKeep moved the field %d → %d", want, got)
	}
	var keptSaid bool
	for _, sk := range rep3.Skipped {
		if strings.Contains(sk, "timestamp: kept") {
			keptSaid = true
		}
	}
	if !keptSaid {
		t.Errorf("TimestampKeep did not report that it kept the field: %v", rep3.Skipped)
	}
}

// Two values in a row must differ. A constant would be a fingerprint of this
// tool, which is the same mistake the linker-version edit made in reverse — and
// a test that only checked "is a date" would pass a hardcoded one.
func TestPlausibleTimestampsAreNotAConstant(t *testing.T) {
	seen := map[uint32]int{}
	for i := 0; i < 32; i++ {
		seen[plausibleTimestamp()]++
	}
	if len(seen) < 16 {
		t.Errorf("32 draws produced only %d distinct timestamps; a value shared by every "+
			"artefact this tool touches is a fingerprint of the tool", len(seen))
	}
	for v := range seen {
		if !PlausibleTimestamp(v) {
			t.Errorf("generated timestamp %d does not pass its own plausibility check", v)
		}
	}
}
