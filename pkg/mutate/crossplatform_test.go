package mutate

// ELF and Mach-O under the classifier-facing goal.
//
// The ELF assertions are grounded in a count rather than in an opinion: of 724
// ELF64 binaries in /bin, /usr/bin and /usr/sbin across Alpine and Debian, ZERO
// lack a section-header table and 99.9% carry a build-id note. That is why this
// goal does LESS to an ELF than the default does, and the tests pin the
// direction so it cannot quietly drift back.
//
// The Mach-O assertion is the one that cannot be faked: the image is written,
// re-signed and EXECUTED. On this platform an invalid signature is SIGKILL, so
// a passing run is proof the whole chain held.

import (
	"bytes"
	"debug/elf"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestELFConformityKeepsTheStructureOrdinaryBinariesHave(t *testing.T) {
	raw := buildTiny(t, "linux", "amd64")

	def, defRep, err := Bytes(append([]byte(nil), raw...), FormatELF)
	if err != nil {
		t.Fatalf("default: %v", err)
	}
	ml, mlRep, err := BytesWith(append([]byte(nil), raw...), FormatELF, Conformity())
	if err != nil {
		t.Fatalf("ml: %v", err)
	}

	// The default goal removes the section-header table entirely. 0 of 724
	// system binaries look like that, which is correct for defeating a
	// signature and wrong for looking ordinary.
	defFile, err := elf.NewFile(bytes.NewReader(def))
	if err != nil {
		t.Fatalf("default output no longer parses as ELF: %v", err)
	}
	if n := len(defFile.Sections); n != 0 {
		t.Errorf("default goal left %d sections; it is supposed to strip the table", n)
	}

	// The ml goal keeps it, and keeps the names.
	mlFile, err := elf.NewFile(bytes.NewReader(ml))
	if err != nil {
		t.Fatalf("ml output no longer parses as ELF: %v", err)
	}
	if len(mlFile.Sections) == 0 {
		t.Fatal("the conformity goal stripped the section-header table — that is the shape found " +
			"in 0 of 724 system binaries")
	}
	var sawText bool
	for _, s := range mlFile.Sections {
		if s.Name == ".text" {
			sawText = true
		}
	}
	if !sawText {
		t.Error("section names were wiped under the conformity goal; .text is what every ordinary " +
			"binary has")
	}

	// But the CONTENTS the toolchain put there are still gone.
	for _, name := range []string{".comment", ".symtab"} {
		s := mlFile.Section(name)
		if s == nil || s.FileSize == 0 {
			continue // absent is fine; nothing to leak
		}
		d, err := s.Data()
		if err != nil {
			continue
		}
		if !allZero(d) {
			t.Errorf("%s still carries %d bytes of content under the conformity goal: %q",
				name, len(d), firstPrintable(d))
		}
	}

	// The build-id note is present-but-random instead of emptied: 99.9% of
	// system binaries have one, so an empty note is the oddity.
	if s := mlFile.Section(".note.go.buildid"); s != nil && s.FileSize > 0 {
		d, err := s.Data()
		if err == nil && allZero(d) {
			t.Error("the build-id note was zeroed under the conformity goal; present-but-unique is " +
				"what ordinary binaries look like, absent is not")
		}
	}

	if !strings.Contains(mlRep.String(), "randomised") {
		t.Errorf("the ml report does not mention randomising the build id: %s", mlRep)
	}
	if strings.Contains(defRep.String(), "randomised") {
		t.Errorf("the default report claims randomising, which belongs to the other goal: %s",
			defRep)
	}
	if mlRep.Goal != "conformity" || defRep.Goal != "fingerprint-removal" {
		t.Errorf("goals = %q / %q", mlRep.Goal, defRep.Goal)
	}
}

// Both ELF outputs must still run. The default pass was already verified
// elsewhere; this pins that keeping the structure did not break anything either.
func TestELFConformityStillRuns(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("needs a Linux host to execute the result; the container measurement is " +
			"recorded in docs/E2E_TESTLOG.md")
	}
	raw := buildTiny(t, runtime.GOOS, runtime.GOARCH)
	path := filepath.Join(t.TempDir(), "probe")
	if err := os.WriteFile(path, raw, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := FileWith(path, Conformity()); err != nil {
		t.Fatalf("FileWith: %v", err)
	}
	if out, err := exec.Command(path).CombinedOutput(); err != nil {
		t.Fatalf("mutated ELF does not run: %v: %s", err, out)
	}
}

// THE MACH-O TEST THAT MATTERS. An invalid signature is SIGKILL on this
// platform, so an image that runs after being edited is proof that the edit,
// the write and the re-signing all held. Measured first with a single flipped
// UUID bit: exit 137.
func TestMachOConformityEditsResignsAndStillRuns(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("needs macOS: the pass refuses elsewhere because codesign is absent")
	}
	raw := buildTiny(t, "darwin", runtime.GOARCH)
	before, ok := machoUUID(raw)
	if !ok {
		t.Skip("this toolchain emitted no LC_UUID; nothing to move")
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "probe")
	if err := os.WriteFile(path, raw, 0o755); err != nil {
		t.Fatal(err)
	}
	// Baseline: it runs before anything is done to it.
	if out, err := exec.Command(path).CombinedOutput(); err != nil {
		t.Fatalf("the unmutated probe does not run: %v: %s", err, out)
	}

	rep, err := FileWith(path, Conformity())
	if err != nil {
		t.Fatalf("FileWith: %v", err)
	}
	out, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	after, ok := machoUUID(out)
	if !ok {
		t.Fatal("LC_UUID disappeared")
	}
	if bytes.Equal(before, after) {
		t.Error("the UUID did not change")
	}
	if allZero(after) {
		t.Error("the UUID was zeroed; an all-zero UUID is a tool's own signature")
	}

	// The report must name what re-signing cost, not just that it happened.
	if !strings.Contains(rep.String(), "ad-hoc-resigned") {
		t.Errorf("report does not mention the re-signing: %s", rep)
	}
	if !strings.Contains(rep.String(), "linker-signed") {
		t.Errorf("report does not state that the linker-signed flag was lost: %s", rep)
	}

	// And the whole point: it starts.
	if o, err := exec.Command(path).CombinedOutput(); err != nil {
		t.Fatalf("the mutated+resigned Mach-O does not run: %v: %s", err, o)
	}
	// Belt and braces: the platform's own verifier agrees.
	if o, err := exec.Command("codesign", "-v", path).CombinedOutput(); err != nil {
		t.Errorf("codesign -v rejects the result: %v: %s", err, o)
	}
}

// Without the re-sign option the Mach-O path must refuse and write nothing —
// the failure mode it exists to prevent is a file on disk that cannot start.
func TestMachOWithoutResignLeavesTheFileAlone(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("needs a darwin toolchain target to be meaningful")
	}
	raw := buildTiny(t, "darwin", runtime.GOARCH)
	path := filepath.Join(t.TempDir(), "probe")
	if err := os.WriteFile(path, raw, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := File(path); err == nil {
		t.Fatal("the default goal mutated a Mach-O; the result could not have started")
	}
	onDisk, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(onDisk, raw) {
		t.Error("the file was rewritten despite the refusal")
	}
	if o, err := exec.Command(path).CombinedOutput(); err != nil {
		t.Errorf("the untouched file no longer runs: %v: %s", err, o)
	}
}

// A universal binary is refused by name, because editing one slice and leaving
// the others is a failure that only shows up on the other architecture.
func TestFatMachOIsRefusedWithTheReason(t *testing.T) {
	fat := make([]byte, 64)
	fat[0], fat[1], fat[2], fat[3] = 0xca, 0xfe, 0xba, 0xbe
	if got := sniff(fat); got != FormatMachO {
		t.Fatalf("fat magic sniffed as %q, want macho", got)
	}
	_, _, err := BytesWith(fat, FormatMachO, Conformity())
	if err == nil {
		t.Fatal("a fat binary was accepted")
	}
	if !strings.Contains(err.Error(), "lipo") {
		t.Errorf("the refusal does not say how to proceed: %v", err)
	}
}

func allZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

func firstPrintable(b []byte) string {
	if len(b) > 48 {
		b = b[:48]
	}
	return strings.Map(func(r rune) rune {
		if r < 32 || r > 126 {
			return '.'
		}
		return r
	}, string(b))
}

// A regression for a fault the measurement caught and the first implementation
// had: randomising the whole note section destroyed the note HEADER
// (namesz/descsz/type/name) as well as the ID, leaving a malformed note —
// louder than the missing note it was meant to replace, and something that
// walks .note.* sections would trip over.
func TestRandomisedBuildIDKeepsTheNoteWellFormed(t *testing.T) {
	raw := buildTiny(t, "linux", "amd64")
	orig, err := elf.NewFile(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	os0 := orig.Section(".note.go.buildid")
	if os0 == nil || os0.FileSize < 16 {
		t.Skip("this toolchain emitted no Go build-id note")
	}
	before, err := os0.Data()
	if err != nil {
		t.Fatal(err)
	}

	out, _, err := BytesWith(append([]byte(nil), raw...), FormatELF, Conformity())
	if err != nil {
		t.Fatalf("BytesWith: %v", err)
	}
	f, err := elf.NewFile(bytes.NewReader(out))
	if err != nil {
		t.Fatal(err)
	}
	s := f.Section(".note.go.buildid")
	if s == nil {
		t.Fatal("the note section disappeared")
	}
	after, err := s.Data()
	if err != nil {
		t.Fatal(err)
	}
	if len(after) < 16 {
		t.Fatalf("note shrank to %d bytes", len(after))
	}
	// The 12-byte header plus the padded name must be byte-identical.
	if !bytes.Equal(before[:16], after[:16]) {
		t.Errorf("the note header changed: %x → %x — a malformed note is a worse signal "+
			"than a missing one", before[:16], after[:16])
	}
	// And the descriptor must have moved, without being zeroed.
	if bytes.Equal(before[16:], after[16:]) {
		t.Error("the build-id descriptor did not change")
	}
	if allZero(after[16:]) {
		t.Error("the descriptor was zeroed; present-but-unique is the point")
	}
}

// Dropping the .symtab ENTRY, not just blanking its contents.
//
// Measured: of 331 ELF64 binaries in /bin, /usr/bin and /usr/sbin across Alpine
// (64) and Debian (267), only 3 — 0.9% — carry a .symtab at all. Zeroing the
// contents matches the population on emptiness and leaves the artefact in that
// 0.9% on presence, which is what this closes.
func TestConformityDropsTheSymtabEntryAndStillParses(t *testing.T) {
	raw := buildTiny(t, "linux", "amd64")

	before, err := elf.NewFile(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	nBefore := len(before.Sections)
	if before.Section(".symtab") == nil {
		t.Skip("this toolchain emits no .symtab; nothing to drop")
	}

	// KeepStructure alone keeps it — the shape this change exists to fix.
	kept, _, err := BytesWith(append([]byte(nil), raw...), FormatELF,
		Options{KeepStructure: true})
	if err != nil {
		t.Fatal(err)
	}
	kf, err := elf.NewFile(bytes.NewReader(kept))
	if err != nil {
		t.Fatalf("keep-structure produced an unparseable ELF: %v", err)
	}
	if kf.Section(".symtab") == nil {
		t.Error("keep-structure alone dropped .symtab; then StripSymtab is doing nothing " +
			"and this test is measuring the wrong thing")
	}

	// The conformity preset drops the entries.
	out, rep, err := BytesWith(append([]byte(nil), raw...), FormatELF, Conformity())
	if err != nil {
		t.Fatal(err)
	}
	af, err := elf.NewFile(bytes.NewReader(out))
	if err != nil {
		t.Fatalf("the compacted section table no longer parses: %v", err)
	}
	if af.Section(".symtab") != nil || af.Section(".strtab") != nil {
		t.Error(".symtab/.strtab survived the conformity goal")
	}
	if af.Section(".shstrtab") == nil {
		t.Error("the section-name table was removed too; names are what ordinary binaries have")
	}
	if got, want := len(af.Sections), nBefore-2; got != want {
		t.Errorf("section count = %d, want %d (two entries removed)", got, want)
	}
	if _, serr := af.Symbols(); serr == nil {
		t.Error("Symbols() still succeeds; the image does not read as stripped")
	}
	if !bytes.Contains([]byte(rep.String()), []byte("symtab-entries(")) {
		t.Errorf("the drop was not reported: %s", rep)
	}

	// EVERY surviving sh_link that is a section index must still be in range —
	// removing an entry renumbers the rest, and a dangling reference is exactly
	// the failure this could introduce.
	for i, s := range af.Sections {
		switch s.Type {
		case elf.SHT_SYMTAB, elf.SHT_DYNSYM, elf.SHT_REL, elf.SHT_RELA,
			elf.SHT_DYNAMIC, elf.SHT_HASH, elf.SHT_GNU_VERSYM:
			if int(s.Link) >= len(af.Sections) {
				t.Errorf("section %d (%s) has sh_link=%d with only %d sections left",
					i, s.Name, s.Link, len(af.Sections))
			}
		}
	}
	// Section file ranges must still be inside the image.
	for _, s := range af.Sections {
		if s.Type == elf.SHT_NOBITS {
			continue
		}
		if s.Offset+s.FileSize > uint64(len(out)) {
			t.Errorf("section %s runs past the end of the image", s.Name)
		}
	}
}

// It must DECLINE when a surviving section points at what would be removed.
// Renumbering can rewrite a reference that moves; it cannot rewrite one that
// would dangle, so the whole operation is refused — and refusing has to be
// proven, because an untested refusal path is an assumption.
func TestSymtabDropDeclinesWhenSomethingStillReferencesIt(t *testing.T) {
	raw := buildTiny(t, "linux", "amd64")
	f, err := elf.NewFile(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	symIdx := -1
	otherIdx := -1
	for i, s := range f.Sections {
		if s.Name == ".symtab" {
			symIdx = i
		} else if i > 0 && s.Name != ".strtab" && s.Name != ".shstrtab" && otherIdx < 0 {
			otherIdx = i
		}
	}
	if symIdx < 0 || otherIdx < 0 {
		t.Skip("need a .symtab and one other section to build the conflict")
	}

	// Forge the conflict: make a surviving section look like a relocation
	// section whose sh_link names .symtab. That is a real ELF shape — it is
	// what a non-stripped object file has — so the refusal is not theoretical.
	bo := f.ByteOrder
	lay := elf64Layout
	if f.Class == elf.ELFCLASS32 {
		lay = elf32Layout
	}
	sh := shdr64
	if f.Class == elf.ELFCLASS32 {
		sh = shdr32
	}
	shoff := int(readWord(raw, lay.shoff, lay.shoffSize, bo))
	ent := shoff + otherIdx*sh.size
	bo.PutUint32(raw[ent+4:], uint32(elf.SHT_RELA)) // sh_type
	bo.PutUint32(raw[ent+sh.link:], uint32(symIdx)) // sh_link → .symtab

	forged := append([]byte(nil), raw...)
	out, rep, err := BytesWith(forged, FormatELF, Conformity())
	if err != nil {
		t.Fatalf("BytesWith: %v", err)
	}
	af, err := elf.NewFile(bytes.NewReader(out))
	if err != nil {
		t.Fatalf("the image stopped parsing even though the drop was refused: %v", err)
	}
	if af.Section(".symtab") == nil {
		t.Fatal("the drop went ahead despite a dangling reference — an ELF whose " +
			"cross-references lie is worse than one that looks unstripped")
	}
	var said bool
	for _, sk := range rep.Skipped {
		if strings.Contains(sk, "symtab-entries") && strings.Contains(sk, "sh_link points at") {
			said = true
		}
	}
	if !said {
		t.Errorf("it declined without naming the reference that stopped it: %v", rep.Skipped)
	}
}

// Renumbering, which the two tests above do NOT cover — and that was found by
// falsification, not by reading the code: stubbing out the sh_link rewrite left
// both of them passing, because a static Go binary has no surviving section
// that references anything after .symtab.
//
// Removing an entry shifts every later section down, so a reference to one of
// them must move with it. A reference left pointing at the old index would name
// the wrong section, which parses fine and is wrong — the worst kind of bug to
// leave untested.
func TestSymtabDropRenumbersReferencesThatMove(t *testing.T) {
	raw := buildTiny(t, "linux", "amd64")
	f, err := elf.NewFile(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}

	var symIdx, laterIdx, forgeIdx = -1, -1, -1
	for i, s := range f.Sections {
		switch {
		case s.Name == ".symtab":
			symIdx = i
		case s.Name == ".shstrtab":
			laterIdx = i // after .symtab, so its index MOVES
		}
	}
	// A section before .symtab to carry the forged reference, so it survives.
	for i, s := range f.Sections {
		if i > 0 && i < symIdx && s.Name != ".strtab" {
			forgeIdx = i
			break
		}
	}
	if symIdx < 0 || laterIdx <= symIdx || forgeIdx < 0 {
		t.Skip("need .shstrtab after .symtab and a section before it to forge the reference")
	}

	bo := f.ByteOrder
	lay := elf64Layout
	sh := shdr64
	if f.Class == elf.ELFCLASS32 {
		lay, sh = elf32Layout, shdr32
	}
	shoff := int(readWord(raw, lay.shoff, lay.shoffSize, bo))
	ent := shoff + forgeIdx*sh.size
	bo.PutUint32(raw[ent+4:], uint32(elf.SHT_RELA))   // a type whose sh_link IS an index
	bo.PutUint32(raw[ent+sh.link:], uint32(laterIdx)) // → a section that will move
	forgedName := f.Sections[forgeIdx].Name

	out, _, err := BytesWith(append([]byte(nil), raw...), FormatELF, Conformity())
	if err != nil {
		t.Fatal(err)
	}
	af, err := elf.NewFile(bytes.NewReader(out))
	if err != nil {
		t.Fatalf("unparseable after the drop: %v", err)
	}
	if af.Section(".symtab") != nil {
		t.Fatal("the drop was refused; this test needs it to proceed")
	}

	var got *elf.Section
	for _, s := range af.Sections {
		if s.Name == forgedName {
			got = s
		}
	}
	if got == nil {
		t.Fatalf("the section carrying the reference (%s) disappeared", forgedName)
	}
	// Two entries removed before it, so the reference must have moved by two.
	if int(got.Link) != laterIdx-2 {
		t.Errorf("%s.sh_link = %d, want %d: .symtab and .strtab were removed from "+
			"before index %d, so a reference to it has to move down by two. Left as it "+
			"was, it now names a different section and the file still parses.",
			forgedName, got.Link, laterIdx-2, laterIdx)
	}
	if af.Sections[got.Link].Name != ".shstrtab" {
		t.Errorf("%s.sh_link now names %q, want .shstrtab", forgedName,
			af.Sections[got.Link].Name)
	}
}
