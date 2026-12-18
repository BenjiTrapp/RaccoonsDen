//go:build darwin

package command

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/persistwire"
)

// ---------------------------------------------------------------------------
// test fixtures
// ---------------------------------------------------------------------------

func writeDylibProxyFixture(t *testing.T, path string, content []byte) {
	t.Helper()
	if err := os.WriteFile(path, content, 0644); err != nil {
		t.Fatalf("writing %s: %v", path, err)
	}
}

func dylibProxySha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// requireClangTool and requireCodesignTool skip, by name, rather than
// failing: a missing Xcode Command Line Tools component is an environment
// limit, never a content failure — the same line pkg/proxylib/darwin_test.go's
// requireClang/requireCodesignTool draw, reused here because this file
// needs the identical tools to build its own fixtures.
func requireClangTool(t *testing.T) string {
	t.Helper()
	p, err := exec.LookPath("clang")
	if err != nil {
		t.Skipf("SKIP (environment limit, not a content failure): clang not found on PATH: %v", err)
	}
	return p
}

func requireCodesignTool(t *testing.T) string {
	t.Helper()
	p, err := exec.LookPath("codesign")
	if err != nil {
		t.Skipf("SKIP (environment limit, not a content failure): codesign not found on PATH: %v", err)
	}
	return p
}

// buildSignedDylibFixture compiles a trivial, real dylib with clang,
// standing in for what pkg/proxylib.BuildDarwin would have handed this
// family as the "library" param. clang's own linker ad-hoc-signs it
// automatically (measured for this task: codesign -dv reports
// flags=0x20002(adhoc,linker-signed)) — exactly the shape requireCodeSignature
// must accept, since it is exactly what the real generator's own output
// looks like.
func buildSignedDylibFixture(t *testing.T, dir, name string) string {
	t.Helper()
	clangPath := requireClangTool(t)
	requireCodesignTool(t) // apply's own requireCodeSignature needs this too
	src := filepath.Join(dir, name+".c")
	writeDylibProxyFixture(t, src, []byte("void rd_dummy(void) {}\n"))
	out := filepath.Join(dir, name+".dylib")
	cmd := exec.Command(clangPath, "-dynamiclib", "-o", out, src)
	if cmdOut, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("clang -dynamiclib: %v\n%s", err, cmdOut)
	}
	return out
}

// buildUnsignedDylibFixture is buildSignedDylibFixture's counterfactual:
// clang's own linker ad-hoc-signs every dylib it emits (confirmed above),
// so getting a genuinely unsigned Mach-O for
// TestDylibProxyApplyRefusesAnUnsignedDylib means stripping that signature
// back off with `codesign --remove-signature` — measured for this task:
// afterward `codesign -v` reports "code object is not signed at all" and
// exits non-zero, the exact shape requireCodeSignature must refuse.
func buildUnsignedDylibFixture(t *testing.T, dir, name string) string {
	t.Helper()
	codesignPath := requireCodesignTool(t)
	signed := buildSignedDylibFixture(t, dir, name)
	out := filepath.Join(dir, name+"-unsigned.dylib")
	if err := copyFile(t, signed, out); err != nil {
		t.Fatalf("copying %s to %s: %v", signed, out, err)
	}
	cmd := exec.Command(codesignPath, "--remove-signature", out)
	if cmdOut, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("codesign --remove-signature: %v\n%s", err, cmdOut)
	}
	return out
}

func copyFile(t *testing.T, src, dst string) error {
	t.Helper()
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return os.WriteFile(dst, b, 0644)
}

// buildMachOHostFixture compiles a trivial Mach-O executable at path,
// standing in for the host-binary param.
//
// It is a REAL Mach-O rather than the plain bytes this file used before
// the final review, because apply now reads host-binary's own header to
// check the staged proxy's architecture against it (final review
// Important 1: "no machine check against host-binary's own header" — a
// wrong-arch proxy is a silent load failure that breaks the host program,
// spec §8.1 step 2). A text-file host cannot answer that question, so
// every test whose apply is expected to SUCCEED needs this instead.
//
// It delegates to buildHostBinaryFixture (below, written for the locate
// tests) rather than running clang a second way: the only difference is
// that this one takes a whole path, which is what the apply tests already
// have in hand.
func buildMachOHostFixture(t *testing.T, path string) {
	t.Helper()
	buildHostBinaryFixture(t, filepath.Dir(path), filepath.Base(path), "")
}

// buildPayloadOnlyDylibFixture is buildForwardingProxyFixture without the
// re-export: the ModeStub shape, carrying payload as a referenced string
// literal and forwarding to nothing. The discrete/weak key's library is
// supposed to look exactly like this.
func buildPayloadOnlyDylibFixture(t *testing.T, dir, name, payload string) string {
	t.Helper()
	clangPath := requireClangTool(t)
	requireCodesignTool(t)
	src := filepath.Join(dir, name+".c")
	code := "static const char rd_payload[] = " + fmt.Sprintf("%q", payload) + ";\n" +
		"__attribute__((used)) const char *rd_payload_ref(void) { return rd_payload; }\n"
	writeDylibProxyFixture(t, src, []byte(code))
	out := filepath.Join(dir, name+".dylib")
	if cmdOut, err := exec.Command(clangPath, "-dynamiclib", "-o", out, src).CombinedOutput(); err != nil {
		t.Fatalf("clang -dynamiclib: %v\n%s", err, cmdOut)
	}
	return out
}

// buildForwardingProxyFixture builds what the generator's ModeForward
// actually emits for a given install: a dylib whose LC_REEXPORT_DYLIB
// names persistwire.DarwinForwardPrefix + forwardTo, carrying payload as
// a referenced string literal.
//
// It reproduces pkg/proxylib/darwin.go's own recipe by hand (retag a
// scratch copy's install name, then -Wl,-reexport_library against it)
// because pkg/command — tests included — must never import the
// generator: pkg/proxylib's own TestProxylibIsNotImportedFromPkgCommand
// parses every file in this directory, _test.go among them.
//
// payload is written as a referenced global rather than a bare unused
// literal so the compiler cannot drop it: the real stub passes its
// payload to posix_spawn, which has the same effect for the same reason
// (inspectDylibProxyLibrary's own payload check is a bytes-contains
// falsification, and this fixture has to be honest about what the real
// artefact looks like for that check to mean anything here).
func buildForwardingProxyFixture(t *testing.T, dir, name, forwardTo, payload string) string {
	t.Helper()
	clangPath := requireClangTool(t)
	requireCodesignTool(t)

	target := filepath.Join(dir, name+"-reexport-target.dylib")
	targetSrc := filepath.Join(dir, name+"-reexport-target.c")
	writeDylibProxyFixture(t, targetSrc, []byte("int rd_forwarded(void) { return 7; }\n"))
	if out, err := exec.Command(clangPath, "-dynamiclib", "-o", target, targetSrc,
		"-install_name", persistwire.DarwinForwardPrefix+forwardTo).CombinedOutput(); err != nil {
		t.Fatalf("clang -dynamiclib (reexport target): %v\n%s", err, out)
	}

	src := filepath.Join(dir, name+".c")
	code := "static const char rd_payload[] = " + fmt.Sprintf("%q", payload) + ";\n" +
		"__attribute__((used)) const char *rd_payload_ref(void) { return rd_payload; }\n"
	writeDylibProxyFixture(t, src, []byte(code))
	out := filepath.Join(dir, name+".dylib")
	if cmdOut, err := exec.Command(clangPath, "-dynamiclib", "-o", out, src,
		"-Wl,-reexport_library,"+target).CombinedOutput(); err != nil {
		t.Fatalf("clang -dynamiclib (proxy): %v\n%s", err, cmdOut)
	}
	return out
}

// buildExplicitlySignedDylibAt compiles a trivial dylib directly at path
// and then EXPLICITLY re-signs it with `codesign -f -s -`, overwriting
// the linker's own automatic ad-hoc signature with a fresh one applied
// after the fact.
//
// This is the one fixture shape the fix report's own measurement names by
// name: every OTHER fixture in this file is a bare `clang -dynamiclib`
// output, left exactly as the linker signed it — measured to be the
// single case where install_name_tool happens to re-sign the file after
// an edit (it inherits the "linker-signed" flag and quietly refreshes the
// ad-hoc signature). A library re-signed explicitly, after the fact, does
// NOT carry that flag — measured directly, `codesign -dv` on this
// fixture reports flags=0x2(adhoc), not flags=0x20002(adhoc,linker-signed)
// — and `install_name_tool -id` on THIS shape prints "changes being made
// to the file will invalidate the code signature" and does not repair
// it. Since no real library ships bearing only its own linker's throwaway
// signature, this fixture — not the bare linker-signed ones — is the
// shape that must survive this family's apply and revert, and is the one
// a byte-modifying step on the backup would have broken.
func buildExplicitlySignedDylibAt(t *testing.T, path string) {
	t.Helper()
	requireClangTool(t)
	codesignPath := requireCodesignTool(t)
	dir := filepath.Dir(path)
	src := filepath.Join(dir, "explicit-genuine-src.c")
	writeDylibProxyFixture(t, src, []byte("int rd_genuine_marker(void) { return 42; }\n"))
	cmd := exec.Command("clang", "-dynamiclib", "-o", path, src)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("clang -dynamiclib: %v\n%s", err, out)
	}
	cmd = exec.Command(codesignPath, "-f", "-s", "-", path)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("codesign -f -s - %s: %v\n%s", path, err, out)
	}
}

// assertCodesignValid fails the test (without aborting it, so every
// checkpoint in a round-trip test gets reported rather than just the
// first) when `codesign -v path` does not exit zero. context names which
// point in the round trip this check is for, so a failure message says
// WHEN the signature broke, not only THAT it broke.
func assertCodesignValid(t *testing.T, path, context string) {
	t.Helper()
	codesignPath := requireCodesignTool(t)
	out, err := exec.Command(codesignPath, "-v", path).CombinedOutput()
	if err != nil {
		t.Errorf("codesign -v %s (%s): %v\n%s", path, context, err, out)
	}
}

// ---------------------------------------------------------------------------
// apply (mirrors dllProxyFamily's Task 6 tests, persist_apply_dllproxy_windows_test.go).
// ---------------------------------------------------------------------------

// TestDylibProxyApplyWeakWritesTheDylibAndLeavesPreviousEmpty is the
// phantom-position case (spec §8.4's weak row), mirroring
// TestDllProxyApplyDiscreteWritesTheLibraryAndLeavesPreviousEmpty: nothing
// exists at position before this install, so there is nothing to
// preserve.
func TestDylibProxyApplyWeakWritesTheDylibAndLeavesPreviousEmpty(t *testing.T) {
	dir := t.TempDir()
	hostBinary := filepath.Join(dir, "host")
	position := filepath.Join(dir, "phantom.dylib")
	library := buildSignedDylibFixture(t, t.TempDir(), "proxy")

	buildMachOHostFixture(t, hostBinary)

	fam := dylibProxyFamily{kind: persistwire.KindDiscrete}
	arts, err := fam.apply(map[string]string{
		"position":    position,
		"host-binary": hostBinary,
		"library":     library,
	})
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if len(arts) != 1 {
		t.Fatalf("got %d artefacts, want 1", len(arts))
	}
	art := arts[0]
	if art.Kind != persistwire.KindDiscrete {
		t.Errorf("Kind = %q, want %q", art.Kind, persistwire.KindDiscrete)
	}
	if art.Locator != position {
		t.Errorf("Locator = %q, want %q", art.Locator, position)
	}
	if art.Previous != "" {
		t.Errorf("Previous = %q, want empty — a discrete artefact has nothing to restore", art.Previous)
	}
	if art.PreviousExisted {
		t.Error("PreviousExisted = true, want false — nothing existed at position before this install")
	}

	gotInstalled, rerr := os.ReadFile(position)
	if rerr != nil {
		t.Fatalf("reading installed file: %v", rerr)
	}
	wantContent, rerr := os.ReadFile(library)
	if rerr != nil {
		t.Fatalf("reading library fixture: %v", rerr)
	}
	if string(gotInstalled) != string(wantContent) {
		t.Error("installed content does not match the library handed to apply")
	}
}

// TestDylibProxyApplySlotRenamesTheGenuineAndRecordsItsPathAndHash is the
// replacement case (spec §7.3, carried into §8.4), mirroring
// TestDllProxyApplySlotRenamesTheGenuineAndRecordsItsPathAndHash.
//
// The genuine fixture is plain bytes, not a compiled Mach-O: ruling R15's
// correction removed the only reason this family ever needed one to be a
// real dylib (the install-name retag it used to perform after the
// rename) — apply now only ever renames the genuine library, never reads
// its Mach-O structure at all, so a dllProxyFamily-style plain-bytes
// fixture is both sufficient and the right thing to test with.
func TestDylibProxyApplySlotRenamesTheGenuineAndRecordsItsPathAndHash(t *testing.T) {
	dir := t.TempDir()
	hostBinary := filepath.Join(dir, "host")
	genuine := filepath.Join(dir, "real.dylib")
	position := genuine // the replace case: the proxy takes over the hijacked name
	suffix := ".bak-abc123"
	library := buildForwardingProxyFixture(t, t.TempDir(), "proxy", filepath.Base(genuine)+suffix, "")

	buildMachOHostFixture(t, hostBinary)
	writeDylibProxyFixture(t, genuine, []byte("the genuine library"))

	fam := dylibProxyFamily{kind: persistwire.KindSlot}
	arts, err := fam.apply(map[string]string{
		"position":      position,
		"host-binary":   hostBinary,
		"genuine":       genuine,
		"library":       library,
		"backup-suffix": suffix,
	})
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if len(arts) != 1 {
		t.Fatalf("got %d artefacts, want 1", len(arts))
	}
	art := arts[0]
	if art.Kind != persistwire.KindSlot {
		t.Errorf("Kind = %q, want %q", art.Kind, persistwire.KindSlot)
	}
	if art.Locator != position {
		t.Errorf("Locator = %q, want %q", art.Locator, position)
	}
	if !art.PreviousExisted {
		t.Error("PreviousExisted = false, want true — the genuine library existed at position before this install")
	}

	backup := genuine + suffix
	wantPrevious := backup + "\x00" + dylibProxySha256Hex([]byte("the genuine library"))
	if art.Previous != wantPrevious {
		t.Errorf("Previous = %q, want %q", art.Previous, wantPrevious)
	}

	gotPosition, rerr := os.ReadFile(position)
	if rerr != nil {
		t.Fatalf("reading %s: %v", position, rerr)
	}
	wantContent, rerr := os.ReadFile(library)
	if rerr != nil {
		t.Fatalf("reading library fixture: %v", rerr)
	}
	if string(gotPosition) != string(wantContent) {
		t.Error("content at position does not match the library handed to apply")
	}

	gotBackup, rerr := os.ReadFile(backup)
	if rerr != nil {
		t.Fatalf("reading backup %s: %v", backup, rerr)
	}
	if string(gotBackup) != "the genuine library" {
		t.Errorf("content at backup = %q, want %q — apply must never modify the backup, only rename it "+
			"to that path (ruling R15's correction)", gotBackup, "the genuine library")
	}
}

// TestDylibProxyApplyThenRevertRestoresTheOriginalInstallName is the
// inversion ruling R15's correction requires: an earlier version of
// applyDylibProxySlot retagged the backup's own LC_ID_DYLIB after the
// rename, and its own test (since deleted) asserted the install name
// came back CHANGED after a revert — the cost of a limitation that this
// fix removes entirely. Now that apply never touches the backup's bytes,
// a real Mach-O's install name must be byte-for-byte identical before
// apply ever runs and after a full apply-then-revert round trip. This is
// what a future re-introduction of a byte-modifying step on the backup
// would break first.
func TestDylibProxyApplyThenRevertRestoresTheOriginalInstallName(t *testing.T) {
	requireClangTool(t)
	dir := t.TempDir()
	hostBinary := filepath.Join(dir, "host")
	genuine := filepath.Join(dir, "real.dylib")
	position := genuine
	suffix := ".bak"
	library := buildForwardingProxyFixture(t, t.TempDir(), "proxy", filepath.Base(genuine)+suffix, "")

	buildMachOHostFixture(t, hostBinary)
	src := filepath.Join(dir, "genuine.c")
	writeDylibProxyFixture(t, src, []byte("int real_add(int a, int b) { return a + b; }\n"))
	cmd := exec.Command("clang", "-dynamiclib", "-o", genuine, src,
		"-install_name", "@rpath/an-arbitrary-original-name.dylib")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("clang -dynamiclib: %v\n%s", err, out)
	}
	wantID, oerr := exec.Command("otool", "-D", genuine).CombinedOutput()
	if oerr != nil {
		t.Fatalf("otool -D %s (before apply): %v\n%s", genuine, oerr, wantID)
	}

	fam := dylibProxyFamily{kind: persistwire.KindSlot}
	arts, err := fam.apply(map[string]string{
		"position":      position,
		"host-binary":   hostBinary,
		"genuine":       genuine,
		"library":       library,
		"backup-suffix": suffix,
	})
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if err := fam.revert(arts); err != nil {
		t.Fatalf("revert: %v", err)
	}

	gotID, oerr := exec.Command("otool", "-D", genuine).CombinedOutput()
	if oerr != nil {
		t.Fatalf("otool -D %s (after revert): %v\n%s", genuine, oerr, gotID)
	}
	if string(gotID) != string(wantID) {
		t.Errorf("otool -D %s (after revert) = %q, want it byte-identical to before apply ever ran "+
			"(%q) — apply must never modify the backup's own install name", genuine, gotID, wantID)
	}
}

// TestDylibProxyApplySlotThenRevertPreservesAnExplicitCodeSignature is
// Critical 1's own regression test, and the measurement that would have
// caught what an earlier version of this family shipped: every OTHER
// fixture in this file is a bare `clang -dynamiclib` output, left
// exactly as the linker signed it — the single shape in which retagging
// the install name happened not to break the signature (see
// buildExplicitlySignedDylibAt's own doc comment for the measured
// distinction). A library signed the way a real one actually ships —
// explicitly, after the fact, not merely inheriting the linker's
// throwaway ad-hoc signature — is the shape that broke: install_name_tool
// invalidates that signature and does not repair it, which would have
// made the host process that loads it die with SIGKILL the moment it
// tried. Since apply no longer touches the backup's bytes at all (ruling
// R15's correction — only a rename happens), this fixture's signature
// must survive completely untouched through both apply AND revert, and
// this test checks both checkpoints, not just one.
func TestDylibProxyApplySlotThenRevertPreservesAnExplicitCodeSignature(t *testing.T) {
	dir := t.TempDir()
	hostBinary := filepath.Join(dir, "host")
	genuine := filepath.Join(dir, "real.dylib")
	position := genuine
	suffix := ".bak"
	library := buildForwardingProxyFixture(t, t.TempDir(), "proxy", filepath.Base(genuine)+suffix, "")

	buildMachOHostFixture(t, hostBinary)
	buildExplicitlySignedDylibAt(t, genuine)
	assertCodesignValid(t, genuine, "before apply")

	fam := dylibProxyFamily{kind: persistwire.KindSlot}
	arts, err := fam.apply(map[string]string{
		"position":      position,
		"host-binary":   hostBinary,
		"genuine":       genuine,
		"library":       library,
		"backup-suffix": suffix,
	})
	if err != nil {
		t.Fatalf("apply: %v", err)
	}

	backup := genuine + suffix
	assertCodesignValid(t, backup, "after apply, while renamed aside as the backup")

	if err := fam.revert(arts); err != nil {
		t.Fatalf("revert: %v", err)
	}
	assertCodesignValid(t, genuine, "after revert, restored to its original path")
}

// TestDylibProxyApplyRefusesAnUnsignedDylib is the macOS-only addition the
// brief names: an unsigned dylib will not load at all on a modern macOS,
// so apply must refuse rather than plant a dud.
func TestDylibProxyApplyRefusesAnUnsignedDylib(t *testing.T) {
	dir := t.TempDir()
	hostBinary := filepath.Join(dir, "host")
	position := filepath.Join(dir, "phantom.dylib")
	library := buildUnsignedDylibFixture(t, t.TempDir(), "proxy")

	writeDylibProxyFixture(t, hostBinary, []byte("host"))

	fam := dylibProxyFamily{kind: persistwire.KindDiscrete}
	arts, err := fam.apply(map[string]string{
		"position":    position,
		"host-binary": hostBinary,
		"library":     library,
	})
	if err == nil {
		t.Fatal("apply: got nil error, want a refusal — an unsigned dylib will not load")
	}
	if len(arts) != 0 {
		t.Errorf("got %d artefacts on a refused apply, want 0 — nothing was mutated", len(arts))
	}
	if _, serr := os.Stat(position); !os.IsNotExist(serr) {
		t.Errorf("position exists after a refused apply: stat err=%v", serr)
	}
}

// ---------------------------------------------------------------------------
// The agreement check: the staged library must match the install
// (final review Critical 1, Important 1 and the deferred payload minor).
// ---------------------------------------------------------------------------

// TestDylibProxyApplySlotRefusesALibraryForwardingToADifferentName is the
// RED case for the feature's central promise. Before this check existed,
// a proxy built with a --forward-to that does not match the backup this
// install creates was installed happily: the genuine library was renamed
// aside, the proxy took its place, apply returned success, and the host
// program stopped starting the next time anything loaded it, because the
// proxy's re-export named a file that would never exist.
//
// The fixture forwards to a name derived from a DIFFERENT suffix than the
// install uses. That mismatch was guaranteed on the default path while
// backup-suffix was randomised (the operator could not know the token at
// build time); now that it is operator-supplied, the two values are
// still set at two different times by two different commands —
// `proxylib --forward-to` at build time, `backup-suffix` at apply time —
// and nothing links them, so a typo or a plan that changed between the
// two reproduces the identical mismatch today.
func TestDylibProxyApplySlotRefusesALibraryForwardingToADifferentName(t *testing.T) {
	dir := t.TempDir()
	hostBinary := filepath.Join(dir, "host")
	genuine := filepath.Join(dir, "real.dylib")
	position := genuine
	suffix := ".bak-the-install-uses-this"
	library := buildForwardingProxyFixture(t, t.TempDir(), "proxy",
		filepath.Base(genuine)+".bak-the-proxy-was-built-with-this", "")

	buildMachOHostFixture(t, hostBinary)
	writeDylibProxyFixture(t, genuine, []byte("the genuine library"))

	fam := dylibProxyFamily{kind: persistwire.KindSlot}
	arts, err := fam.apply(map[string]string{
		"position":      position,
		"host-binary":   hostBinary,
		"genuine":       genuine,
		"library":       library,
		"backup-suffix": suffix,
	})
	if err == nil {
		t.Fatal("apply: got nil error, want a refusal — the proxy forwards to a name this " +
			"install will never create, so the host program would break on its next load")
	}
	if !strings.Contains(err.Error(), "re-exports") || !strings.Contains(err.Error(), suffix) {
		t.Errorf("refusal %q does not name both what the library forwards to and the backup "+
			"this install would create — the operator's only fix is to rebuild with the right "+
			"--forward-to, so the message has to say both strings", err)
	}
	if len(arts) != 0 {
		t.Errorf("got %d artefacts on a refused apply, want 0 — nothing was mutated", len(arts))
	}
	// Before ANY mutation: the genuine library is still where it was, and
	// no backup was created.
	if got, rerr := os.ReadFile(genuine); rerr != nil || string(got) != "the genuine library" {
		t.Errorf("genuine = %q (err %v), want it untouched — this check runs before the rename", got, rerr)
	}
	if _, serr := os.Stat(genuine + suffix); !os.IsNotExist(serr) {
		t.Errorf("a backup exists after a refused apply: stat err=%v", serr)
	}
}

// TestDylibProxyApplySlotAcceptsALibraryForwardingToExactlyTheBackup is
// the GREEN half of the test above: the identical shape, with the one
// string corrected, must install. A guard that refuses everything proves
// nothing.
func TestDylibProxyApplySlotAcceptsALibraryForwardingToExactlyTheBackup(t *testing.T) {
	dir := t.TempDir()
	hostBinary := filepath.Join(dir, "host")
	genuine := filepath.Join(dir, "real.dylib")
	position := genuine
	suffix := ".bak-both-sides-agree"
	library := buildForwardingProxyFixture(t, t.TempDir(), "proxy", filepath.Base(genuine)+suffix, "")

	buildMachOHostFixture(t, hostBinary)
	writeDylibProxyFixture(t, genuine, []byte("the genuine library"))

	fam := dylibProxyFamily{kind: persistwire.KindSlot}
	if _, err := fam.apply(map[string]string{
		"position":      position,
		"host-binary":   hostBinary,
		"genuine":       genuine,
		"library":       library,
		"backup-suffix": suffix,
	}); err != nil {
		t.Fatalf("apply: %v — a proxy forwarding to exactly the backup this install creates is "+
			"the shape the whole feature exists to produce; it must not be refused", err)
	}
}

// TestDylibProxyApplyWeakRefusesALibraryThatForwardsAtAll is the discrete
// key's half of the same agreement: it installs where NOTHING exists, so
// there is no renamed-aside original for a re-export to resolve to. A
// ModeForward library here would make dyld fail the load of a library the
// host was previously tolerating as absent — turning the one row that
// "cannot break anything" into one that does.
func TestDylibProxyApplyWeakRefusesALibraryThatForwardsAtAll(t *testing.T) {
	dir := t.TempDir()
	hostBinary := filepath.Join(dir, "host")
	position := filepath.Join(dir, "phantom.dylib")
	library := buildForwardingProxyFixture(t, t.TempDir(), "proxy", "something.dylib.bak", "")

	buildMachOHostFixture(t, hostBinary)

	fam := dylibProxyFamily{kind: persistwire.KindDiscrete}
	arts, err := fam.apply(map[string]string{
		"position":    position,
		"host-binary": hostBinary,
		"library":     library,
	})
	if err == nil {
		t.Fatal("apply: got nil error, want a refusal — a weak/phantom install has no backup " +
			"for a re-export to resolve to")
	}
	if len(arts) != 0 {
		t.Errorf("got %d artefacts on a refused apply, want 0", len(arts))
	}
	if _, serr := os.Stat(position); !os.IsNotExist(serr) {
		t.Errorf("position exists after a refused apply: stat err=%v", serr)
	}
}

// TestDylibProxyApplyRefusesAWrongArchitectureLibrary is final review
// Important 1: the implant installed whatever bytes `library` pointed at
// with no check that they could ever load. Spec §8.1 step 2 names the
// consequence — "A wrong-arch proxy is a silent load failure that breaks
// the host program, which is anti-goal 1" — and on the slot row the
// genuine library has already been renamed aside by then.
func TestDylibProxyApplyRefusesAWrongArchitectureLibrary(t *testing.T) {
	clangPath := requireClangTool(t)
	requireCodesignTool(t)
	dir := t.TempDir()
	hostBinary := filepath.Join(dir, "host")
	position := filepath.Join(dir, "phantom.dylib")

	buildMachOHostFixture(t, hostBinary)
	hostMachines, err := dylibProxyHostMachines(hostBinary)
	if err != nil {
		t.Fatalf("reading the host fixture's own architecture: %v", err)
	}
	// The one arch this console is NOT: a native-arch library would
	// MATCH and prove nothing.
	otherArch := "x86_64"
	if hostMachines[0] == "amd64" {
		otherArch = "arm64"
	}

	libDir := t.TempDir()
	src := filepath.Join(libDir, "other.c")
	writeDylibProxyFixture(t, src, []byte("void rd_dummy(void) {}\n"))
	library := filepath.Join(libDir, "other.dylib")
	if out, cerr := exec.Command(clangPath, "-dynamiclib", "-arch", otherArch, "-o", library, src).
		CombinedOutput(); cerr != nil {
		t.Skipf("SKIP (environment limit, not a content failure): this console's clang cannot "+
			"build a %s dylib: %v\n%s", otherArch, cerr, out)
	}
	// Ad-hoc sign it explicitly. clang's linker only auto-signs the
	// NATIVE architecture (pkg/proxylib's own
	// TestBuildDarwinSignsAnArchWhereClangDoesNotAutoSign measures the
	// same thing), so without this step requireCodeSignature refuses
	// first and the architecture check is never reached — the test would
	// then pass on the wrong refusal and prove nothing about the guard it
	// is for.
	codesignPath := requireCodesignTool(t)
	if out, serr := exec.Command(codesignPath, "-s", "-", library).CombinedOutput(); serr != nil {
		t.Fatalf("codesign -s - %s: %v\n%s", library, serr, out)
	}

	fam := dylibProxyFamily{kind: persistwire.KindDiscrete}
	arts, aerr := fam.apply(map[string]string{
		"position":    position,
		"host-binary": hostBinary,
		"library":     library,
	})
	if aerr == nil {
		t.Fatalf("apply: got nil error, want a refusal — a %s proxy cannot load into a %s host",
			otherArch, hostMachines[0])
	}
	if !strings.Contains(aerr.Error(), "wrong-architecture") {
		t.Errorf("refusal %q does not say the architecture is the problem", aerr)
	}
	if len(arts) != 0 {
		t.Errorf("got %d artefacts on a refused apply, want 0", len(arts))
	}
	if _, serr := os.Stat(position); !os.IsNotExist(serr) {
		t.Errorf("position exists after a refused apply: stat err=%v", serr)
	}
}

// TestDylibProxyApplyRefusesALibraryNotBuiltWithThisPayload is the
// deferred `payload` minor, folded into the same check: the payload is
// compiled into the library on the console, so the install-time param was
// both dead on the target AND free to disagree with what the proxy
// actually launches. The check is a falsification, not a read (see
// inspectDylibProxyLibrary's own doc comment) — which is exactly what
// this test proves: the library built with one payload is refused when
// the install names another, and accepted when it names the same one.
func TestDylibProxyApplyRefusesALibraryNotBuiltWithThisPayload(t *testing.T) {
	dir := t.TempDir()
	hostBinary := filepath.Join(dir, "host")
	position := filepath.Join(dir, "phantom.dylib")
	bakedPayload := "/tmp/rd-the-payload-the-proxy-was-built-with"
	library := buildPayloadOnlyDylibFixture(t, t.TempDir(), "stubproxy", bakedPayload)

	buildMachOHostFixture(t, hostBinary)

	fam := dylibProxyFamily{kind: persistwire.KindDiscrete}
	arts, err := fam.apply(map[string]string{
		"position":    position,
		"host-binary": hostBinary,
		"library":     library,
		"payload":     "/tmp/rd-a-completely-different-payload",
	})
	if err == nil {
		t.Fatal("apply: got nil error, want a refusal — this library was not built with the " +
			"payload the install names, and the param cannot change what a staged library launches")
	}
	if !strings.Contains(err.Error(), "payload") {
		t.Errorf("refusal %q does not name the payload as the problem", err)
	}
	if len(arts) != 0 {
		t.Errorf("got %d artefacts on a refused apply, want 0", len(arts))
	}

	// GREEN: the same library, with the install naming the payload it was
	// actually built with.
	if _, err := fam.apply(map[string]string{
		"position":    position,
		"host-binary": hostBinary,
		"library":     library,
		"payload":     bakedPayload,
	}); err != nil {
		t.Fatalf("apply with the matching payload: %v — the check must accept the agreement, "+
			"not merely refuse everything", err)
	}
}

// TestDylibProxyLocateRefusesADisagreeingLibraryButNotAnUnstagedOne pins
// the asymmetry locateDylibProxyLibraryProblem documents: a library that
// was READ and disagrees is a refusal apply will make, so locate must not
// forecast success for it; a library that is not staged yet is no answer
// at all, because staging it by hand is a separate operator act and
// probing feasibility first is the ordinary order of work.
func TestDylibProxyLocateRefusesADisagreeingLibraryButNotAnUnstagedOne(t *testing.T) {
	dir := t.TempDir()
	genuine := filepath.Join(dir, "real.dylib")
	suffix := ".bak-install"
	library := buildForwardingProxyFixture(t, t.TempDir(), "proxy",
		filepath.Base(genuine)+".bak-built-with-something-else", "")

	// An ENTITLED host: locate's entitlement gate has to pass for the
	// library question to be reached at all.
	hostBinary := buildHostBinaryFixture(t, dir, "host", disableLibraryValidationEntitlementPlist)
	writeDylibProxyFixture(t, genuine, []byte("the genuine library"))

	fam := dylibProxyFamily{kind: persistwire.KindSlot}
	params := map[string]string{
		"position":      genuine,
		"host-binary":   hostBinary,
		"genuine":       genuine,
		"library":       library,
		"backup-suffix": suffix,
	}
	got, err := fam.locate(params)
	if err != nil {
		t.Fatalf("locate: %v", err)
	}
	if got.Feasible {
		t.Error("Feasible = true for a library that forwards to a name this install will never " +
			"create — locate must not forecast a success apply refuses")
	}
	if !strings.Contains(got.Reason, "re-exports") {
		t.Errorf("Reason = %q, want it to name the re-export disagreement", got.Reason)
	}

	// The same params with a library that is not staged yet: locate must
	// NOT report the disagreement reason for a file it could not read.
	params["library"] = filepath.Join(dir, "not-staged-yet.dylib")
	got, err = fam.locate(params)
	if err != nil {
		t.Fatalf("locate (unstaged library): %v", err)
	}
	if strings.Contains(got.Reason, "re-exports") || strings.Contains(got.Reason, "could not read") {
		t.Errorf("Reason = %q — a library the operator has not staged yet is not locate's "+
			"question, and must not turn into a refusal about the library", got.Reason)
	}
}

// TestDylibProxyApplySlotRefusesWhenGenuineIsNotAtPosition mirrors
// TestDllProxyApplySlotRefusesWhenGenuineIsNotAtPosition.
func TestDylibProxyApplySlotRefusesWhenGenuineIsNotAtPosition(t *testing.T) {
	dir := t.TempDir()
	hostBinary := filepath.Join(dir, "host")
	genuine := filepath.Join(dir, "real.dylib")
	position := filepath.Join(dir, "different-name.dylib") // same directory, different file
	library := buildSignedDylibFixture(t, t.TempDir(), "proxy")
	suffix := ".bak"

	writeDylibProxyFixture(t, hostBinary, []byte("host"))
	writeDylibProxyFixture(t, genuine, []byte("the genuine library"))

	fam := dylibProxyFamily{kind: persistwire.KindSlot}
	arts, err := fam.apply(map[string]string{
		"position":      position,
		"host-binary":   hostBinary,
		"genuine":       genuine,
		"library":       library,
		"backup-suffix": suffix,
	})
	if err == nil {
		t.Fatal("apply: got nil error, want a refusal")
	}
	if len(arts) != 0 {
		t.Errorf("got %d artefacts on a refused apply, want 0 — nothing was mutated", len(arts))
	}
	if _, serr := os.Stat(genuine); serr != nil {
		t.Errorf("genuine was touched by a refused apply: %v", serr)
	}
	backup := genuine + suffix
	if _, serr := os.Stat(backup); !os.IsNotExist(serr) {
		t.Errorf("a backup was created despite the refusal: stat err=%v", serr)
	}
}

// TestDylibProxyApplySlotRefusesWhenTheBackupNameIsAlreadyTaken mirrors
// TestDllProxyApplySlotRefusesWhenTheBackupNameIsAlreadyTaken (Review
// Focus 3): backup-suffix is operator-supplied, not generated, so nothing
// stops the same token being reused across installs and a collision is a
// real possibility, and the moved-aside original IS the forward target.
func TestDylibProxyApplySlotRefusesWhenTheBackupNameIsAlreadyTaken(t *testing.T) {
	dir := t.TempDir()
	hostBinary := filepath.Join(dir, "host")
	genuine := filepath.Join(dir, "real.dylib")
	position := genuine
	library := buildSignedDylibFixture(t, t.TempDir(), "proxy")
	suffix := ".bak"
	backup := genuine + suffix

	writeDylibProxyFixture(t, hostBinary, []byte("host"))
	writeDylibProxyFixture(t, genuine, []byte("the genuine library"))
	writeDylibProxyFixture(t, backup, []byte("something already living at the backup name"))

	fam := dylibProxyFamily{kind: persistwire.KindSlot}
	arts, err := fam.apply(map[string]string{
		"position":      position,
		"host-binary":   hostBinary,
		"genuine":       genuine,
		"library":       library,
		"backup-suffix": suffix,
	})
	if err == nil {
		t.Fatal("apply: got nil error, want a refusal")
	}
	if len(arts) != 0 {
		t.Errorf("got %d artefacts on a refused apply, want 0 — nothing was mutated", len(arts))
	}

	gotGenuine, rerr := os.ReadFile(genuine)
	if rerr != nil || string(gotGenuine) != "the genuine library" {
		t.Errorf("genuine was touched by a refused apply: content=%q err=%v", gotGenuine, rerr)
	}
	gotBackup, rerr := os.ReadFile(backup)
	if rerr != nil || string(gotBackup) != "something already living at the backup name" {
		t.Errorf("the pre-existing backup was overwritten: content=%q err=%v", gotBackup, rerr)
	}
}

// TestDylibProxyApplyRefusesABadLibraryBeforeAnyMutation pins the one
// clean R28 boundary this darwin family actually has: requireCodeSignature
// runs against library before genuine or position are touched at all, so
// a bad library value — here, one that does not exist — is refused with
// zero artefacts, not one. This is the ONLY place this family's slot path
// can fail after apply's own precondition checks but before any mutation:
// see applyDylibProxySlot's final copyFileContents call for why the
// equivalent failure point AFTER the rename (dllProxyFamily's own R28
// test, on the Windows side, exercises exactly this with a missing
// library) could not be reproduced here once ruling R15's retag was
// removed — the two mutations now share an identical directory-permission
// precondition, measured directly (see the fix report) to make them
// inseparable by ordinary filesystem permissions.
func TestDylibProxyApplyRefusesABadLibraryBeforeAnyMutation(t *testing.T) {
	dir := t.TempDir()
	hostBinary := filepath.Join(dir, "host")
	genuine := filepath.Join(dir, "real.dylib")
	position := genuine
	suffix := ".bak"
	missingLibrary := filepath.Join(t.TempDir(), "does-not-exist.dylib")

	writeDylibProxyFixture(t, hostBinary, []byte("host"))
	writeDylibProxyFixture(t, genuine, []byte("the genuine library"))

	fam := dylibProxyFamily{kind: persistwire.KindSlot}
	arts, err := fam.apply(map[string]string{
		"position":      position,
		"host-binary":   hostBinary,
		"genuine":       genuine,
		"library":       missingLibrary,
		"backup-suffix": suffix,
	})
	if err == nil {
		t.Fatal("apply: got nil error — the missing library should have been refused")
	}
	if len(arts) != 0 {
		t.Errorf("got %d artefacts, want 0 — a bad library is refused before any mutation (codesign cannot read it)", len(arts))
	}
	got, rerr := os.ReadFile(genuine)
	if rerr != nil || string(got) != "the genuine library" {
		t.Errorf("genuine was touched despite the refusal: content=%q err=%v", got, rerr)
	}
}

// TestDylibProxyApplyRefusesAPositionTheHostCannotLoadFrom is the final
// review's Important 3 from the refusing side: a position in a directory
// the host binary declares NO way of loading from is still refused, which
// is what keeps the widened rule from becoming "anywhere".
func TestDylibProxyApplyRefusesAPositionTheHostCannotLoadFrom(t *testing.T) {
	hostDir := t.TempDir()
	otherDir := t.TempDir()
	position := filepath.Join(otherDir, "phantom.dylib")
	library := buildSignedDylibFixture(t, t.TempDir(), "proxy")

	// A REAL Mach-O with no LC_RPATH at all: its loadable set is its own
	// directory and nothing else. (A text-file host would be refused too,
	// but for the different reason that its load commands cannot be read —
	// which is what this test used to assert by accident.)
	hostBinary := buildHostBinaryFixture(t, hostDir, "host", "")

	fam := dylibProxyFamily{kind: persistwire.KindDiscrete}
	arts, err := fam.apply(map[string]string{
		"position":    position,
		"host-binary": hostBinary,
		"library":     library,
	})
	if err == nil {
		t.Fatal("apply: got nil error, want a refusal")
	}
	if !strings.Contains(err.Error(), "not in any directory") {
		t.Errorf("refusal %q does not say the position is outside what the host can load from", err)
	}
	if len(arts) != 0 {
		t.Errorf("got %d artefacts on a refused apply, want 0", len(arts))
	}
	if _, serr := os.Stat(position); !os.IsNotExist(serr) {
		t.Errorf("position exists after a refused apply: stat err=%v", serr)
	}
}

// TestDylibProxyAcceptsAPositionInAnRpathDirectory is the final review's
// Important 3 from the side that matters: the HEADLINE CASE.
//
// locate's entitlement gate exists to find the hosts where Library
// Validation is disabled, and spec §8.4 names that population — Electron
// and plugin-model apps. Those load their dylibs from
// Foo.app/Contents/Frameworks/ while host-binary is
// Foo.app/Contents/MacOS/Foo, reached through an LC_RPATH of
// @executable_path/../Frameworks. Under the old same-directory rule apply
// refused and locate reported infeasible for exactly those hosts: the two
// checks were near-mutually-exclusive in the real case.
//
// This builds that bundle shape for real and drives BOTH apply and
// locate through it.
func TestDylibProxyAcceptsAPositionInAnRpathDirectory(t *testing.T) {
	bundle := t.TempDir()
	macOS := filepath.Join(bundle, "Contents", "MacOS")
	frameworks := filepath.Join(bundle, "Contents", "Frameworks")
	for _, d := range []string{macOS, frameworks} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("creating %s: %v", d, err)
		}
	}

	hostBinary := buildHostBinaryWithRpaths(t, macOS, "Foo",
		disableLibraryValidationEntitlementPlist, "@executable_path/../Frameworks")
	position := filepath.Join(frameworks, "phantom.dylib")
	library := buildSignedDylibFixture(t, t.TempDir(), "proxy")

	// locate first: it must not report infeasible for the one shape the
	// entitlement gate just said is feasible.
	fam := dylibProxyFamily{kind: persistwire.KindDiscrete}
	res, lerr := fam.locate(map[string]string{
		"position":    position,
		"host-binary": hostBinary,
		"library":     library,
	})
	if lerr != nil {
		t.Fatalf("locate: %v", lerr)
	}
	if !res.Feasible {
		t.Errorf("Feasible = false for an entitled host whose own LC_RPATH resolves to the "+
			"position's directory — this is the Electron/plugin-app shape spec §8.4 names as the "+
			"population the entitlement gate exists to find: %s", res.Reason)
	}

	// and apply must actually install there.
	arts, err := fam.apply(map[string]string{
		"position":    position,
		"host-binary": hostBinary,
		"library":     library,
	})
	if err != nil {
		t.Fatalf("apply: %v — the host declares @executable_path/../Frameworks, which is exactly "+
			"this position's directory", err)
	}
	if len(arts) != 1 || arts[0].Locator != position {
		t.Fatalf("artefacts = %+v, want one naming %s", arts, position)
	}
	if _, serr := os.Stat(position); serr != nil {
		t.Errorf("nothing was installed at %s: %v", position, serr)
	}
}

// TestDylibProxyHostSearchDirsSkipsAnRpathItCannotResolve pins the half of
// dylibProxyHostSearchDirs that refuses to guess: a RELATIVE LC_RPATH is
// resolved by dyld against the PROCESS's own working directory, which this
// family cannot know and which can differ between two launches of the same
// program. It is skipped and REPORTED, never resolved against the host's
// directory as if it had been written "@executable_path/...", because that
// would silently accept a position dyld may never look in.
func TestDylibProxyHostSearchDirsSkipsAnRpathItCannotResolve(t *testing.T) {
	dir := t.TempDir()
	hostBinary := buildHostBinaryWithRpaths(t, dir, "host", "",
		"@executable_path/../Frameworks", "a-relative-dir")

	dirs, skipped, err := dylibProxyHostSearchDirs(hostBinary)
	if err != nil {
		t.Fatalf("dylibProxyHostSearchDirs: %v", err)
	}
	wantResolved := filepath.Join(filepath.Dir(dir), "Frameworks")
	var sawHostDir, sawResolved bool
	for _, d := range dirs {
		switch d {
		case dir:
			sawHostDir = true
		case wantResolved:
			sawResolved = true
		}
	}
	if !sawHostDir {
		t.Errorf("dirs = %v, want it to include the host binary's own directory %s", dirs, dir)
	}
	if !sawResolved {
		t.Errorf("dirs = %v, want it to include the expanded @executable_path rpath %s", dirs, wantResolved)
	}
	if len(skipped) != 1 || skipped[0] != "a-relative-dir" {
		t.Errorf("skipped = %v, want exactly the unresolvable relative rpath — a skipped entry "+
			"has to be reported, or the refusal implies the host declared nothing", skipped)
	}
}

// TestDylibProxyApplyWeakRefusesWhenPositionIsAlreadyOccupied mirrors
// TestDllProxyApplyDiscreteRefusesWhenPositionIsAlreadyOccupied (Important
// 2): a discrete install must never truncate whatever already sits at
// position.
func TestDylibProxyApplyWeakRefusesWhenPositionIsAlreadyOccupied(t *testing.T) {
	dir := t.TempDir()
	hostBinary := filepath.Join(dir, "host")
	position := filepath.Join(dir, "real.dylib")
	library := buildSignedDylibFixture(t, t.TempDir(), "proxy")

	writeDylibProxyFixture(t, hostBinary, []byte("host"))
	writeDylibProxyFixture(t, position, []byte("a third party's own library"))

	fam := dylibProxyFamily{kind: persistwire.KindDiscrete}
	arts, err := fam.apply(map[string]string{
		"position":    position,
		"host-binary": hostBinary,
		"library":     library,
	})
	if err == nil {
		t.Fatal("apply: got nil error, want a refusal")
	}
	if len(arts) != 0 {
		t.Errorf("got %d artefacts on a refused apply, want 0", len(arts))
	}
	got, rerr := os.ReadFile(position)
	if rerr != nil || string(got) != "a third party's own library" {
		t.Errorf("position was overwritten despite the refusal: content=%q err=%v", got, rerr)
	}
}

// TestCopyFileContentsExclusiveRefusesRatherThanTruncating mirrors
// dllProxyFamily's identical test, proven directly against
// copyFileContents.
func TestCopyFileContentsExclusiveRefusesRatherThanTruncating(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src.txt")
	dst := filepath.Join(dir, "dst.txt")
	writeDylibProxyFixture(t, src, []byte("new content"))
	writeDylibProxyFixture(t, dst, []byte("victim"))

	created, err := copyFileContents(src, dst, true)
	if err == nil {
		t.Fatal("copyFileContents(exclusive=true): got nil error, want a refusal")
	}
	if created {
		t.Error("created = true, want false — nothing was brought into existence by this call")
	}
	got, rerr := os.ReadFile(dst)
	if rerr != nil || string(got) != "victim" {
		t.Errorf("dst was overwritten despite the refusal: content=%q err=%v", got, rerr)
	}
}

// TestRenameWithoutOverwriteRefusesWhenDestinationExists is the darwin
// counterfactual to dllProxyFamily's identical test: os.Rename on darwin
// wraps POSIX rename(2), which overwrites an existing destination (see
// renameWithoutOverwrite's own doc comment, and the task report, for the
// measurement). This proves the actual call applyDylibProxySlot makes —
// renamex_np with RENAME_EXCL — does not.
func TestRenameWithoutOverwriteRefusesWhenDestinationExists(t *testing.T) {
	dir := t.TempDir()
	oldpath := filepath.Join(dir, "source.txt")
	newpath := filepath.Join(dir, "dest.txt")
	writeDylibProxyFixture(t, oldpath, []byte("mover"))
	writeDylibProxyFixture(t, newpath, []byte("victim"))

	if err := renameWithoutOverwrite(oldpath, newpath); err == nil {
		t.Fatal("renameWithoutOverwrite: got nil error, want a refusal")
	}

	gotOld, rerr := os.ReadFile(oldpath)
	if rerr != nil || string(gotOld) != "mover" {
		t.Errorf("oldpath was moved despite the refusal: content=%q err=%v", gotOld, rerr)
	}
	gotNew, rerr := os.ReadFile(newpath)
	if rerr != nil || string(gotNew) != "victim" {
		t.Errorf("newpath (the victim) was overwritten: content=%q err=%v", gotNew, rerr)
	}
}

// TestOSRenameOnDarwinOverwritesItsDestination is the measurement itself,
// pinned as its own test rather than only stated in a comment: this is
// the fact that makes renameWithoutOverwrite necessary at all, and a
// future Go release silently changing os.Rename's underlying syscall
// behaviour on darwin should fail this test rather than only showing up
// as a collision this family quietly stopped catching.
func TestOSRenameOnDarwinOverwritesItsDestination(t *testing.T) {
	dir := t.TempDir()
	oldpath := filepath.Join(dir, "source.txt")
	newpath := filepath.Join(dir, "dest.txt")
	writeDylibProxyFixture(t, oldpath, []byte("mover"))
	writeDylibProxyFixture(t, newpath, []byte("victim"))

	if err := os.Rename(oldpath, newpath); err != nil {
		t.Fatalf("os.Rename: %v, want success (it overwrites rather than refusing)", err)
	}
	got, rerr := os.ReadFile(newpath)
	if rerr != nil || string(got) != "mover" {
		t.Errorf("newpath = %q, want %q — os.Rename on darwin overwrites its destination", got, "mover")
	}
}

// TestDylibProxyApplyNormalisesThePositionItRecords mirrors
// TestDllProxyApplyNormalisesThePositionItRecords.
func TestDylibProxyApplyNormalisesThePositionItRecords(t *testing.T) {
	dir := t.TempDir()
	hostBinary := filepath.Join(dir, "host")
	cleanPosition := filepath.Join(dir, "phantom.dylib")
	uncleanPosition := dir + "/./phantom.dylib" // Clean(uncleanPosition) == cleanPosition
	library := buildSignedDylibFixture(t, t.TempDir(), "proxy")

	buildMachOHostFixture(t, hostBinary)

	fam := dylibProxyFamily{kind: persistwire.KindDiscrete}
	arts, err := fam.apply(map[string]string{
		"position":    uncleanPosition,
		"host-binary": hostBinary,
		"library":     library,
	})
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if len(arts) != 1 {
		t.Fatalf("got %d artefacts, want 1", len(arts))
	}
	if arts[0].Locator != cleanPosition {
		t.Errorf("Locator = %q, want the Clean-normalised %q", arts[0].Locator, cleanPosition)
	}
}

// TestDylibProxyApplySlotNormalisesGenuineBeforeComputingTheBackupLocator
// mirrors TestDllProxyApplySlotNormalisesGenuineBeforeComputingTheBackupLocator.
func TestDylibProxyApplySlotNormalisesGenuineBeforeComputingTheBackupLocator(t *testing.T) {
	dir := t.TempDir()
	hostBinary := filepath.Join(dir, "host")
	cleanGenuine := filepath.Join(dir, "real.dylib")
	uncleanGenuine := dir + "/./real.dylib" // Clean(uncleanGenuine) == cleanGenuine
	suffix := ".bak"
	library := buildForwardingProxyFixture(t, t.TempDir(), "proxy", filepath.Base(cleanGenuine)+suffix, "")

	buildMachOHostFixture(t, hostBinary)
	writeDylibProxyFixture(t, cleanGenuine, []byte("the genuine library"))

	fam := dylibProxyFamily{kind: persistwire.KindSlot}
	arts, err := fam.apply(map[string]string{
		"position":      cleanGenuine,
		"host-binary":   hostBinary,
		"genuine":       uncleanGenuine,
		"library":       library,
		"backup-suffix": suffix,
	})
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	wantBackup := cleanGenuine + suffix
	wantPrevious := wantBackup + "\x00" + dylibProxySha256Hex([]byte("the genuine library"))
	if arts[0].Previous != wantPrevious {
		t.Errorf("Previous = %q, want %q (backup computed from the Clean-normalised genuine)", arts[0].Previous, wantPrevious)
	}
	if _, rerr := os.Stat(wantBackup); rerr != nil {
		t.Errorf("backup not found at the Clean-normalised path %s: %v", wantBackup, rerr)
	}
}

// ---------------------------------------------------------------------------
// revert (mirrors dllProxyFamily's Task 7 tests).
// ---------------------------------------------------------------------------

// TestDylibProxyRevertWeakDeletesTheDylibAndIsIdempotent mirrors
// TestDllProxyRevertDiscreteDeletesTheLibraryAndIsIdempotent.
func TestDylibProxyRevertWeakDeletesTheDylibAndIsIdempotent(t *testing.T) {
	dir := t.TempDir()
	position := filepath.Join(dir, "phantom.dylib")
	writeDylibProxyFixture(t, position, []byte("proxy bytes"))

	fam := dylibProxyFamily{kind: persistwire.KindDiscrete}
	art := persistwire.Artefact{Kind: persistwire.KindDiscrete, Locator: position}

	if err := fam.revert(persistwire.Artefacts{art}); err != nil {
		t.Fatalf("revert: %v", err)
	}
	if _, serr := os.Stat(position); !os.IsNotExist(serr) {
		t.Errorf("position still exists after revert: stat err=%v", serr)
	}

	if err := fam.revert(persistwire.Artefacts{art}); err != nil {
		t.Fatalf("second revert, on an already-absent proxy: %v, want success (idempotent)", err)
	}
}

// TestDylibProxyRevertSlotRestoresTheGenuineFromTheBackup mirrors
// TestDllProxyRevertSlotRestoresTheGenuineFromTheBackup.
func TestDylibProxyRevertSlotRestoresTheGenuineFromTheBackup(t *testing.T) {
	dir := t.TempDir()
	genuine := filepath.Join(dir, "real.dylib")
	backup := genuine + ".bak-abc123"
	writeDylibProxyFixture(t, genuine, []byte("proxy bytes")) // the proxy currently occupies position
	writeDylibProxyFixture(t, backup, []byte("the genuine library"))

	fam := dylibProxyFamily{kind: persistwire.KindSlot}
	art := persistwire.Artefact{
		Kind:            persistwire.KindSlot,
		Locator:         genuine,
		Previous:        backup + "\x00" + dylibProxySha256Hex([]byte("the genuine library")),
		PreviousExisted: true,
	}
	if err := fam.revert(persistwire.Artefacts{art}); err != nil {
		t.Fatalf("revert: %v", err)
	}
	got, rerr := os.ReadFile(genuine)
	if rerr != nil || string(got) != "the genuine library" {
		t.Errorf("content at %s = %q, err=%v, want the restored genuine library", genuine, got, rerr)
	}
	if _, serr := os.Stat(backup); !os.IsNotExist(serr) {
		t.Errorf("backup %s still exists after revert, want it moved back to %s", backup, genuine)
	}
}

// TestDylibProxyRevertSlotStrandsOnAHashMismatch is the brief's own named
// test, mirroring TestDllProxyRevertSlotStrandsOnAHashMismatchRatherThanRestoring:
// a backup that does not hash to what Previous recorded is NOT the
// original, and revert must refuse — strand — rather than restoring
// something that is not the original.
func TestDylibProxyRevertSlotStrandsOnAHashMismatch(t *testing.T) {
	dir := t.TempDir()
	genuine := filepath.Join(dir, "real.dylib")
	backup := genuine + ".bak"
	writeDylibProxyFixture(t, genuine, []byte("proxy bytes"))
	writeDylibProxyFixture(t, backup, []byte("tampered content, not the original"))

	fam := dylibProxyFamily{kind: persistwire.KindSlot}
	art := persistwire.Artefact{
		Kind:    persistwire.KindSlot,
		Locator: genuine,
		// The hash of what SHOULD be at backup, not what actually is.
		Previous:        backup + "\x00" + dylibProxySha256Hex([]byte("the genuine library")),
		PreviousExisted: true,
	}
	if err := fam.revert(persistwire.Artefacts{art}); err == nil {
		t.Fatal("revert: got nil error, want a refusal (hash mismatch)")
	}

	got, rerr := os.ReadFile(genuine)
	if rerr != nil || string(got) != "proxy bytes" {
		t.Errorf("position was touched despite the hash mismatch: content=%q err=%v", got, rerr)
	}
	gotBackup, rerr := os.ReadFile(backup)
	if rerr != nil || string(gotBackup) != "tampered content, not the original" {
		t.Errorf("backup was touched despite the hash mismatch: content=%q err=%v", gotBackup, rerr)
	}
}

// TestDylibProxyRevertSlotStrandsWhenTheBackupIsGone mirrors
// TestDllProxyRevertSlotStrandsWhenTheBackupIsGone: an absent backup is
// exactly as unsafe to restore from as a mismatched one.
func TestDylibProxyRevertSlotStrandsWhenTheBackupIsGone(t *testing.T) {
	dir := t.TempDir()
	genuine := filepath.Join(dir, "real.dylib")
	backup := genuine + ".bak" // never created
	writeDylibProxyFixture(t, genuine, []byte("proxy bytes"))

	fam := dylibProxyFamily{kind: persistwire.KindSlot}
	art := persistwire.Artefact{
		Kind:            persistwire.KindSlot,
		Locator:         genuine,
		Previous:        backup + "\x00" + dylibProxySha256Hex([]byte("the genuine library")),
		PreviousExisted: true,
	}
	if err := fam.revert(persistwire.Artefacts{art}); err == nil {
		t.Fatal("revert: got nil error, want a refusal (backup gone)")
	}
	got, rerr := os.ReadFile(genuine)
	if rerr != nil || string(got) != "proxy bytes" {
		t.Errorf("the proxy was deleted despite the backup being gone: content=%q err=%v", got, rerr)
	}
}

// TestSlotRevertIsIdempotentWhenTheGenuineIsAlreadyBack mirrors
// TestSlotRevertIsIdempotentWhenTheGenuineIsAlreadyBack in
// persist_apply_dllproxy_windows_test.go — see that function's doc
// comment for the attended-run sequence this task fixes.
func TestSlotRevertIsIdempotentWhenTheGenuineIsAlreadyBack(t *testing.T) {
	t.Run("ReturnsNilAndLeavesTheFileByteUnchanged", func(t *testing.T) {
		dir := t.TempDir()
		genuine := filepath.Join(dir, "real.dylib")
		backup := genuine + ".bak" // never created: the earlier revert already consumed it
		genuineContent := []byte("the genuine library, already restored by an earlier revert")
		writeDylibProxyFixture(t, genuine, genuineContent)

		before, rerr := os.ReadFile(genuine)
		if rerr != nil {
			t.Fatalf("reading %s before revert: %v", genuine, rerr)
		}

		fam := dylibProxyFamily{kind: persistwire.KindSlot}
		art := persistwire.Artefact{
			Kind:            persistwire.KindSlot,
			Locator:         genuine,
			Previous:        backup + "\x00" + dylibProxySha256Hex(genuineContent),
			PreviousExisted: true,
		}
		if err := fam.revert(persistwire.Artefacts{art}); err != nil {
			t.Fatalf("revert: got %v, want nil — the genuine is already back, there is nothing left to undo", err)
		}

		after, rerr := os.ReadFile(genuine)
		if rerr != nil {
			t.Fatalf("reading %s after revert: %v", genuine, rerr)
		}
		if !bytes.Equal(before, after) {
			t.Errorf("file at %s changed across revert: before=%q after=%q, want byte-identical (untouched)", genuine, before, after)
		}
		if _, serr := os.Stat(backup); !os.IsNotExist(serr) {
			t.Errorf("backup %s exists after revert, want it to remain absent", backup)
		}
	})

	// RefusesWhenTheBackupIsGoneAndThePositionIsNotTheGenuine pins the
	// hard edge: the new idempotent exit must not soften the guard in
	// any other case. An absent backup with something other than the
	// recorded genuine at the position is exactly today's refusal,
	// unchanged.
	t.Run("RefusesWhenTheBackupIsGoneAndThePositionIsNotTheGenuine", func(t *testing.T) {
		dir := t.TempDir()
		genuine := filepath.Join(dir, "real.dylib")
		backup := genuine + ".bak"                                // never created
		writeDylibProxyFixture(t, genuine, []byte("proxy bytes")) // not the genuine

		fam := dylibProxyFamily{kind: persistwire.KindSlot}
		art := persistwire.Artefact{
			Kind:            persistwire.KindSlot,
			Locator:         genuine,
			Previous:        backup + "\x00" + dylibProxySha256Hex([]byte("the genuine library")),
			PreviousExisted: true,
		}
		err := fam.revert(persistwire.Artefacts{art})
		if err == nil {
			t.Fatal("revert: got nil error, want a refusal (backup gone, position is not the genuine)")
		}
		if !strings.Contains(err.Error(), "stranding rather than destroying") {
			t.Errorf("error = %q, want it to still say it is stranding rather than destroying", err.Error())
		}
		got, rerr := os.ReadFile(genuine)
		if rerr != nil || string(got) != "proxy bytes" {
			t.Errorf("position was touched despite the refusal: content=%q err=%v", got, rerr)
		}
	})

	// RefusesWhenTheBackupIsGoneAndThePositionCannotBeRead mirrors
	// the Windows twin's identical subtest: "could not look" must never
	// be read as "the genuine is already here", even though both leave
	// the SAME statAbsent shape at the backup. Making locator a
	// DIRECTORY forces os.ReadFile to fail with EISDIR unconditionally
	// — unlike a permission-bit trigger (os.Chmod(0)), this one is not
	// bypassed by running as root, so no root-skip is needed.
	t.Run("RefusesWhenTheBackupIsGoneAndThePositionCannotBeRead", func(t *testing.T) {
		dir := t.TempDir()
		genuine := filepath.Join(dir, "real.dylib")
		backup := genuine + ".bak" // never created
		if merr := os.MkdirAll(genuine, 0755); merr != nil {
			t.Fatalf("creating a directory at %s: %v", genuine, merr)
		}

		fam := dylibProxyFamily{kind: persistwire.KindSlot}
		art := persistwire.Artefact{
			Kind:            persistwire.KindSlot,
			Locator:         genuine,
			Previous:        backup + "\x00" + dylibProxySha256Hex([]byte("the genuine library")),
			PreviousExisted: true,
		}
		err := fam.revert(persistwire.Artefacts{art})
		if err == nil {
			t.Fatal("revert: got nil error, want a refusal (backup gone, position unreadable)")
		}
		if !strings.Contains(err.Error(), "stranding rather than destroying") {
			t.Errorf("error = %q, want it to still say it is stranding rather than destroying", err.Error())
		}
		info, serr := os.Stat(genuine)
		if serr != nil || !info.IsDir() {
			t.Errorf("position at %s was touched despite the refusal: stat err=%v, isDir=%v", genuine, serr, serr == nil && info.IsDir())
		}
	})
}

// TestDylibProxyRevertRefusesAnArtefactWhoseKindIsNotItsOwn mirrors
// TestDllProxyRevertRefusesAnArtefactWhoseKindIsNotItsOwn.
func TestDylibProxyRevertRefusesAnArtefactWhoseKindIsNotItsOwn(t *testing.T) {
	dir := t.TempDir()
	position := filepath.Join(dir, "phantom.dylib")
	writeDylibProxyFixture(t, position, []byte("proxy bytes"))

	fam := dylibProxyFamily{kind: persistwire.KindDiscrete}
	art := persistwire.Artefact{Kind: persistwire.KindSlot, Locator: position}
	if err := fam.revert(persistwire.Artefacts{art}); err == nil {
		t.Fatal("revert: got nil error, want a refusal (wrong kind)")
	}
	if _, serr := os.Stat(position); serr != nil {
		t.Errorf("position was touched despite the kind mismatch: %v", serr)
	}
}

// TestDylibProxyRevertRefusesAGenuinelyDifferentPath mirrors
// TestDllProxyRevertStillRefusesAGenuinelyDifferentPath: a backup naming a
// file in an entirely different directory than Locator is never this
// family's own backup and must be refused.
func TestDylibProxyRevertRefusesAGenuinelyDifferentPath(t *testing.T) {
	dir := t.TempDir()
	otherDir := t.TempDir()
	genuine := filepath.Join(dir, "real.dylib")
	backup := genuine + ".bak"
	writeDylibProxyFixture(t, genuine, []byte("proxy bytes"))
	writeDylibProxyFixture(t, backup, []byte("the genuine library"))

	locator := filepath.Join(otherDir, "real.dylib")

	fam := dylibProxyFamily{kind: persistwire.KindSlot}
	art := persistwire.Artefact{
		Kind:            persistwire.KindSlot,
		Locator:         locator,
		Previous:        backup + "\x00" + dylibProxySha256Hex([]byte("the genuine library")),
		PreviousExisted: true,
	}
	if err := fam.revert(persistwire.Artefacts{art}); err == nil {
		t.Fatal("revert: got nil error, want a refusal — backup is not in locator's own directory")
	}
	if _, serr := os.Stat(backup); serr != nil {
		t.Errorf("backup was touched despite the refusal: %v", serr)
	}
	if _, serr := os.Stat(locator); !os.IsNotExist(serr) {
		t.Errorf("something now exists at the forged locator: stat err=%v", serr)
	}
}

// TestDylibProxyRevertRefusesASiblingFileMasqueradingAsTheBackup mirrors
// TestDllProxyRevertRefusesASiblingFileMasqueradingAsTheBackup (Important
// 2): a same-directory sibling, paired with its own genuinely-correct
// hash, is not this family's own backup, and must be refused — never
// accepted by a same-directory check alone.
func TestDylibProxyRevertRefusesASiblingFileMasqueradingAsTheBackup(t *testing.T) {
	dir := t.TempDir()
	genuine := filepath.Join(dir, "real.dylib")
	sibling := filepath.Join(dir, "config.dat") // unrelated file, same directory as genuine
	writeDylibProxyFixture(t, genuine, []byte("proxy bytes"))
	writeDylibProxyFixture(t, sibling, []byte("unrelated config content"))

	fam := dylibProxyFamily{kind: persistwire.KindSlot}
	art := persistwire.Artefact{
		Kind:    persistwire.KindSlot,
		Locator: genuine,
		// sibling's own, entirely genuine hash — the attack does not need
		// a wrong hash, it needs the guard to accept the wrong FILE.
		Previous:        sibling + "\x00" + dylibProxySha256Hex([]byte("unrelated config content")),
		PreviousExisted: true,
	}
	if err := fam.revert(persistwire.Artefacts{art}); err == nil {
		t.Fatal("revert: got nil error, want a refusal — sibling is not locator plus a suffix")
	}
	gotSibling, rerr := os.ReadFile(sibling)
	if rerr != nil || string(gotSibling) != "unrelated config content" {
		t.Errorf("sibling was touched despite the refusal: content=%q err=%v", gotSibling, rerr)
	}
	gotGenuine, rerr := os.ReadFile(genuine)
	if rerr != nil || string(gotGenuine) != "proxy bytes" {
		t.Errorf("position was touched despite the refusal: content=%q err=%v", gotGenuine, rerr)
	}
}

// TestDylibProxyRevertSlotRestoresEvenWhenTheProxyIsAlreadyGone mirrors
// TestDllProxyRevertSlotRestoresEvenWhenTheProxyIsAlreadyGone (Review Focus
// 4's other half): revert must still restore when someone deleted the
// planted library and the moved-aside original is still exactly where
// apply left it.
func TestDylibProxyRevertSlotRestoresEvenWhenTheProxyIsAlreadyGone(t *testing.T) {
	dir := t.TempDir()
	genuine := filepath.Join(dir, "real.dylib")
	backup := genuine + ".bak"
	writeDylibProxyFixture(t, backup, []byte("the genuine library")) // genuine was never (re)created

	fam := dylibProxyFamily{kind: persistwire.KindSlot}
	art := persistwire.Artefact{
		Kind:            persistwire.KindSlot,
		Locator:         genuine,
		Previous:        backup + "\x00" + dylibProxySha256Hex([]byte("the genuine library")),
		PreviousExisted: true,
	}
	if err := fam.revert(persistwire.Artefacts{art}); err != nil {
		t.Fatalf("revert: %v", err)
	}
	got, rerr := os.ReadFile(genuine)
	if rerr != nil || string(got) != "the genuine library" {
		t.Errorf("content at %s = %q, err=%v, want the restored genuine library", genuine, got, rerr)
	}
	if _, serr := os.Stat(backup); !os.IsNotExist(serr) {
		t.Errorf("backup %s still exists after revert, want it moved to %s", backup, genuine)
	}
}

// ---------------------------------------------------------------------------
// verify (mirrors dllProxyFamily's Task 7 tests).
// ---------------------------------------------------------------------------

// TestDylibProxyVerifyPresentRequiresBothTheDylibAndTheBackup is the
// brief's own named test, mirroring
// TestDllProxyVerifyPresentRequiresBothTheLibraryAndTheBackup. The
// library at genuine is a REAL forwarding dylib (built with
// buildForwardingProxyFixture, forwarding to basename(backup)) rather
// than an arbitrary byte string: Present requires the forward-target
// comparison spec §8.2 names as the present signal, not merely "is not
// the genuine" (TestSlotVerifyUsesTheRecordedGenuineHash's own
// "a_third_file_that_does_not_forward_to_the_backup..." row pins that an
// arbitrary non-genuine file is Unknown, not Present).
func TestDylibProxyVerifyPresentRequiresBothTheDylibAndTheBackup(t *testing.T) {
	dir := t.TempDir()
	genuine := filepath.Join(dir, "real.dylib")
	backup := genuine + ".bak"
	library := buildForwardingProxyFixture(t, dir, "proxy", filepath.Base(backup), "")
	raw, rerr := os.ReadFile(library)
	if rerr != nil {
		t.Fatalf("reading built forwarding proxy fixture: %v", rerr)
	}
	writeDylibProxyFixture(t, genuine, raw)
	writeDylibProxyFixture(t, backup, []byte("the genuine library"))

	fam := dylibProxyFamily{kind: persistwire.KindSlot}
	art := persistwire.Artefact{
		Kind:            persistwire.KindSlot,
		Locator:         genuine,
		Previous:        backup + "\x00" + dylibProxySha256Hex([]byte("the genuine library")),
		PreviousExisted: true,
	}
	verdict, err := fam.verify(persistwire.Artefacts{art})
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if verdict != persistwire.VerdictPresent {
		t.Errorf("verdict = %q, want %q — both the proxy and its backup are present", verdict, persistwire.VerdictPresent)
	}
}

// TestDylibProxyVerifyReportsUnknownWhenItCouldNotLook mirrors
// TestDllProxyVerifyReportsUnknownWhenItCouldNotLook: a stat that fails
// for a reason OTHER than "not there" must not be read as "it is gone". A
// NUL byte makes os.Stat refuse the path outright on darwin too (Go's own
// path validation).
func TestDylibProxyVerifyReportsUnknownWhenItCouldNotLook(t *testing.T) {
	dir := t.TempDir()
	genuine := filepath.Join(dir, "real.dylib")
	backup := genuine + ".bak"
	writeDylibProxyFixture(t, genuine, []byte("proxy bytes"))
	writeDylibProxyFixture(t, backup, []byte("the genuine library"))

	fam := dylibProxyFamily{kind: persistwire.KindSlot}
	art := persistwire.Artefact{
		Kind:            persistwire.KindSlot,
		Locator:         genuine + "\x00",
		Previous:        backup + "\x00" + dylibProxySha256Hex([]byte("the genuine library")),
		PreviousExisted: true,
	}
	verdict, err := fam.verify(persistwire.Artefacts{art})
	if err != nil {
		t.Fatalf("verify: %v, want nil — a probe that could not look is a complete answer (Unknown), not a failed call", err)
	}
	if verdict != persistwire.VerdictUnknown {
		t.Errorf("verdict = %q, want %q", verdict, persistwire.VerdictUnknown)
	}
}

// TestDylibProxyVerifyWithNoArtefactsIsUnknownAndAnError mirrors
// TestDllProxyVerifyWithNoArtefactsIsUnknownAndAnError: len(arts) == 0 is
// (Unknown, error).
func TestDylibProxyVerifyWithNoArtefactsIsUnknownAndAnError(t *testing.T) {
	fam := dylibProxyFamily{kind: persistwire.KindSlot}
	verdict, err := fam.verify(nil)
	if err == nil {
		t.Fatal("verify: got nil error for an empty descriptor, want one — nothing was examined")
	}
	if verdict != persistwire.VerdictUnknown {
		t.Errorf("verdict = %q, want %q", verdict, persistwire.VerdictUnknown)
	}
}

// TestDylibProxyVerifyProxyGoneButBackupPresentIsNotAbsent mirrors
// TestDllProxyVerifyProxyGoneButBackupPresentIsNotAbsent (Review Focus 4):
// someone deleted the planted library, but the moved-aside original is
// still exactly where apply left it — the host is still modified, so
// Absent would tell the ledger a lie.
func TestDylibProxyVerifyProxyGoneButBackupPresentIsNotAbsent(t *testing.T) {
	dir := t.TempDir()
	genuine := filepath.Join(dir, "real.dylib")
	backup := genuine + ".bak"
	writeDylibProxyFixture(t, backup, []byte("the genuine library")) // the proxy itself was never (re)created

	fam := dylibProxyFamily{kind: persistwire.KindSlot}
	art := persistwire.Artefact{
		Kind:            persistwire.KindSlot,
		Locator:         genuine,
		Previous:        backup + "\x00" + dylibProxySha256Hex([]byte("the genuine library")),
		PreviousExisted: true,
	}
	verdict, err := fam.verify(persistwire.Artefacts{art})
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if verdict == persistwire.VerdictAbsent {
		t.Error("verdict = absent, want anything but — the backup is still there, the host is still modified, " +
			"and Absent would drop a row that still needs a revert (Review Focus 4)")
	}
	if verdict != persistwire.VerdictUnknown {
		t.Errorf("verdict = %q, want %q", verdict, persistwire.VerdictUnknown)
	}
}

// TestSlotVerifyUsesTheRecordedGenuineHash is the task's own conjunction
// table. dylibProxySlotBackup already decodes the genuine library's own
// sha256 alongside the backup locator — apply recorded it, revert already
// uses it to refuse restoring something that is not the original — and
// verify used to throw it away with `_`, deciding its whole verdict from
// two blind statPathOutcome calls. That collapses exactly the state a
// SUCCESSFUL revert leaves behind (ReviewFocus2, below): the genuine
// restored at the position, the backup consumed. Two stats alone cannot
// tell that state apart from "position occupied, backup absent" — reading
// the bytes at the position against the recorded hash is what can.
//
// ReviewFocus2 (row 3) is Unknown, not Absent, because our OWN backup is
// still on the host even though the position itself looks clean — Absent
// here would close a ledger row while a file this install created stays
// behind on a third party's machine. ReviewFocus3 (row 6) is Unknown, not
// Absent, because a third file at the position that hashes to neither the
// genuine nor anything this family recognises is not proof the install is
// gone.
//
// Row 1 is built from a REAL forwarding dylib (buildForwardingProxyFixture),
// not an arbitrary byte string: Present requires the forward-target
// comparison spec §8.2 names as the present signal — the library at the
// position genuinely re-exports through persistwire.DarwinForwardPrefix
// + basename(backup) — not merely "is not the genuine". Row 7 is the
// proof that comparison is load-bearing: the identical third-party,
// non-forwarding content from row 6, but with the backup present, where
// the earlier "not the genuine" test alone would have reported Present
// about a file this install never touched.
//
// Row 8 renames what was "position_unreadable_is_Unknown": that name
// described a path os.Stat itself refuses (a NUL in the base name),
// which short-circuits at statPathOutcome and never reaches
// dylibProxySlotBackup or os.ReadFile at all — it does not exercise the
// os.ReadFile failure branch inside the loop. Row 9 is the row that
// does: a real file, stat-present, made unreadable with chmod 0 after
// writing, so the read itself — not the stat — is what fails.
func TestSlotVerifyUsesTheRecordedGenuineHash(t *testing.T) {
	genuineContent := []byte("the genuine library")
	genuineHash := dylibProxySha256Hex(genuineContent)
	thirdPartyContent := []byte("a third party's own, unrelated file")
	// emptyHash is sha256 of zero bytes — the hash a NAIVE collapse of the
	// os.ReadFile failure branch (treating an unreadable file as empty,
	// rather than refusing to answer) would compute. Engineering
	// Previous to record THIS hash for the read-denied row, rather than
	// genuineHash, is what makes collapsing that branch observably wrong
	// (Absent) instead of coincidentally still landing on the right
	// answer by a different path: an unreadable file's TRUE bytes are
	// never actually empty, so a correct implementation must never let
	// the empty-content hash stand in for them.
	emptyHash := dylibProxySha256Hex(nil)

	stageGenuine := func(t *testing.T, dir, genuine, backup string) {
		writeDylibProxyFixture(t, genuine, genuineContent)
	}
	stageThirdParty := func(t *testing.T, dir, genuine, backup string) {
		writeDylibProxyFixture(t, genuine, thirdPartyContent)
	}
	// stageForwardingProxy builds a REAL dylib whose LC_REEXPORT_DYLIB
	// names persistwire.DarwinForwardPrefix + basename(backup) — exactly
	// what applyDylibProxySlot's own agreement check
	// (requireDylibProxyLibraryMatchesInstall) requires of a library
	// before an install is ever allowed to use it — and writes it at
	// genuine, so the forward-target comparison inside verify has
	// something genuine to find.
	stageForwardingProxy := func(t *testing.T, dir, genuine, backup string) {
		out := buildForwardingProxyFixture(t, dir, "slot-verify-proxy", filepath.Base(backup), "")
		raw, rerr := os.ReadFile(out)
		if rerr != nil {
			t.Fatalf("reading built forwarding proxy fixture: %v", rerr)
		}
		writeDylibProxyFixture(t, genuine, raw)
	}

	cases := []struct {
		name          string
		stage         func(t *testing.T, dir, genuine, backup string) // nil means nothing at the position
		unstattable   bool                                            // NUL-in-basename: os.Stat itself refuses the path
		readDenied    bool                                            // stat succeeds, os.ReadFile is denied (chmod 0)
		backupPresent bool
		previousHash  string // override for genuineHash; "" means use genuineHash
		want          persistwire.Verdict
	}{
		{
			name:          "our_proxy_genuinely_forwards_to_the_backup_name_with_backup_present_is_Present",
			stage:         stageForwardingProxy,
			backupPresent: true,
			want:          persistwire.VerdictPresent,
		},
		{
			name:          "bytes_hashing_to_the_recorded_genuine_sha_with_backup_absent_is_Absent",
			stage:         stageGenuine,
			backupPresent: false,
			want:          persistwire.VerdictAbsent,
		},
		{
			name:          "ReviewFocus2_bytes_hashing_to_the_recorded_genuine_sha_with_backup_present_is_Unknown",
			stage:         stageGenuine,
			backupPresent: true,
			want:          persistwire.VerdictUnknown,
		},
		{
			name:          "nothing_at_the_position_with_backup_absent_is_Absent",
			backupPresent: false,
			want:          persistwire.VerdictAbsent,
		},
		{
			name:          "nothing_at_the_position_with_backup_present_is_Unknown",
			backupPresent: true,
			want:          persistwire.VerdictUnknown,
		},
		{
			name:          "ReviewFocus3_a_third_file_hashing_to_neither_with_backup_absent_is_Unknown",
			stage:         stageThirdParty,
			backupPresent: false,
			want:          persistwire.VerdictUnknown,
		},
		{
			// The forward-target regression test: identical content to
			// ReviewFocus3 above, but with the backup present. The
			// weaker "is not the genuine" test this task's first pass
			// used would have reported Present here, about a file that
			// does not forward anywhere — the forward-target comparison
			// is what catches it.
			name:          "a_third_file_that_does_not_forward_to_the_backup_with_backup_present_is_Unknown",
			stage:         stageThirdParty,
			backupPresent: true,
			want:          persistwire.VerdictUnknown,
		},
		{
			name:          "position_path_unstattable_is_Unknown",
			unstattable:   true,
			backupPresent: true,
			want:          persistwire.VerdictUnknown,
		},
		{
			// CRITICAL finding's own proof: Previous records emptyHash,
			// not genuineHash. A correct implementation refuses to
			// answer (Unknown) the instant the read fails, so it never
			// looks at this engineered hash at all. A collapsed
			// implementation that treats the read failure as "empty
			// bytes" would compute matchesGenuine=true against THIS
			// hash and, with the backup absent, report Absent instead
			// — a demonstrably wrong verdict, not a coincidentally
			// right one by a different path.
			name:          "position_present_but_unreadable_is_Unknown",
			stage:         stageThirdParty,
			readDenied:    true,
			backupPresent: false,
			previousHash:  emptyHash,
			want:          persistwire.VerdictUnknown,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.readDenied && os.Geteuid() == 0 {
				t.Skip("SKIP (environment limit, not a content failure): running as root, which traverses file permission bits")
			}
			dir := t.TempDir()
			genuine := filepath.Join(dir, "real.dylib")
			backup := genuine + ".bak"

			locator := genuine
			if tc.unstattable {
				locator = genuine + "\x00"
			} else if tc.stage != nil {
				tc.stage(t, dir, genuine, backup)
			}
			if tc.readDenied {
				if cerr := os.Chmod(genuine, 0); cerr != nil {
					t.Fatalf("chmod 0 on %s: %v", genuine, cerr)
				}
				t.Cleanup(func() { os.Chmod(genuine, 0644) })
			}
			if tc.backupPresent {
				writeDylibProxyFixture(t, backup, genuineContent)
			}

			wantHash := genuineHash
			if tc.previousHash != "" {
				wantHash = tc.previousHash
			}
			fam := dylibProxyFamily{kind: persistwire.KindSlot}
			art := persistwire.Artefact{
				Kind:            persistwire.KindSlot,
				Locator:         locator,
				Previous:        backup + "\x00" + wantHash,
				PreviousExisted: true,
			}
			verdict, err := fam.verify(persistwire.Artefacts{art})
			if err != nil {
				t.Fatalf("verify: %v", err)
			}
			if verdict != tc.want {
				t.Errorf("verdict = %q, want %q", verdict, tc.want)
			}
		})
	}
}

// TestRequireCodeSignatureAcceptsALinkerAdHocSignedDylib pins directly
// against requireCodeSignature (rather than only through apply) that a
// bare clang -dynamiclib output — ad-hoc, linker-signed, never explicitly
// signed by anything this generator does — passes. This is the fact
// pkg/proxylib/darwin.go's adHocSign step rests on: if this bar were any
// higher than "has a signature at all", apply would refuse the real
// generator's own correctly-built output.
func TestRequireCodeSignatureAcceptsALinkerAdHocSignedDylib(t *testing.T) {
	path := buildSignedDylibFixture(t, t.TempDir(), "signed")
	if err := requireCodeSignature(path); err != nil {
		t.Fatalf("requireCodeSignature: %v, want nil — a linker ad-hoc-signed dylib loads on a stock macOS", err)
	}
}

// TestRequireCodeSignatureRefusesAnUnsignedDylib is
// TestDylibProxyApplyRefusesAnUnsignedDylib's unit-level counterpart,
// pinned directly against the helper apply delegates to.
func TestRequireCodeSignatureRefusesAnUnsignedDylib(t *testing.T) {
	path := buildUnsignedDylibFixture(t, t.TempDir(), "unsigned")
	if err := requireCodeSignature(path); err == nil {
		t.Fatal("requireCodeSignature: got nil error, want a refusal")
	}
}

// ---------------------------------------------------------------------------
// locate / hostAllowsForeignLibraries (Task 10): the Library Validation gate.
// ---------------------------------------------------------------------------

// disableLibraryValidationEntitlementPlist is an entitlements plist
// carrying exactly the one key hostAllowsForeignLibraries looks for, set
// to true.
const disableLibraryValidationEntitlementPlist = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>com.apple.security.cs.disable-library-validation</key>
  <true/>
</dict>
</plist>
`

// disableLibraryValidationEntitlementFalsePlist is Important 1's own
// regression fixture: the SAME key, explicitly present, but set to
// FALSE — the ordinary shape when a hardened-runtime exception is listed
// and then switched back off. A substring match over the dumped plist
// cannot tell this apart from the true case above; only this fixture
// proves the difference is read correctly.
const disableLibraryValidationEntitlementFalsePlist = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>com.apple.security.cs.disable-library-validation</key>
  <false/>
</dict>
</plist>
`

// buildHostBinaryFixture compiles a trivial EXECUTABLE (not a dylib) with
// clang, standing in for the "host-binary" param a real finding would
// supply. clang's own linker ad-hoc-signs every Mach-O it emits —
// executables included, measured directly for this task the same way
// buildSignedDylibFixture's own doc comment measures it for dylibs — so
// the bare case (entitlementsPlist == "") already carries SOME signature,
// just no entitlements blob at all; that is the "Library Validation
// enforced" case, not the "could not read anything" case
// buildUnreadableEntitlementsHostFixture produces below.
//
// When entitlementsPlist is non-empty, it is applied as a SEPARATE,
// explicit `codesign -f -s - --entitlements` step afterward — exactly how
// an operator would sign a real host app with a custom entitlements file,
// and the only way to get a NON-empty entitlements blob onto a Mach-O at
// all (clang's own automatic signing never embeds one).
func buildHostBinaryFixture(t *testing.T, dir, name, entitlementsPlist string) string {
	t.Helper()
	clangPath := requireClangTool(t)
	src := filepath.Join(dir, name+".c")
	writeDylibProxyFixture(t, src, []byte("int main(void) { return 0; }\n"))
	out := filepath.Join(dir, name)
	cmd := exec.Command(clangPath, "-o", out, src)
	if cmdOut, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("clang: %v\n%s", err, cmdOut)
	}
	if entitlementsPlist == "" {
		return out
	}
	codesignPath := requireCodesignTool(t)
	entPath := filepath.Join(dir, name+"-entitlements.plist")
	writeDylibProxyFixture(t, entPath, []byte(entitlementsPlist))
	cmd = exec.Command(codesignPath, "-f", "-s", "-", "--entitlements", entPath, out)
	if cmdOut, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("codesign -f -s - --entitlements %s %s: %v\n%s", entPath, out, err, cmdOut)
	}
	return out
}

// buildHostBinaryWithRpaths is buildHostBinaryFixture plus LC_RPATH
// entries, for the final review's Important 3: the loadable-directory
// rule reads the host binary's OWN rpaths, so a test for it needs a host
// that actually carries some. Written as its own helper rather than by
// adding a variadic to buildHostBinaryFixture because every existing
// caller of that one wants a host with NO rpath, which is now a
// meaningful property rather than an incidental one.
func buildHostBinaryWithRpaths(t *testing.T, dir, name, entitlementsPlist string, rpaths ...string) string {
	t.Helper()
	clangPath := requireClangTool(t)
	src := filepath.Join(dir, name+".c")
	writeDylibProxyFixture(t, src, []byte("int main(void) { return 0; }\n"))
	out := filepath.Join(dir, name)
	args := []string{"-o", out, src}
	for _, rp := range rpaths {
		args = append(args, "-Wl,-rpath,"+rp)
	}
	if cmdOut, err := exec.Command(clangPath, args...).CombinedOutput(); err != nil {
		t.Fatalf("clang %v: %v\n%s", args, err, cmdOut)
	}
	if entitlementsPlist == "" {
		return out
	}
	codesignPath := requireCodesignTool(t)
	entPath := filepath.Join(dir, name+"-entitlements.plist")
	writeDylibProxyFixture(t, entPath, []byte(entitlementsPlist))
	if cmdOut, err := exec.Command(codesignPath, "-f", "-s", "-", "--entitlements", entPath, out).
		CombinedOutput(); err != nil {
		t.Fatalf("codesign -f -s - --entitlements %s %s: %v\n%s", entPath, out, err, cmdOut)
	}
	return out
}

// buildUnreadableEntitlementsHostFixture produces a host binary whose
// entitlements codesign itself refuses to read at all — measured directly
// for this task: `codesign --remove-signature` on an otherwise-valid
// executable makes a LATER `codesign -d --entitlements :-` exit non-zero
// with "code object is not signed at all", the shape
// hostAllowsForeignLibraries must treat as an error, never as a
// confident "no entitlements" answer.
func buildUnreadableEntitlementsHostFixture(t *testing.T, dir, name string) string {
	t.Helper()
	codesignPath := requireCodesignTool(t)
	out := buildHostBinaryFixture(t, dir, name, "")
	cmd := exec.Command(codesignPath, "--remove-signature", out)
	if cmdOut, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("codesign --remove-signature %s: %v\n%s", out, err, cmdOut)
	}
	return out
}

// TestHostAllowsForeignLibrariesTrueWhenEntitlementPresent pins
// hostAllowsForeignLibraries directly, independent of locate: a host
// binary explicitly entitled with com.apple.security.cs.disable-library-
// validation must report allowed=true.
func TestHostAllowsForeignLibrariesTrueWhenEntitlementPresent(t *testing.T) {
	dir := t.TempDir()
	hostBinary := buildHostBinaryFixture(t, dir, "host", disableLibraryValidationEntitlementPlist)

	allowed, reason, err := hostAllowsForeignLibraries(hostBinary)
	if err != nil {
		t.Fatalf("hostAllowsForeignLibraries: %v", err)
	}
	if !allowed {
		t.Errorf("allowed = false, want true (reason: %s)", reason)
	}
	if !strings.Contains(reason, disableLibraryValidationEntitlement) {
		t.Errorf("reason = %q, want it to name %s", reason, disableLibraryValidationEntitlement)
	}
}

// TestHostAllowsForeignLibrariesFalseWhenEntitlementAbsent pins the
// ordinary, Library-Validation-enforced case: a host binary that is
// signed (clang's own ad-hoc signature) but carries no entitlements blob
// at all must report allowed=false, with no error — this is a complete,
// answered probe, not a failure.
func TestHostAllowsForeignLibrariesFalseWhenEntitlementAbsent(t *testing.T) {
	dir := t.TempDir()
	hostBinary := buildHostBinaryFixture(t, dir, "host", "")

	allowed, reason, err := hostAllowsForeignLibraries(hostBinary)
	if err != nil {
		t.Fatalf("hostAllowsForeignLibraries: %v, want nil — a binary with no entitlements blob is a "+
			"complete, answered probe (Library Validation applies), not a failed one", err)
	}
	if allowed {
		t.Errorf("allowed = true, want false (reason: %s)", reason)
	}
	if !strings.Contains(reason, disableLibraryValidationEntitlement) {
		t.Errorf("reason = %q, want it to name %s", reason, disableLibraryValidationEntitlement)
	}
}

// TestHostAllowsForeignLibrariesFalseWhenEntitlementIsExplicitlyFalse is
// Important 1's own regression test: a host binary carrying the
// entitlement key set to FALSE — the ordinary shape when a hardened-
// runtime exception is listed and then switched back off — must report
// allowed=false, exactly like the absent case, never allowed=true. A
// bytes.Contains substring match over the dumped plist cannot tell
// `<true/>` from `<false/>` apart, because both dumps contain the key's
// own name; only decoding the value catches this.
func TestHostAllowsForeignLibrariesFalseWhenEntitlementIsExplicitlyFalse(t *testing.T) {
	dir := t.TempDir()
	hostBinary := buildHostBinaryFixture(t, dir, "host", disableLibraryValidationEntitlementFalsePlist)

	allowed, reason, err := hostAllowsForeignLibraries(hostBinary)
	if err != nil {
		t.Fatalf("hostAllowsForeignLibraries: %v, want nil — a plist that parses cleanly and names "+
			"the entitlement explicitly false is a complete, answered probe, not a failed one", err)
	}
	if allowed {
		t.Errorf("allowed = true, want false — the entitlement is present but set to false, so "+
			"Library Validation is still enforced (reason: %s)", reason)
	}
	if !strings.Contains(reason, disableLibraryValidationEntitlement) {
		t.Errorf("reason = %q, want it to name %s", reason, disableLibraryValidationEntitlement)
	}
}

// TestDarwinEntitlementBoolDistinguishesTrueFromFalse pins
// darwinEntitlementBool directly, independent of a compiled fixture: the
// exact two byte sequences that differ only in which boolean element
// follows the matching <key> must decode to different values. This is
// the unit-level counterpart to
// TestHostAllowsForeignLibrariesFalseWhenEntitlementIsExplicitlyFalse —
// see the task's fix report for the measurement showing the OLD
// bytes.Contains-based check could not tell these two apart.
func TestDarwinEntitlementBoolDistinguishesTrueFromFalse(t *testing.T) {
	const key = "com.apple.security.cs.disable-library-validation"
	truthy := []byte(`<plist><dict><key>` + key + `</key><true/></dict></plist>`)
	falsy := []byte(`<plist><dict><key>` + key + `</key><false/></dict></plist>`)

	present, value, err := darwinEntitlementBool(truthy, key)
	if err != nil || !present || !value {
		t.Errorf("true case: present=%v value=%v err=%v, want present=true value=true err=nil", present, value, err)
	}

	present, value, err = darwinEntitlementBool(falsy, key)
	if err != nil || !present || value {
		t.Errorf("false case: present=%v value=%v err=%v, want present=true value=false err=nil", present, value, err)
	}
}

// TestDarwinEntitlementBoolAbsentWhenKeyIsNotPresent pins the genuine
// absence case: a plist that parses cleanly but never mentions key at
// all reports present=false with no error — a real, answered "this
// entitlement was not asked for", not a parse failure.
func TestDarwinEntitlementBoolAbsentWhenKeyIsNotPresent(t *testing.T) {
	data := []byte(`<plist><dict><key>com.apple.security.app-sandbox</key><true/></dict></plist>`)
	present, _, err := darwinEntitlementBool(data, "com.apple.security.cs.disable-library-validation")
	if err != nil {
		t.Fatalf("darwinEntitlementBool: %v, want nil — a well-formed plist lacking the key is a "+
			"complete answer, not a parse failure", err)
	}
	if present {
		t.Error("present = true, want false — the key was never in this plist at all")
	}
}

// TestDarwinEntitlementBoolErrorsOnMalformedXML pins the error path: XML
// that will not parse at all must surface as a non-nil error, never as a
// confident "the key is absent".
func TestDarwinEntitlementBoolErrorsOnMalformedXML(t *testing.T) {
	if _, _, err := darwinEntitlementBool([]byte("<plist><dict"), "any-key"); err == nil {
		t.Fatal("darwinEntitlementBool: got nil error, want one — the XML is truncated and malformed")
	}
}

// the error path: codesign itself refusing to answer must surface as a
// non-nil error, never as a confident false.
func TestHostAllowsForeignLibrariesErrorsWhenEntitlementsCannotBeRead(t *testing.T) {
	dir := t.TempDir()
	hostBinary := buildUnreadableEntitlementsHostFixture(t, dir, "host")

	_, _, err := hostAllowsForeignLibraries(hostBinary)
	if err == nil {
		t.Fatal("hostAllowsForeignLibraries: got nil error, want one — entitlements could not be read")
	}
}

// TestDylibProxyLocateInfeasibleWhenTheHostEnforcesLibraryValidation is
// the brief's own test: the ordinary case, a signed host binary with no
// opt-out, must report Feasible=false.
func TestDylibProxyLocateInfeasibleWhenTheHostEnforcesLibraryValidation(t *testing.T) {
	dir := t.TempDir()
	hostBinary := buildHostBinaryFixture(t, dir, "host", "")
	position := filepath.Join(dir, "phantom.dylib")

	fam := dylibProxyFamily{kind: persistwire.KindDiscrete}
	res, err := fam.locate(map[string]string{"position": position, "host-binary": hostBinary})
	if err != nil {
		t.Fatalf("locate: %v", err)
	}
	if res.Feasible {
		t.Errorf("Feasible = true, want false — the host carries no %s entitlement, so Library "+
			"Validation (the default) refuses the proxy regardless of directory permissions "+
			"(Reason: %s)", disableLibraryValidationEntitlement, res.Reason)
	}
}

// TestDylibProxyLocateFeasibleWhenTheHostDisablesLibraryValidation is the
// brief's own test: the host binary opted out, so a proxy signed by this
// generator (ad-hoc, never Apple, never the host's own team) can load.
func TestDylibProxyLocateFeasibleWhenTheHostDisablesLibraryValidation(t *testing.T) {
	dir := t.TempDir()
	hostBinary := buildHostBinaryFixture(t, dir, "host", disableLibraryValidationEntitlementPlist)
	position := filepath.Join(dir, "phantom.dylib")

	fam := dylibProxyFamily{kind: persistwire.KindDiscrete}
	res, err := fam.locate(map[string]string{"position": position, "host-binary": hostBinary})
	if err != nil {
		t.Fatalf("locate: %v", err)
	}
	if !res.Feasible {
		t.Errorf("Feasible = false, want true — the host carries %s (Reason: %s)",
			disableLibraryValidationEntitlement, res.Reason)
	}
}

// TestDylibProxyLocateInfeasibleWhenTheEntitlementsCouldNotBeRead is the
// brief's own test, and its own named direction of error: unreadable
// entitlements must be INFEASIBLE, never feasible — reporting a position
// usable where dyld will actually refuse it is the wrong direction.
func TestDylibProxyLocateInfeasibleWhenTheEntitlementsCouldNotBeRead(t *testing.T) {
	dir := t.TempDir()
	hostBinary := buildUnreadableEntitlementsHostFixture(t, dir, "host")
	position := filepath.Join(dir, "phantom.dylib")

	fam := dylibProxyFamily{kind: persistwire.KindDiscrete}
	res, err := fam.locate(map[string]string{"position": position, "host-binary": hostBinary})
	if err != nil {
		t.Fatalf("locate: %v, want nil — a probe that could not look is a complete answer, not a "+
			"failed call", err)
	}
	if res.Feasible {
		t.Error("Feasible = true, want false — unreadable entitlements must be refused exactly like " +
			"Library Validation being enforced, never read as feasible")
	}
}

// TestDylibProxyLocateReasonNamesTheEntitlementItLookedFor is the brief's
// own test: across all three outcomes (enforced, disabled, unreadable),
// Reason must name the entitlement by its literal string — an operator
// told merely "not feasible" needs to know what would make it feasible.
func TestDylibProxyLocateReasonNamesTheEntitlementItLookedFor(t *testing.T) {
	fam := dylibProxyFamily{kind: persistwire.KindDiscrete}

	t.Run("enforced", func(t *testing.T) {
		dir := t.TempDir()
		hostBinary := buildHostBinaryFixture(t, dir, "host", "")
		res, err := fam.locate(map[string]string{
			"position": filepath.Join(dir, "phantom.dylib"), "host-binary": hostBinary})
		if err != nil {
			t.Fatalf("locate: %v", err)
		}
		if !strings.Contains(res.Reason, disableLibraryValidationEntitlement) {
			t.Errorf("Reason = %q, want it to name %s", res.Reason, disableLibraryValidationEntitlement)
		}
	})

	t.Run("disabled", func(t *testing.T) {
		dir := t.TempDir()
		hostBinary := buildHostBinaryFixture(t, dir, "host", disableLibraryValidationEntitlementPlist)
		res, err := fam.locate(map[string]string{
			"position": filepath.Join(dir, "phantom.dylib"), "host-binary": hostBinary})
		if err != nil {
			t.Fatalf("locate: %v", err)
		}
		if !strings.Contains(res.Reason, disableLibraryValidationEntitlement) {
			t.Errorf("Reason = %q, want it to name %s", res.Reason, disableLibraryValidationEntitlement)
		}
	})

	t.Run("unreadable", func(t *testing.T) {
		dir := t.TempDir()
		hostBinary := buildUnreadableEntitlementsHostFixture(t, dir, "host")
		res, err := fam.locate(map[string]string{
			"position": filepath.Join(dir, "phantom.dylib"), "host-binary": hostBinary})
		if err != nil {
			t.Fatalf("locate: %v", err)
		}
		if !strings.Contains(res.Reason, disableLibraryValidationEntitlement) {
			t.Errorf("Reason = %q, want it to name %s even when the entitlements could not be read — "+
				"an operator told merely \"not feasible\" needs to know what would make it feasible",
				res.Reason, disableLibraryValidationEntitlement)
		}
	})
}

// TestDylibProxyLocateWeakSaysThereIsNothingToBreak is the brief's own
// requirement for the weak row specifically: a missing LC_LOAD_WEAK_DYLIB
// is skipped silently by dyld, so supplying it cannot crash the host —
// the discrete row's Reason must say so, distinct from the slot row's
// bundle-seal uncertainty (TestDylibProxyLocateStatesTheBundleSealUncertaintyForTheSlotRow).
func TestDylibProxyLocateWeakSaysThereIsNothingToBreak(t *testing.T) {
	dir := t.TempDir()
	hostBinary := buildHostBinaryFixture(t, dir, "host", disableLibraryValidationEntitlementPlist)
	position := filepath.Join(dir, "phantom.dylib")

	fam := dylibProxyFamily{kind: persistwire.KindDiscrete}
	res, err := fam.locate(map[string]string{"position": position, "host-binary": hostBinary})
	if err != nil {
		t.Fatalf("locate: %v", err)
	}
	if !res.Feasible {
		t.Fatalf("Feasible = false, want true (Reason: %s)", res.Reason)
	}
	if !strings.Contains(res.Reason, "nothing to break") {
		t.Errorf("Reason = %q, does not say there is nothing to break — a missing LC_LOAD_WEAK_DYLIB "+
			"is skipped silently by dyld, so supplying it cannot crash the host", res.Reason)
	}
}

// TestDylibProxyLocateStatesTheBundleSealUncertaintyForTheSlotRow is the
// brief's own test, spec gap 5: the slot row's Reason must carry the
// unresolved bundle-seal question IN WORDS, because this lab cannot
// settle it and a confident reason would be a guess dressed as a finding.
func TestDylibProxyLocateStatesTheBundleSealUncertaintyForTheSlotRow(t *testing.T) {
	dir := t.TempDir()
	hostBinary := buildHostBinaryFixture(t, dir, "host", disableLibraryValidationEntitlementPlist)
	genuine := filepath.Join(dir, "real.dylib")
	writeDylibProxyFixture(t, genuine, []byte("the genuine library"))

	fam := dylibProxyFamily{kind: persistwire.KindSlot}
	res, err := fam.locate(map[string]string{
		"position":      genuine,
		"host-binary":   hostBinary,
		"genuine":       genuine,
		"backup-suffix": ".bak",
	})
	if err != nil {
		t.Fatalf("locate: %v", err)
	}
	if !res.Feasible {
		t.Fatalf("Feasible = false, want true (Reason: %s)", res.Reason)
	}
	for _, phrase := range []string{"bundle", "seal", "not established", "cannot be settled"} {
		if !strings.Contains(res.Reason, phrase) {
			t.Errorf("Reason = %q, does not mention %q — spec gap 5 requires the slot row to carry "+
				"the unresolved bundle-seal question in words, not a guessed answer", res.Reason, phrase)
		}
	}
}

// TestDylibProxyLocateInfeasibleWhenTheDirectoryIsNotWritable is
// Important 2's own regression test: the entitlement alone is NOT
// sufficient for Feasible — a correctly-entitled host whose target
// directory cannot be written to (the realistic common case for this
// family: a position inside a root-owned /Applications/X.app/Contents/
// MacOS) must still report infeasible, because apply would refuse there
// regardless of what dyld would have done. The directory is locked with
// chmod(0555) — read+execute, no write — rather than chmod(0): position
// itself must still be STATable (0 would deny the execute/search bit
// needed to even resolve a name inside the directory, turning the
// occupancy check below into "could not determine" instead of
// exercising the writability branch this test targets) while remaining
// genuinely unwritable. This is also not a file-where-a-directory-is-
// expected trick: the shared dirCreatable helper (persist_access_unix.go),
// unlike the Windows family's own windowsDirCreatable, does not special-
// case a FILE sitting where a directory is expected (it is pre-existing,
// shared code this task may not refactor), so chmod is the technique
// that genuinely forces its answer to false on this platform, mirroring
// the Chmod(0) pattern persist_apply_linux_test.go already uses for the
// identical kind of deterministic, privilege-independent refusal.
func TestDylibProxyLocateInfeasibleWhenTheDirectoryIsNotWritable(t *testing.T) {
	dir := t.TempDir()
	locked := filepath.Join(dir, "locked")
	if err := os.Mkdir(locked, 0755); err != nil {
		t.Fatalf("mkdir %s: %v", locked, err)
	}
	hostBinary := buildHostBinaryFixture(t, locked, "host", disableLibraryValidationEntitlementPlist)
	position := filepath.Join(locked, "phantom.dylib")

	if err := os.Chmod(locked, 0555); err != nil {
		t.Fatalf("chmod %s: %v", locked, err)
	}
	t.Cleanup(func() { os.Chmod(locked, 0755) }) // let t.TempDir()'s own cleanup remove it afterward

	fam := dylibProxyFamily{kind: persistwire.KindDiscrete}
	res, err := fam.locate(map[string]string{"position": position, "host-binary": hostBinary})
	if err != nil {
		t.Fatalf("locate: %v", err)
	}
	if res.Feasible {
		t.Errorf("Feasible = true, want false — %s has no write permission, so apply could not "+
			"create anything there regardless of what the entitlement answered (Reason: %s)", locked, res.Reason)
	}
	if !strings.Contains(res.Reason, disableLibraryValidationEntitlement) {
		t.Errorf("Reason = %q, want it to still name %s even though THIS refusal is about "+
			"writability, not the entitlement — every locate outcome names the entitlement", res.Reason,
			disableLibraryValidationEntitlement)
	}
	if !strings.Contains(res.Reason, "not writable") {
		t.Errorf("Reason = %q, want it to say which of the two conditions failed (writability)", res.Reason)
	}
}

// TestDylibProxyLocateSlotInfeasibleWhenTheDirectoryIsNotWritable is the
// slot row's own half of Important 2: identical technique, identical
// requirement, for the row that also carries the bundle-seal reason —
// both facts must survive in the same Reason.
func TestDylibProxyLocateSlotInfeasibleWhenTheDirectoryIsNotWritable(t *testing.T) {
	dir := t.TempDir()
	locked := filepath.Join(dir, "locked")
	if err := os.Mkdir(locked, 0755); err != nil {
		t.Fatalf("mkdir %s: %v", locked, err)
	}
	hostBinary := buildHostBinaryFixture(t, locked, "host", disableLibraryValidationEntitlementPlist)
	genuine := filepath.Join(locked, "real.dylib")
	writeDylibProxyFixture(t, genuine, []byte("the genuine library"))

	if err := os.Chmod(locked, 0555); err != nil {
		t.Fatalf("chmod %s: %v", locked, err)
	}
	t.Cleanup(func() { os.Chmod(locked, 0755) })

	fam := dylibProxyFamily{kind: persistwire.KindSlot}
	res, err := fam.locate(map[string]string{
		"position":      genuine,
		"host-binary":   hostBinary,
		"genuine":       genuine,
		"backup-suffix": ".bak",
	})
	if err != nil {
		t.Fatalf("locate: %v", err)
	}
	if res.Feasible {
		t.Errorf("Feasible = true, want false — %s has no write permission (Reason: %s)", locked, res.Reason)
	}
	if !strings.Contains(res.Reason, disableLibraryValidationEntitlement) {
		t.Errorf("Reason = %q, want it to still name %s", res.Reason, disableLibraryValidationEntitlement)
	}
	if !strings.Contains(res.Reason, "not writable") {
		t.Errorf("Reason = %q, want it to say which of the two conditions failed (writability)", res.Reason)
	}
	if !strings.Contains(res.Reason, "bundle") || !strings.Contains(res.Reason, "seal") {
		t.Errorf("Reason = %q, want it to still carry the bundle-seal uncertainty alongside the "+
			"writability refusal", res.Reason)
	}
}

// TestDylibProxyLocateRefusesAPositionTheHostCannotLoadFrom mirrors
// apply's own structural refusal (the identical function, asked before
// the entitlement gate ever runs): a position in a directory the host
// binary declares no way of loading from can never work, whichever key is
// asked. The host fixture here carries no LC_RPATH, so its loadable set
// is its own directory and nothing else — which is what makes this a
// refusal rather than the acceptance TestDylibProxyAcceptsAPositionInAn-
// RpathDirectory gets for the same shape with an rpath present.
func TestDylibProxyLocateRefusesAPositionTheHostCannotLoadFrom(t *testing.T) {
	hostDir := t.TempDir()
	otherDir := t.TempDir()
	hostBinary := buildHostBinaryFixture(t, hostDir, "host", disableLibraryValidationEntitlementPlist)
	position := filepath.Join(otherDir, "phantom.dylib")

	fam := dylibProxyFamily{kind: persistwire.KindDiscrete}
	res, err := fam.locate(map[string]string{"position": position, "host-binary": hostBinary})
	if err != nil {
		t.Fatalf("locate: %v", err)
	}
	if res.Feasible {
		t.Error("Feasible = true, want false — the host declares no way of loading from the " +
			"position's directory")
	}
	if !strings.Contains(res.Reason, "not in any directory") {
		t.Errorf("Reason = %q, want it to name what the host can actually load from", res.Reason)
	}
}

// TestDylibProxyLocateDiscreteReportsOccupiedWhenSomethingIsAtThePosition
// mirrors TestDllProxyLocateDiscreteReportsOccupiedWhenSomethingIsAtThePosition.
func TestDylibProxyLocateDiscreteReportsOccupiedWhenSomethingIsAtThePosition(t *testing.T) {
	dir := t.TempDir()
	hostBinary := buildHostBinaryFixture(t, dir, "host", disableLibraryValidationEntitlementPlist)
	position := filepath.Join(dir, "phantom.dylib")
	writeDylibProxyFixture(t, position, []byte("a third party's own library"))

	fam := dylibProxyFamily{kind: persistwire.KindDiscrete}
	res, err := fam.locate(map[string]string{"position": position, "host-binary": hostBinary})
	if err != nil {
		t.Fatalf("locate: %v", err)
	}
	if !res.Occupied {
		t.Error("Occupied = false, want true — something already sits at position")
	}
	if !res.Feasible {
		t.Errorf("Feasible = false, want true (Reason: %s)", res.Reason)
	}
	if !strings.Contains(res.Reason, position) {
		t.Errorf("Reason = %q, want it to name the colliding locator %s", res.Reason, position)
	}
}

// TestDylibProxyLocateSlotExpectsThePositionOccupiedAndChecksTheBackupNameInstead
// mirrors TestDllProxyLocateSlotExpectsThePositionOccupiedAndChecksTheBackupNameInstead:
// for the slot row, the genuine library is SUPPOSED to be at position
// already — that is the replacement case's own precondition, not a
// refusal — so Occupied answers about the BACKUP name instead.
func TestDylibProxyLocateSlotExpectsThePositionOccupiedAndChecksTheBackupNameInstead(t *testing.T) {
	dir := t.TempDir()
	hostBinary := buildHostBinaryFixture(t, dir, "host", disableLibraryValidationEntitlementPlist)
	genuine := filepath.Join(dir, "real.dylib")
	position := genuine
	suffix := ".bak-xyz"
	writeDylibProxyFixture(t, genuine, []byte("the genuine library")) // position IS occupied, on purpose

	fam := dylibProxyFamily{kind: persistwire.KindSlot}
	res, err := fam.locate(map[string]string{
		"position":      position,
		"host-binary":   hostBinary,
		"genuine":       genuine,
		"backup-suffix": suffix,
	})
	if err != nil {
		t.Fatalf("locate: %v", err)
	}
	if res.Occupied {
		t.Errorf("Occupied = true, want false — position being occupied by the genuine library is the "+
			"expected precondition, not a collision; the backup name %s is free (Reason: %s)",
			genuine+suffix, res.Reason)
	}
	if !res.Feasible {
		t.Errorf("Feasible = false, want true (Reason: %s)", res.Reason)
	}
}

// TestDylibProxyLocateSlotNamesTheCollidingBackupNotPosition mirrors
// TestDllProxyLocateNamesTheCollidingLocatorInItsReason's slot subtest:
// when the backup name IS taken, Reason must name that backup, never
// position (which is genuinely, and correctly, also occupied).
func TestDylibProxyLocateSlotNamesTheCollidingBackupNotPosition(t *testing.T) {
	dir := t.TempDir()
	hostBinary := buildHostBinaryFixture(t, dir, "host", disableLibraryValidationEntitlementPlist)
	genuine := filepath.Join(dir, "real.dylib")
	position := genuine
	suffix := ".bak-taken"
	backup := genuine + suffix
	writeDylibProxyFixture(t, genuine, []byte("the genuine library"))
	writeDylibProxyFixture(t, backup, []byte("something already living at the backup name"))

	fam := dylibProxyFamily{kind: persistwire.KindSlot}
	res, err := fam.locate(map[string]string{
		"position":      position,
		"host-binary":   hostBinary,
		"genuine":       genuine,
		"backup-suffix": suffix,
	})
	if err != nil {
		t.Fatalf("locate: %v", err)
	}
	if !res.Occupied {
		t.Fatalf("Occupied = false, want true — the backup name %s is taken", backup)
	}
	if !strings.Contains(res.Reason, backup) {
		t.Errorf("Reason = %q, want it to name the colliding locator %s", res.Reason, backup)
	}
}

// TestDylibProxyLocateReportsOccupiedWhenTheCheckCouldNotRun mirrors
// TestDllProxyLocateReportsOccupiedWhenTheCheckCouldNotRun: an occupancy
// check that could not run must report Occupied: true with a reason
// saying so, never Occupied: false. A NUL byte in position's own base
// name forces os.Stat to fail for a reason OTHER than "not there".
func TestDylibProxyLocateReportsOccupiedWhenTheCheckCouldNotRun(t *testing.T) {
	dir := t.TempDir()
	hostBinary := buildHostBinaryFixture(t, dir, "host", disableLibraryValidationEntitlementPlist)
	position := filepath.Join(dir, "phantom.dylib\x00")

	fam := dylibProxyFamily{kind: persistwire.KindDiscrete}
	res, err := fam.locate(map[string]string{"position": position, "host-binary": hostBinary})
	if err != nil {
		t.Fatalf("locate: %v, want nil — a probe that could not look is a complete answer, not a "+
			"failed call", err)
	}
	if !res.Occupied {
		t.Error("Occupied = false, want true — the check could not run, and that must refuse conservatively")
	}
	if !strings.Contains(res.Reason, "could not determine") {
		t.Errorf("Reason = %q, want it to say the check could not run", res.Reason)
	}
}

// ---------------------------------------------------------------------------
// scan (Task 10).
// ---------------------------------------------------------------------------

// buildMarkedDylibFixture compiles a trivial dylib carrying the
// engagement marker in dylibProxyMarkerSection's own __DATA segment — the
// exact shape pkg/proxylib/csrc/stub_darwin.c's own rd_proxy_marker global
// produces, reproduced directly with clang rather than through the whole
// BuildDarwin pipeline (pkg/proxylib is a console-side tool this package
// must never import — this file's own doc comment on the import
// boundary), so scan's own marker-reading path is exercised against a
// REAL Mach-O section, not a hand-rolled byte buffer.
func buildMarkedDylibFixture(t *testing.T, path, marker string) {
	t.Helper()
	clangPath := requireClangTool(t)
	dir := filepath.Dir(path)
	src := filepath.Join(dir, strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))+"-marked-src.c")
	writeDylibProxyFixture(t, src, []byte(fmt.Sprintf(
		"__attribute__((section(\"__DATA,%s\"), used)) static const char rd_marker[] = \"%s\";\n"+
			"void rd_dummy(void) {}\n",
		dylibProxyMarkerSection, marker)))
	cmd := exec.Command(clangPath, "-dynamiclib", "-o", path, src)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("clang -dynamiclib: %v\n%s", err, out)
	}
}

// writeUserLaunchAgentFixture writes a well-formed, XML-format LaunchAgent
// plist directly under home/Library/LaunchAgents, naming programPath as
// its ProgramArguments[0] — the shape darwinPlistProgramPath recovers,
// measured against real third-party plists on this console (see the task
// report).
func writeUserLaunchAgentFixture(t *testing.T, home, label, programPath string) {
	t.Helper()
	dir := filepath.Join(home, "Library", "LaunchAgents")
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatalf("mkdir %s: %v", dir, err)
	}
	plist := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>%s</string>
  <key>ProgramArguments</key>
  <array>
    <string>%s</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
</dict>
</plist>
`, label, programPath)
	writeDylibProxyFixture(t, filepath.Join(dir, label+".plist"), []byte(plist))
}

// TestDylibProxyScanFindsAMarkedDylibAndStatesItsOwnIncompleteness is the
// brief's own test, combining both halves spec §8.5 requires: scan
// actually finds a marked dylib sitting in a launchd-Program-derived
// directory, AND scan's own doc comment states what it misses.
func TestDylibProxyScanFindsAMarkedDylibAndStatesItsOwnIncompleteness(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home) // isolates this test from the real session's own ~/Library/LaunchAgents

	programDir := t.TempDir()
	program := filepath.Join(programDir, "SomeApp")
	writeDylibProxyFixture(t, program, []byte("a program a LaunchAgent would launch"))
	writeUserLaunchAgentFixture(t, home, "com.example.updater", program)

	marked := filepath.Join(programDir, "proxy.dylib")
	buildMarkedDylibFixture(t, marked, "deadbeefcafef00d")

	fam := dylibProxyFamily{kind: persistwire.KindDiscrete}
	hits, err := fam.scan()
	// Not t.Fatalf on err != nil: scan's error channel aggregates every
	// enumeration problem across the OTHER two real, fixed system
	// directories this test does not control the contents of
	// (/Library/LaunchAgents, /Library/LaunchDaemons, and whatever
	// third-party jobs actually run on this console) — a binary-format
	// plist or an unreadable program directory anywhere in that real set
	// is a non-fatal fact about THIS host, not about scan's own
	// behaviour, the same discipline dllProxyFamily's own scan tests
	// hold for its own trigger set.
	if err != nil {
		t.Logf("scan returned a non-fatal error alongside its hits: %v", err)
	}
	var found bool
	for _, h := range hits {
		if h.Locator == marked {
			found = true
			if h.Marker != "deadbeefcafef00d" {
				t.Errorf("Marker = %q, want %q", h.Marker, "deadbeefcafef00d")
			}
		}
	}
	if !found {
		t.Fatalf("scan did not report %s among its hits (got %d hits)", marked, len(hits))
	}

	assertDylibProxyScanDocStatesItsOwnIncompleteness(t)
}

// TestDylibProxyScanEmitsOnlyMarkedLibraries is the final review's
// Important 2 on the darwin side: scan used to emit a hit for EVERY
// .dylib it looked at, marked or not. Each one then became an
// unknown-third-party row in the operator's findings view — a directory
// listing rather than a finding, and on the Windows twin (whose trigger
// set includes C:\Windows\System32) several thousand of them.
//
// Both halves are asserted here, because only asserting the positive
// would pass on a scan that emits everything: the MARKED fixture is
// reported, and an UNMARKED .dylib sitting in the very same directory is
// not.
func TestDylibProxyScanEmitsOnlyMarkedLibraries(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	programDir := t.TempDir()
	program := filepath.Join(programDir, "SomeApp")
	writeDylibProxyFixture(t, program, []byte("a program a LaunchAgent would launch"))
	writeUserLaunchAgentFixture(t, home, "com.example.updater", program)

	marked := filepath.Join(programDir, "proxy.dylib")
	buildMarkedDylibFixture(t, marked, "deadbeefcafef00d")
	// A perfectly ordinary third-party library beside it, carrying no
	// marker section at all — the shape that used to be reported.
	unmarked := buildSignedDylibFixture(t, programDir, "someone-elses")

	fam := dylibProxyFamily{kind: persistwire.KindDiscrete}
	hits, err := fam.scan()
	if err != nil {
		// Same reasoning as the test above: the two real system
		// directories are not this test's to control.
		t.Logf("scan returned a non-fatal error alongside its hits: %v", err)
	}

	var sawMarked, sawUnmarked bool
	for _, h := range hits {
		switch h.Locator {
		case marked:
			sawMarked = true
		case unmarked:
			sawUnmarked = true
		}
		if h.Marker == "" {
			t.Errorf("scan emitted %s with no marker — a marker-less hit is exactly what this "+
				"filter exists to stop producing, because discover can only classify it as "+
				"unknown-third-party", h.Locator)
		}
	}
	if !sawMarked {
		t.Errorf("scan did not report the marked library %s (got %d hits)", marked, len(hits))
	}
	if sawUnmarked {
		t.Errorf("scan reported the unmarked third-party library %s", unmarked)
	}
}

// TestDylibProxyBothKeysScanIdentically is the assumption
// persist.Discover now relies on, pinned where it can actually be
// executed: Discover sweeps ONE representative executor key per family
// (the final review's Important 2 — grouping by key ran each proxy
// family's whole sweep twice and reported every artefact twice), and that
// is only sound if a family's two keys return the same hits.
//
// They cannot differ by construction — execFamily.scan() takes no
// arguments, and this family declares it on an UNNAMED receiver
// (`func (dylibProxyFamily) scan()`), so the registered kind is not
// merely unused inside it but unreachable — and this test is what would
// catch a future edit that named the receiver and branched on it.
func TestDylibProxyBothKeysScanIdentically(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	programDir := t.TempDir()
	program := filepath.Join(programDir, "SomeApp")
	writeDylibProxyFixture(t, program, []byte("a program a LaunchAgent would launch"))
	writeUserLaunchAgentFixture(t, home, "com.example.updater", program)
	buildMarkedDylibFixture(t, filepath.Join(programDir, "proxy.dylib"), "deadbeefcafef00d")

	discrete, derr := dylibProxyFamily{kind: persistwire.KindDiscrete}.scan()
	slot, serr := dylibProxyFamily{kind: persistwire.KindSlot}.scan()
	if (derr == nil) != (serr == nil) {
		t.Errorf("the two keys disagree about whether the sweep failed: discrete=%v slot=%v", derr, serr)
	}
	if len(discrete) != len(slot) {
		t.Fatalf("the two keys returned %d and %d hits — Discover asks only ONE of them per "+
			"family and would miss whatever the other found", len(discrete), len(slot))
	}
	for i := range discrete {
		if discrete[i] != slot[i] {
			t.Errorf("hit %d differs between the two keys: %+v vs %+v", i, discrete[i], slot[i])
		}
	}
}

// assertDylibProxyScanDocStatesItsOwnIncompleteness greps scan's own doc
// comment (spec §8.5's own requirement, mirroring
// TestDllProxyScanDocumentsItsOwnIncompleteness on the Windows side) for
// the stated incompleteness: a hole that is documented is one an operator
// can work around; an undocumented one is a lie by omission.
func assertDylibProxyScanDocStatesItsOwnIncompleteness(t *testing.T) {
	t.Helper()
	src, err := os.ReadFile("persist_apply_dylibproxy_darwin.go")
	if err != nil {
		t.Fatalf("reading source: %v", err)
	}
	const marker = "func (dylibProxyFamily) scan() ([]scanHit, error) {"
	idx := strings.Index(string(src), marker)
	if idx < 0 {
		t.Fatalf("could not find %q in source — did scan's signature change?", marker)
	}
	before := strings.TrimRight(string(src)[:idx], "\n")
	lines := strings.Split(before, "\n")
	var commentLines []string
	for i := len(lines) - 1; i >= 0; i-- {
		trimmed := strings.TrimSpace(lines[i])
		if !strings.HasPrefix(trimmed, "//") {
			break
		}
		commentLines = append([]string{trimmed}, commentLines...)
	}
	doc := strings.ToLower(strings.Join(commentLines, " "))
	if doc == "" {
		t.Fatal("scan has no doc comment at all")
	}
	for _, must := range []string{
		"binary-format plist", "login item", "discover", ".dylib", "sip-protected", "interpreter",
	} {
		if !strings.Contains(doc, must) {
			t.Errorf("scan's doc comment does not mention %q — spec §8.5 requires the stated "+
				"incompleteness", must)
		}
	}
}

// TestDylibProxyScanReportsABinaryFormatPlistAsAProblemNotAnAbsence pins
// the three-state rule for scan's own plist-reading step: a plist this
// scan cannot parse at all (binary-format) is NOT the same fact as "no
// Program key here" — it must surface as a named problem.
func TestDylibProxyScanReportsABinaryFormatPlistAsAProblemNotAnAbsence(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	dir := filepath.Join(home, "Library", "LaunchAgents")
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatalf("mkdir %s: %v", dir, err)
	}
	bad := filepath.Join(dir, "com.example.binary.plist")
	writeDylibProxyFixture(t, bad, append([]byte("bplist00"), []byte("not a real binary plist body")...))

	fam := dylibProxyFamily{kind: persistwire.KindDiscrete}
	_, err := fam.scan()
	if err == nil {
		t.Fatal("scan: got nil error, want one naming the binary-format plist")
	}
	if !strings.Contains(err.Error(), bad) {
		t.Errorf("error %q does not name the unparsable plist %s", err.Error(), bad)
	}
	if !strings.Contains(err.Error(), "binary-format") {
		t.Errorf("error %q does not say WHY %s could not be read", err.Error(), bad)
	}
}

// TestDylibProxyScanReportsAnUnrecognisedProgramShapeAsAProblemNotAnAbsence
// is Important 3's own regression test, and the measurement that would
// have caught what shipped before this fix: a plist that genuinely has
// no Program/ProgramArguments key (a WatchPaths-only job) and one that
// HAS such a key in a shape darwinPlistProgramPath's simple pattern
// cannot parse (here: an XML comment sitting between <array> and its
// first <string>, the exact real-world shape measured on this console's
// own /Library/LaunchAgents/com.citrix.UninstallMonitor.plist during
// this fix) are two different facts. Before this fix both produced a
// silent "ok=false, nothing recorded" with no trace in scan's own error
// — this test pins that the second one now surfaces, named, in
// problems.
func TestDylibProxyScanReportsAnUnrecognisedProgramShapeAsAProblemNotAnAbsence(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	dir := filepath.Join(home, "Library", "LaunchAgents")
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatalf("mkdir %s: %v", dir, err)
	}
	// An XML comment between <array> and its first <string> — valid XML,
	// but outside the shape darwinPlistProgramArgumentsRe's own pattern
	// recognises.
	unrecognised := filepath.Join(dir, "com.example.unrecognised.plist")
	writeDylibProxyFixture(t, unrecognised, []byte(`<plist><dict>
	<key>ProgramArguments</key>
	<array>
		<!-- a comment sitting where the pattern expects the first <string> -->
		<string>/Applications/Thing.app/Contents/MacOS/Thing</string>
	</array>
</dict></plist>`))

	fam := dylibProxyFamily{kind: persistwire.KindDiscrete}
	_, err := fam.scan()
	if err == nil {
		t.Fatal("scan: got nil error, want one naming the unrecognised plist shape")
	}
	if !strings.Contains(err.Error(), unrecognised) {
		t.Errorf("error %q does not name the unrecognised plist %s", err.Error(), unrecognised)
	}
	if !strings.Contains(err.Error(), "not recognise") {
		t.Errorf("error %q does not say WHY %s could not be read", err.Error(), unrecognised)
	}
}

// TestDylibProxyScanIgnoresAWatchPathsOnlyPlistWithoutAProblem is the
// companion half: a plist with NEITHER Program NOR ProgramArguments at
// all is a genuine, silent absence (nothing for this scan to derive a
// directory from), never a problem — the case the fix above must not
// have over-corrected into.
func TestDylibProxyScanIgnoresAWatchPathsOnlyPlistWithoutAProblem(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	dir := filepath.Join(home, "Library", "LaunchAgents")
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatalf("mkdir %s: %v", dir, err)
	}
	watchOnly := filepath.Join(dir, "com.example.watchonly.plist")
	writeDylibProxyFixture(t, watchOnly, []byte(`<plist><dict>
	<key>WatchPaths</key>
	<array><string>/tmp/watched</string></array>
</dict></plist>`))

	fam := dylibProxyFamily{kind: persistwire.KindDiscrete}
	_, err := fam.scan()
	if err != nil && strings.Contains(err.Error(), watchOnly) {
		t.Errorf("scan reported %s as a problem, want it silently skipped — it genuinely has no "+
			"Program/ProgramArguments key at all: %v", watchOnly, err)
	}
}

// TestDylibProxyScanGuardsAgainstAnEmptyProgramPath is the Minor finding
// folded into this round: darwinPlistProgramRe's `([^<]*)` matches the
// empty string, so a job declaring `<string></string>` would otherwise
// resolve to filepath.Dir("") == "." — this CONSOLE's own working
// directory, never the host's — and sweep every .dylib sitting there.
// Reported as a problem (an empty Program is not a usable one), never
// silently treated as "no Program here" and never acted on as a
// directory to sweep.
func TestDylibProxyScanGuardsAgainstAnEmptyProgramPath(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	// A marker-bearing dylib in the actual package source directory
	// (this test's own working directory) would prove the bug if one
	// existed there; instead this test only has to show scan does NOT
	// treat "." as a target directory at all, by checking the empty
	// Program is reported as a problem.
	dir := filepath.Join(home, "Library", "LaunchAgents")
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatalf("mkdir %s: %v", dir, err)
	}
	empty := filepath.Join(dir, "com.example.empty.plist")
	writeDylibProxyFixture(t, empty, []byte(`<plist><dict>
	<key>Program</key>
	<string></string>
</dict></plist>`))

	fam := dylibProxyFamily{kind: persistwire.KindDiscrete}
	_, err := fam.scan()
	if err == nil {
		t.Fatal("scan: got nil error, want one naming the empty/unusable Program value")
	}
	if !strings.Contains(err.Error(), empty) {
		t.Errorf("error %q does not name the plist with the empty Program %s", err.Error(), empty)
	}
}

// TestDylibProxyScanGuardsAgainstARelativeProgramPath is the Minor
// finding's other half: launchd itself requires Program/ProgramArguments
// to be an absolute path (launchd.plist(5)) — a relative one is not a
// value this scan can safely resolve into a directory, and must be
// reported as a problem rather than silently swept as a path relative to
// nothing in particular.
func TestDylibProxyScanGuardsAgainstARelativeProgramPath(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	dir := filepath.Join(home, "Library", "LaunchAgents")
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatalf("mkdir %s: %v", dir, err)
	}
	relative := filepath.Join(dir, "com.example.relative.plist")
	writeDylibProxyFixture(t, relative, []byte(`<plist><dict>
	<key>Program</key>
	<string>relative/not/absolute</string>
</dict></plist>`))

	fam := dylibProxyFamily{kind: persistwire.KindDiscrete}
	_, err := fam.scan()
	if err == nil {
		t.Fatal("scan: got nil error, want one naming the non-absolute Program value")
	}
	if !strings.Contains(err.Error(), relative) {
		t.Errorf("error %q does not name the plist with the relative Program %s", err.Error(), relative)
	}
}

// TestDarwinPlistProgramPathPrefersProgramOverProgramArguments pins
// darwinPlistProgramPath directly: when a plist declares both Program and
// ProgramArguments, Program wins — launchd's own documented precedence
// (launchd.plist(5)).
func TestDarwinPlistProgramPathPrefersProgramOverProgramArguments(t *testing.T) {
	data := []byte(`<dict>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/bin/args-wins-if-program-absent</string>
  </array>
  <key>Program</key>
  <string>/usr/bin/program-wins</string>
</dict>`)
	got, ok := darwinPlistProgramPath(data)
	if !ok {
		t.Fatal("darwinPlistProgramPath: ok = false, want true")
	}
	if got != "/usr/bin/program-wins" {
		t.Errorf("got %q, want %q", got, "/usr/bin/program-wins")
	}
}

// TestDarwinPlistProgramPathFallsBackToProgramArgumentsFirstElement pins
// the fallback half: a plist with only ProgramArguments uses its FIRST
// element, matching launchd's own behaviour when Program is absent.
func TestDarwinPlistProgramPathFallsBackToProgramArgumentsFirstElement(t *testing.T) {
	data := []byte(`<dict>
	<key>ProgramArguments</key>
	<array>
		<string>/Applications/Thing.app/Contents/MacOS/Thing</string>
		<string>--flag</string>
	</array>
</dict>`)
	got, ok := darwinPlistProgramPath(data)
	if !ok {
		t.Fatal("darwinPlistProgramPath: ok = false, want true")
	}
	if got != "/Applications/Thing.app/Contents/MacOS/Thing" {
		t.Errorf("got %q, want %q", got, "/Applications/Thing.app/Contents/MacOS/Thing")
	}
}

// TestDarwinPlistProgramPathFalseWhenNeitherKeyIsPresent pins the honest
// miss: a plist with no Program and no ProgramArguments (a WatchPaths-only
// job, say) reports ok=false rather than guessing.
func TestDarwinPlistProgramPathFalseWhenNeitherKeyIsPresent(t *testing.T) {
	data := []byte(`<dict>
	<key>WatchPaths</key>
	<array>
		<string>/tmp/watched</string>
	</array>
</dict>`)
	if _, ok := darwinPlistProgramPath(data); ok {
		t.Error("darwinPlistProgramPath: ok = true, want false — neither Program nor ProgramArguments is present")
	}
}

// TestIsDarwinBinaryPlistRecognisesTheMagicBytes pins isDarwinBinaryPlist
// directly: the Apple-defined "bplist00" magic, and nothing else.
func TestIsDarwinBinaryPlistRecognisesTheMagicBytes(t *testing.T) {
	if !isDarwinBinaryPlist([]byte("bplist00\x00\x00rest of a binary plist")) {
		t.Error("isDarwinBinaryPlist = false, want true for data carrying the bplist00 magic")
	}
	if isDarwinBinaryPlist([]byte("<?xml version=\"1.0\"?><plist>")) {
		t.Error("isDarwinBinaryPlist = true, want false for ordinary XML-format plist bytes")
	}
}

// TestADanglingSymlinkAtThePositionIsRefusedRatherThanWrittenThrough is the
// property the exclusive create exists for, and it was UNTESTED here until the
// Rust port's mutation testing went looking for a case that distinguishes the
// exclusive flag from the stat above it.
//
// A DANGLING SYMLINK AT THE POSITION reads as ABSENT to os.Stat, which follows
// links: the stat says the position is free. A plain write then writes THROUGH
// the symlink to wherever it points — anywhere on the host the link names.
// O_CREATE|O_EXCL fails with EEXIST on the link itself.
//
// So the stat produces a better MESSAGE and the exclusive create is what makes
// the install safe. Measured on darwin/arm64; the same two syscalls behave the
// same way on Linux, where the Rust port's equivalent test re-runs.
func TestADanglingSymlinkAtThePositionIsRefusedRatherThanWrittenThrough(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "staged.dylib")
	if err := os.WriteFile(src, []byte("the proxy"), 0o644); err != nil {
		t.Fatal(err)
	}
	elsewhere := filepath.Join(dir, "elsewhere", "victim")
	if err := os.MkdirAll(filepath.Dir(elsewhere), 0o755); err != nil {
		t.Fatal(err)
	}
	position := filepath.Join(dir, "libFoo.dylib")
	if err := os.Symlink(elsewhere, position); err != nil {
		t.Fatal(err)
	}

	// The premise: the stat the install does first says the position is FREE.
	if outcome, _ := statPathOutcome(position); outcome != statAbsent {
		t.Fatalf("statPathOutcome on a dangling symlink reported %v; this test's premise is "+
			"that it reads as absent, because os.Stat follows links", outcome)
	}

	if _, err := applyDylibProxyDiscrete(position, src); err == nil {
		t.Error("a dangling symlink at the position was accepted")
	}
	if _, err := os.Lstat(elsewhere); err == nil {
		t.Errorf("THE INSTALL WROTE THROUGH THE SYMLINK to %s. The stat said the position was "+
			"free, so only the exclusive create stands between a link somebody else left here "+
			"and a file written wherever it points", elsewhere)
	}
}

// TestTheNoReplaceRenameRefusesADanglingSymlinkDestination is the same class of
// property for the rename: RENAME_EXCL refuses a destination that EXISTS as a
// link, even when its target does not — which a stat-then-rename would miss.
func TestTheNoReplaceRenameRefusesADanglingSymlinkDestination(t *testing.T) {
	dir := t.TempDir()
	from := filepath.Join(dir, "genuine")
	if err := os.WriteFile(from, []byte("the genuine library"), 0o644); err != nil {
		t.Fatal(err)
	}
	nowhere := filepath.Join(dir, "nowhere", "target")
	dest := filepath.Join(dir, "dest")
	if err := os.Symlink(nowhere, dest); err != nil {
		t.Fatal(err)
	}

	if outcome, _ := statPathOutcome(dest); outcome != statAbsent {
		t.Fatalf("the premise fails: a dangling symlink destination stats as %v", outcome)
	}
	if err := renameWithoutOverwrite(from, dest); err == nil {
		t.Error("a dangling symlink destination was accepted as a free name. A rename that " +
			"followed it would put the genuine library wherever the link points — anywhere on " +
			"the host")
	}
	if _, err := os.Lstat(nowhere); err == nil {
		t.Errorf("the rename followed the symlink to %s", nowhere)
	}
	if _, err := os.Lstat(from); err != nil {
		t.Error("the source was moved despite the refusal")
	}
}
