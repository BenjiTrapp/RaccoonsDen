//go:build windows

package command

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"internal/sync-mesh/pkg/pegraph"
	"internal/sync-mesh/pkg/persistwire"
)

func writeDllProxyFixture(t *testing.T, path string, content []byte) {
	t.Helper()
	if err := os.WriteFile(path, content, 0644); err != nil {
		t.Fatalf("writing %s: %v", path, err)
	}
}

func dllProxySha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// dllProxyFixtureForwardTo and dllProxyFixturePayload are the values
// baked into the committed testdata proxies — see
// pkg/command/testdata/README.md for how they are regenerated and why
// they are committed rather than built at test time (short version: this
// repo's windows-latest lane has no zig, and CI's own `$required` list
// turns a skipped windows-only test into a red build, correctly).
//
// A test whose apply is expected to SUCCEED must therefore name its
// genuine library "real.dll" and its backup-suffix "bk7xq", because
// apply now refuses a proxy whose forwarders do not name
// basename(genuine)+suffix (final review Critical 1).
const (
	dllProxyFixtureForwardTo = "real.dllbk7xq"
	dllProxyFixtureGenuine   = "real.dll"
	dllProxyFixtureSuffix    = "bk7xq"
	dllProxyFixturePayload   = `C:\Windows\Temp\rd-fixture-payload.exe`
)

// stageDllProxyFixture copies one committed testdata fixture to dst,
// which is what the family's own invariants force: position and
// host-binary have to share a directory, and `library` is a path the
// operator staged by hand, so each test needs real files inside its own
// t.TempDir() rather than a reference into testdata.
func stageDllProxyFixture(t *testing.T, name, dst string) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("reading the %s fixture: %v", name, err)
	}
	writeDllProxyFixture(t, dst, raw)
}

// stageDllProxyHostAndLibrary is the three-line preamble nearly every
// apply test needs: a real amd64 host EXE at hostBinary and the matching
// real forwarding proxy at library. Both are REAL PEs because apply reads
// both headers before it touches anything (final review Important 1: a
// wrong-arch or non-PE proxy is a silent load failure that breaks the
// host program, spec §8.1 step 2).
func stageDllProxyHostAndLibrary(t *testing.T, hostBinary, library string) {
	t.Helper()
	stageDllProxyFixture(t, "dllproxy-host-amd64.exe", hostBinary)
	stageDllProxyFixture(t, "dllproxy-forward-amd64.dll", library)
}

// TestDllProxyApplyDiscreteWritesTheLibraryAndLeavesPreviousEmpty is the
// phantom-position case (spec §7.2's KindDiscrete row): nothing exists at
// position before this install, so there is nothing to preserve.
func TestDllProxyApplyDiscreteWritesTheLibraryAndLeavesPreviousEmpty(t *testing.T) {
	dir := t.TempDir()
	hostBinary := filepath.Join(dir, "host.exe")
	position := filepath.Join(dir, "phantom.dll")
	library := filepath.Join(t.TempDir(), "proxy.dll")

	// The discrete/phantom row installs where nothing exists, so there is
	// no renamed-aside original to forward to: the STUB fixture is the
	// right shape here, and apply refuses the forwarding one (see
	// TestDllProxyApplyDiscreteRefusesALibraryThatForwardsAtAll).
	stageDllProxyFixture(t, "dllproxy-host-amd64.exe", hostBinary)
	stageDllProxyFixture(t, "dllproxy-stub-amd64.dll", library)

	fam := dllProxyFamily{kind: persistwire.KindDiscrete}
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

	got, rerr := os.ReadFile(position)
	if rerr != nil {
		t.Fatalf("reading installed file: %v", rerr)
	}
	want, rerr := os.ReadFile(library)
	if rerr != nil {
		t.Fatalf("reading the library fixture: %v", rerr)
	}
	if string(got) != string(want) {
		t.Error("installed content does not match the library handed to apply")
	}
}

// TestDllProxyApplySlotRenamesTheGenuineAndRecordsItsPathAndHash is the
// replacement case (spec §7.3): position IS where the genuine library
// already sits, so installing means moving it aside first.
func TestDllProxyApplySlotRenamesTheGenuineAndRecordsItsPathAndHash(t *testing.T) {
	dir := t.TempDir()
	hostBinary := filepath.Join(dir, "host.exe")
	genuine := filepath.Join(dir, dllProxyFixtureGenuine)
	position := genuine // the replace case: the proxy takes over the hijacked name
	library := filepath.Join(t.TempDir(), "proxy.dll")
	suffix := dllProxyFixtureSuffix

	stageDllProxyHostAndLibrary(t, hostBinary, library)
	writeDllProxyFixture(t, genuine, []byte("the genuine library"))

	fam := dllProxyFamily{kind: persistwire.KindSlot}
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
	wantPrevious := backup + "\x00" + dllProxySha256Hex([]byte("the genuine library"))
	if art.Previous != wantPrevious {
		t.Errorf("Previous = %q, want %q", art.Previous, wantPrevious)
	}

	gotPosition, rerr := os.ReadFile(position)
	if rerr != nil {
		t.Fatalf("reading %s: %v", position, rerr)
	}
	wantProxy, rerr := os.ReadFile(library)
	if rerr != nil {
		t.Fatalf("reading the library fixture: %v", rerr)
	}
	if string(gotPosition) != string(wantProxy) {
		t.Error("content at position does not match the library handed to apply")
	}

	gotBackup, rerr := os.ReadFile(backup)
	if rerr != nil {
		t.Fatalf("reading backup %s: %v", backup, rerr)
	}
	if string(gotBackup) != "the genuine library" {
		t.Errorf("content at backup = %q, want %q — the moved-aside original IS the forward target (spec §7.3)",
			gotBackup, "the genuine library")
	}
}

// TestDllProxyApplySlotRefusesWhenGenuineIsNotAtPosition pins a precondition
// the Previous encoding below depends on: decodeDllProxyPrevious (Task 7)
// yields only a backup locator and a hash, never a separate "restore to"
// path, so the artefact's own Locator — set to position — is the ONLY value
// a later revert has to restore the backup to. That is only correct when
// genuine's own path, before this install, IS position (spec §7.2's "an
// edit to a shared file that already existed"); if they differed, revert
// would restore the original to the wrong name with nothing to notice.
func TestDllProxyApplySlotRefusesWhenGenuineIsNotAtPosition(t *testing.T) {
	dir := t.TempDir()
	hostBinary := filepath.Join(dir, "host.exe")
	genuine := filepath.Join(dir, dllProxyFixtureGenuine)
	position := filepath.Join(dir, "different-name.dll") // same directory, different file
	library := filepath.Join(t.TempDir(), "proxy.dll")
	suffix := dllProxyFixtureSuffix

	stageDllProxyHostAndLibrary(t, hostBinary, library)
	writeDllProxyFixture(t, genuine, []byte("the genuine library"))

	fam := dllProxyFamily{kind: persistwire.KindSlot}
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

// TestDllProxyApplySlotRefusesWhenTheBackupNameIsAlreadyTaken is Review
// Focus 3: backup-suffix is operator-supplied, not generated, so nothing
// stops the same token being reused across installs and a collision is a
// real possibility. A refusal is required, never an overwrite — an
// overwritten backup is an original destroyed, and (spec §7.3) the
// original IS the forward target, so destroying it breaks the host program
// permanently with nothing left to revert to.
func TestDllProxyApplySlotRefusesWhenTheBackupNameIsAlreadyTaken(t *testing.T) {
	dir := t.TempDir()
	hostBinary := filepath.Join(dir, "host.exe")
	genuine := filepath.Join(dir, dllProxyFixtureGenuine)
	position := genuine
	library := filepath.Join(t.TempDir(), "proxy.dll")
	suffix := dllProxyFixtureSuffix
	backup := genuine + suffix

	stageDllProxyHostAndLibrary(t, hostBinary, library)
	writeDllProxyFixture(t, genuine, []byte("the genuine library"))
	writeDllProxyFixture(t, backup, []byte("something already living at the backup name"))

	fam := dllProxyFamily{kind: persistwire.KindSlot}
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

// TestDllProxyApplyReturnsItsArtefactAlongsideALaterError is R28: apply's
// slot path makes two mutations (the rename, then the write), and this
// pins the first of the two points after which an error must still carry a
// descriptor — the rename landed, the write then failed, and the artefact
// returned must describe exactly the host state the rename produced.
func TestDllProxyApplyReturnsItsArtefactAlongsideALaterError(t *testing.T) {
	dir := t.TempDir()
	hostBinary := filepath.Join(dir, "host.exe")
	genuine := filepath.Join(dir, dllProxyFixtureGenuine)
	position := genuine
	suffix := dllProxyFixtureSuffix
	missingLibrary := filepath.Join(t.TempDir(), "does-not-exist.dll")

	stageDllProxyFixture(t, "dllproxy-host-amd64.exe", hostBinary)
	writeDllProxyFixture(t, genuine, []byte("the genuine library"))

	// applyDllProxySlot DIRECTLY, not through fam.apply, and that is the
	// point of this comment: since the final review's Critical 1 fix,
	// fam.apply reads the staged library before any mutation
	// (requireDllProxyLibraryMatchesInstall), so a missing library is
	// refused BEFORE the rename and can no longer reach the branch this
	// test exists for. The branch itself is still real — a disk-full or
	// sharing-violation write failure after a successful rename — and
	// R28's rule for it (return the artefact alongside the error) is what
	// is being pinned, so the test now calls the function that owns that
	// rule. The darwin twin records the identical situation for the
	// identical reason (its requireCodeSignature refuses the same trigger
	// upstream).
	arts, err := applyDllProxySlot(position, missingLibrary, genuine, suffix)
	if err == nil {
		t.Fatal("applyDllProxySlot: got nil error, want the missing-library failure to surface")
	}
	if len(arts) != 1 {
		t.Fatalf("got %d artefacts alongside the error, want exactly 1: a descriptor that disagrees "+
			"with its own error text is one the teardown ledger cannot act on (R28)", len(arts))
	}
	art := arts[0]
	if art.Kind != persistwire.KindSlot || art.Locator != position || !art.PreviousExisted {
		t.Errorf("artefact does not describe the mutation that actually happened: %+v", art)
	}

	backup := genuine + suffix
	wantPrevious := backup + "\x00" + dllProxySha256Hex([]byte("the genuine library"))
	if art.Previous != wantPrevious {
		t.Errorf("Previous = %q, want %q", art.Previous, wantPrevious)
	}

	gotBackup, rerr := os.ReadFile(backup)
	if rerr != nil || string(gotBackup) != "the genuine library" {
		t.Fatalf("the rename the artefact claims happened did not land: content=%q err=%v", gotBackup, rerr)
	}
	if _, serr := os.Stat(position); !os.IsNotExist(serr) {
		t.Errorf("position exists after the proxy write failed: stat err=%v", serr)
	}
}

// TestDllProxyApplyRefusesAPositionOutsideTheHostBinarysDirectory pins the
// invariant a search-order hijack and a name-based PE forwarder both need:
// position must resolve through the SAME directory the host binary's own
// search starts from, or neither the hijack nor the forwarder can work.
func TestDllProxyApplyRefusesAPositionOutsideTheHostBinarysDirectory(t *testing.T) {
	hostDir := t.TempDir()
	otherDir := t.TempDir()
	hostBinary := filepath.Join(hostDir, "host.exe")
	position := filepath.Join(otherDir, "phantom.dll")
	library := filepath.Join(t.TempDir(), "proxy.dll")

	stageDllProxyHostAndLibrary(t, hostBinary, library)

	fam := dllProxyFamily{kind: persistwire.KindDiscrete}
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
	if _, serr := os.Stat(position); !os.IsNotExist(serr) {
		t.Errorf("position exists after a refused apply: stat err=%v", serr)
	}
}

// TestDllProxyApplyDiscreteRefusesWhenPositionIsAlreadyOccupied is
// Important 2 from the review: a discrete install must never truncate
// whatever already sits at position. The realistic way to hit this is an
// operator mistake — a replace/slot install driven through the "dll-proxy"
// key instead of "dll-proxy-slot" — and getting it wrong destroys a third
// party's file with no backup AND (because PreviousExisted would be
// recorded false) leaves a later revert believing it is safe to delete
// position: the worst outcome execFamily's own doc comment names.
func TestDllProxyApplyDiscreteRefusesWhenPositionIsAlreadyOccupied(t *testing.T) {
	dir := t.TempDir()
	hostBinary := filepath.Join(dir, "host.exe")
	position := filepath.Join(dir, dllProxyFixtureGenuine)
	library := filepath.Join(t.TempDir(), "proxy.dll")

	stageDllProxyFixture(t, "dllproxy-host-amd64.exe", hostBinary)
	stageDllProxyFixture(t, "dllproxy-stub-amd64.dll", library)
	writeDllProxyFixture(t, position, []byte("a third party's own library"))

	fam := dllProxyFamily{kind: persistwire.KindDiscrete}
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

// ---------------------------------------------------------------------------
// The agreement check: the staged library must match the install
// (final review Critical 1, Important 1 and the deferred payload minor).
// ---------------------------------------------------------------------------

// TestDllProxyApplySlotRefusesALibraryForwardingToADifferentModule is the
// RED case for the feature's central promise. Before this check existed,
// a proxy built with a --forward-to that does not match the backup this
// install creates was installed happily: the genuine library was renamed
// aside, the proxy took its place, apply returned success, and the
// loader could no longer resolve MODULE.Export for any of the host's
// imports — the application the operator chose to hijack stops starting.
//
// The suffix here is deliberately NOT the fixture's own. That mismatch
// was guaranteed on the default path while backup-suffix was randomised
// (the operator could not know the token at build time); now that it is
// operator-supplied, the two values are still set at two different times
// by two different commands — `proxylib --forward-to` at build time,
// `backup-suffix` at apply time — and nothing links them, so a typo or a
// plan that changed between the two reproduces the identical mismatch
// today.
func TestDllProxyApplySlotRefusesALibraryForwardingToADifferentModule(t *testing.T) {
	dir := t.TempDir()
	hostBinary := filepath.Join(dir, "host.exe")
	genuine := filepath.Join(dir, dllProxyFixtureGenuine)
	position := genuine
	library := filepath.Join(t.TempDir(), "proxy.dll")
	suffix := "someothertoken" // the fixture forwards to real.dllbk7xq

	stageDllProxyHostAndLibrary(t, hostBinary, library)
	writeDllProxyFixture(t, genuine, []byte("the genuine library"))

	fam := dllProxyFamily{kind: persistwire.KindSlot}
	arts, err := fam.apply(map[string]string{
		"position":      position,
		"host-binary":   hostBinary,
		"genuine":       genuine,
		"library":       library,
		"backup-suffix": suffix,
	})
	if err == nil {
		t.Fatal("apply: got nil error, want a refusal — the proxy forwards to a module this " +
			"install will never create, so the host program would break on its next load")
	}
	if !strings.Contains(err.Error(), dllProxyFixtureForwardTo) ||
		!strings.Contains(err.Error(), suffix) {
		t.Errorf("refusal %q does not name both what the library forwards to and the backup this "+
			"install would create — the operator's only fix is to rebuild with the right "+
			"--forward-to, so the message has to carry both strings", err)
	}
	if len(arts) != 0 {
		t.Errorf("got %d artefacts on a refused apply, want 0 — nothing was mutated", len(arts))
	}
	// Before ANY mutation: the genuine library is untouched and no backup
	// was created.
	if got, rerr := os.ReadFile(genuine); rerr != nil || string(got) != "the genuine library" {
		t.Errorf("genuine = %q (err %v), want it untouched — this check runs before the rename", got, rerr)
	}
	if _, serr := os.Stat(genuine + suffix); !os.IsNotExist(serr) {
		t.Errorf("a backup exists after a refused apply: stat err=%v", serr)
	}
}

// TestDllProxyApplyDiscreteRefusesALibraryThatForwardsAtAll is the
// phantom row's half of the same agreement: it installs where NOTHING
// exists, so there is no renamed-aside original for a forwarder to
// resolve through. A ModeForward library here forwards every export to a
// module that is not on the host, which fails the load of a DLL the
// host's import table asks for — turning the one row whose own locate
// says "there is nothing to break" into one that breaks something.
func TestDllProxyApplyDiscreteRefusesALibraryThatForwardsAtAll(t *testing.T) {
	dir := t.TempDir()
	hostBinary := filepath.Join(dir, "host.exe")
	position := filepath.Join(dir, "phantom.dll")
	library := filepath.Join(t.TempDir(), "proxy.dll")

	stageDllProxyHostAndLibrary(t, hostBinary, library) // the FORWARDING fixture

	fam := dllProxyFamily{kind: persistwire.KindDiscrete}
	arts, err := fam.apply(map[string]string{
		"position":    position,
		"host-binary": hostBinary,
		"library":     library,
	})
	if err == nil {
		t.Fatal("apply: got nil error, want a refusal — a phantom install has no renamed-aside " +
			"original for a forwarder to resolve through")
	}
	if len(arts) != 0 {
		t.Errorf("got %d artefacts on a refused apply, want 0", len(arts))
	}
	if _, serr := os.Stat(position); !os.IsNotExist(serr) {
		t.Errorf("position exists after a refused apply: stat err=%v", serr)
	}
}

// TestDllProxyApplyRefusesAWrongArchitectureLibrary is final review
// Important 1: the implant installed whatever bytes `library` pointed at
// with no check that they could ever load. Spec §8.1 step 2 names the
// consequence — "A wrong-arch proxy is a silent load failure that breaks
// the host program, which is anti-goal 1" — and on the slot row the
// genuine library has already been renamed aside by the time anything
// would notice.
func TestDllProxyApplyRefusesAWrongArchitectureLibrary(t *testing.T) {
	dir := t.TempDir()
	hostBinary := filepath.Join(dir, "host.exe")
	position := filepath.Join(dir, "phantom.dll")
	library := filepath.Join(t.TempDir(), "proxy.dll")

	// An arm64 host with an amd64 proxy: both are real, committed PEs, so
	// this test does not depend on which architecture the runner is.
	stageDllProxyFixture(t, "dllproxy-host-arm64.exe", hostBinary)
	stageDllProxyFixture(t, "dllproxy-stub-amd64.dll", library)

	fam := dllProxyFamily{kind: persistwire.KindDiscrete}
	arts, err := fam.apply(map[string]string{
		"position":    position,
		"host-binary": hostBinary,
		"library":     library,
	})
	if err == nil {
		t.Fatal("apply: got nil error, want a refusal — an amd64 proxy cannot load into an " +
			"arm64 host process")
	}
	if !strings.Contains(err.Error(), "wrong-architecture") {
		t.Errorf("refusal %q does not say the architecture is the problem", err)
	}
	if len(arts) != 0 {
		t.Errorf("got %d artefacts on a refused apply, want 0", len(arts))
	}
	if _, serr := os.Stat(position); !os.IsNotExist(serr) {
		t.Errorf("position exists after a refused apply: stat err=%v", serr)
	}
}

// TestDllProxyApplyRefusesALibraryThatIsNotAPEAtAll is the other half of
// Important 1: the console verifies its own output meticulously, and then
// the file travels to the target by hand. A truncated transfer, or the
// wrong path typed into the card, used to be copied straight over a third
// party's library on the slot row.
func TestDllProxyApplyRefusesALibraryThatIsNotAPEAtAll(t *testing.T) {
	dir := t.TempDir()
	hostBinary := filepath.Join(dir, "host.exe")
	position := filepath.Join(dir, "phantom.dll")
	library := filepath.Join(t.TempDir(), "proxy.dll")

	stageDllProxyFixture(t, "dllproxy-host-amd64.exe", hostBinary)
	writeDllProxyFixture(t, library, []byte("not a PE at all"))

	fam := dllProxyFamily{kind: persistwire.KindDiscrete}
	arts, err := fam.apply(map[string]string{
		"position":    position,
		"host-binary": hostBinary,
		"library":     library,
	})
	if err == nil {
		t.Fatal("apply: got nil error, want a refusal — these bytes cannot load")
	}
	if len(arts) != 0 {
		t.Errorf("got %d artefacts on a refused apply, want 0", len(arts))
	}
	if _, serr := os.Stat(position); !os.IsNotExist(serr) {
		t.Errorf("position exists after a refused apply: stat err=%v", serr)
	}
}

// TestDllProxyApplyRefusesALibraryNotBuiltWithThisPayload is the deferred
// `payload` minor, folded into the same check: the payload is compiled
// into the library on the console, so the install-time param was both
// dead on the target AND free to disagree with what the proxy actually
// launches. The check is a falsification, not a read (see
// inspectDllProxyLibrary's own doc comment) — which is what this test
// proves in both directions: refused when the install names a payload the
// library was not built with, accepted when it names the baked one.
func TestDllProxyApplyRefusesALibraryNotBuiltWithThisPayload(t *testing.T) {
	dir := t.TempDir()
	hostBinary := filepath.Join(dir, "host.exe")
	position := filepath.Join(dir, "phantom.dll")
	library := filepath.Join(t.TempDir(), "proxy.dll")

	stageDllProxyFixture(t, "dllproxy-host-amd64.exe", hostBinary)
	stageDllProxyFixture(t, "dllproxy-stub-amd64.dll", library)

	fam := dllProxyFamily{kind: persistwire.KindDiscrete}
	arts, err := fam.apply(map[string]string{
		"position":    position,
		"host-binary": hostBinary,
		"library":     library,
		"payload":     `C:\Windows\Temp\a-completely-different-payload.exe`,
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
		"payload":     dllProxyFixturePayload,
	}); err != nil {
		t.Fatalf("apply with the matching payload: %v — the check must accept the agreement, "+
			"not merely refuse everything", err)
	}
}

// TestDllProxyLocateRefusesADisagreeingLibraryButNotAnUnstagedOne pins
// the asymmetry locateDllProxyLibraryProblem documents: a library that
// was READ and disagrees is a refusal apply will make, so locate must not
// forecast success for it; a library that is not staged yet is no answer
// at all, because staging it is a separate operator act and probing
// feasibility first is the ordinary order of work.
func TestDllProxyLocateRefusesADisagreeingLibraryButNotAnUnstagedOne(t *testing.T) {
	dir := t.TempDir()
	hostBinary := filepath.Join(dir, "host.exe")
	genuine := filepath.Join(dir, dllProxyFixtureGenuine)
	library := filepath.Join(t.TempDir(), "proxy.dll")

	stageDllProxyHostAndLibrary(t, hostBinary, library)
	writeDllProxyFixture(t, genuine, []byte("the genuine library"))

	fam := dllProxyFamily{kind: persistwire.KindSlot}
	params := map[string]string{
		"position":      genuine,
		"host-binary":   hostBinary,
		"genuine":       genuine,
		"library":       library,
		"backup-suffix": "someothertoken",
	}
	got, err := fam.locate(params)
	if err != nil {
		t.Fatalf("locate: %v", err)
	}
	if got.Feasible {
		t.Error("Feasible = true for a library that forwards to a module this install will never " +
			"create — locate must not forecast a success apply refuses")
	}
	if !strings.Contains(got.Reason, "forwards to module") {
		t.Errorf("Reason = %q, want it to name the forwarder disagreement", got.Reason)
	}

	// The same params with a library that is not staged yet: locate must
	// not turn a file it could not read into a refusal about the library.
	params["library"] = filepath.Join(dir, "not-staged-yet.dll")
	got, err = fam.locate(params)
	if err != nil {
		t.Fatalf("locate (unstaged library): %v", err)
	}
	if strings.Contains(got.Reason, "forwards to module") || strings.Contains(got.Reason, "could not read") {
		t.Errorf("Reason = %q — a library the operator has not staged yet is not locate's "+
			"question, and must not become a refusal about the library", got.Reason)
	}
}

// TestDllProxyForwardModuleStripsTheKnownExportNameNotADot is the unit
// half of the same check, and it exists because the obvious
// implementation is wrong here: the module name this family forwards to
// CONTAINS dots (basename(genuine)+suffix, e.g. "real.dllbk7xq"), so
// splitting a forwarder string at the first dot reads the module as
// "real" and the check would then refuse every correct proxy. The export
// name is known, so the boundary is known.
func TestDllProxyForwardModuleStripsTheKnownExportNameNotADot(t *testing.T) {
	cases := []struct {
		name, target string
		want         string
		wantOK       bool
	}{
		{"GenuineNamed", "real.dllbk7xq.GenuineNamed", "real.dllbk7xq", true},
		{"_GenuineDecorated@4", "real.dllbk7xq._GenuineDecorated@4", "real.dllbk7xq", true},
		{"", "real.dllbk7xq.#55", "real.dllbk7xq", true},
		{"Foo", "real.Foo", "real", true},
		// Shapes this family cannot decompose: reported as "could not
		// tell", never as a module name it guessed.
		{"Foo", "somethingelse.Bar", "", false},
		{"", "nodotordinal", "", false},
		{"Foo", ".Foo", "", false},
	}
	for _, c := range cases {
		got, ok := dllProxyForwardModule(pegraph.Forward{Name: c.name, Target: c.target})
		if ok != c.wantOK || got != c.want {
			t.Errorf("dllProxyForwardModule(%q, %q) = (%q, %v), want (%q, %v)",
				c.name, c.target, got, ok, c.want, c.wantOK)
		}
	}
}

// TestCopyFileContentsExclusiveRefusesRatherThanTruncating is Important 2's
// own counterfactual, proven directly against copyFileContents rather than
// through applyDllProxyDiscrete's own stat check — the same way
// TestRenameWithoutOverwriteRefusesWhenDestinationExists below proves
// Important 1's fix independent of applyDllProxySlot's stat. A stat-then-
// create pair always has a window something else can win; this proves the
// CREATE ITSELF — O_EXCL — is what actually refuses.
func TestCopyFileContentsExclusiveRefusesRatherThanTruncating(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src.txt")
	dst := filepath.Join(dir, "dst.txt")
	writeDllProxyFixture(t, src, []byte("new content"))
	writeDllProxyFixture(t, dst, []byte("victim"))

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

// TestRenameWithoutOverwriteRefusesWhenDestinationExists is Important 1's
// own counterfactual: os.Rename on Windows calls MoveFileEx with
// MOVEFILE_REPLACE_EXISTING and would silently replace newpath. This
// proves the actual call applyDllProxySlot makes instead — flags=0 — does
// not, independent of any earlier stat-based check that a race or a
// dangling reparse point could fool.
func TestRenameWithoutOverwriteRefusesWhenDestinationExists(t *testing.T) {
	dir := t.TempDir()
	oldpath := filepath.Join(dir, "source.txt")
	newpath := filepath.Join(dir, "dest.txt")
	writeDllProxyFixture(t, oldpath, []byte("mover"))
	writeDllProxyFixture(t, newpath, []byte("victim"))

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

// TestDllProxyApplyNormalisesThePositionItRecords is the Minor fix the
// review folded into this round: Locator is string-matched by Tasks 7/8
// later, so two spellings of one path ("…\001\phantom.dll" and
// "…\001\.\phantom.dll") must not produce two different Locator values.
func TestDllProxyApplyNormalisesThePositionItRecords(t *testing.T) {
	dir := t.TempDir()
	hostBinary := filepath.Join(dir, "host.exe")
	cleanPosition := filepath.Join(dir, "phantom.dll")
	uncleanPosition := dir + `\.\phantom.dll` // Clean(uncleanPosition) == cleanPosition
	library := filepath.Join(t.TempDir(), "proxy.dll")

	stageDllProxyFixture(t, "dllproxy-host-amd64.exe", hostBinary)
	stageDllProxyFixture(t, "dllproxy-stub-amd64.dll", library)

	fam := dllProxyFamily{kind: persistwire.KindDiscrete}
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

// TestDllProxyApplySlotNormalisesGenuineBeforeComputingTheBackupLocator is
// the Minor fix's slot-side counterpart: backup is genuine+suffix, a plain
// string concatenation, so an un-Cleaned genuine must not produce a backup
// path spelled differently than a Cleaned genuine would.
func TestDllProxyApplySlotNormalisesGenuineBeforeComputingTheBackupLocator(t *testing.T) {
	dir := t.TempDir()
	hostBinary := filepath.Join(dir, "host.exe")
	cleanGenuine := filepath.Join(dir, dllProxyFixtureGenuine)
	uncleanGenuine := dir + `\.\` + dllProxyFixtureGenuine // Clean == cleanGenuine
	library := filepath.Join(t.TempDir(), "proxy.dll")
	suffix := dllProxyFixtureSuffix

	stageDllProxyHostAndLibrary(t, hostBinary, library)
	writeDllProxyFixture(t, cleanGenuine, []byte("the genuine library"))

	fam := dllProxyFamily{kind: persistwire.KindSlot}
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
	wantPrevious := wantBackup + "\x00" + dllProxySha256Hex([]byte("the genuine library"))
	if arts[0].Previous != wantPrevious {
		t.Errorf("Previous = %q, want %q (backup computed from the Clean-normalised genuine)", arts[0].Previous, wantPrevious)
	}
	if _, rerr := os.ReadFile(wantBackup); rerr != nil {
		t.Errorf("backup not found at the Clean-normalised path %s: %v", wantBackup, rerr)
	}
}

// TestSameWindowsDirIsCaseInsensitiveAndNormalisesSeparators pins the
// path-comparison decision sameWindowsDir's own doc comment states: case-
// insensitive, and normalised through filepath.Clean before filepath.Dir —
// carried from Task 5's review, which flagged exactly this gap (a UNC path
// and a trailing separator were refused by KindWinPath's own validation,
// but "//server/share", a trailing "/" and a doubled interior separator
// were not) for this task by name.
// ---------------------------------------------------------------------------
// revert (Task 7).
// ---------------------------------------------------------------------------

// TestDllProxyRevertDiscreteDeletesTheLibraryAndIsIdempotent is the
// phantom-position case: nothing but the proxy itself was ever written, so
// reverting means deleting it, and an already-absent proxy (a second
// revert, or one that raced with a manual cleanup) must be success, not an
// error — idempotency, not merely "did not crash".
func TestDllProxyRevertDiscreteDeletesTheLibraryAndIsIdempotent(t *testing.T) {
	dir := t.TempDir()
	position := filepath.Join(dir, "phantom.dll")
	writeDllProxyFixture(t, position, []byte("proxy bytes"))

	fam := dllProxyFamily{kind: persistwire.KindDiscrete}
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

// TestDllProxyRevertSlotRestoresTheGenuineFromTheBackup is the ordinary
// case spec §7.3 calls the strongest property of this whole design: the
// moved-aside original IS the forward target, so reverting means deleting
// the proxy and moving that original back to where the host program loads
// it from.
func TestDllProxyRevertSlotRestoresTheGenuineFromTheBackup(t *testing.T) {
	dir := t.TempDir()
	genuine := filepath.Join(dir, "real.dll")
	backup := genuine + ".bak-abc123"
	writeDllProxyFixture(t, genuine, []byte("proxy bytes")) // the proxy currently occupies position
	writeDllProxyFixture(t, backup, []byte("the genuine library"))

	fam := dllProxyFamily{kind: persistwire.KindSlot}
	art := persistwire.Artefact{
		Kind:            persistwire.KindSlot,
		Locator:         genuine,
		Previous:        backup + "\x00" + dllProxySha256Hex([]byte("the genuine library")),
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

// TestDllProxyRevertSlotStrandsOnAHashMismatchRatherThanRestoring is this
// task's sharpest requirement: a backup that does not hash to what Previous
// recorded is NOT the original, and restoring it anyway would put a file
// that is not the original where the host program loads from, with no way
// to notice. revert must refuse — strand — and leave everything exactly as
// found: deleting the proxy "first" and discovering the mismatch after is
// the half-restore this test exists to catch.
func TestDllProxyRevertSlotStrandsOnAHashMismatchRatherThanRestoring(t *testing.T) {
	dir := t.TempDir()
	genuine := filepath.Join(dir, "real.dll")
	backup := genuine + ".bak"
	writeDllProxyFixture(t, genuine, []byte("proxy bytes"))
	writeDllProxyFixture(t, backup, []byte("tampered content, not the original"))

	fam := dllProxyFamily{kind: persistwire.KindSlot}
	art := persistwire.Artefact{
		Kind:    persistwire.KindSlot,
		Locator: genuine,
		// The hash of what SHOULD be at backup, not what actually is.
		Previous:        backup + "\x00" + dllProxySha256Hex([]byte("the genuine library")),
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

// TestDllProxyRevertSlotStrandsWhenTheBackupIsGone pins the other half of
// the stranding rule: an absent backup is exactly as unsafe to restore from
// as a mismatched one (there is nothing to verify, let alone restore), and
// must leave the proxy in place rather than deleting it with nothing to
// put back.
func TestDllProxyRevertSlotStrandsWhenTheBackupIsGone(t *testing.T) {
	dir := t.TempDir()
	genuine := filepath.Join(dir, "real.dll")
	backup := genuine + ".bak" // never created
	writeDllProxyFixture(t, genuine, []byte("proxy bytes"))

	fam := dllProxyFamily{kind: persistwire.KindSlot}
	art := persistwire.Artefact{
		Kind:            persistwire.KindSlot,
		Locator:         genuine,
		Previous:        backup + "\x00" + dllProxySha256Hex([]byte("the genuine library")),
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

// TestSlotRevertIsIdempotentWhenTheGenuineIsAlreadyBack is this task's own
// test, reproducing the attended-run sequence that motivated it: a
// reconfigure's revert succeeded perfectly on the host (genuine back at
// the position, byte-identical, backup consumed), but the verify
// afterwards could not confirm absence (Task 1's own fix), so a second
// revert was attempted against a ledger row that still thought there was
// something to undo. Before this fix, that second revert refused outright
// — correctly, because blindly deleting what sits at the position would
// have destroyed the genuine library — but left the operator with no way
// to close a row whose revert had, in fact, already succeeded.
func TestSlotRevertIsIdempotentWhenTheGenuineIsAlreadyBack(t *testing.T) {
	t.Run("ReturnsNilAndLeavesTheFileByteUnchanged", func(t *testing.T) {
		dir := t.TempDir()
		genuine := filepath.Join(dir, "real.dll")
		backup := genuine + ".bak" // never created: the earlier revert already consumed it
		genuineContent := []byte("the genuine library, already restored by an earlier revert")
		writeDllProxyFixture(t, genuine, genuineContent)

		before, rerr := os.ReadFile(genuine)
		if rerr != nil {
			t.Fatalf("reading %s before revert: %v", genuine, rerr)
		}

		fam := dllProxyFamily{kind: persistwire.KindSlot}
		art := persistwire.Artefact{
			Kind:            persistwire.KindSlot,
			Locator:         genuine,
			Previous:        backup + "\x00" + dllProxySha256Hex(genuineContent),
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
		genuine := filepath.Join(dir, "real.dll")
		backup := genuine + ".bak"                              // never created
		writeDllProxyFixture(t, genuine, []byte("proxy bytes")) // not the genuine

		fam := dllProxyFamily{kind: persistwire.KindSlot}
		art := persistwire.Artefact{
			Kind:            persistwire.KindSlot,
			Locator:         genuine,
			Previous:        backup + "\x00" + dllProxySha256Hex([]byte("the genuine library")),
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

	// RefusesWhenTheBackupIsGoneAndThePositionCannotBeRead pins the
	// three-state rule directly, the way review of this task's first
	// pass asked for: "could not look" must never be read as "the
	// genuine is already here", even though both leave the SAME
	// statAbsent shape at the backup. Making locator a DIRECTORY forces
	// os.ReadFile to fail with EISDIR unconditionally — unlike a
	// permission-bit trigger (os.Chmod(0)), this one is not bypassed by
	// running as root, so no root-skip is needed for this test to mean
	// anything in every environment it ships to.
	t.Run("RefusesWhenTheBackupIsGoneAndThePositionCannotBeRead", func(t *testing.T) {
		dir := t.TempDir()
		genuine := filepath.Join(dir, "real.dll")
		backup := genuine + ".bak" // never created
		if merr := os.MkdirAll(genuine, 0755); merr != nil {
			t.Fatalf("creating a directory at %s: %v", genuine, merr)
		}

		fam := dllProxyFamily{kind: persistwire.KindSlot}
		art := persistwire.Artefact{
			Kind:            persistwire.KindSlot,
			Locator:         genuine,
			Previous:        backup + "\x00" + dllProxySha256Hex([]byte("the genuine library")),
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

// TestDllProxyRevertRefusesAnArtefactWhoseKindIsNotItsOwn mirrors
// scopeAndNameFromUnitPath's own refusal (persist_apply_linux.go:104-107):
// a dll-proxy-slot artefact handed to the discrete key (or vice versa) must
// never be acted on, because its Previous encoding (or lack of one) belongs
// to a different shape of revert entirely.
func TestDllProxyRevertRefusesAnArtefactWhoseKindIsNotItsOwn(t *testing.T) {
	dir := t.TempDir()
	position := filepath.Join(dir, "phantom.dll")
	writeDllProxyFixture(t, position, []byte("proxy bytes"))

	fam := dllProxyFamily{kind: persistwire.KindDiscrete}
	art := persistwire.Artefact{Kind: persistwire.KindSlot, Locator: position}
	if err := fam.revert(persistwire.Artefacts{art}); err == nil {
		t.Fatal("revert: got nil error, want a refusal (wrong kind)")
	}
	if _, serr := os.Stat(position); serr != nil {
		t.Errorf("position was touched despite the kind mismatch: %v", serr)
	}
}

// TestDllProxyRevertMatchesAPositionSpelledInADifferentCase is Review Focus
// 2's first half: the backup-matches-locator guard must use the same
// equivalence the real Windows loader (and NTFS) use — case-insensitive —
// or a perfectly legitimate artefact whose Locator and Previous happen to
// have been spelled with different casing (both name the SAME real
// directory on disk) would be refused for no host-relevant reason.
func TestDllProxyRevertMatchesAPositionSpelledInADifferentCase(t *testing.T) {
	dir := t.TempDir()
	genuine := filepath.Join(dir, "real.dll")
	backup := genuine + ".bak"
	writeDllProxyFixture(t, genuine, []byte("proxy bytes"))
	writeDllProxyFixture(t, backup, []byte("the genuine library"))

	// Same real directory, deliberately re-spelled in a different case —
	// not a different directory. A case-insensitive filesystem (NTFS)
	// resolves both to the same place.
	locator := filepath.Join(strings.ToUpper(dir), "REAL.DLL")

	fam := dllProxyFamily{kind: persistwire.KindSlot}
	art := persistwire.Artefact{
		Kind:            persistwire.KindSlot,
		Locator:         locator,
		Previous:        backup + "\x00" + dllProxySha256Hex([]byte("the genuine library")),
		PreviousExisted: true,
	}
	if err := fam.revert(persistwire.Artefacts{art}); err != nil {
		t.Fatalf("revert: %v — a differently-cased spelling of the same directory must not be refused", err)
	}
	got, rerr := os.ReadFile(genuine)
	if rerr != nil || string(got) != "the genuine library" {
		t.Errorf("content at %s = %q, err=%v, want the restored genuine library", genuine, got, rerr)
	}
}

// TestDllProxyRevertStillRefusesAGenuinelyDifferentPath is Review Focus 2's
// second half, proven together with the case test above so the comparison
// cannot be satisfied by weakening it into a prefix check: a backup naming
// a file in an entirely different directory than Locator is never this
// family's own backup, whatever case either is spelled in, and must be
// refused — never acted on by renaming an unrelated file onto Locator.
func TestDllProxyRevertStillRefusesAGenuinelyDifferentPath(t *testing.T) {
	dir := t.TempDir()
	otherDir := t.TempDir()
	genuine := filepath.Join(dir, "real.dll")
	backup := genuine + ".bak"
	writeDllProxyFixture(t, genuine, []byte("proxy bytes"))
	writeDllProxyFixture(t, backup, []byte("the genuine library"))

	locator := filepath.Join(otherDir, "real.dll")

	fam := dllProxyFamily{kind: persistwire.KindSlot}
	art := persistwire.Artefact{
		Kind:            persistwire.KindSlot,
		Locator:         locator,
		Previous:        backup + "\x00" + dllProxySha256Hex([]byte("the genuine library")),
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

// TestDllProxyRevertRefusesASiblingFileMasqueradingAsTheBackup is
// Important 2: the first version of the forged-backup guard checked only
// "same directory", which a forger defeats trivially — name ANY file in
// locator's own directory as the backup, pair it with THAT file's own
// genuine sha256 (easy, since the forger is the one naming it), and the
// same-directory check alone cannot tell it apart from a real backup.
// revert would then delete locator and rename the unrelated file onto
// it. The guard must require backup to literally BE locator plus a
// suffix (the only shape apply ever produces), which this sibling is
// not, however genuinely its own hash matches its own content.
func TestDllProxyRevertRefusesASiblingFileMasqueradingAsTheBackup(t *testing.T) {
	dir := t.TempDir()
	genuine := filepath.Join(dir, "real.dll")
	sibling := filepath.Join(dir, "config.dat") // unrelated file, same directory as genuine
	writeDllProxyFixture(t, genuine, []byte("proxy bytes"))
	writeDllProxyFixture(t, sibling, []byte("unrelated config content"))

	fam := dllProxyFamily{kind: persistwire.KindSlot}
	art := persistwire.Artefact{
		Kind:    persistwire.KindSlot,
		Locator: genuine,
		// sibling's own, entirely genuine hash — the attack does not
		// need a wrong hash, it needs the guard to accept the wrong
		// FILE.
		Previous:        sibling + "\x00" + dllProxySha256Hex([]byte("unrelated config content")),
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

// TestDllProxyRevertSlotRestoresEvenWhenTheProxyIsAlreadyGone is Review
// Focus 4's other half, named explicitly by the brief: "revert must still
// restore in that state" (someone deleted the planted library; the
// moved-aside original is still exactly where apply left it). Every
// OTHER revert test in this file creates the proxy first — this is the
// one that proves revert does not depend on it being there, which the
// single-rename fix for Important 1 makes true unconditionally (os.Rename
// creates locator fresh when nothing is there to replace, the same call
// it would otherwise use to replace the proxy).
func TestDllProxyRevertSlotRestoresEvenWhenTheProxyIsAlreadyGone(t *testing.T) {
	dir := t.TempDir()
	genuine := filepath.Join(dir, "real.dll")
	backup := genuine + ".bak"
	writeDllProxyFixture(t, backup, []byte("the genuine library")) // genuine was never (re)created

	fam := dllProxyFamily{kind: persistwire.KindSlot}
	art := persistwire.Artefact{
		Kind:            persistwire.KindSlot,
		Locator:         genuine,
		Previous:        backup + "\x00" + dllProxySha256Hex([]byte("the genuine library")),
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
// verify (Task 7).
// ---------------------------------------------------------------------------

// TestDllProxyVerifyPresentRequiresBothTheLibraryAndTheBackup is spec
// §8.3's own rule: Present means the proxy is at position AND, for slot,
// the backup is still where Previous says — neither alone is enough,
// because neither alone is the fully-installed mechanism. The library at
// genuine is the committed, REAL forwarding fixture
// ("dllproxy-forward-amd64.dll", which forwards to module
// dllProxyFixtureForwardTo) rather than an arbitrary byte string: Present
// requires the forward-target comparison spec §8.2 names as the present
// signal, not merely "is not the genuine"
// (TestSlotVerifyUsesTheRecordedGenuineHash's own
// "a_third_file_that_does_not_forward_to_the_backup..." row pins that an
// arbitrary non-genuine file is Unknown, not Present).
func TestDllProxyVerifyPresentRequiresBothTheLibraryAndTheBackup(t *testing.T) {
	dir := t.TempDir()
	genuine := filepath.Join(dir, dllProxyFixtureGenuine)
	backup := genuine + dllProxyFixtureSuffix
	stageDllProxyFixture(t, "dllproxy-forward-amd64.dll", genuine)
	writeDllProxyFixture(t, backup, []byte("the genuine library"))

	fam := dllProxyFamily{kind: persistwire.KindSlot}
	art := persistwire.Artefact{
		Kind:            persistwire.KindSlot,
		Locator:         genuine,
		Previous:        backup + "\x00" + dllProxySha256Hex([]byte("the genuine library")),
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

// TestDllProxyVerifyReportsUnknownWhenItCouldNotLook pins the three-state
// discipline every review in this plan has found collapsed somewhere
// fresh: a stat that fails for a reason OTHER than "not there" must not be
// read as "it is gone". A NUL byte makes os.Stat refuse the path outright
// (Go's own path validation, not an OS-specific permission mechanism this
// darwin build host could not exercise for a windows-only probe anyway) —
// a portable way to force exactly that branch.
func TestDllProxyVerifyReportsUnknownWhenItCouldNotLook(t *testing.T) {
	dir := t.TempDir()
	genuine := filepath.Join(dir, "real.dll")
	backup := genuine + ".bak"
	writeDllProxyFixture(t, genuine, []byte("proxy bytes"))
	writeDllProxyFixture(t, backup, []byte("the genuine library"))

	fam := dllProxyFamily{kind: persistwire.KindSlot}
	art := persistwire.Artefact{
		Kind:            persistwire.KindSlot,
		Locator:         genuine + "\x00",
		Previous:        backup + "\x00" + dllProxySha256Hex([]byte("the genuine library")),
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

// TestDllProxyVerifyWithNoArtefactsIsUnknownAndAnError is the global
// three-state rule stated by name: len(arts) == 0 is (Unknown, error),
// mirroring persist_apply_linux.go:134-136 — nothing was examined, so
// nothing was confirmed either way, and that must surface as an error, not
// a silent Unknown a caller could mistake for a completed probe.
func TestDllProxyVerifyWithNoArtefactsIsUnknownAndAnError(t *testing.T) {
	fam := dllProxyFamily{kind: persistwire.KindSlot}
	verdict, err := fam.verify(nil)
	if err == nil {
		t.Fatal("verify: got nil error for an empty descriptor, want one — nothing was examined")
	}
	if verdict != persistwire.VerdictUnknown {
		t.Errorf("verdict = %q, want %q", verdict, persistwire.VerdictUnknown)
	}
}

// TestDllProxyVerifyProxyGoneButBackupPresentIsNotAbsent is Review Focus 4:
// someone deleted the planted library, but the moved-aside original is
// still exactly where apply left it — the host is still modified (the
// genuine library is still renamed aside), so Absent would tell the ledger
// a lie and let a row be dropped that still needs a revert. The honest
// verdict is Unknown.
func TestDllProxyVerifyProxyGoneButBackupPresentIsNotAbsent(t *testing.T) {
	dir := t.TempDir()
	genuine := filepath.Join(dir, "real.dll")
	backup := genuine + ".bak"
	writeDllProxyFixture(t, backup, []byte("the genuine library")) // the proxy itself was never (re)created

	fam := dllProxyFamily{kind: persistwire.KindSlot}
	art := persistwire.Artefact{
		Kind:            persistwire.KindSlot,
		Locator:         genuine,
		Previous:        backup + "\x00" + dllProxySha256Hex([]byte("the genuine library")),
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
// table. dllProxySlotBackup already decodes the genuine library's own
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
// Row 1 is built from a REAL forwarding library (the committed
// "dllproxy-forward-amd64.dll" fixture), not an arbitrary byte string:
// Present requires the forward-target comparison spec §8.2 names as the
// present signal — the library at the position genuinely forwards to
// basename(backup) — not merely "is not the genuine". Row 7 is the proof
// that comparison is load-bearing: the identical third-party, non-
// forwarding content from row 6, but with the backup present, where the
// earlier "not the genuine" test alone would have reported Present about
// a file this install never touched.
//
// Row 8 renames what was "position_unreadable_is_Unknown": that name
// described a path os.Stat itself refuses (a NUL in the base name),
// which short-circuits at statPathOutcome and never reaches
// dllProxySlotBackup or os.ReadFile at all — it does not exercise the
// os.ReadFile failure branch inside the loop. Row 9 is the row that
// does: a real file, stat-present, made unreadable with chmod 0 after
// writing, so the read itself — not the stat — is what fails. Its
// Previous deliberately records emptyHash (sha256 of zero bytes), not
// genuineHash: that is what makes a collapsed implementation (one that
// treats the read failure as "empty bytes" instead of refusing to
// answer) observably wrong — it would compute a false hash MATCH against
// this engineered value and report Absent — rather than coincidentally
// still landing on Unknown by a different path.
//
// THIS FILE CANNOT EXECUTE on the darwin console these tests were last
// run from; it is checked by go build/go vet under GOOS=windows and by
// construction against the identical, executed darwin twin
// (persist_apply_dylibproxy_darwin_test.go) only.
func TestSlotVerifyUsesTheRecordedGenuineHash(t *testing.T) {
	genuineContent := []byte("the genuine library")
	genuineHash := dllProxySha256Hex(genuineContent)
	thirdPartyContent := []byte("a third party's own, unrelated file")
	// emptyHash is sha256 of zero bytes — see the row 9 comment above for
	// why Previous records this, not genuineHash, for the read-denied
	// row.
	emptyHash := dllProxySha256Hex(nil)

	stageGenuine := func(t *testing.T, genuine, backup string) {
		writeDllProxyFixture(t, genuine, genuineContent)
	}
	stageThirdParty := func(t *testing.T, genuine, backup string) {
		writeDllProxyFixture(t, genuine, thirdPartyContent)
	}
	// stageForwardingProxy stages the committed, REAL forwarding proxy
	// fixture — which forwards to module dllProxyFixtureForwardTo
	// ("real.dllbk7xq") — at genuine. For the forward-target comparison
	// inside verify to find a genuine match, this row's genuine/backup
	// must spell exactly dllProxyFixtureGenuine/dllProxyFixtureSuffix,
	// which the per-case dir/genuine/backup setup below provides.
	stageForwardingProxy := func(t *testing.T, genuine, backup string) {
		stageDllProxyFixture(t, "dllproxy-forward-amd64.dll", genuine)
	}

	cases := []struct {
		name          string
		stage         func(t *testing.T, genuine, backup string) // nil means nothing at the position
		unstattable   bool                                       // NUL-in-basename: os.Stat itself refuses the path
		readDenied    bool                                       // stat succeeds, os.ReadFile is denied (chmod 0)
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
			genuine := filepath.Join(dir, dllProxyFixtureGenuine)
			backup := genuine + dllProxyFixtureSuffix

			locator := genuine
			if tc.unstattable {
				locator = genuine + "\x00"
			} else if tc.stage != nil {
				tc.stage(t, genuine, backup)
			}
			if tc.readDenied {
				if cerr := os.Chmod(genuine, 0); cerr != nil {
					t.Fatalf("chmod 0 on %s: %v", genuine, cerr)
				}
				t.Cleanup(func() { os.Chmod(genuine, 0644) })
			}
			if tc.backupPresent {
				writeDllProxyFixture(t, backup, genuineContent)
			}

			wantHash := genuineHash
			if tc.previousHash != "" {
				wantHash = tc.previousHash
			}
			fam := dllProxyFamily{kind: persistwire.KindSlot}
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

// ---------------------------------------------------------------------------
// locate (Task 8).
// ---------------------------------------------------------------------------

// TestDllProxyLocateDiscreteReportsOccupiedWhenSomethingIsAtThePosition is
// the discrete row's own occupancy question (spec §8.3): the discrete key
// only ever installs into a phantom position, so anything already sitting
// at position is a genuine collision.
func TestDllProxyLocateDiscreteReportsOccupiedWhenSomethingIsAtThePosition(t *testing.T) {
	dir := t.TempDir()
	hostBinary := filepath.Join(dir, "host.exe")
	position := filepath.Join(dir, "phantom.dll")
	writeDllProxyFixture(t, hostBinary, []byte("host"))
	writeDllProxyFixture(t, position, []byte("a third party's own library"))

	fam := dllProxyFamily{kind: persistwire.KindDiscrete}
	res, err := fam.locate(map[string]string{"position": position, "host-binary": hostBinary})
	if err != nil {
		t.Fatalf("locate: %v", err)
	}
	if !res.Occupied {
		t.Error("Occupied = false, want true — something already sits at position")
	}
	if !res.Feasible {
		t.Errorf("Feasible = false, want true — the directory is writable (Reason: %s)", res.Reason)
	}
}

// TestDllProxyLocateSlotExpectsThePositionOccupiedAndChecksTheBackupNameInstead
// is the whole point of the two-key split: for the slot row, the genuine
// library is SUPPOSED to be at position already — that is the replacement
// case's own precondition, not a refusal — so Occupied must answer about
// the BACKUP name instead, and must come back free here even though
// position itself is (correctly) occupied by the genuine library.
func TestDllProxyLocateSlotExpectsThePositionOccupiedAndChecksTheBackupNameInstead(t *testing.T) {
	dir := t.TempDir()
	hostBinary := filepath.Join(dir, "host.exe")
	genuine := filepath.Join(dir, "real.dll")
	position := genuine
	suffix := ".bak-xyz"
	writeDllProxyFixture(t, hostBinary, []byte("host"))
	writeDllProxyFixture(t, genuine, []byte("the genuine library")) // position IS occupied, on purpose

	fam := dllProxyFamily{kind: persistwire.KindSlot}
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
			"expected precondition, not a collision; the backup name %s is free (Reason: %s)", genuine+suffix, res.Reason)
	}
	if !res.Feasible {
		t.Errorf("Feasible = false, want true (Reason: %s)", res.Reason)
	}
}

// TestDllProxyLocateNamesTheCollidingLocatorInItsReason is R77's own
// requirement (withOccupiedLocator, persist_apply.go:541-557): when Occupied
// is true for an actual match, Reason must name WHICH locator collided —
// position for the discrete row, the backup name (never position) for the
// slot row, since that is the locator the slot row actually asks about.
func TestDllProxyLocateNamesTheCollidingLocatorInItsReason(t *testing.T) {
	t.Run("discrete names position", func(t *testing.T) {
		dir := t.TempDir()
		hostBinary := filepath.Join(dir, "host.exe")
		position := filepath.Join(dir, "phantom.dll")
		writeDllProxyFixture(t, hostBinary, []byte("host"))
		writeDllProxyFixture(t, position, []byte("a third party's own library"))

		fam := dllProxyFamily{kind: persistwire.KindDiscrete}
		res, err := fam.locate(map[string]string{"position": position, "host-binary": hostBinary})
		if err != nil {
			t.Fatalf("locate: %v", err)
		}
		if !strings.Contains(res.Reason, position) {
			t.Errorf("Reason = %q, want it to name the colliding locator %s", res.Reason, position)
		}
	})

	t.Run("slot names the backup, not position", func(t *testing.T) {
		dir := t.TempDir()
		hostBinary := filepath.Join(dir, "host.exe")
		genuine := filepath.Join(dir, "real.dll")
		position := genuine
		suffix := ".bak-taken"
		backup := genuine + suffix
		writeDllProxyFixture(t, hostBinary, []byte("host"))
		writeDllProxyFixture(t, genuine, []byte("the genuine library"))
		writeDllProxyFixture(t, backup, []byte("something already living at the backup name"))

		fam := dllProxyFamily{kind: persistwire.KindSlot}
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
		// backup is position+suffix, so Reason naming the backup ALWAYS
		// contains position too, as a prefix of that same substring — a
		// plain strings.Contains(res.Reason, position) check (even guarded
		// by "position != backup", which is true by construction here and
		// so guards nothing) would fail for every correct implementation,
		// not just a wrong one. Removing the backup's own occurrences
		// first expresses the actual intent: position must not be named as
		// a LOCATOR IN ITS OWN RIGHT, independent of being a substring of
		// the backup name this row actually asks about.
		if strings.Contains(strings.ReplaceAll(res.Reason, backup, ""), position) {
			t.Errorf("Reason = %q named position %s on its own, not merely as part of the backup name — "+
				"the slot row's own occupancy question is about the backup, not position", res.Reason, position)
		}
	})
}

// TestDllProxyLocateReportsOccupiedWhenTheCheckCouldNotRun is the house
// rule stated by name (persist_apply_linux.go:254-265): an occupancy
// check that could not run must report Occupied: true with a reason
// saying so, never Occupied: false — a false "free" would let install
// proceed over something this probe simply failed to see. A NUL byte in
// the locator's own base name forces os.Stat to fail for a reason OTHER
// than "not there" (Go's own path validation — not an OS permission
// mechanism this darwin build host could exercise for a windows-only
// probe anyway), the same portable trick TestDllProxyVerifyReportsUnknown
// WhenItCouldNotLook (Task 7) already uses. It is appended to the base
// name rather than used as the whole locator so the directory half of the
// path still agrees with host-binary's own directory and the earlier
// sameWindowsDir refusal does not fire first.
func TestDllProxyLocateReportsOccupiedWhenTheCheckCouldNotRun(t *testing.T) {
	dir := t.TempDir()
	hostBinary := filepath.Join(dir, "host.exe")
	position := filepath.Join(dir, "phantom.dll\x00")
	writeDllProxyFixture(t, hostBinary, []byte("host"))

	fam := dllProxyFamily{kind: persistwire.KindDiscrete}
	res, err := fam.locate(map[string]string{"position": position, "host-binary": hostBinary})
	if err != nil {
		t.Fatalf("locate: %v, want nil — a probe that could not look is a complete answer, not a failed call", err)
	}
	if !res.Occupied {
		t.Error("Occupied = false, want true — the check could not run, and that must refuse conservatively")
	}
	if !strings.Contains(res.Reason, "could not determine") {
		t.Errorf("Reason = %q, want it to say the check could not run", res.Reason)
	}
}

// TestDllProxyLocateInfeasibleWhenTheDirectoryIsNotWritable forces a
// genuine, privilege-independent infeasibility: a FILE sitting where a
// DIRECTORY component of position is expected. No file can ever be
// created "inside" a plain file regardless of which account runs this
// probe, which is what makes this deterministic on a CI runner whose
// exact ACL/privilege state is not something this test controls — unlike
// an ACL-denial, which depends on the account the Windows test runner
// happens to use.
func TestDllProxyLocateInfeasibleWhenTheDirectoryIsNotWritable(t *testing.T) {
	dir := t.TempDir()
	blocker := filepath.Join(dir, "blocker") // a FILE, not a directory
	writeDllProxyFixture(t, blocker, []byte("not a directory"))

	hostBinary := filepath.Join(blocker, "host.exe")
	position := filepath.Join(blocker, "phantom.dll")

	fam := dllProxyFamily{kind: persistwire.KindDiscrete}
	res, err := fam.locate(map[string]string{"position": position, "host-binary": hostBinary})
	if err != nil {
		t.Fatalf("locate: %v", err)
	}
	if res.Feasible {
		t.Errorf("Feasible = true, want false — %s is a file, not a directory, so nothing can be "+
			"created inside it (Reason: %s)", blocker, res.Reason)
	}
}

// ---------------------------------------------------------------------------
// scan (Task 8, continued). Reusing pkg/dllhunt.TriggerDirectories means
// these tests exercise the REAL trigger enumeration (real registry reads)
// rather than a mock of one, the same way every other test in this file
// exercises the real filesystem rather than a stub of os.Stat/os.Rename.
// The one piece of host state they create — a value under the CURRENT
// USER's own Run key — needs no admin, is cleaned up in t.Cleanup, and is
// exactly one of the real trigger sources dllhunt already enumerates for
// its own --target fallback (see pkg/dllhunt's own
// TestTriggerDirectoriesReturnsTheParentOfATargetWithNoMatchingTrigger,
// which uses the SAME --target fallback instead, since it can control
// Options directly; this file cannot, because dllProxyFamily.scan takes
// no params at all — spec §8.5's own scan is parameterless by design).
// ---------------------------------------------------------------------------

// dllProxyFibratusServiceName is the Windows service name a real EDR
// (Fibratus) was found registered under on the one real host this project
// has ever been tested against. See dllProxyRequireRegistryRunKeyWrite for
// why this specific, named check exists rather than a blanket "always
// skip" default.
const dllProxyFibratusServiceName = "fibratus"

// dllProxyForceRegistryRunKeyTestsEnv, set to any non-empty value, runs the
// registry-writing scan tests even though dllProxyFibratusServiceName looks
// like it is running — for an operator who has already excluded this test
// binary in their EDR's own policy and wants the real coverage back.
const dllProxyForceRegistryRunKeyTestsEnv = "RD_FORCE_REGISTRY_RUN_KEY_TESTS"

// dllProxySkipRegistryRunKeyTestsEnv, set to any non-empty value, skips the
// registry-writing scan tests unconditionally — a manual safety valve for a
// host running a DIFFERENT EDR with the same kill-on-write symptom that the
// Fibratus-by-name check below does not recognise.
const dllProxySkipRegistryRunKeyTestsEnv = "RD_SKIP_REGISTRY_RUN_KEY_TESTS"

// detectRunningService reports whether the named Windows service exists
// AND is currently running, using only SC_MANAGER_CONNECT /
// SERVICE_QUERY_STATUS — the same two rights `sc query <name>` itself
// needs, no elevation required. A service that does not exist, or exists
// but is stopped, both report false: this answers "is it watching right
// now", not "was it ever installed". Any failure to even ask (no SCM
// access, for instance) also reports false rather than panicking — this is
// a best-effort safety check, not something this test suite depends on for
// correctness, and a false negative here only costs the skip, never
// correctness of what runs.
func detectRunningService(name string) bool {
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return false
	}
	defer windows.CloseServiceHandle(scm)

	namePtr, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return false
	}
	svc, err := windows.OpenService(scm, namePtr, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return false
	}
	defer windows.CloseServiceHandle(svc)

	var status windows.SERVICE_STATUS
	if err := windows.QueryServiceStatus(svc, &status); err != nil {
		return false
	}
	return status.CurrentState == windows.SERVICE_RUNNING
}

// dllProxyRequireRegistryRunKeyWrite must be called BEFORE any test in this
// file writes a real HKCU\...\Run value — dllProxyScanRunKeyFixture is the
// only such write, and calls this first, before registry.CreateKey.
//
// MEASURED, not hypothetical: on a real Windows 11 ARM64 host,
// TestDllProxyScanFindsAMarkedLibraryInATriggerDerivedDirectory printed
// "=== RUN" and then the whole test process DIED — 2.65s, exit 1, nothing
// on stderr, no FAIL line — taking the four tests scheduled after it in
// this file down too, since none of them ever got a chance to run either.
// Fibratus (an EDR that appears nowhere else in this project's records)
// logged Application event 12778 in the same second: rule "Script
// interpreter host or untrusted process persistence", T1547.001, naming
// this test's own RegSetValue call via the callstack
// p3_command.test.exe!RegSetValueExW and the path
// HKEY_USERS\...\Run\rdtest-dllproxy-scan-*. Decided by A/B, not by
// inference: `Stop-Service Fibratus` made the SAME test pass in 2.24s; the
// service was restarted and verified Running afterward. Full detail is in
// .claude/memories/build-and-test.md — read it before doubting this
// comment.
//
// Because the process is KILLED, not merely slow or wrong, there is no
// "write it, then catch a failure and skip" available: t.Skip, recover(),
// and any defer all require the goroutine that would run them to still be
// alive after the write, and on the measured host it was not. The only
// point left where this test still has a choice is the instant BEFORE the
// write — exactly where this function is called from.
//
// Default behaviour RUNS the test: Fibratus is one specific, named product
// observed on one specific host, not a universal property of Windows, and
// the CI job this test belongs to (test-windows) has never executed even
// once on this branch (`git branch -r --contains HEAD` is empty) — if this
// function defaulted to skipping, this project's very first real run of
// that job would skip this coverage silently, forever, since nothing sets
// an opt-in environment variable inside .github/workflows/ci.yml (out of
// scope for this fix; see the review it answers). Detection is by name,
// checked fresh on every call, never cached, so a Fibratus install or
// uninstall between tests in the same run is still honoured correctly.
func dllProxyRequireRegistryRunKeyWrite(t *testing.T) {
	t.Helper()
	const missingCoverage = "scan's real (unmocked) runKeyTargets trigger-directory enumeration, " +
		"and ruling R48's partial-failure rule (a bad file alongside a good hit, both reported together), " +
		"are NOT exercised this run"

	if os.Getenv(dllProxySkipRegistryRunKeyTestsEnv) != "" {
		t.Skipf("skipping: %s is set. Missing coverage: %s.",
			dllProxySkipRegistryRunKeyTestsEnv, missingCoverage)
		return
	}
	if os.Getenv(dllProxyForceRegistryRunKeyTestsEnv) != "" {
		return
	}
	if detectRunningService(dllProxyFibratusServiceName) {
		t.Skipf("skipping: the %q Windows service is running on this host. On a real host, that "+
			"service (Fibratus EDR) has been observed KILLING this exact test process the instant it "+
			"writes a real HKCU\\...\\Run value — Application event 12778, rule \"Script interpreter "+
			"host or untrusted process persistence\" (T1547.001); see .claude/memories/build-and-test.md "+
			"for the full A/B finding. Set %s=1 to run anyway (e.g. after excluding this test binary in "+
			"Fibratus's own policy). Missing coverage: %s.",
			dllProxyFibratusServiceName, dllProxyForceRegistryRunKeyTestsEnv, missingCoverage)
	}
}

// dllProxyScanRunKeyNamePrimary and dllProxyScanRunKeyNameSecondary are
// the ENTIRE, fixed set of names dllProxyScanRunKeyFixture will ever
// write under HKCU\...\Run — two because
// TestDllProxyScanReturnsHitsAlongsideAPartialFailure needs two live
// values open at once (one per trigger-derived directory), never because
// either name varies.
//
// Task 8b (2026-11-09). The lab host's own inventory found SIX
// `rdtest-dllproxy-scan-<unixnano>` values sitting in this Run key, one
// per attended run, each pointing at a %TEMP% host.exe that no longer
// existed. The cause: the name used to be
// fmt.Sprintf("rdtest-dllproxy-scan-%d", time.Now().UnixNano()), and
// Fibratus (see dllProxyRequireRegistryRunKeyWrite's own comment) kills
// this test process the instant the value is written — before the
// t.Cleanup registered below ever gets a chance to run. t.Cleanup is a
// guarantee for a process that survives; it is not a guarantee for one
// that is killed, and a per-run unixnano suffix guaranteed that every
// killed run leaked a BRAND NEW name nothing would ever match again, so
// the leaks could only accumulate.
//
// A fixed name inverts that: dllProxyScanRunKeyFixture deletes whatever
// already sits under its own fixed name BEFORE writing a new value, so a
// killed run's leak is cleaned up by the NEXT run's setup, not by the
// dead run's own teardown. The cost, stated rather than hidden: two
// concurrent test runs on the same host would collide on the same name —
// a visible failure, not a silent accumulating leak — and `go test` does
// not run two copies of this package against one registry hive anyway.
//
// WHAT THIS FIX DOES NOT DO, stated so Task 12 (and the memory file it
// reads) does not read "clean" as "fixed": the six LEGACY
// `rdtest-dllproxy-scan-<unixnano>` values the operator already found
// and removed by hand are not matched by this fixed-name scheme and
// never will be — their names are frozen at whatever UnixNano() returned
// the instant each of those six runs wrote them, and nothing in this
// fixture, old or new, will ever generate or look for those exact
// strings again. If a SEVENTH legacy-shaped value ever turns up, it is
// not this fix failing; it predates this fix and needs the same by-hand
// removal the operator already did for the first six.
const (
	dllProxyScanRunKeyNamePrimary   = "rdtest-dllproxy-scan-primary"
	dllProxyScanRunKeyNameSecondary = "rdtest-dllproxy-scan-secondary"
)

// dllProxyScanRunKeyFixture points a real, per-user Run value (named
// name, which the caller must pick from
// dllProxyScanRunKeyNamePrimary/Secondary above — see that const block's
// own comment for why the name is fixed rather than generated) at path,
// so pkg/dllhunt's real (unmocked) runKeyTargets enumeration reaches it.
//
// It removes any value already sitting under name BEFORE writing — the
// teardown a killed earlier run never got to run, performed here instead
// — and ALSO removes it via t.Cleanup when this process does survive to
// the end of the test, exactly like t.TempDir() cleaning up its own
// directory. Corrected claim (review round 2 traced the actual
// mechanics): it is the FIXED NAME that is load-bearing —
// SetStringValue overwrites whatever already sits under the same name
// regardless, so a killed run's leak would be replaced on the very next
// write even without the delete. The delete is belt-and-braces on top
// of that: it makes the key briefly ABSENT between runs rather than
// merely overwritten, which is what lets the Task 12 verification below
// read "no rdtest-* value" as meaning the fix is working, not "the old
// one happens to still be there with new content".
func dllProxyScanRunKeyFixture(t *testing.T, name, path string) {
	t.Helper()
	dllProxyRequireRegistryRunKeyWrite(t)
	const keyPath = `Software\Microsoft\Windows\CurrentVersion\Run`
	k, _, err := registry.CreateKey(registry.CURRENT_USER, keyPath, registry.SET_VALUE)
	if err != nil {
		t.Fatalf("opening HKCU Run key: %v", err)
	}
	// On the way IN: whatever this fixed name already holds is a leak
	// from a run this host killed before its own t.Cleanup could act —
	// or simply this fixture's previous call within the same process.
	// Either way it is removed before the new value lands. absent
	// (registry.ErrNotExist) is the ordinary, expected case — a fresh
	// run or a process that survived its own t.Cleanup — and is not
	// logged; any OTHER error is surfaced, because that distinguishes
	// "nothing was there" from "a real failure trying to find out".
	if derr := k.DeleteValue(name); derr != nil && derr != registry.ErrNotExist {
		t.Logf("deleting any existing value under %s before writing: %v", name, derr)
	}
	werr := k.SetStringValue(name, path)
	k.Close()
	if werr != nil {
		t.Fatalf("writing HKCU Run value %s: %v", name, werr)
	}
	t.Cleanup(func() {
		k2, err := registry.OpenKey(registry.CURRENT_USER, keyPath, registry.SET_VALUE)
		if err != nil {
			return
		}
		k2.DeleteValue(name)
		k2.Close()
	})
}

const (
	dllProxyFixtureFileAlign    = 0x200
	dllProxyFixtureSectionAlign = 0x1000
	dllProxyFixtureHeaderSize   = 0x200
	dllProxyFixtureImageBase64  = 0x180000000
)

// buildDllProxyTestPE returns the bytes of a minimal, structurally valid
// PE32+ DLL carrying a named section called sectionName holding payload
// (NUL-padded to the file-alignment boundary, mirroring the trailing NUL a
// C string literal gets in the real stub — pkg/proxylib/csrc/stub_windows.c's
// own `static const char rd_proxy_marker[] = RD_PROXY_MARKER;`) — just
// enough for debug/pe.Open and Section.Data() to read it back, which is
// all this family's own scan ever does with a library it finds (it never
// loads one, never resolves an import, never checks a signature).
//
// The layout mirrors pkg/dllhunt's own buildProbeDLL (pkg/dllhunt/
// probe_dll.go) — reimplemented independently here, extended to two
// sections, rather than imported: that function is unexported (it is
// pkg/dllhunt's own private fixture for a different purpose — asking the
// real loader a question — not a public PE-builder), and pkg/dllhunt is
// already imported by the PRODUCTION half of this file for an unrelated,
// single, deliberate reason (dllhunt.TriggerDirectories). Reaching into it
// a second time for an unrelated private test helper would blur that one
// import into "whatever else happened to be convenient", which is the
// kind of import-boundary drift this plan's reviews have flagged before.
// Emitting PE bytes by hand needs no Windows and no cgo/zig toolchain —
// the same reason pkg/dllhunt's own probe and pkg/pegraph's own test
// fixtures are built this way rather than compiled.
func buildDllProxyTestPE(t *testing.T, sectionName string, payload []byte) []byte {
	t.Helper()
	if len(sectionName) == 0 || len(sectionName) > 8 {
		t.Fatalf("section name %q must be 1-8 bytes for a single IMAGE_SECTION_HEADER.Name field", sectionName)
	}

	buf := make([]byte, 0, 0x1000)
	w := func(b []byte) { buf = append(buf, b...) }

	// IMAGE_DOS_HEADER
	dos := make([]byte, 0x40)
	copy(dos[0:], "MZ")
	binary.LittleEndian.PutUint32(dos[0x3C:], 0x40) // e_lfanew
	w(dos)

	// IMAGE_NT_HEADERS
	w([]byte("PE\x00\x00"))

	fh := make([]byte, 20)
	binary.LittleEndian.PutUint16(fh[0:], 0x8664) // AMD64 — arbitrary; debug/pe does not execute this
	binary.LittleEndian.PutUint16(fh[2:], 2)      // NumberOfSections: .text + the marker section
	const optSize = 0xF0                          // IMAGE_OPTIONAL_HEADER64 + 16 data directories
	binary.LittleEndian.PutUint16(fh[16:], optSize)
	binary.LittleEndian.PutUint16(fh[18:], 0x2000|0x0020|0x0002) // DLL | LARGE_ADDRESS_AWARE | EXECUTABLE_IMAGE
	w(fh)

	opt := make([]byte, optSize)
	binary.LittleEndian.PutUint16(opt[0:], 0x20B) // PE32+
	opt[2] = 14
	binary.LittleEndian.PutUint32(opt[4:], dllProxyFixtureFileAlign)
	binary.LittleEndian.PutUint32(opt[20:], dllProxyFixtureSectionAlign)
	binary.LittleEndian.PutUint64(opt[24:], dllProxyFixtureImageBase64)
	binary.LittleEndian.PutUint32(opt[32:], dllProxyFixtureSectionAlign)
	binary.LittleEndian.PutUint32(opt[36:], dllProxyFixtureFileAlign)
	binary.LittleEndian.PutUint16(opt[40:], 6)
	binary.LittleEndian.PutUint16(opt[48:], 6)
	binary.LittleEndian.PutUint32(opt[56:], dllProxyFixtureSectionAlign*3) // SizeOfImage
	binary.LittleEndian.PutUint32(opt[60:], dllProxyFixtureHeaderSize)     // SizeOfHeaders
	binary.LittleEndian.PutUint16(opt[68:], 3)                             // Subsystem: CONSOLE
	binary.LittleEndian.PutUint16(opt[70:], 0x0040|0x0100)
	binary.LittleEndian.PutUint64(opt[72:], 0x100000)
	binary.LittleEndian.PutUint64(opt[80:], 0x1000)
	binary.LittleEndian.PutUint64(opt[88:], 0x100000)
	binary.LittleEndian.PutUint64(opt[96:], 0x1000)
	binary.LittleEndian.PutUint32(opt[108:], 16) // NumberOfRvaAndSizes
	w(opt)

	textSize := dllProxyFixtureFileAlign
	markerRaw := len(payload) + 1 // +1 for the trailing NUL, matching the real stub's C string
	markerPadded := ((markerRaw + dllProxyFixtureFileAlign - 1) / dllProxyFixtureFileAlign) * dllProxyFixtureFileAlign
	if markerPadded == 0 {
		markerPadded = dllProxyFixtureFileAlign
	}

	textHeader := make([]byte, 40)
	copy(textHeader[0:8], ".text\x00\x00\x00")
	binary.LittleEndian.PutUint32(textHeader[8:], uint32(textSize))
	binary.LittleEndian.PutUint32(textHeader[12:], dllProxyFixtureSectionAlign)
	binary.LittleEndian.PutUint32(textHeader[16:], uint32(textSize))
	binary.LittleEndian.PutUint32(textHeader[20:], dllProxyFixtureHeaderSize)
	binary.LittleEndian.PutUint32(textHeader[36:], 0x00000020|0x20000000|0x40000000) // CNT_CODE | MEM_EXECUTE | MEM_READ
	w(textHeader)

	var nameField [8]byte
	copy(nameField[:], sectionName)
	markerHeader := make([]byte, 40)
	copy(markerHeader[0:8], nameField[:])
	binary.LittleEndian.PutUint32(markerHeader[8:], uint32(markerPadded))
	binary.LittleEndian.PutUint32(markerHeader[12:], dllProxyFixtureSectionAlign*2)
	binary.LittleEndian.PutUint32(markerHeader[16:], uint32(markerPadded))
	binary.LittleEndian.PutUint32(markerHeader[20:], uint32(dllProxyFixtureHeaderSize+textSize))
	binary.LittleEndian.PutUint32(markerHeader[36:], 0x40000040) // CNT_INITIALIZED_DATA | MEM_READ
	w(markerHeader)

	for len(buf) < dllProxyFixtureHeaderSize {
		buf = append(buf, 0)
	}
	buf = append(buf, make([]byte, textSize)...)
	markerData := make([]byte, markerPadded)
	copy(markerData, payload)
	buf = append(buf, markerData...)

	return buf
}

// TestDllProxyScanFindsAMarkedLibraryInATriggerDerivedDirectory is the
// ordinary case: a library carrying the engagement marker sits in a
// directory a real trigger (here, a per-user Run key) reaches, and scan
// finds it with the marker intact.
func TestDllProxyScanFindsAMarkedLibraryInATriggerDerivedDirectory(t *testing.T) {
	dir := t.TempDir()
	host := filepath.Join(dir, "host.exe")
	writeDllProxyFixture(t, host, []byte("host"))
	dllProxyScanRunKeyFixture(t, dllProxyScanRunKeyNamePrimary, host)

	marked := filepath.Join(dir, "proxy.dll")
	writeDllProxyFixture(t, marked, buildDllProxyTestPE(t, dllProxyMarkerSection, []byte("deadbeefdeadbeef")))
	// A well-formed PE with NO marker section, in the same directory:
	// the final review's Important 2 — scan used to emit a hit for this
	// too, and on a real host the trigger set includes
	// C:\Windows\System32, so the operator's findings view filled with
	// Microsoft's own libraries classified as unknown-third-party.
	// Asserting only the positive would pass on a scan that emits
	// everything.
	unmarked := filepath.Join(dir, "someone-elses.dll")
	writeDllProxyFixture(t, unmarked, buildDllProxyTestPE(t, ".rdata", []byte("no marker here")))

	fam := dllProxyFamily{kind: persistwire.KindDiscrete}
	hits, err := fam.scan()
	// Not t.Fatalf on err != nil: scan's error channel aggregates every
	// enumeration problem the whole TRIGGER SET produces — an unreadable
	// or unparsable task definition anywhere under %WINDIR%\System32\
	// Tasks, an unreadable services hive, an unreadable directory or
	// unparsable .dll anywhere else a trigger reaches — none of which
	// this test controls, and R48 (which this family implements
	// correctly) says exactly that a non-nil error coexists with good
	// hits. Failing here on ANY error would assert something about the
	// runner's own machine state, not about scan's behaviour; t.Logf
	// keeps that information visible without making the gate depend on
	// it, the same discipline tests 2 and 3 below already hold.
	if err != nil {
		t.Logf("scan returned a non-fatal error alongside its hits: %v", err)
	}
	var found, sawUnmarked bool
	for _, h := range hits {
		switch h.Locator {
		case marked:
			found = true
			if h.Marker != "deadbeefdeadbeef" {
				t.Errorf("Marker = %q, want %q", h.Marker, "deadbeefdeadbeef")
			}
		case unmarked:
			sawUnmarked = true
		}
		if h.Marker == "" {
			t.Errorf("scan emitted %s with no marker — a marker-less hit is exactly what this "+
				"filter exists to stop producing, because discover can only ever classify it as "+
				"unknown-third-party", h.Locator)
		}
	}
	if !found {
		t.Errorf("scan did not report %s among its hits (got %d hits)", marked, len(hits))
	}
	if sawUnmarked {
		t.Errorf("scan reported the unmarked third-party library %s", unmarked)
	}
}

// TestDllProxyScanReportsAnUnreadableFileAsAProblemNotAnAbsence pins the
// three-state rule this plan's reviews keep finding collapsed somewhere
// fresh: a .dll that cannot be parsed as a PE at all (locked, truncated,
// or simply not a PE) is NOT the same fact as "a library with no marker".
// It must surface as a problem, and the hit must still be reported (the
// locator is real) rather than silently vanishing.
func TestDllProxyScanReportsAnUnreadableFileAsAProblemNotAnAbsence(t *testing.T) {
	dir := t.TempDir()
	host := filepath.Join(dir, "host.exe")
	writeDllProxyFixture(t, host, []byte("host"))
	dllProxyScanRunKeyFixture(t, dllProxyScanRunKeyNamePrimary, host)

	bad := filepath.Join(dir, "corrupt.dll")
	writeDllProxyFixture(t, bad, []byte("this is not a PE file at all"))

	fam := dllProxyFamily{kind: persistwire.KindDiscrete}
	hits, err := fam.scan()
	if err == nil {
		t.Fatal("scan: got nil error, want one naming the unparsable file")
	}
	if !strings.Contains(err.Error(), bad) {
		t.Errorf("error %q does not name the unreadable file %s", err.Error(), bad)
	}
	// The file is reported as a PROBLEM (asserted above, by path), and
	// NOT as a hit — the final review's Important 2. The two facts
	// "could not read this file" and "this file has no marker" stay
	// apart, which is what R72/C1 require; what changed is where the
	// unreadable one is reported. A marker-less HIT would be
	// indistinguishable, to discover, from an ordinary third-party
	// library and would land in the operator's findings view as
	// unknown-third-party — so the path travels in the problem text
	// instead, where it says what actually happened.
	for _, h := range hits {
		if h.Locator == bad {
			t.Errorf("scan emitted %s as a hit as well as a problem — an unreadable file has no "+
				"marker to show for it, and a marker-less hit reads to discover as an ordinary "+
				"foreign library rather than as the read failure it is", bad)
		}
	}
}

// TestDllProxyScanReturnsHitsAlongsideAPartialFailure is ruling R48
// (persist_apply.go:299-315): a partially failed sweep must not lose what
// it found. One trigger-derived directory holds a genuinely marked
// library; another holds a file that cannot be parsed. Both facts must
// reach the caller together — the hit AND the error, not one at the cost
// of the other.
func TestDllProxyScanReturnsHitsAlongsideAPartialFailure(t *testing.T) {
	goodDir := t.TempDir()
	goodHost := filepath.Join(goodDir, "host.exe")
	writeDllProxyFixture(t, goodHost, []byte("host"))
	dllProxyScanRunKeyFixture(t, dllProxyScanRunKeyNamePrimary, goodHost)
	marked := filepath.Join(goodDir, "proxy.dll")
	writeDllProxyFixture(t, marked, buildDllProxyTestPE(t, dllProxyMarkerSection, []byte("cafefeedcafefeed")))

	badDir := t.TempDir()
	badHost := filepath.Join(badDir, "host2.exe")
	writeDllProxyFixture(t, badHost, []byte("host2"))
	dllProxyScanRunKeyFixture(t, dllProxyScanRunKeyNameSecondary, badHost)
	bad := filepath.Join(badDir, "corrupt.dll")
	writeDllProxyFixture(t, bad, []byte("not a PE"))

	fam := dllProxyFamily{kind: persistwire.KindDiscrete}
	hits, err := fam.scan()
	if err == nil {
		t.Fatal("scan: got nil error, want one naming the unparsable file in badDir")
	}
	var found bool
	for _, h := range hits {
		if h.Locator == marked && h.Marker == "cafefeedcafefeed" {
			found = true
		}
	}
	if !found {
		t.Errorf("the genuine hit in %s was lost alongside the failure in %s — R48 forbids that", goodDir, badDir)
	}
}

// TestDllProxyScanDocumentsItsOwnIncompleteness greps scan's own doc
// comment (spec §8.5's own requirement) for the stated incompleteness: a
// hole that is documented is one an operator can work around; an
// undocumented one is a lie by omission.
func TestDllProxyScanDocumentsItsOwnIncompleteness(t *testing.T) {
	src, err := os.ReadFile("persist_apply_dllproxy_windows.go")
	if err != nil {
		t.Fatalf("reading source: %v", err)
	}
	const marker = "func (dllProxyFamily) scan() ([]scanHit, error) {"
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
		"com server", "scheduled task created after", "user-launched application", "discover",
		"only recognises the .dll extension", ".ocx",
	} {
		if !strings.Contains(doc, must) {
			t.Errorf("scan's doc comment does not mention %q — spec §8.5 requires the stated incompleteness", must)
		}
	}
}

func TestSameWindowsDirIsCaseInsensitiveAndNormalisesSeparators(t *testing.T) {
	cases := []struct {
		name string
		a, b string
		want bool
	}{
		{"identical", `C:\App\host.exe`, `C:\App\real.dll`, true},
		{"case differs", `C:\App\host.exe`, `c:\app\real.dll`, true},
		{"forward slashes normalise to the same directory", `C:/App/host.exe`, `C:\App\real.dll`, true},
		{"doubled separator normalises to the same directory", `C:\App\\host.exe`, `C:\App\real.dll`, true},
		{"genuinely different directory", `C:\App\host.exe`, `C:\Windows\System32\real.dll`, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := sameWindowsDir(c.a, c.b); got != c.want {
				t.Errorf("sameWindowsDir(%q, %q) = %v, want %v", c.a, c.b, got, c.want)
			}
		})
	}
}
