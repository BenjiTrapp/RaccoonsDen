package command

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/persistwire"
	"internal/sync-mesh/pkg/vscodeext"
)

// TestRootTableHasNoDefaultBranch is the Critical's regression test for this
// family: every real key resolves, and an unrecognised one is refused by
// name rather than silently classified as something installable or
// deletable.
func TestRootTableHasNoDefaultBranch(t *testing.T) {
	vscodeExtSetHomeTo(t, "/home/op")
	for _, fl := range vscodeExtFlavours() {
		if _, err := vscodeExtRoot(fl); err != nil {
			t.Errorf("vscodeExtRoot(%q) = %v, want a resolved root", fl, err)
		}
	}
	for _, bad := range []string{"", "nonsense", "Code", "../code"} {
		_, err := vscodeExtRoot(bad)
		if err == nil {
			t.Errorf("vscodeExtRoot(%q) succeeded; the root table must have no default branch to fall through to", bad)
			continue
		}
		if bad != "" && !strings.Contains(err.Error(), bad) {
			t.Errorf("vscodeExtRoot(%q) error %q does not name the unknown key", bad, err)
		}
	}
}

// vscodeExtHomeEnvNames returns the environment variable os.UserHomeDir —
// and so vscodeExtRoot — ACTUALLY reads on the platform this test binary
// is running on, plus the one it must not read.
//
// This distinction is the whole reason this file's home handling was
// rewritten. os.UserHomeDir reads HOME on unix and USERPROFILE on windows,
// and Windows does not set HOME. The resolver this family shipped read
// os.Getenv("HOME") directly, so every verb failed on a Windows peer at its
// first line while the vscode-extension-windows catalogue row went on
// advertising the technique — and no test could see it, because every test
// in this file set HOME itself and the refusal test pinned the refusal as
// correct behaviour. The same per-OS split is already recorded at
// pkg/persist/ledger_test.go:670 (Ruling R89) for DefaultFileLedgerPath.
func vscodeExtHomeEnvNames() (reads, ignores string) {
	if runtime.GOOS == "windows" {
		return "USERPROFILE", "HOME"
	}
	return "HOME", "USERPROFILE"
}

// vscodeExtWithHomeDir swaps vscodeExtRoot's home resolver for the duration
// of one test, restoring it afterwards — the same t.Cleanup-restored
// indirection vscodeExtWriteTreeFile and vscodeExtRemoveDir already use for
// apply's and revert's own unreachable failure branches.
//
// It exists because the refusal branch is otherwise reachable from a test on
// ONE platform at a time: clearing HOME exercises it on unix and nothing at
// all on windows, and clearing USERPROFILE does the reverse. A refusal that
// can only be triggered on the platform where the code was already right is
// exactly how the Critical this test now covers survived a green CI.
func vscodeExtWithHomeDir(t *testing.T, fn func() (string, error)) {
	t.Helper()
	prev := vscodeExtUserHomeDir
	vscodeExtUserHomeDir = fn
	t.Cleanup(func() { vscodeExtUserHomeDir = prev })
}

// TestRootRefusesAnUnsetHome pins the refusal in the three shapes that can
// actually produce it, each of which can FAIL on every platform rather than
// on the one that happened to be right.
func TestRootRefusesAnUnsetHome(t *testing.T) {
	reads, ignores := vscodeExtHomeEnvNames()

	t.Run("the variable this platform defines a home directory in", func(t *testing.T) {
		t.Setenv(reads, "")
		// A decoy in the OTHER variable. Without it, a resolver reading
		// the wrong variable refuses here for the right reason by pure
		// accident (Windows sets no HOME, so the old os.Getenv("HOME")
		// resolver refused everything there) and this subtest proves
		// nothing. With it, a resolver reading the wrong variable
		// RESOLVES a root and fails below.
		t.Setenv(ignores, filepath.Join(t.TempDir(), "decoy"))
		for _, fl := range vscodeExtFlavours() {
			root, err := vscodeExtRoot(fl)
			if err == nil {
				t.Fatalf("vscodeExtRoot(%q) = %q with %s unset — it resolved from %s, which is "+
					"not where this platform defines a home directory; every verb in this "+
					"family would then write under, read from, or refuse the wrong root",
					fl, root, reads, ignores)
			}
			if !strings.Contains(err.Error(), "refuses to guess") {
				t.Errorf("vscodeExtRoot(%q) error %q does not say it refuses to guess", fl, err)
			}
		}
	})

	t.Run("a home directory that cannot be resolved at all", func(t *testing.T) {
		// Reachable identically on all three platforms, which is the
		// point: os.UserHomeDir's own error is what a host with neither
		// variable set produces, and this is the branch a unix-only test
		// run could never otherwise exercise for windows.
		vscodeExtWithHomeDir(t, func() (string, error) {
			return "", errors.New("$HOME is not defined")
		})
		for _, fl := range vscodeExtFlavours() {
			root, err := vscodeExtRoot(fl)
			if err == nil {
				t.Fatalf("vscodeExtRoot(%q) = %q although the home resolver failed — this "+
					"family must refuse rather than guess, and it must refuse through "+
					"os.UserHomeDir (the resolver that reads the right variable per platform), "+
					"not through one hard-coded environment variable", fl, root)
			}
			if !strings.Contains(err.Error(), "refuses to guess") {
				t.Errorf("vscodeExtRoot(%q) error %q does not say it refuses to guess", fl, err)
			}
		}
	})

	t.Run("a home directory that resolves to an empty path", func(t *testing.T) {
		// os.UserHomeDir returns ("/sdcard", nil) on android and ("/",
		// nil) on ios, so a non-error, non-empty answer is not something
		// this family can assume is a real home — but an EMPTY one with
		// no error is never a root worth anchoring to, and is refused
		// rather than joined onto ".vscode/extensions".
		vscodeExtWithHomeDir(t, func() (string, error) { return "", nil })
		for _, fl := range vscodeExtFlavours() {
			root, err := vscodeExtRoot(fl)
			if err == nil {
				t.Fatalf("vscodeExtRoot(%q) = %q from an empty home directory — that is a "+
					"relative path rooted nowhere, not a refusal", fl, root)
			}
			if !strings.Contains(err.Error(), "refuses to guess") {
				t.Errorf("vscodeExtRoot(%q) error %q does not say it refuses to guess", fl, err)
			}
		}
	})
}

// TestInstallFlavoursAreASubsetOfAllFlavours pins ruling F-P2-1: exactly
// "code" is installable in phase 1, and the catalogue's recon-only roots —
// including code-insiders, which the task brief's own table marked
// installable before the controller ruling overrode it — are not.
func TestInstallFlavoursAreASubsetOfAllFlavours(t *testing.T) {
	all := map[string]bool{}
	for _, fl := range vscodeExtFlavours() {
		all[fl] = true
	}
	install := vscodeExtInstallFlavours()
	if len(install) == 0 {
		t.Fatal("vscodeExtInstallFlavours() returned nothing")
	}
	installSet := map[string]bool{}
	for _, fl := range install {
		installSet[fl] = true
		if !all[fl] {
			t.Errorf("install flavour %q is not in vscodeExtFlavours()", fl)
		}
	}
	notInstallable := []string{
		"code-insiders", "code-oss", "vscodium", "cursor",
		"windsurf", "windsurf-codeium",
		"code-server", "vscode-server", "vscode-remote",
	}
	for _, fl := range notInstallable {
		if installSet[fl] {
			t.Errorf("%q must not be installable in phase 1 (ruling F-P2-1 / D2)", fl)
		}
	}
	if !installSet["code"] {
		t.Error(`"code" must be installable in phase 1`)
	}
	if len(install) != 1 {
		t.Errorf("vscodeExtInstallFlavours() = %v, want exactly [\"code\"] per ruling F-P2-1", install)
	}
}

func TestDirPathAcceptsOnlyAValidatedDirName(t *testing.T) {
	vscodeExtSetHomeTo(t, "/home/op")
	good := []string{
		"pub.name-1.0.0",
		"ms-python.debugpy-2026.6.0-darwin-arm64",
	}
	for _, name := range good {
		if _, err := vscodeExtDirPath("code", name); err != nil {
			t.Errorf("vscodeExtDirPath(code, %q) = %v, want nil", name, err)
		}
	}
	bad := []string{"..", "a/b", "pub.name-1.0.0/x", "-pub.name-1.0.0", ""}
	for _, name := range bad {
		if dir, err := vscodeExtDirPath("code", name); err == nil {
			t.Errorf("vscodeExtDirPath(code, %q) = %q, want refused", name, dir)
		}
	}
}

// TestLocatorPartsRefusesAnythingOutsideAKnownRoot is Review Focus 2 and the
// Critical's regression test: every one of these is a distinct way a
// prefix-based (or otherwise sloppy) check could have let something
// through.
func TestLocatorPartsRefusesAnythingOutsideAKnownRoot(t *testing.T) {
	home := t.TempDir()
	vscodeExtSetHomeTo(t, home)
	cases := map[string]string{
		"real but non-installable root":      filepath.Join(home, ".vscode-oss", "extensions", "pub.name-1.0.0"),
		"absolute path outside every root":   filepath.Join(home, "..", "evil", "pub.name-1.0.0"),
		"nested one level below a real root": filepath.Join(home, ".vscode", "extensions", "sub", "pub.name-1.0.0"),
		// A true character-level prefix collision, the exact shape
		// scopeAndNameFromUnitPath's own regression test uses
		// ("/etc/systemd/systemXYZ/evil.service" against root
		// "/etc/systemd/system"): the known root's FULL literal string
		// ("…/.vscode/extensions") is a prefix of this parent directory's
		// string, with no path separator between them
		// ("…/.vscode/extensionsXYZ"), so a strings.HasPrefix-based check
		// would accept it. A directory that merely starts with the SAME
		// LETTERS as the root in some earlier, separator-bounded
		// component (".vscode-evil" vs ".vscode") is a weaker case than
		// this — the separator itself already disambiguates it — so it
		// is not what this case tests.
		"parent is a character-level prefix collision with a real root, not a sibling": filepath.Join(home, ".vscode", "extensionsXYZ", "pub.name-1.0.0"),
	}
	for name, locator := range cases {
		t.Run(name, func(t *testing.T) {
			if fl, dn, err := vscodeExtLocatorParts(locator); err == nil {
				t.Errorf("%s: accepted as flavour=%s dirname=%s; revert/verify would act on this path", locator, fl, dn)
			}
		})
	}
}

// TestLocatorPartsResolvesSymlinksBeforeComparing is Review Focus 2's own
// test: a symlinked ROOT must still be recognised (the equivalent real path
// resolves to the same directory), and a symlinked DIRNAME pointing outside
// the root must be refused rather than followed — the dangerous direction,
// since that is the one a later revert's delete could land through.
func TestLocatorPartsResolvesSymlinksBeforeComparing(t *testing.T) {
	t.Run("symlinked root accepts the equivalent real path", func(t *testing.T) {
		tmp := t.TempDir()
		home := filepath.Join(tmp, "home")
		mustMkdirAll(t, home)
		vscodeExtSetHomeTo(t, home)

		realBase := filepath.Join(tmp, "real-vscode")
		realExtensions := filepath.Join(realBase, "extensions")
		mustMkdirAll(t, realExtensions)
		dirname := "pub.name-1.0.0"
		mustMkdirAll(t, filepath.Join(realExtensions, dirname))

		// $HOME/.vscode is a symlink to realBase, so vscodeExtRoot("code")
		// resolves through it even though the two strings differ.
		if err := os.Symlink(realBase, filepath.Join(home, ".vscode")); err != nil {
			t.Fatal(err)
		}

		symlinked := filepath.Join(home, ".vscode", "extensions", dirname)
		fl, dn, err := vscodeExtLocatorParts(symlinked)
		if err != nil {
			t.Fatalf("vscodeExtLocatorParts(%q) = %v, want accepted through the symlinked root", symlinked, err)
		}
		if fl != "code" || dn != dirname {
			t.Errorf("got flavour=%q dirname=%q, want code/%q", fl, dn, dirname)
		}

		real := filepath.Join(realExtensions, dirname)
		if fl, dn, err := vscodeExtLocatorParts(real); err != nil || fl != "code" || dn != dirname {
			t.Errorf("the equivalent real path %q = (%q, %q, %v), want (code, %q, nil)", real, fl, dn, err, dirname)
		}
	})

	t.Run("symlinked dirname pointing outside the root is refused, not followed", func(t *testing.T) {
		tmp := t.TempDir()
		home := filepath.Join(tmp, "home")
		mustMkdirAll(t, home)
		vscodeExtSetHomeTo(t, home)

		extensions := filepath.Join(home, ".vscode", "extensions")
		mustMkdirAll(t, extensions)
		outside := filepath.Join(tmp, "outside-the-root")
		mustMkdirAll(t, outside)

		dirname := "pub.name-1.0.0"
		locator := filepath.Join(extensions, dirname)
		if err := os.Symlink(outside, locator); err != nil {
			t.Fatal(err)
		}

		if fl, dn, err := vscodeExtLocatorParts(locator); err == nil {
			t.Errorf("vscodeExtLocatorParts(%q) = (%q, %q, nil), want refused: dirname is a symlink to %q, outside the root", locator, fl, dn, outside)
		}
	})
}

func mustMkdirAll(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
}

func TestIndexPathIsDerivedFromFlavourAlone(t *testing.T) {
	vscodeExtSetHomeTo(t, "/home/op")
	for _, fl := range vscodeExtFlavours() {
		root, err := vscodeExtRoot(fl)
		if err != nil {
			t.Fatalf("vscodeExtRoot(%q): %v", fl, err)
		}
		want := filepath.Join(root, "extensions.json")
		got, err := vscodeExtIndexPath(fl)
		if err != nil {
			t.Errorf("vscodeExtIndexPath(%q): %v", fl, err)
		}
		if got != want {
			t.Errorf("vscodeExtIndexPath(%q) = %q, want %q", fl, got, want)
		}
	}
}

// TestDirNameComputesWithoutAPayloadCommand is the locator-computation
// decision's own test: vscodeExtDirName takes no PayloadCommand at all, and
// still agrees with pkg/vscodeext.Options.DirName() (which requires one)
// for the identical publisher/name/version.
func TestDirNameComputesWithoutAPayloadCommand(t *testing.T) {
	dir, err := vscodeExtDirName("ms-python", "debugpy", "2026.6.0")
	if err != nil {
		t.Fatalf("vscodeExtDirName: %v", err)
	}
	if dir != "ms-python.debugpy-2026.6.0" {
		t.Errorf("got %q", dir)
	}

	opts := vscodeext.Options{
		Publisher:      "ms-python",
		Name:           "debugpy",
		Version:        "2026.6.0",
		PayloadCommand: "/bin/true", // Validate() requires this; vscodeExtDirName needs no equivalent
	}
	want, err := opts.DirName()
	if err != nil {
		t.Fatalf("vscodeext.Options.DirName: %v", err)
	}
	if dir != want {
		t.Errorf("vscodeExtDirName = %q, vscodeext.Options.DirName = %q; must agree", dir, want)
	}
}

func TestDirNameLowerCasesLikeIDDoes(t *testing.T) {
	// Ruling F4 (pkg/vscodeext/manifest.go): a mixed-case Publisher is
	// legal, and ID() folds it to lower-case before anything downstream
	// reads it. vscodeExtDirName must fold the same way.
	dir, err := vscodeExtDirName("Boto3typed", "Boto3-IDE", "0.6.0")
	if err != nil {
		t.Fatal(err)
	}
	if dir != "boto3typed.boto3-ide-0.6.0" {
		t.Errorf("got %q", dir)
	}
}

func TestDirNameRefusesWhatWouldNotMatchTheExportedPattern(t *testing.T) {
	cases := map[string]struct{ publisher, name, version string }{
		"empty publisher":    {"", "name", "1.0.0"},
		"empty name":         {"pub", "", "1.0.0"},
		"space in publisher": {"pub lisher", "name", "1.0.0"},
		"slash in name":      {"pub", "na/me", "1.0.0"},
		"not semver":         {"pub", "name", "v1"},
	}
	for label, c := range cases {
		t.Run(label, func(t *testing.T) {
			if dir, err := vscodeExtDirName(c.publisher, c.name, c.version); err == nil {
				t.Errorf("accepted as %q, want refused", dir)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// apply: the composite artefact (task 2).
// ---------------------------------------------------------------------------

// vscodeExtApplyParams builds a fresh params map for each test so one test
// mutating its own copy never leaks into another.
func vscodeExtApplyParams() map[string]string {
	return map[string]string{
		"flavour":   "code",
		"publisher": "acme",
		"name":      "helper",
		"version":   "1.0.0",
		"payload":   "/usr/bin/true",
	}
}

// vscodeExtSetHomeTo points this platform's home directory at home — BOTH
// environment variables, because os.UserHomeDir (and so vscodeExtRoot)
// reads HOME on unix and USERPROFILE on windows, and a fixture that sets
// only one of them redirects the family's roots on one platform and leaves
// them pointing at the real operator's own ~/.vscode/extensions on the
// other. Ruling R89 recorded exactly this for DefaultFileLedgerPath
// (pkg/persist/ledger_test.go:670); this family inherits it.
func vscodeExtSetHomeTo(t *testing.T, home string) string {
	t.Helper()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	return home
}

// vscodeExtUnsetHome clears both home variables, so "the home directory is
// unset" is the same fact on every platform rather than on whichever one
// the fixture happened to name.
func vscodeExtUnsetHome(t *testing.T) {
	t.Helper()
	vscodeExtSetHomeTo(t, "")
}

func vscodeExtSetHome(t *testing.T) string {
	t.Helper()
	return vscodeExtSetHomeTo(t, t.TempDir())
}

// vscodeExtIndexEntries reads path and decodes it as a raw JSON array,
// failing the test (not the production code) if it is not one — this
// helper is for assertions, not for apply's own refusal logic.
func vscodeExtIndexEntries(t *testing.T, path string) []json.RawMessage {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading %s: %v", path, err)
	}
	var entries []json.RawMessage
	if err := json.Unmarshal(raw, &entries); err != nil {
		t.Fatalf("%s did not decode as a JSON array: %v", path, err)
	}
	return entries
}

// vscodeExtEntryField decodes just the two fields this test suite cares
// about out of one raw index entry.
func vscodeExtEntryField(t *testing.T, raw json.RawMessage) (id, relativeLocation string) {
	t.Helper()
	var e struct {
		Identifier struct {
			ID string `json:"id"`
		} `json:"identifier"`
		RelativeLocation string `json:"relativeLocation"`
	}
	if err := json.Unmarshal(raw, &e); err != nil {
		t.Fatalf("decoding index entry %s: %v", raw, err)
	}
	return e.Identifier.ID, e.RelativeLocation
}

// TestApplyRefusesANonInstallableFlavour pins ruling F-P2-1 at apply's own
// entry point, not only at vscodeExtInstallFlavours' own declaration: a
// directly-invoked `persist apply` must not be able to install into a
// recon-only root just because the flavour string happens to resolve to a
// real one.
func TestApplyRefusesANonInstallableFlavour(t *testing.T) {
	vscodeExtSetHome(t)
	fam := vscodeExtFamily{}
	params := vscodeExtApplyParams()
	params["flavour"] = "code-insiders" // a real root (vscodeExtRoot resolves it); not an install target
	if _, err := fam.apply(params); err == nil {
		t.Fatal("apply succeeded against flavour=code-insiders, want refused (only \"code\" installs in phase 1)")
	}
}

// TestApplyReturnsTheSlotArtefactFirst is C3/D1's own test: the slice order
// is load-bearing (lifecycle_reconfigure.go:249 reads Artefacts[0].Kind),
// and this family is the first to return two elements. Falsifiable by
// swapping the two literals in apply's own return statement.
func TestApplyReturnsTheSlotArtefactFirst(t *testing.T) {
	vscodeExtSetHome(t)
	fam := vscodeExtFamily{}
	arts, err := fam.apply(vscodeExtApplyParams())
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if len(arts) != 2 {
		t.Fatalf("apply returned %d artefacts, want 2", len(arts))
	}
	indexPath, err := vscodeExtIndexPath("code")
	if err != nil {
		t.Fatal(err)
	}
	dirPath, err := vscodeExtDirPath("code", "acme.helper-1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if arts[0].Kind != persistwire.KindSlot || arts[0].Locator != indexPath {
		t.Errorf("arts[0] = %+v, want {Kind: slot, Locator: %s}", arts[0], indexPath)
	}
	if arts[1].Kind != persistwire.KindDiscrete || arts[1].Locator != dirPath {
		t.Errorf("arts[1] = %+v, want {Kind: discrete, Locator: %s}", arts[1], dirPath)
	}
}

func TestApplyWritesTheTreeAndTheIndexEntry(t *testing.T) {
	vscodeExtSetHome(t)
	fam := vscodeExtFamily{}
	if _, err := fam.apply(vscodeExtApplyParams()); err != nil {
		t.Fatalf("apply: %v", err)
	}

	dirPath, err := vscodeExtDirPath("code", "acme.helper-1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dirPath, "package.json")); err != nil {
		t.Errorf("package.json: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dirPath, "extension.js")); err != nil {
		t.Errorf("extension.js: %v", err)
	}

	indexPath, err := vscodeExtIndexPath("code")
	if err != nil {
		t.Fatal(err)
	}
	entries := vscodeExtIndexEntries(t, indexPath)
	if len(entries) != 1 {
		t.Fatalf("index has %d entries, want exactly 1", len(entries))
	}
	id, relLoc := vscodeExtEntryField(t, entries[0])
	if id != "acme.helper" {
		t.Errorf("identifier.id = %q, want %q", id, "acme.helper")
	}
	if relLoc != "acme.helper-1.0.0" {
		t.Errorf("relativeLocation = %q, want %q", relLoc, "acme.helper-1.0.0")
	}
}

func TestApplyLeavesOtherIndexEntriesByteIdentical(t *testing.T) {
	home := vscodeExtSetHome(t)
	root := filepath.Join(home, ".vscode", "extensions")
	mustMkdirAll(t, root)

	entry1 := `{"identifier":{"id":"foo.bar","uuid":"11111111-1111-1111-1111-111111111111"},"version":"2.0.0","location":{"$mid":1,"path":"/x/foo.bar-2.0.0","scheme":"file"},"relativeLocation":"foo.bar-2.0.0","metadata":{"installedTimestamp":123,"source":"gallery"}}`
	entry2 := `{"identifier":{"id":"baz.qux"},"version":"3.0.0","location":{"$mid":1,"path":"/x/baz.qux-3.0.0","scheme":"file"},"relativeLocation":"baz.qux-3.0.0"}`
	seeded := "[" + entry1 + "," + entry2 + "]"
	indexPath := filepath.Join(root, "extensions.json")
	if err := os.WriteFile(indexPath, []byte(seeded), 0644); err != nil {
		t.Fatal(err)
	}

	fam := vscodeExtFamily{}
	if _, err := fam.apply(vscodeExtApplyParams()); err != nil {
		t.Fatalf("apply: %v", err)
	}

	entries := vscodeExtIndexEntries(t, indexPath)
	if len(entries) != 3 {
		t.Fatalf("index has %d entries, want 3 (2 seeded + ours)", len(entries))
	}
	var gotFoo, gotBaz string
	for _, raw := range entries {
		id, _ := vscodeExtEntryField(t, raw)
		switch id {
		case "foo.bar":
			gotFoo = string(raw)
		case "baz.qux":
			gotBaz = string(raw)
		}
	}
	if gotFoo != entry1 {
		t.Errorf("foo.bar entry changed:\n got:  %s\n want: %s", gotFoo, entry1)
	}
	if gotBaz != entry2 {
		t.Errorf("baz.qux entry changed:\n got:  %s\n want: %s", gotBaz, entry2)
	}
}

// TestApplyRefusesACollidingExtension is Review Focus 1, the worst outcome
// this tool can produce: apply must refuse BEFORE any write, for both the
// directory and the index, independently.
func TestApplyRefusesACollidingExtension(t *testing.T) {
	t.Run("directory already occupied by something else", func(t *testing.T) {
		home := vscodeExtSetHome(t)
		dirPath := filepath.Join(home, ".vscode", "extensions", "acme.helper-1.0.0")
		mustMkdirAll(t, dirPath)
		foreignFile := filepath.Join(dirPath, "package.json")
		foreignContent := []byte(`{"name":"not ours"}`)
		if err := os.WriteFile(foreignFile, foreignContent, 0644); err != nil {
			t.Fatal(err)
		}

		fam := vscodeExtFamily{}
		if _, err := fam.apply(vscodeExtApplyParams()); err == nil {
			t.Fatal("apply succeeded against an already-occupied directory, want refused")
		}

		got, err := os.ReadFile(foreignFile)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != string(foreignContent) {
			t.Errorf("the existing directory's contents were touched: got %q, want %q", got, foreignContent)
		}
		indexPath := filepath.Join(home, ".vscode", "extensions", "extensions.json")
		if _, err := os.Stat(indexPath); !os.IsNotExist(err) {
			t.Errorf("index file was created despite the refusal: stat err = %v", err)
		}
	})

	t.Run("index already carries an entry for our id", func(t *testing.T) {
		home := vscodeExtSetHome(t)
		root := filepath.Join(home, ".vscode", "extensions")
		mustMkdirAll(t, root)
		foreignEntry := `{"identifier":{"id":"acme.helper"},"version":"0.9.0","location":{"$mid":1,"path":"/elsewhere/acme.helper-0.9.0","scheme":"file"},"relativeLocation":"acme.helper-0.9.0"}`
		seeded := "[" + foreignEntry + "]"
		indexPath := filepath.Join(root, "extensions.json")
		if err := os.WriteFile(indexPath, []byte(seeded), 0644); err != nil {
			t.Fatal(err)
		}

		fam := vscodeExtFamily{}
		if _, err := fam.apply(vscodeExtApplyParams()); err == nil {
			t.Fatal("apply succeeded against an index already carrying our id, want refused")
		}

		got, err := os.ReadFile(indexPath)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != seeded {
			t.Errorf("the index file was touched: got %q, want %q", got, seeded)
		}
		dirPath := filepath.Join(root, "acme.helper-1.0.0")
		if _, err := os.Stat(dirPath); !os.IsNotExist(err) {
			t.Errorf("our directory was created despite the refusal: stat err = %v", err)
		}
	})
}

// TestApplyRefusesAMalformedIndex is Review Focus 3's apply half: an
// extensions.json that is not a JSON array must be refused, and NEVER
// replaced with an array holding only our own entry.
func TestApplyRefusesAMalformedIndex(t *testing.T) {
	cases := map[string]string{
		"an object":           `{"foo":"bar"}`,
		"BOM-prefixed array":  "\ufeff[]",
		"truncated mid-write": `[{"identifier":{"id":"foo.bar"}`,
	}
	for label, content := range cases {
		t.Run(label, func(t *testing.T) {
			home := vscodeExtSetHome(t)
			root := filepath.Join(home, ".vscode", "extensions")
			mustMkdirAll(t, root)
			indexPath := filepath.Join(root, "extensions.json")
			if err := os.WriteFile(indexPath, []byte(content), 0644); err != nil {
				t.Fatal(err)
			}

			fam := vscodeExtFamily{}
			if _, err := fam.apply(vscodeExtApplyParams()); err == nil {
				t.Fatalf("apply succeeded against a malformed index (%s), want refused", label)
			}

			got, err := os.ReadFile(indexPath)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != content {
				t.Errorf("the malformed index was rewritten: got %q, want untouched %q", got, content)
			}
			dirPath := filepath.Join(root, "acme.helper-1.0.0")
			if _, err := os.Stat(dirPath); !os.IsNotExist(err) {
				t.Errorf("our directory was created despite the refusal: stat err = %v", err)
			}
		})
	}
}

func TestApplyCreatesTheIndexWhenAbsentAndRecordsThat(t *testing.T) {
	vscodeExtSetHome(t)
	fam := vscodeExtFamily{}
	arts, err := fam.apply(vscodeExtApplyParams())
	if err != nil {
		t.Fatalf("apply: %v", err)
	}

	indexPath, err := vscodeExtIndexPath("code")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(indexPath); err != nil {
		t.Fatalf("index was not created: %v", err)
	}

	slot := arts[0]
	if slot.Kind != persistwire.KindSlot {
		t.Fatalf("arts[0].Kind = %q, want slot", slot.Kind)
	}
	parts := strings.SplitN(slot.Previous, vscodeExtIndexPrevSep, 3)
	if len(parts) != 3 {
		t.Fatalf("Previous = %q, want 3 %q-separated fields", slot.Previous, vscodeExtIndexPrevSep)
	}
	if parts[0] != "0" {
		t.Errorf("Previous's existed flag = %q, want %q (the index did not exist before apply)", parts[0], "0")
	}
	// Minor finding (task 2 fix round): the id and relativeLocation parts
	// round-trip for this case too, not just the existed flag — these are
	// what a later revert actually needs to find the entry again, and an
	// absent-index install is exactly the case where there is nothing else
	// in Previous to lean on.
	if parts[1] != "acme.helper" {
		t.Errorf("Previous's id = %q, want %q", parts[1], "acme.helper")
	}
	if parts[2] != "acme.helper-1.0.0" {
		t.Errorf("Previous's relativeLocation = %q, want %q", parts[2], "acme.helper-1.0.0")
	}
}

// TestApplyRefusesARawDescriptionThatAlreadyLooksMarked is the fix round's
// own regression test for the explicit vscodeext.ValidateRawDescription
// call apply now makes: vscodeext.Options.Validate() no longer refuses a
// marker-shaped description on its own (it has to accept one, since this
// family composes a REAL marker into it before calling Tree()), so the
// refusal that protects an operator from an ACCIDENTALLY marker-shaped
// description — one supplied with no "marker" param at all — now depends
// entirely on this explicit call.
func TestApplyRefusesARawDescriptionThatAlreadyLooksMarked(t *testing.T) {
	vscodeExtSetHome(t)
	fam := vscodeExtFamily{}
	params := vscodeExtApplyParams()
	params["description"] = "shipped for this engagement 0123456789abcdef" // no "marker" param: this is the operator's own text
	if _, err := fam.apply(params); err == nil {
		t.Fatal("apply succeeded with a raw description that already looks marker-shaped, want refused")
	}
}

// TestApplyEmbedsTheMarkerInDescription reuses withMarkerTag/extractMarker
// (D4); it must not write a second marker codec.
func TestApplyEmbedsTheMarkerInDescription(t *testing.T) {
	const marker = "0123456789abcdef"

	t.Run("marker present", func(t *testing.T) {
		vscodeExtSetHome(t)
		params := vscodeExtApplyParams()
		params["description"] = "a perfectly ordinary helper"
		params["marker"] = marker
		fam := vscodeExtFamily{}
		if _, err := fam.apply(params); err != nil {
			t.Fatalf("apply: %v", err)
		}
		dirPath, err := vscodeExtDirPath("code", "acme.helper-1.0.0")
		if err != nil {
			t.Fatal(err)
		}
		pkg := vscodeExtReadPackageJSON(t, dirPath)
		if got := extractMarker(pkg.Description); got != marker {
			t.Errorf("extractMarker(%q) = %q, want %q", pkg.Description, got, marker)
		}
	})

	t.Run("no marker param", func(t *testing.T) {
		vscodeExtSetHome(t)
		params := vscodeExtApplyParams()
		params["description"] = "a perfectly ordinary helper"
		fam := vscodeExtFamily{}
		if _, err := fam.apply(params); err != nil {
			t.Fatalf("apply: %v", err)
		}
		dirPath, err := vscodeExtDirPath("code", "acme.helper-1.0.0")
		if err != nil {
			t.Fatal(err)
		}
		pkg := vscodeExtReadPackageJSON(t, dirPath)
		if got := extractMarker(pkg.Description); got != "" {
			t.Errorf("extractMarker(%q) = %q, want no token present", pkg.Description, got)
		}
	})
}

func vscodeExtReadPackageJSON(t *testing.T, dirPath string) struct {
	Description string `json:"description"`
} {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dirPath, "package.json"))
	if err != nil {
		t.Fatal(err)
	}
	var pkg struct {
		Description string `json:"description"`
	}
	if err := json.Unmarshal(raw, &pkg); err != nil {
		t.Fatalf("package.json did not decode: %v", err)
	}
	return pkg
}

func TestApplyIsIdempotent(t *testing.T) {
	vscodeExtSetHome(t)
	fam := vscodeExtFamily{}
	params := vscodeExtApplyParams()

	if _, err := fam.apply(params); err != nil {
		t.Fatalf("first apply: %v", err)
	}
	if _, err := fam.apply(params); err != nil {
		t.Fatalf("second apply (identical params): %v", err)
	}

	indexPath, err := vscodeExtIndexPath("code")
	if err != nil {
		t.Fatal(err)
	}
	entries := vscodeExtIndexEntries(t, indexPath)
	if len(entries) != 1 {
		t.Errorf("index has %d entries after two identical applies, want exactly 1", len(entries))
	}

	dirPath, err := vscodeExtDirPath("code", "acme.helper-1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	dirEntries, err := os.ReadDir(dirPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(dirEntries) != 2 {
		t.Errorf("directory has %d entries after two identical applies, want exactly 2 (package.json, extension.js)", len(dirEntries))
	}
}

// TestApplyCarriesTheArtefactWhenAFileWriteFailsAfterTheDirectoryLands is
// Important finding 2 of the fix round's review (R28/R29): the FIRST
// version of apply constructed its discrete artefact only after the whole
// per-file write loop had already succeeded, so a failure INSIDE that
// loop — one file already landed, the next one's write fails — returned
// `nil, err`: a real, partially-populated directory on disk with no
// artefact for the ledger to act on, exactly the half-state this
// convention exists to prevent. The injected failure is keyed on
// "extension.js" specifically so the assertion holds regardless of which
// of the two files Go's (unordered) map iteration happens to write
// first: either package.json lands and extension.js's write then fails,
// or extension.js is visited first and fails immediately — either way,
// MkdirAll(dirPath) has already succeeded by the time this loop runs at
// all, which is the one fact this test exists to pin.
func TestApplyCarriesTheArtefactWhenAFileWriteFailsAfterTheDirectoryLands(t *testing.T) {
	vscodeExtSetHome(t)
	fam := vscodeExtFamily{}

	orig := vscodeExtWriteTreeFile
	vscodeExtWriteTreeFile = func(name string, data []byte, perm os.FileMode) error {
		if strings.HasSuffix(name, "extension.js") {
			return errors.New("injected failure for the R28/R29 regression test")
		}
		return orig(name, data, perm)
	}
	t.Cleanup(func() { vscodeExtWriteTreeFile = orig })

	arts, err := fam.apply(vscodeExtApplyParams())
	if err == nil {
		t.Fatal("apply succeeded despite an injected write failure, want an error")
	}
	if len(arts) != 1 {
		t.Fatalf("apply returned %d artefacts on this failure, want exactly 1 (the directory)", len(arts))
	}
	dirPath, derr := vscodeExtDirPath("code", "acme.helper-1.0.0")
	if derr != nil {
		t.Fatal(derr)
	}
	if arts[0].Kind != persistwire.KindDiscrete || arts[0].Locator != dirPath {
		t.Errorf("arts[0] = %+v, want {Kind: discrete, Locator: %s} — the directory landed, so the ledger must be able to act on it even though the write failed partway through", arts[0], dirPath)
	}

	// The directory must actually BE on disk, confirming this failure
	// happened strictly after MkdirAll(dirPath) succeeded, not before it
	// (which would be a different, already-covered error return with no
	// artefact at all — correctly so, since nothing would be on disk yet).
	if _, serr := os.Stat(dirPath); serr != nil {
		t.Errorf("the directory is not on disk despite the artefact claiming it is: %v", serr)
	}
}

// TestApplyPreservesTheRenderersDeclaredFieldOrder is carried over from
// task 2's own review: a post-render splice used to decode package.json
// into map[string]json.RawMessage and re-encode it, which reordered every
// top-level key to alphabetical (measured directly in the fix round's
// report). That splice is gone (task 2's fix round, commit 1adc7f59), and
// field order is back to manifestJSON's own declared struct order — but
// until now that was only established by a manual run quoted in a report,
// not by a test. json.Unmarshal is order-blind and would not catch a
// regression here, so this asserts the RAW BYTES' order directly via
// strings.Index.
func TestApplyPreservesTheRenderersDeclaredFieldOrder(t *testing.T) {
	vscodeExtSetHome(t)
	params := vscodeExtApplyParams()
	params["description"] = "a perfectly ordinary helper"
	params["marker"] = "0123456789abcdef"
	fam := vscodeExtFamily{}
	if _, err := fam.apply(params); err != nil {
		t.Fatalf("apply: %v", err)
	}
	dirPath, err := vscodeExtDirPath("code", "acme.helper-1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dirPath, "package.json"))
	if err != nil {
		t.Fatal(err)
	}
	content := string(raw)
	// manifestJSON's own declared order (pkg/vscodeext/manifest.go),
	// restricted to the fields this family's params actually populate:
	// DisplayName and Icon stay empty/omitempty for a persistence install,
	// so they are never in the rendered output to assert a position for.
	fields := []string{`"name"`, `"publisher"`, `"version"`, `"description"`, `"engines"`, `"main"`, `"activationEvents"`}
	prevIdx := -1
	for _, f := range fields {
		idx := strings.Index(content, f)
		if idx == -1 {
			t.Fatalf("package.json does not contain field %s:\n%s", f, content)
		}
		if idx <= prevIdx {
			t.Errorf("field %s appears out of the renderer's declared order in:\n%s", f, content)
		}
		prevIdx = idx
	}
}

// ---------------------------------------------------------------------------
// revert and verify (task 3).
// ---------------------------------------------------------------------------

// vscodeExtApplyAs is vscodeExtApplyParams with publisher/name/version
// overridden, for tests that need two distinct installs under the same
// $HOME (Review Focus 5).
func vscodeExtApplyAs(publisher, name, version string) map[string]string {
	p := vscodeExtApplyParams()
	p["publisher"] = publisher
	p["name"] = name
	p["version"] = version
	return p
}

// TestRevertRemovesOnlyOurIndexEntry is Review Focus 5: two of this
// family's own entries in one extensions.json. Reverting the first must
// find ITS OWN entry by identifier.id + relativeLocation, not by position,
// and leave the second row's entry byte-identical.
func TestRevertRemovesOnlyOurIndexEntry(t *testing.T) {
	vscodeExtSetHome(t)
	fam := vscodeExtFamily{}

	arts1, err := fam.apply(vscodeExtApplyAs("acme", "helper", "1.0.0"))
	if err != nil {
		t.Fatalf("first apply: %v", err)
	}
	arts2, err := fam.apply(vscodeExtApplyAs("acme", "other", "2.0.0"))
	if err != nil {
		t.Fatalf("second apply: %v", err)
	}

	indexPath, err := vscodeExtIndexPath("code")
	if err != nil {
		t.Fatal(err)
	}
	var row1Before, row2Before string
	for _, raw := range vscodeExtIndexEntries(t, indexPath) {
		id, _ := vscodeExtEntryField(t, raw)
		switch id {
		case "acme.helper":
			row1Before = string(raw)
		case "acme.other":
			row2Before = string(raw)
		}
	}
	if row1Before == "" || row2Before == "" {
		t.Fatal("could not find both rows' own entries before revert")
	}
	// apply always APPENDS, so acme.helper (reverted below) would sit at
	// position 0 and acme.other at position 1 here — exactly the shape a
	// position-based "always remove index 0" bug would also pass by
	// coincidence. Swapping the on-disk order first removes that
	// coincidence: a position-based match would now remove acme.OTHER's
	// entry instead, which the assertions below would catch.
	swapped := "[" + row2Before + "," + row1Before + "]"
	if err := os.WriteFile(indexPath, []byte(swapped), 0644); err != nil {
		t.Fatal(err)
	}

	dirPath1, err := vscodeExtDirPath("code", "acme.helper-1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	dirPath2, err := vscodeExtDirPath("code", "acme.other-2.0.0")
	if err != nil {
		t.Fatal(err)
	}

	if err := fam.revert(arts1); err != nil {
		t.Fatalf("revert(arts1): %v", err)
	}

	if _, serr := os.Stat(dirPath1); !os.IsNotExist(serr) {
		t.Errorf("acme.helper's directory still exists: stat err = %v", serr)
	}
	if _, serr := os.Stat(dirPath2); serr != nil {
		t.Errorf("acme.other's directory was touched: %v", serr)
	}

	entries := vscodeExtIndexEntries(t, indexPath)
	if len(entries) != 1 {
		t.Fatalf("index has %d entries after revert, want exactly 1 (acme.other's)", len(entries))
	}
	id, _ := vscodeExtEntryField(t, entries[0])
	if id != "acme.other" {
		t.Errorf("remaining entry id = %q, want %q", id, "acme.other")
	}
	if string(entries[0]) != row2Before {
		t.Errorf("acme.other's entry changed:\n got:  %s\n want: %s", entries[0], row2Before)
	}

	_ = arts2 // kept only to document the second row's own artefact; never reverted here
}

// TestRevertSurvivesAChangedIndex is B1's own regression test: after
// install, extensions.json gains an unrelated entry, gets reordered and
// reformatted — exactly what the real editor does to this file on every
// extension install, update, uninstall and pin. Revert must still remove
// exactly our entry. Falsifiable by reintroducing a whole-file hash gate;
// see the task report for the per-test RED proof.
func TestRevertSurvivesAChangedIndex(t *testing.T) {
	vscodeExtSetHome(t)
	fam := vscodeExtFamily{}
	arts, err := fam.apply(vscodeExtApplyParams())
	if err != nil {
		t.Fatalf("apply: %v", err)
	}

	indexPath, err := vscodeExtIndexPath("code")
	if err != nil {
		t.Fatal(err)
	}
	ourEntry := vscodeExtIndexEntries(t, indexPath)[0]

	unrelated := `{"identifier":{"id":"foo.bar","uuid":"11111111-1111-1111-1111-111111111111"},"version":"2.0.0","location":{"$mid":1,"path":"/x/foo.bar-2.0.0","scheme":"file"},"relativeLocation":"foo.bar-2.0.0","metadata":{"source":"gallery"}}`
	// Reordered (unrelated first, ours second — apply wrote ours first)
	// AND reformatted (pretty-printed, unlike apply's own compact write).
	reformatted := "[\n  " + unrelated + ",\n  " + string(ourEntry) + "\n]"
	if err := os.WriteFile(indexPath, []byte(reformatted), 0644); err != nil {
		t.Fatal(err)
	}

	if err := fam.revert(arts); err != nil {
		t.Fatalf("revert: %v", err)
	}

	entries := vscodeExtIndexEntries(t, indexPath)
	if len(entries) != 1 {
		t.Fatalf("index has %d entries after revert, want exactly 1 (the unrelated one)", len(entries))
	}
	id, _ := vscodeExtEntryField(t, entries[0])
	if id != "foo.bar" {
		t.Errorf("remaining entry id = %q, want %q", id, "foo.bar")
	}
	if string(entries[0]) != unrelated {
		t.Errorf("the unrelated entry changed:\n got:  %s\n want: %s", entries[0], unrelated)
	}
}

// TestRevertRefusesALocatorItDidNotCreate is the Critical's regression test
// at revert: the same three shapes TestLocatorPartsRefusesAnythingOutsideAKnownRoot
// pins at the pure-function level, now proven again at revert's own call
// site, for the discrete (directory) element.
func TestRevertRefusesALocatorItDidNotCreate(t *testing.T) {
	home := vscodeExtSetHome(t)
	cases := map[string]string{
		"real but non-installable root": filepath.Join(home, ".vscode-oss", "extensions", "pub.name-1.0.0"),
		"outside every root":            filepath.Join(home, "..", "evil", "pub.name-1.0.0"),
		"nested below a real root":      filepath.Join(home, ".vscode", "extensions", "sub", "pub.name-1.0.0"),
	}
	fam := vscodeExtFamily{}
	for name, locator := range cases {
		t.Run(name, func(t *testing.T) {
			mustMkdirAll(t, locator)
			sentinel := filepath.Join(locator, "sentinel.txt")
			if err := os.WriteFile(sentinel, []byte("untouched"), 0644); err != nil {
				t.Fatal(err)
			}

			err := fam.revert(persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: locator}})
			if err == nil {
				t.Errorf("revert(%q) succeeded, want refused", locator)
			}

			got, rerr := os.ReadFile(sentinel)
			if rerr != nil {
				t.Fatalf("sentinel was deleted despite the refusal: %v", rerr)
			}
			if string(got) != "untouched" {
				t.Errorf("sentinel content changed: %q", got)
			}
		})
	}
}

// TestRevertDoesTheIndexBeforeTheDirectory is B1's own ordering test: a
// failure injected into the directory removal must find the index entry
// ALREADY gone, and the report must name the stranded directory.
func TestRevertDoesTheIndexBeforeTheDirectory(t *testing.T) {
	vscodeExtSetHome(t)
	fam := vscodeExtFamily{}
	arts, err := fam.apply(vscodeExtApplyParams())
	if err != nil {
		t.Fatalf("apply: %v", err)
	}

	orig := vscodeExtRemoveDir
	vscodeExtRemoveDir = func(path string) error {
		return errors.New("injected directory-removal failure")
	}
	t.Cleanup(func() { vscodeExtRemoveDir = orig })

	revertErr := fam.revert(arts)
	if revertErr == nil {
		t.Fatal("revert succeeded despite an injected directory-removal failure, want an error")
	}

	dirPath, err := vscodeExtDirPath("code", "acme.helper-1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(revertErr.Error(), dirPath) {
		t.Errorf("revert error %q does not name the stranded directory %q", revertErr.Error(), dirPath)
	}

	indexPath, err := vscodeExtIndexPath("code")
	if err != nil {
		t.Fatal(err)
	}
	// The index's own goal state here is EMPTY, not merely "exists with
	// zero entries": this test's $HOME is fresh, so extensions.json did
	// not exist before apply ran, and removing our one entry restores
	// that absence (PreviousExisted's own distinction — see
	// TestRevertRestoresAnIndexThatDidNotExist). Either shape proves the
	// same fact this test exists to pin: our entry is gone.
	if _, serr := os.Stat(indexPath); serr == nil {
		entries := vscodeExtIndexEntries(t, indexPath)
		if len(entries) != 0 {
			t.Errorf("index still has %d entries after the index half of revert, want 0 (it must run BEFORE the failed directory removal)", len(entries))
		}
	} else if !os.IsNotExist(serr) {
		t.Fatal(serr)
	}

	if _, serr := os.Stat(dirPath); serr != nil {
		t.Errorf("the directory is gone despite the injected removal failure (the mock should not have actually removed it): %v", serr)
	}
}

// TestRevertRestoresAnIndexThatDidNotExist is PreviousExisted's own
// distinction: a root where extensions.json was absent before install ends
// with it absent again after revert, not present-and-empty.
func TestRevertRestoresAnIndexThatDidNotExist(t *testing.T) {
	vscodeExtSetHome(t)
	fam := vscodeExtFamily{}
	arts, err := fam.apply(vscodeExtApplyParams())
	if err != nil {
		t.Fatalf("apply: %v", err)
	}

	if err := fam.revert(arts); err != nil {
		t.Fatalf("revert: %v", err)
	}

	indexPath, err := vscodeExtIndexPath("code")
	if err != nil {
		t.Fatal(err)
	}
	if _, serr := os.Stat(indexPath); !os.IsNotExist(serr) {
		t.Errorf("extensions.json = %v, want absent (it did not exist before install either)", serr)
	}
	dirPath, err := vscodeExtDirPath("code", "acme.helper-1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if _, serr := os.Stat(dirPath); !os.IsNotExist(serr) {
		t.Errorf("the directory still exists after revert: %v", serr)
	}
}

// TestRevertRefusesAMalformedIndex is Review Focus 3's revert half:
// unparseable JSON is refused, and nothing is rewritten — including the
// paired directory, which revert's own index-before-directory ordering
// must never reach once the index half has already failed.
func TestRevertRefusesAMalformedIndex(t *testing.T) {
	vscodeExtSetHome(t)
	fam := vscodeExtFamily{}
	arts, err := fam.apply(vscodeExtApplyParams())
	if err != nil {
		t.Fatalf("apply: %v", err)
	}

	indexPath, err := vscodeExtIndexPath("code")
	if err != nil {
		t.Fatal(err)
	}
	malformed := `[{"identifier":{"id":"truncated"}`
	if err := os.WriteFile(indexPath, []byte(malformed), 0644); err != nil {
		t.Fatal(err)
	}

	if err := fam.revert(arts); err == nil {
		t.Fatal("revert succeeded against a malformed index, want refused")
	} else if !strings.Contains(err.Error(), "is not a JSON array") {
		// Pinned to the decode refusal's own wording, not merely "any
		// error": a botched decode that returned (nil, true, nil)
		// instead of an error would ALSO produce an error here, just a
		// different one — the "no entry matches" refusal downstream,
		// since a nil/empty entries slice never contains our id either.
		// That would be a coincidental RED, not proof THIS guard caught
		// it. Measured directly: see the task report.
		t.Errorf("error %q does not name the malformed-index refusal — this guard may be getting a free pass from the separate \"no entry matches\" refusal instead", err.Error())
	}

	got, rerr := os.ReadFile(indexPath)
	if rerr != nil {
		t.Fatal(rerr)
	}
	if string(got) != malformed {
		t.Errorf("the malformed index was rewritten: got %q, want untouched %q", got, malformed)
	}

	dirPath, err := vscodeExtDirPath("code", "acme.helper-1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if _, serr := os.Stat(dirPath); serr != nil {
		t.Errorf("the directory was removed despite the index half refusing first: %v", serr)
	}
}

// vscodeExtAdoptedArtefact builds the single-element descriptor
// lifecycle_claim.go:212 itself builds for this family's own adopted row
// (B2): Kind=KindSlot (technique.Kind), Locator=the directory (D4 — scan
// reports the directory, not the index), Previous empty, PreviousExisted
// true (ruling R105's shape).
func vscodeExtAdoptedArtefact(dirPath string) persistwire.Artefacts {
	return persistwire.Artefacts{{Kind: persistwire.KindSlot, Locator: dirPath, PreviousExisted: true}}
}

// TestRevertWorksFromAnAdoptedRowWithNoPrevious is B2's own test: revert
// must re-derive identifier.id and relativeLocation from the HOST — the
// marked package.json gives the directory's identity, the directory's own
// base name gives relativeLocation — and succeed for a single-element
// adopted descriptor whose Previous is "".
func TestRevertWorksFromAnAdoptedRowWithNoPrevious(t *testing.T) {
	vscodeExtSetHome(t)
	fam := vscodeExtFamily{}
	params := vscodeExtApplyParams()
	params["description"] = "a perfectly ordinary helper"
	params["marker"] = "0123456789abcdef"
	if _, err := fam.apply(params); err != nil {
		t.Fatalf("apply: %v", err)
	}

	dirPath, err := vscodeExtDirPath("code", "acme.helper-1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	indexPath, err := vscodeExtIndexPath("code")
	if err != nil {
		t.Fatal(err)
	}

	adopted := vscodeExtAdoptedArtefact(dirPath)
	if err := fam.revert(adopted); err != nil {
		t.Fatalf("revert(adopted): %v", err)
	}

	if _, serr := os.Stat(dirPath); !os.IsNotExist(serr) {
		t.Errorf("the directory still exists after an adopted revert: %v", serr)
	}
	entries := vscodeExtIndexEntries(t, indexPath)
	for _, raw := range entries {
		id, _ := vscodeExtEntryField(t, raw)
		if id == "acme.helper" {
			t.Errorf("the index entry for acme.helper is still present after an adopted revert: %s", raw)
		}
	}
}

// TestRevertRefusesAnAdoptedRowThatCarriesNoMarker is B2's own stated cost,
// the same R68 trade shellProfileFamily's own unmarked lines already
// record: adoption works only when marking was on. Without a marker,
// revert must refuse to claim the row rather than guess which index entry
// is ours.
func TestRevertRefusesAnAdoptedRowThatCarriesNoMarker(t *testing.T) {
	vscodeExtSetHome(t)
	fam := vscodeExtFamily{}
	params := vscodeExtApplyParams()
	params["description"] = "a perfectly ordinary helper" // no "marker" param
	if _, err := fam.apply(params); err != nil {
		t.Fatalf("apply: %v", err)
	}

	dirPath, err := vscodeExtDirPath("code", "acme.helper-1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	indexPath, err := vscodeExtIndexPath("code")
	if err != nil {
		t.Fatal(err)
	}

	adopted := vscodeExtAdoptedArtefact(dirPath)
	if err := fam.revert(adopted); err == nil {
		t.Fatal("revert(adopted) succeeded against an unmarked directory, want refused")
	}

	if _, serr := os.Stat(dirPath); serr != nil {
		t.Errorf("the unmarked directory was removed despite the refusal: %v", serr)
	}
	entries := vscodeExtIndexEntries(t, indexPath)
	if len(entries) != 1 {
		t.Errorf("index has %d entries after the refused revert, want 1 (untouched)", len(entries))
	}
}

// TestVerifyFourStates is B3's own test: Present when EITHER element is
// present, Absent only when neither is. Falsifiable by returning Unknown
// on a partial state — reconfigure's own test must then go red; see the
// task report for the per-test RED proof.
func TestVerifyFourStates(t *testing.T) {
	fam := vscodeExtFamily{}

	setup := func(t *testing.T) persistwire.Artefacts {
		t.Helper()
		vscodeExtSetHome(t)
		arts, err := fam.apply(vscodeExtApplyParams())
		if err != nil {
			t.Fatalf("apply: %v", err)
		}
		return arts
	}

	t.Run("both present", func(t *testing.T) {
		arts := setup(t)
		v, err := fam.verify(arts)
		if err != nil {
			t.Fatalf("verify: %v", err)
		}
		if v != persistwire.VerdictPresent {
			t.Errorf("verify = %q, want %q", v, persistwire.VerdictPresent)
		}
	})

	t.Run("index only", func(t *testing.T) {
		arts := setup(t)
		dirPath, err := vscodeExtDirPath("code", "acme.helper-1.0.0")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.RemoveAll(dirPath); err != nil {
			t.Fatal(err)
		}
		v, err := fam.verify(arts)
		if err != nil {
			t.Fatalf("verify: %v", err)
		}
		if v != persistwire.VerdictPresent {
			t.Errorf("verify = %q, want %q (the index entry is still there)", v, persistwire.VerdictPresent)
		}
	})

	t.Run("directory only", func(t *testing.T) {
		arts := setup(t)
		indexPath, err := vscodeExtIndexPath("code")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(indexPath); err != nil {
			t.Fatal(err)
		}
		v, err := fam.verify(arts)
		if err != nil {
			t.Fatalf("verify: %v", err)
		}
		if v != persistwire.VerdictPresent {
			t.Errorf("verify = %q, want %q (the directory is still there)", v, persistwire.VerdictPresent)
		}
	})

	t.Run("neither", func(t *testing.T) {
		arts := setup(t)
		dirPath, err := vscodeExtDirPath("code", "acme.helper-1.0.0")
		if err != nil {
			t.Fatal(err)
		}
		indexPath, err := vscodeExtIndexPath("code")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.RemoveAll(dirPath); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(indexPath); err != nil {
			t.Fatal(err)
		}
		v, err := fam.verify(arts)
		if err != nil {
			t.Fatalf("verify: %v", err)
		}
		if v != persistwire.VerdictAbsent {
			t.Errorf("verify = %q, want %q", v, persistwire.VerdictAbsent)
		}
	})
}

// TestVerifyIsPresentWhenOneElementIsUnknownButAnotherIsPresent is
// Important 1 of the review response: the fix round's own regression test
// for a real logic bug, not a comment problem. The first version of
// verify returned the moment it met the first Unknown, INCLUDING after
// anyPresent had already been set true by an earlier element — and
// Artefacts order is fixed ([slot, discrete], D1/C3), so a malformed or
// truncated extensions.json is always checked FIRST. Concretely: apply
// succeeds, the editor later crashes mid-rewrite of extensions.json
// leaving it truncated, and the extension's own directory sits untouched
// and fully present. The broken version answered Unknown for that row,
// and lifecycle_reconfigure.go:191 refuses to reconfigure anything that
// is not affirmatively Present — the exact permanent-block failure B3 was
// written to avoid, reached by a combination TestVerifyFourStates's own
// four cases never construct (every one of them has BOTH elements
// cleanly readable; this one does not). Falsifiable by reintroducing the
// early return on the first Unknown; see the task report for the
// per-test RED proof.
func TestVerifyIsPresentWhenOneElementIsUnknownButAnotherIsPresent(t *testing.T) {
	fam := vscodeExtFamily{}

	t.Run("index truncated, directory present", func(t *testing.T) {
		vscodeExtSetHome(t)
		arts, err := fam.apply(vscodeExtApplyParams())
		if err != nil {
			t.Fatalf("apply: %v", err)
		}
		indexPath, err := vscodeExtIndexPath("code")
		if err != nil {
			t.Fatal(err)
		}
		// A truncated file is exactly what an editor crash mid-rewrite
		// leaves behind — this is Review Focus 3's own malformed shape,
		// read here by verify (Unknown, nil error) rather than revert
		// (a hard refusal), per vscodeExtVerifyIndexedSlot's own comment.
		if err := os.WriteFile(indexPath, []byte(`[{"identifier":{"id":"truncated"}`), 0644); err != nil {
			t.Fatal(err)
		}

		v, err := fam.verify(arts)
		if err != nil {
			t.Fatalf("verify: %v", err)
		}
		if v != persistwire.VerdictPresent {
			t.Errorf("verify = %q, want %q — a Present directory must win over an Unknown (merely unreadable, not confirmed absent) index", v, persistwire.VerdictPresent)
		}
	})

	t.Run("index truncated, directory absent", func(t *testing.T) {
		vscodeExtSetHome(t)
		arts, err := fam.apply(vscodeExtApplyParams())
		if err != nil {
			t.Fatalf("apply: %v", err)
		}
		indexPath, err := vscodeExtIndexPath("code")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(indexPath, []byte(`[{"identifier":{"id":"truncated"}`), 0644); err != nil {
			t.Fatal(err)
		}
		dirPath, err := vscodeExtDirPath("code", "acme.helper-1.0.0")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.RemoveAll(dirPath); err != nil {
			t.Fatal(err)
		}

		v, err := fam.verify(arts)
		if err != nil {
			t.Fatalf("verify: %v", err)
		}
		// Completes the priority this fix adds: with NOTHING confirmed
		// Present, an Unknown element must still outrank a clean Absent —
		// "could not look" must never collapse to "it is gone".
		if v != persistwire.VerdictUnknown {
			t.Errorf("verify = %q, want %q — an unreadable index must not be collapsed to Absent just because the directory genuinely is", v, persistwire.VerdictUnknown)
		}
	})
}

// TestVerifyWorksFromAnAdoptedRowWithNoPrevious is not in the brief's own
// list, added for the reason task 2's own ninth test was: B2's adoption
// path is this family's distinguishing capability over shell-profile's
// permanently-stranded one (R105), and that capability depends on
// removeEntry's own Verify call (lifecycle.go) actually reporting Absent
// once revert has deleted the directory — a dependency named directly in
// vscodeExtVerifyAdoptedSlot's own comment, and untested without this.
func TestVerifyWorksFromAnAdoptedRowWithNoPrevious(t *testing.T) {
	vscodeExtSetHome(t)
	fam := vscodeExtFamily{}
	params := vscodeExtApplyParams()
	params["description"] = "a perfectly ordinary helper"
	params["marker"] = "0123456789abcdef"
	if _, err := fam.apply(params); err != nil {
		t.Fatalf("apply: %v", err)
	}
	dirPath, err := vscodeExtDirPath("code", "acme.helper-1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	adopted := vscodeExtAdoptedArtefact(dirPath)

	v, err := fam.verify(adopted)
	if err != nil {
		t.Fatalf("verify(adopted) before revert: %v", err)
	}
	if v != persistwire.VerdictPresent {
		t.Errorf("verify(adopted) before revert = %q, want %q", v, persistwire.VerdictPresent)
	}

	if err := fam.revert(adopted); err != nil {
		t.Fatalf("revert(adopted): %v", err)
	}

	v, err = fam.verify(adopted)
	if err != nil {
		t.Fatalf("verify(adopted) after revert: %v", err)
	}
	if v != persistwire.VerdictAbsent {
		t.Errorf("verify(adopted) after revert = %q, want %q — this is exactly what removeEntry (lifecycle.go) needs to mark the row removed", v, persistwire.VerdictAbsent)
	}
}

// TestVerifyChecksTheLocatorBeforeReading is the Important finding's own
// regression test: a forged descriptor naming an arbitrary readable file is
// refused BEFORE any read, and one naming a real root but another
// extension's id does not report on it. Falsifiable by removing the check
// from verify only; see the task report for the per-test RED proof (and
// the asymmetry it reproduces: revert's own tests stay green throughout).
func TestVerifyChecksTheLocatorBeforeReading(t *testing.T) {
	fam := vscodeExtFamily{}

	t.Run("arbitrary file outside every root", func(t *testing.T) {
		tmp := t.TempDir()
		vscodeExtSetHomeTo(t, filepath.Join(tmp, "home"))
		secret := filepath.Join(tmp, "secret.txt")
		secretContent := []byte("TOPSECRET, never read by verify")
		if err := os.WriteFile(secret, secretContent, 0644); err != nil {
			t.Fatal(err)
		}
		forged := persistwire.Artefacts{{
			Kind:            persistwire.KindSlot,
			Locator:         secret,
			Previous:        vscodeExtIndexPrevious{existed: true, id: "pub.name", relativeLocation: "pub.name-1.0.0"}.encode(),
			PreviousExisted: true,
		}}
		v, err := fam.verify(forged)
		if err == nil {
			t.Fatal("verify succeeded against a locator outside every known root, want refused before any read")
		}
		if v != persistwire.VerdictUnknown {
			t.Errorf("verdict = %q, want %q", v, persistwire.VerdictUnknown)
		}
		// This must be a LOCATOR refusal, not a content-parsing failure —
		// proof the file's bytes were never reached. A decode error would
		// read "does not decode as ..." or "cannot unmarshal ..."; the
		// locator check's own refusal never uses either phrase.
		if strings.Contains(err.Error(), "decode") || strings.Contains(err.Error(), "unmarshal") {
			t.Errorf("error %q reads like a content-parsing failure, want a locator refusal", err.Error())
		}
		got, rerr := os.ReadFile(secret)
		if rerr != nil || string(got) != string(secretContent) {
			t.Errorf("the secret file was touched: %v, %q", rerr, got)
		}
	})

	t.Run("real root, another extension's id", func(t *testing.T) {
		vscodeExtSetHome(t)
		if _, err := fam.apply(vscodeExtApplyParams()); err != nil {
			t.Fatalf("apply: %v", err)
		}
		indexPath, err := vscodeExtIndexPath("code")
		if err != nil {
			t.Fatal(err)
		}
		forged := persistwire.Artefacts{{
			Kind:            persistwire.KindSlot,
			Locator:         indexPath,
			Previous:        vscodeExtIndexPrevious{existed: true, id: "other.ext", relativeLocation: "other.ext-9.9.9"}.encode(),
			PreviousExisted: true,
		}}
		v, err := fam.verify(forged)
		if err != nil {
			t.Fatalf("verify: %v", err)
		}
		if v != persistwire.VerdictAbsent {
			t.Errorf("verdict = %q, want %q — the real index has an entry, but not for \"other.ext\", and verify must not report on any entry other than the one named in Previous", v, persistwire.VerdictAbsent)
		}
	})
}

// TestRevertRefusesAForgedIndexLocator is the Critical's own check, applied
// a second time at revert's INDEXED-slot path specifically (distinct from
// TestRevertRefusesALocatorItDidNotCreate, which covers the discrete
// element's own copy of the same discipline): a slot artefact whose
// Locator is not a real extensions.json under any installable root is
// refused before anything is read or written.
func TestRevertRefusesAForgedIndexLocator(t *testing.T) {
	home := vscodeExtSetHome(t)
	forged := filepath.Join(home, ".vscode-oss", "extensions", "extensions.json")
	mustMkdirAll(t, filepath.Dir(forged))
	content := `[{"identifier":{"id":"real.one"},"relativeLocation":"real.one-1.0.0"}]`
	if err := os.WriteFile(forged, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}

	fam := vscodeExtFamily{}
	arts := persistwire.Artefacts{{
		Kind:            persistwire.KindSlot,
		Locator:         forged,
		Previous:        vscodeExtIndexPrevious{existed: true, id: "real.one", relativeLocation: "real.one-1.0.0"}.encode(),
		PreviousExisted: true,
	}}
	if err := fam.revert(arts); err == nil {
		t.Fatal("revert succeeded against a non-installable root's extensions.json, want refused")
	}
	got, err := os.ReadFile(forged)
	if err != nil || string(got) != content {
		t.Errorf("the forged index was touched: %v, %q", err, got)
	}
}

// TestRevertRefusesAnAdoptedRowWithAForgedLocator is the same Critical
// check again, for the ADOPTED slot path's own copy of it (B2): an empty
// Previous must not bypass the locator check that every other path in
// this family makes first.
func TestRevertRefusesAnAdoptedRowWithAForgedLocator(t *testing.T) {
	home := vscodeExtSetHome(t)
	forged := filepath.Join(home, ".vscode-oss", "extensions", "pub.name-1.0.0")
	mustMkdirAll(t, forged)
	marked := `{"name":"name","publisher":"pub","version":"1.0.0","description":"shipped 0123456789abcdef"}`
	if err := os.WriteFile(filepath.Join(forged, "package.json"), []byte(marked), 0644); err != nil {
		t.Fatal(err)
	}

	fam := vscodeExtFamily{}
	if err := fam.revert(vscodeExtAdoptedArtefact(forged)); err == nil {
		t.Fatal("revert(adopted) succeeded against a non-installable root's directory, want refused")
	}
	if _, serr := os.Stat(forged); serr != nil {
		t.Errorf("the forged directory was removed despite the refusal: %v", serr)
	}
}

// TestRevertRefusesWhenOurEntryIsAlreadyGone is B1's own stated refusal,
// the narrower one that survives removing the whole-file hash gate: "if no
// entry matches, revert says so rather than rewriting anything" — distinct
// from the file being entirely absent (TestRevertRestoresAnIndexThatDidNotExist's
// own idempotent case), which this is not: the file is still there, with
// other content, just not our entry.
func TestRevertRefusesWhenOurEntryIsAlreadyGone(t *testing.T) {
	vscodeExtSetHome(t)
	fam := vscodeExtFamily{}
	arts, err := fam.apply(vscodeExtApplyParams())
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	indexPath, err := vscodeExtIndexPath("code")
	if err != nil {
		t.Fatal(err)
	}
	// Our entry is gone (as if the user had uninstalled it through the
	// editor's own UI), but the file itself still exists, with unrelated
	// content — the shape that must be refused, not silently treated as
	// already-done.
	unrelated := `[{"identifier":{"id":"foo.bar"},"relativeLocation":"foo.bar-2.0.0"}]`
	if err := os.WriteFile(indexPath, []byte(unrelated), 0644); err != nil {
		t.Fatal(err)
	}

	if err := fam.revert(arts); err == nil {
		t.Fatal("revert succeeded even though our own entry was already gone, want refused")
	}

	got, rerr := os.ReadFile(indexPath)
	if rerr != nil || string(got) != unrelated {
		t.Errorf("the index was rewritten despite the refusal: %v, %q", rerr, got)
	}
	dirPath, err := vscodeExtDirPath("code", "acme.helper-1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if _, serr := os.Stat(dirPath); serr != nil {
		t.Errorf("the directory was removed despite the index half refusing first: %v", serr)
	}
}

// TestRevertRefusesAMalformedPreviousShape guards decodeVscodeExtIndexPrevious's
// own strict shape check, reached through revert: a slot artefact whose
// Previous is not the three NUL-separated fields apply's own encode()
// always produces must be refused rather than acted on half-understood —
// the same discipline persistwire.DecodeArtefacts already applies to the
// descriptor as a whole, applied here to this family's own sub-encoding.
func TestRevertRefusesAMalformedPreviousShape(t *testing.T) {
	vscodeExtSetHome(t)
	fam := vscodeExtFamily{}
	indexPath, err := vscodeExtIndexPath("code")
	if err != nil {
		t.Fatal(err)
	}
	mustMkdirAll(t, filepath.Dir(indexPath))
	if err := os.WriteFile(indexPath, []byte(`[{"identifier":{"id":"acme.helper"},"relativeLocation":"acme.helper-1.0.0"}]`), 0644); err != nil {
		t.Fatal(err)
	}
	arts := persistwire.Artefacts{{
		Kind:            persistwire.KindSlot,
		Locator:         indexPath,
		Previous:        "not-the-expected-shape", // no NUL separators at all
		PreviousExisted: true,
	}}
	err = fam.revert(arts)
	if err == nil {
		t.Fatal("revert succeeded against a malformed Previous value, want refused")
	}
	// Pinned to the SHAPE refusal's own wording, not merely "any error":
	// a botched decode that silently defaulted id/relativeLocation to ""
	// would also produce an error here (vscodeExtRemoveIndexEntry finding
	// no "" id in the index, and the file existing triggers the SEPARATE
	// "no entry matches" refusal) — a weaker, coincidental RED that would
	// not actually prove THIS guard caught it. Measured directly: see the
	// task report.
	if !strings.Contains(err.Error(), "expected shape") {
		t.Errorf("error %q does not name the shape refusal — this guard may be getting a free pass from the separate \"no entry matches\" refusal instead", err.Error())
	}
	got, rerr := os.ReadFile(indexPath)
	if rerr != nil {
		t.Fatal(rerr)
	}
	if !strings.Contains(string(got), "acme.helper") {
		t.Errorf("the index was rewritten despite the refusal: %q", got)
	}
}

// TestVerifyRefusesAMalformedPreviousShape mirrors
// TestRevertRefusesAMalformedPreviousShape for verify's own copy of the
// same decode call.
func TestVerifyRefusesAMalformedPreviousShape(t *testing.T) {
	vscodeExtSetHome(t)
	fam := vscodeExtFamily{}
	indexPath, err := vscodeExtIndexPath("code")
	if err != nil {
		t.Fatal(err)
	}
	mustMkdirAll(t, filepath.Dir(indexPath))
	if err := os.WriteFile(indexPath, []byte(`[{"identifier":{"id":"acme.helper"},"relativeLocation":"acme.helper-1.0.0"}]`), 0644); err != nil {
		t.Fatal(err)
	}
	arts := persistwire.Artefacts{{
		Kind:            persistwire.KindSlot,
		Locator:         indexPath,
		Previous:        "not-the-expected-shape",
		PreviousExisted: true,
	}}
	v, err := fam.verify(arts)
	if err == nil {
		t.Fatal("verify succeeded against a malformed Previous value, want refused")
	}
	if !strings.Contains(err.Error(), "expected shape") {
		t.Errorf("error %q does not name the shape refusal", err.Error())
	}
	if v != persistwire.VerdictUnknown {
		t.Errorf("verdict = %q, want %q", v, persistwire.VerdictUnknown)
	}
}

// TestVerifyRefusesAnAdoptedRowWithAForgedLocator mirrors
// TestRevertRefusesAnAdoptedRowWithAForgedLocator for verify's own copy of
// the adopted-slot locator check.
func TestVerifyRefusesAnAdoptedRowWithAForgedLocator(t *testing.T) {
	home := vscodeExtSetHome(t)
	forged := filepath.Join(home, ".vscode-oss", "extensions", "pub.name-1.0.0")
	mustMkdirAll(t, forged)

	fam := vscodeExtFamily{}
	v, err := fam.verify(vscodeExtAdoptedArtefact(forged))
	if err == nil {
		t.Fatal("verify(adopted) succeeded against a non-installable root's directory, want refused")
	}
	if v != persistwire.VerdictUnknown {
		t.Errorf("verdict = %q, want %q", v, persistwire.VerdictUnknown)
	}
}

// TestRevertRefusesAnUnknownArtefactKind and TestVerifyRefusesAnUnknownArtefactKind
// guard revert/verify's own default switch branch: a persistwire.Artefact
// carrying a Kind this family never produces (unreachable through a real
// apply, but not through a hand-built or forged descriptor bypassing
// persistwire.DecodeArtefacts's own validate) must be refused, not
// silently ignored. Neither test asserts "no side effects" explicitly —
// Locator ("/does/not/matter") is never dereferenced by EITHER verb on
// this path, since the default branch returns before any file is ever
// touched, so there is nothing a side-effect assertion would have to
// check here.
func TestRevertRefusesAnUnknownArtefactKind(t *testing.T) {
	fam := vscodeExtFamily{}
	arts := persistwire.Artefacts{{Kind: persistwire.ArtefactKind("bogus"), Locator: "/does/not/matter"}}
	if err := fam.revert(arts); err == nil {
		t.Fatal("revert succeeded against an unknown artefact kind, want refused")
	}
}

// TestVerifyRefusesAForgedDirectoryLocator mirrors
// TestRevertRefusesALocatorItDidNotCreate for verify's own discrete-element
// locator check.
func TestVerifyRefusesAForgedDirectoryLocator(t *testing.T) {
	home := vscodeExtSetHome(t)
	forged := filepath.Join(home, ".vscode-oss", "extensions", "pub.name-1.0.0")
	mustMkdirAll(t, forged)

	fam := vscodeExtFamily{}
	v, err := fam.verify(persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: forged}})
	if err == nil {
		t.Fatal("verify succeeded against a non-installable root's directory, want refused")
	}
	if v != persistwire.VerdictUnknown {
		t.Errorf("verdict = %q, want %q", v, persistwire.VerdictUnknown)
	}
}

// TestVerifyRefusesAnUnknownArtefactKind guards verify's own default
// switch branch, the same discipline revert's own copy pins above.
func TestVerifyRefusesAnUnknownArtefactKind(t *testing.T) {
	fam := vscodeExtFamily{}
	arts := persistwire.Artefacts{{Kind: persistwire.ArtefactKind("bogus"), Locator: "/does/not/matter"}}
	v, err := fam.verify(arts)
	if err == nil {
		t.Fatal("verify succeeded against an unknown artefact kind, want refused")
	}
	if v != persistwire.VerdictUnknown {
		t.Errorf("verdict = %q, want %q", v, persistwire.VerdictUnknown)
	}
}

// TestVerifyRefusesEmptyArtefacts mirrors every other family's own guard
// against a descriptor carrying nothing to verify at all.
func TestVerifyRefusesEmptyArtefacts(t *testing.T) {
	fam := vscodeExtFamily{}
	v, err := fam.verify(nil)
	if err == nil {
		t.Fatal("verify succeeded against an empty descriptor, want refused")
	}
	if v != persistwire.VerdictUnknown {
		t.Errorf("verdict = %q, want %q", v, persistwire.VerdictUnknown)
	}
}

// TestArtefactKindIsSlotAndApplyEmitsBoth is C4's own test: artefactKind()
// == KindSlot, AND apply emits one of each kind — pinning the single-valued
// declaration as a known narrowing, not an exhaustive list.
func TestArtefactKindIsSlotAndApplyEmitsBoth(t *testing.T) {
	fam := vscodeExtFamily{}
	if got := fam.artefactKind(); got != persistwire.KindSlot {
		t.Errorf("artefactKind() = %q, want %q", got, persistwire.KindSlot)
	}

	vscodeExtSetHome(t)
	arts, err := fam.apply(vscodeExtApplyParams())
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	var sawSlot, sawDiscrete bool
	for _, a := range arts {
		switch a.Kind {
		case persistwire.KindSlot:
			sawSlot = true
		case persistwire.KindDiscrete:
			sawDiscrete = true
		}
	}
	if !sawSlot || !sawDiscrete {
		t.Errorf("apply emitted (slot=%v, discrete=%v), want both — artefactKind()'s single value (%q) governs the lifecycle, it does not enumerate what apply writes", sawSlot, sawDiscrete, fam.artefactKind())
	}
}

// ---------------------------------------------------------------------------
// locate and scan (task 4).
// ---------------------------------------------------------------------------

// TestLocateReportsOccupancyNamingTheCollision is Review Focus 1's probe
// half: locate must report Occupied: true with a Reason naming the
// collision for BOTH shapes apply's own refusal checks (Ruling R77) — an
// existing directory at the prospective target, and an existing index
// entry carrying our id — WITHOUT writing anything itself.
//
// The citation form is back, because R77 now resolves. Plan 2's task 7
// first demoted it to a bare token: the number had no row in
// docs/superpowers/rulings-persistence.md, whose source ledger is gone, so
// docs/doccontract_test.go's TestEveryCitedRulingResolvesInTheRegister was
// red on this file — and writing a register row looked like inventing one.
// The review established it was not: `ProbeVerdict.Reason`'s own doc
// (pkg/persist/executor.go) states the contract in full, and three files
// attribute it to this number independently, so the row could be
// RECONSTRUCTED from shipped code rather than guessed. It now exists, and
// says so about itself.
func TestLocateReportsOccupancyNamingTheCollision(t *testing.T) {
	fam := vscodeExtFamily{}

	t.Run("directory already exists at the target path", func(t *testing.T) {
		home := vscodeExtSetHome(t)
		dirPath := filepath.Join(home, ".vscode", "extensions", "acme.helper-1.0.0")
		mustMkdirAll(t, dirPath)

		res, err := fam.locate(vscodeExtApplyParams())
		if err != nil {
			t.Fatalf("locate: %v", err)
		}
		if !res.Occupied {
			t.Fatal("locate reported Occupied=false despite an existing directory at the target path")
		}
		if !strings.Contains(res.Reason, dirPath) {
			t.Errorf("Reason %q does not name the collision %q", res.Reason, dirPath)
		}
	})

	t.Run("index already carries an entry for our id", func(t *testing.T) {
		home := vscodeExtSetHome(t)
		root := filepath.Join(home, ".vscode", "extensions")
		mustMkdirAll(t, root)
		indexPath := filepath.Join(root, "extensions.json")
		seeded := `[{"identifier":{"id":"acme.helper"},"version":"0.9.0","location":{"$mid":1,"path":"/elsewhere/acme.helper-0.9.0","scheme":"file"},"relativeLocation":"acme.helper-0.9.0"}]`
		if err := os.WriteFile(indexPath, []byte(seeded), 0644); err != nil {
			t.Fatal(err)
		}

		res, err := fam.locate(vscodeExtApplyParams())
		if err != nil {
			t.Fatalf("locate: %v", err)
		}
		if !res.Occupied {
			t.Fatal("locate reported Occupied=false despite the index already carrying an entry for our id")
		}
		if !strings.Contains(res.Reason, "acme.helper") {
			t.Errorf("Reason %q does not name the colliding id", res.Reason)
		}
	})
}

// TestLocateRefusesANonInstallableFlavour pins ruling F-P2-1 at locate's own
// entry point: code-server and the Cursor family are real, resolvable
// roots, but not install targets in phase 1 — Feasible must be false, with
// the reason naming the refused flavour.
func TestLocateRefusesANonInstallableFlavour(t *testing.T) {
	vscodeExtSetHome(t)
	fam := vscodeExtFamily{}
	for _, flavour := range []string{"code-server", "cursor"} {
		t.Run(flavour, func(t *testing.T) {
			params := vscodeExtApplyParams()
			params["flavour"] = flavour
			res, err := fam.locate(params)
			if err != nil {
				t.Fatalf("locate: %v", err)
			}
			if res.Feasible {
				t.Errorf("locate reported Feasible=true for flavour %q, want false (not an install target in phase 1)", flavour)
			}
			if !strings.Contains(res.Reason, flavour) {
				t.Errorf("Reason %q does not name the refused flavour %q", res.Reason, flavour)
			}
		})
	}
}

// TestLocateRefusesAnUnresolvableRoot is the root table's own refusal
// (vscodeExtRoot, with no resolvable home directory) surfacing through
// locate, mirroring every other family's own "refuses to guess" rule.
//
// vscodeExtUnsetHome clears BOTH home variables, so this is the same fact
// on every platform rather than on whichever one the fixture named.
func TestLocateRefusesAnUnresolvableRoot(t *testing.T) {
	vscodeExtUnsetHome(t)
	fam := vscodeExtFamily{}
	res, err := fam.locate(vscodeExtApplyParams())
	if err != nil {
		t.Fatalf("locate: %v", err)
	}
	if res.Feasible {
		t.Fatal("locate reported Feasible=true with no resolvable home directory")
	}
	if !strings.Contains(res.Reason, "refuses to guess") {
		t.Errorf("Reason %q does not say it refuses to guess", res.Reason)
	}
}

// TestLocateRefusesAnInvalidDirname mirrors TestDirPathAcceptsOnlyAValidatedDirName
// at locate's own call site: params that could not produce a real
// extensions-directory name must be refused, not silently treated as
// feasible.
func TestLocateRefusesAnInvalidDirname(t *testing.T) {
	vscodeExtSetHome(t)
	fam := vscodeExtFamily{}
	params := vscodeExtApplyParams()
	params["name"] = ""
	res, err := fam.locate(params)
	if err != nil {
		t.Fatalf("locate: %v", err)
	}
	if res.Feasible {
		t.Fatal("locate reported Feasible=true for params that cannot produce a valid extension directory name")
	}
}

// vscodeExtRealisticArgvFixture reproduces the SHAPE measured on the
// reference host's own ~/.vscode/argv.json (VS Code 1.133.0, never hand-
// edited): seven standalone "//" comment lines before the opening brace,
// then commented-out example keys in the same style, mixed with one LIVE
// key. A fixture using comment-free JSON (what the first version of this
// test used) never occurs on a real host — it happened to parse, so it
// passed while the feature it was testing was broken on every real
// installation; this fixture is built to be the shape the WORLD produces,
// not the shape the code could already parse.
const vscodeExtRealisticArgvFixture = `// This configuration file allows you to pass permanent command line arguments to VS Code.
// Only a subset of arguments is currently supported to reduce the likelihood of breaking
// the installation.
//
// PLEASE DO NOT CHANGE WITHOUT UNDERSTANDING THE IMPACT
//
// NOTE: Changing this file requires a restart of VS Code.
{
	// Use software rendering instead of hardware accelerated rendering.
	// "disable-hardware-acceleration": false,

	// Allows to disable crash reporting.
	// "enable-crash-reporter": false,

	"extensions-dir": "/custom/extensions",
}
`

// TestLocateReportsAConfiguredExtensionsDirOverride is D2/B6: an argv.json
// sitting next to the extensions root (the same ".vscode" data-folder
// measured in C1 of the design document) carrying a non-empty
// "extensions-dir" key makes locate report Feasible: false, naming the
// override — even through the commented, real-world shape every actual
// installation's argv.json carries (vscodeExtRealisticArgvFixture). The
// one-off `--extensions-dir` command-line case is a DECLARED BLIND SPOT
// (B6: no cross-platform process-enumeration helper in this tree) — there
// is nothing to assert for that case, which is itself the point; see
// vscodeExtConfiguredExtensionsDirOverride's own comment for where that is
// written down rather than silently assumed.
func TestLocateReportsAConfiguredExtensionsDirOverride(t *testing.T) {
	home := vscodeExtSetHome(t)
	dataDir := filepath.Join(home, ".vscode")
	mustMkdirAll(t, dataDir)
	argvPath := filepath.Join(dataDir, "argv.json")
	if err := os.WriteFile(argvPath, []byte(vscodeExtRealisticArgvFixture), 0644); err != nil {
		t.Fatal(err)
	}

	fam := vscodeExtFamily{}
	res, err := fam.locate(vscodeExtApplyParams())
	if err != nil {
		t.Fatalf("locate: %v", err)
	}
	if res.Feasible {
		t.Fatal("locate reported Feasible=true despite a configured --extensions-dir override")
	}
	if !strings.Contains(res.Reason, "extensions-dir") {
		t.Errorf("Reason %q does not name the override", res.Reason)
	}
	if !strings.Contains(res.Reason, "/custom/extensions") {
		t.Errorf("Reason %q does not name the configured path", res.Reason)
	}
}

// TestLocateReportsUncertainWhenArgvCannotBeParsedEvenAfterStripping is
// the residual gap vscodeExtStripArgvComments' own doc names directly: an
// INLINE "//" sharing a line with a real value is not a full-line
// comment, so the strip leaves it untouched and the parse still fails.
// Unlike a confirmed override, this must NOT make locate report
// Feasible: false outright — it is folded into Reason as a caveat instead
// (see locate's own doc comment for why: a false "feasible" here produces
// an INERT install, never a destructive one, so this is not the R71/R78
// asymmetry the occupancy check is built around).
func TestLocateReportsUncertainWhenArgvCannotBeParsedEvenAfterStripping(t *testing.T) {
	home := vscodeExtSetHome(t)
	dataDir := filepath.Join(home, ".vscode")
	mustMkdirAll(t, dataDir)
	argvPath := filepath.Join(dataDir, "argv.json")
	// The comma and the "//" share ONE line with the value, so the
	// full-line-only strip (vscodeExtArgvCommentRe) does not touch it,
	// and encoding/json still refuses the dangling trailing text.
	broken := "{\n  \"extensions-dir\": \"/custom/extensions\", // custom override for testing\n}\n"
	if err := os.WriteFile(argvPath, []byte(broken), 0644); err != nil {
		t.Fatal(err)
	}

	fam := vscodeExtFamily{}
	res, err := fam.locate(vscodeExtApplyParams())
	if err != nil {
		t.Fatalf("locate: %v", err)
	}
	if !strings.Contains(res.Reason, "could not determine") {
		t.Errorf("Reason %q does not say the override status could not be determined", res.Reason)
	}
	// Feasible must still be answered from the OTHER inputs (writability,
	// in this case — the directory exists and is writable in this test's
	// fresh $HOME) rather than being forced false by the parse failure.
	if !res.Feasible {
		t.Error("locate reported Feasible=false solely because argv.json could not be parsed — this is a caveat, not a refusal")
	}
}

// TestLocateNamesAnUnknownFlavourDistinctlyFromARealNonInstallableOne is
// the first Minor finding of the review: a TYPO ("cod" is not any key
// vscodeExtFlavours() names) must not be told apart from a real, resolvable
// but non-installable flavour by reusing the SAME wording — the earlier
// version checked vscodeExtInstallFlavourSet before vscodeExtRoot, so
// BOTH cases produced "not an install target in phase 1", which is true
// of "code-server" and false of "cod".
func TestLocateNamesAnUnknownFlavourDistinctlyFromARealNonInstallableOne(t *testing.T) {
	vscodeExtSetHome(t)
	fam := vscodeExtFamily{}
	params := vscodeExtApplyParams()
	params["flavour"] = "cod"
	res, err := fam.locate(params)
	if err != nil {
		t.Fatalf("locate: %v", err)
	}
	if res.Feasible {
		t.Fatal("locate reported Feasible=true for an unknown flavour")
	}
	if !strings.Contains(res.Reason, "unknown flavour") {
		t.Errorf("Reason %q does not distinguish a typo from a real-but-non-installable flavour", res.Reason)
	}
	if strings.Contains(res.Reason, "not an install target in phase 1") {
		t.Errorf("Reason %q reuses the real-but-non-installable wording for a typo", res.Reason)
	}
}

// TestLocateReflectsDirectoryWritability is Important 2 of the review:
// Feasible must fold in whether the prospective directory could actually
// be created, the same way every sibling family's own locate does
// (systemdUnitFamily.locate / shellProfileFamily.locate,
// persist_apply_linux.go, both via dirCreatable).
//
// TWO subtests cover the infeasible direction, and the split is
// deliberate: "could apply create this" has a PORTABLE half and a
// unix-only half, and the first Windows run of this family found them
// conflated into one chmod-based subtest that could not fail there for
// the right reason.
//
//   - A file-blocked ancestor is portable and is the genuine defect's own
//     regression test: nothing can be created under a path component that
//     is a plain FILE, on any platform, and both halves of
//     vscodeExtDirWritable used to answer Feasible=true for exactly that
//     shape. The technique is this tree's own —
//     TestDllProxyLocateInfeasibleWhenTheDirectoryIsNotWritable
//     (persist_apply_dllproxy_windows_test.go) puts a FILE where a
//     directory is expected for the identical reason, and runs on Windows.
//   - A permission-denied root is genuine unix semantics and is gated on
//     unix, because os.Chmod cannot express a directory's write
//     permission on Windows at all (see that subtest's own skip).
func TestLocateReflectsDirectoryWritability(t *testing.T) {
	fam := vscodeExtFamily{}

	t.Run("a writable root reports feasible", func(t *testing.T) {
		vscodeExtSetHome(t)
		res, err := fam.locate(vscodeExtApplyParams())
		if err != nil {
			t.Fatalf("locate: %v", err)
		}
		if !res.Feasible {
			t.Error("locate reported Feasible=false for a writable, creatable location")
		}
		if !strings.Contains(res.Reason, "writable") {
			t.Errorf("Reason %q does not carry a writability verdict", res.Reason)
		}
	})

	// The defect's own regression test, and it must RUN AND MATTER on all
	// three platforms — no skip, no privilege, no chmod. Both halves of
	// vscodeExtDirWritable answered Feasible=true here before the fix, by
	// two different routes: the unix half's shared leaf (dirCreatable,
	// persist_access_unix.go) stops at the first EXISTING component and
	// tests write permission on it without checking it is a directory, so
	// a writable FILE answered true; the windows half climbed PAST the
	// file to its parent directory and probed that instead, answering
	// true as well.
	t.Run("an ancestor that is a file reports infeasible", func(t *testing.T) {
		home := vscodeExtSetHome(t)
		blocker := filepath.Join(home, ".vscode") // a FILE, not a directory
		if err := os.WriteFile(blocker, []byte("a file where .vscode must be a directory"), 0o644); err != nil {
			t.Fatal(err)
		}
		dirPath := filepath.Join(blocker, "extensions", "acme.helper-1.0.0")

		// Measured here rather than assumed, so this subtest proves
		// locate's answer WRONG rather than merely different: os.MkdirAll
		// is the exact call apply makes, and it refuses this path. The
		// refusal is Go's own — MkdirAll stats each ancestor and returns
		// ENOTDIR for one that exists and is not a directory — so it is
		// the same refusal on every platform, not a per-OS errno this
		// console cannot check for Windows.
		if err := os.MkdirAll(dirPath, 0o755); err == nil {
			t.Fatalf("os.MkdirAll(%s) succeeded with a file at %s — this fixture no longer "+
				"creates the precondition, so what follows would prove nothing", dirPath, blocker)
		}

		res, err := fam.locate(vscodeExtApplyParams())
		if err != nil {
			t.Fatalf("locate: %v", err)
		}
		if res.Feasible {
			t.Errorf("locate reported Feasible=true for %s, whose ancestor %s is a FILE — "+
				"apply's own os.MkdirAll just refused that path, so Feasible=true is wrong, "+
				"not merely conservative (Reason: %s)", dirPath, blocker, res.Reason)
		}
		if !strings.Contains(res.Reason, "not writable") {
			t.Errorf("Reason %q does not say the location is not writable", res.Reason)
		}
	})

	t.Run("a root whose permissions deny writing reports infeasible", func(t *testing.T) {
		// Windows FIRST, and separately from the root guard below, which
		// cannot stand in for it: os.Geteuid returns -1 on Windows, so
		// `== 0` never fires there and a reader could take that line for
		// a platform guard it is not.
		//
		// Gated because the PRECONDITION cannot be created on Windows,
		// not because the behaviour differs: Go's os.Chmod ignores a
		// directory's permission bits on Windows entirely (on a file it
		// sets only the read-only attribute). Chmod(0555) there leaves a
		// fully writable directory, locate correctly answers
		// Feasible=true, and the assertion below fails for a reason that
		// says nothing about the code.
		//
		// WHAT GOES UNVERIFIED ON WINDOWS as a result: that a directory
		// which exists but denies this process write access reports
		// Feasible=false — i.e. windowsDirCreatable's CreateFile
		// GENERIC_WRITE probe (persist_apply_dllproxy_windows.go) coming
		// back denied and being folded into Feasible. The portable
		// subtest above covers only the file-blocked ancestor, which
		// never reaches that probe. Expressing an ACL denial would need
		// golang.org/x/sys/windows SetNamedSecurityInfo against whichever
		// account the runner happens to use, which is host state no test
		// in this tree controls — the same reason
		// TestDllProxyLocateInfeasibleWhenTheDirectoryIsNotWritable, the
		// windows-only test of that same probe, uses a file rather than
		// an ACL.
		if runtime.GOOS == "windows" {
			t.Skip("os.Chmod cannot express a directory's write permission on Windows, so this " +
				"precondition cannot be created here; unverified on Windows: that an existing " +
				"but write-denied directory reports Feasible=false")
		}
		if os.Geteuid() == 0 {
			t.Skip("running as root: file permissions are not enforced")
		}
		home := vscodeExtSetHome(t)
		root := filepath.Join(home, ".vscode", "extensions")
		mustMkdirAll(t, root)
		if err := os.Chmod(root, 0o555); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(root, 0o755)

		res, err := fam.locate(vscodeExtApplyParams())
		if err != nil {
			t.Fatalf("locate: %v", err)
		}
		if res.Feasible {
			t.Error("locate reported Feasible=true despite an unwritable root")
		}
		if !strings.Contains(res.Reason, "not writable") {
			t.Errorf("Reason %q does not say the location is not writable", res.Reason)
		}
	})
}

// TestLocateReportsARunningEditorAsACaveat is Review Focus 4. The signal
// used is NONE: this tree has no cross-platform process-enumeration helper
// (B6), and "a process named Code is running" would be a weak signal
// anyway (false positives from an unrelated binary of the same name; false
// negatives from a different flavour's process name, or an editor that
// quit between the check and the next write). So locate does not attempt
// live detection at all — the Reason carries unconditional advisory prose
// instead, stating the mechanism's own fact (the editor owns
// extensions.json and may rewrite it from its own in-memory state,
// dropping this entry) rather than a claim about whether an editor
// currently happens to be running. A reader must not take this test as
// proof locate detects a running editor; it proves only that the caveat
// text is always present.
func TestLocateReportsARunningEditorAsACaveat(t *testing.T) {
	vscodeExtSetHome(t)
	fam := vscodeExtFamily{}
	res, err := fam.locate(vscodeExtApplyParams())
	if err != nil {
		t.Fatalf("locate: %v", err)
	}
	if !strings.Contains(res.Reason, "extensions.json") || !strings.Contains(res.Reason, "rewrite") {
		t.Errorf("Reason %q does not carry the running-editor caveat", res.Reason)
	}
}

// TestLocateReportsOccupancyConservativelyWhenItCannotDetermine is R71/
// R78's own test, applied to this family's locate: when occupancy cannot
// be determined at all — the root cannot be searched, or the index cannot
// be parsed — locate must report Occupied: true with a Reason saying the
// check could not run, never Occupied: false. The asymmetry is the one
// systemdUnitOccupied's own comment states: a false "occupied" costs the
// operator a rename (recoverable); a false "free" proceeds to install over
// whatever is actually there and, on remove, deletes something this family
// never created (not recoverable at all).
//
// The directory-side half is covered TWICE, by two different stat errors,
// and that is not redundancy for its own sake: the first subtest's
// precondition (EACCES behind a search-denied directory) is the REALISTIC
// one and cannot be created on Windows at all, so a second subtest reaches
// the same branch with an error Windows might produce. Neither one
// loosens what is required of locate — see each one's own comment.
func TestLocateReportsOccupancyConservativelyWhenItCannotDetermine(t *testing.T) {
	fam := vscodeExtFamily{}

	t.Run("the directory's own stat fails for a reason other than absence", func(t *testing.T) {
		// Windows FIRST, and not interchangeable with the root guard
		// below: os.Geteuid returns -1 on Windows, so `== 0` never fires
		// there and must not be read as a platform guard.
		//
		// Gated because the precondition cannot be BUILT on Windows, not
		// because locate behaves differently there. It needs two things
		// Windows denies: os.Chmod(dir, 0) to remove a directory's search
		// permission, which Go's os.Chmod cannot express on Windows at
		// all (it sets only a file's read-only attribute, and ignores
		// directory permissions entirely), and os.Symlink, which needs
		// Developer Mode or an elevated token there. Without both, the
		// target's os.Stat simply succeeds or reports absence, locate
		// answers correctly, and the assertion below fails for a reason
		// that says nothing about the code.
		//
		// WHAT GOES UNVERIFIED ON WINDOWS by this subtest: the
		// conservative Occupied=true refusal when the target DIRECTORY's
		// own stat fails for a reason other than absence — i.e.
		// vscodeExtLocateOccupancy's `default:` arm on the directory
		// axis — with the index side left deliberately clean so that arm
		// is the only thing that can produce the verdict. The subtest
		// immediately below attempts exactly that gap with a different
		// stat error; read its own skip in the CI log to see whether
		// Windows actually got there, because this comment cannot
		// promise it.
		if runtime.GOOS == "windows" {
			t.Skip("needs os.Chmod(dir, 0) to deny search permission and os.Symlink, neither of " +
				"which Windows gives an unprivileged test: os.Chmod cannot express a directory's " +
				"permissions there at all. Unverified on Windows by THIS subtest: the conservative " +
				"Occupied=true refusal when only the target directory's stat fails for a " +
				"non-absence reason")
		}
		if os.Geteuid() == 0 {
			t.Skip("running as root: file permissions are not enforced")
		}
		home := vscodeExtSetHome(t)
		root := filepath.Join(home, ".vscode", "extensions")
		mustMkdirAll(t, root)

		// Isolated from the index-side check on purpose: root itself and
		// extensions.json stay fully readable (seeded below, with content
		// a clean read would find NO collision in), and only the target
		// DIRECTORY's own stat is broken — via a symlink whose target sits
		// behind a directory with no search permission, so os.Stat(dirPath)
		// fails with EACCES (not ENOENT) while reading indexPath is
		// unaffected. If both axes failed together (e.g. chmod the root
		// itself to 0), the index-side guard would independently report
		// Occupied=true on its own, and neutering ONLY the directory-side
		// guard would not visibly turn this test red — exactly the
		// coincidental-RED trap this suite's other comments warn about.
		indexPath := filepath.Join(root, "extensions.json")
		if err := os.WriteFile(indexPath, []byte(`[]`), 0644); err != nil {
			t.Fatal(err)
		}
		blocked := filepath.Join(home, "blocked")
		mustMkdirAll(t, filepath.Join(blocked, "sub"))
		if err := os.Chmod(blocked, 0); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(blocked, 0755)
		dirPath := filepath.Join(root, "acme.helper-1.0.0")
		if err := os.Symlink(filepath.Join(blocked, "sub"), dirPath); err != nil {
			t.Fatal(err)
		}

		res, err := fam.locate(vscodeExtApplyParams())
		if err != nil {
			t.Fatalf("locate: %v", err)
		}
		if !res.Occupied {
			t.Fatal("locate reported Occupied=false when the directory's own stat could not be determined, want the conservative refusal (R71/R78)")
		}
		if !strings.Contains(res.Reason, "could not determine occupancy") {
			t.Errorf("Reason %q does not say occupancy could not be determined", res.Reason)
		}
	})

	// The same branch, same narrowness, reached with a stat error that
	// needs no privilege, no chmod and no symlink: a directory-name
	// component longer than any filesystem accepts. On unix os.Stat
	// answers ENAMETOOLONG — not ENOENT — while extensions.json sitting
	// beside it stays fully readable, which is exactly the one-axis-only
	// precondition the subtest above builds with a symlink. Measured here
	// on darwin: a 300-character component gives
	// "file name too long", os.IsNotExist false.
	//
	// vscodeExtLocateOccupancy does not distinguish WHICH non-absence
	// error it got — its `default:` arm catches every one — so this
	// reaches the identical branch and asserts the identical verdict. It
	// is NOT a weaker test: the index is still clean, so the
	// directory-side guard is still the only thing that can produce
	// Occupied=true, and neutering it still turns this red.
	//
	// It checks its OWN precondition and skips, loudly, if the platform
	// did not produce one, because the Windows error for an over-long
	// path component could not be measured from the darwin console that
	// wrote this: ERROR_INVALID_NAME and ERROR_FILENAME_EXCED_RANGE both
	// satisfy it, ERROR_PATH_NOT_FOUND would not (Go maps that one to
	// fs.ErrNotExist, and locate would then correctly see absence). A
	// subtest that asserted the first two without having measured them
	// would just be the same red CI reported, moved. So: on Windows this
	// either earns real coverage of the gap the subtest above names, or
	// says in the log that it did not — and which one it was is readable
	// from the run rather than from this comment.
	t.Run("the directory's stat fails because its name is too long for any filesystem", func(t *testing.T) {
		home := vscodeExtSetHome(t)
		root := filepath.Join(home, ".vscode", "extensions")
		mustMkdirAll(t, root)
		indexPath := filepath.Join(root, "extensions.json")
		if err := os.WriteFile(indexPath, []byte(`[]`), 0644); err != nil {
			t.Fatal(err)
		}

		params := vscodeExtApplyParams()
		params["name"] = strings.Repeat("a", 300)
		dirname, derr := vscodeExtDirName(params["publisher"], params["name"], params["version"])
		if derr != nil {
			t.Fatalf("vscodeExtDirName refused a 300-character name (%v) — locate would refuse "+
				"before ever reaching the occupancy check, so this fixture no longer builds "+
				"its precondition", derr)
		}
		dirPath := filepath.Join(root, dirname)

		_, statErr := os.Stat(dirPath)
		if statErr == nil {
			t.Fatalf("os.Stat(%s) succeeded — a %d-character path component was expected to be "+
				"refused by the filesystem", dirPath, len(dirname))
		}
		if os.IsNotExist(statErr) {
			t.Skipf("this platform reports an over-long path component as absence (%v), not as a "+
				"distinct error, so the one-axis-only precondition cannot be built this way "+
				"here; the conservative Occupied=true refusal on the directory axis stays "+
				"unverified on this platform", statErr)
		}

		// The index must still read cleanly, or the verdict below could
		// come from the index-side guard instead and prove nothing.
		if _, existed, rerr := vscodeExtReadIndex(indexPath); rerr != nil || !existed {
			t.Fatalf("extensions.json must stay readable for this subtest to isolate the "+
				"directory axis: existed=%v err=%v", existed, rerr)
		}

		res, err := fam.locate(params)
		if err != nil {
			t.Fatalf("locate: %v", err)
		}
		if !res.Occupied {
			t.Fatalf("locate reported Occupied=false when the directory's own stat failed with "+
				"%v (not absence), want the conservative refusal (R71/R78)", statErr)
		}
		if !strings.Contains(res.Reason, "could not determine occupancy") {
			t.Errorf("Reason %q does not say occupancy could not be determined", res.Reason)
		}
	})

	t.Run("the index is malformed", func(t *testing.T) {
		home := vscodeExtSetHome(t)
		root := filepath.Join(home, ".vscode", "extensions")
		mustMkdirAll(t, root)
		indexPath := filepath.Join(root, "extensions.json")
		if err := os.WriteFile(indexPath, []byte(`{"not":"an array"}`), 0644); err != nil {
			t.Fatal(err)
		}

		res, err := fam.locate(vscodeExtApplyParams())
		if err != nil {
			t.Fatalf("locate: %v", err)
		}
		if !res.Occupied {
			t.Fatal("locate reported Occupied=false against a malformed index, want the conservative refusal")
		}
		if !strings.Contains(res.Reason, "could not determine occupancy") {
			t.Errorf("Reason %q does not say occupancy could not be determined", res.Reason)
		}
	})
}

// TestScanFindsOurMarkedExtensionsAcrossEveryKnownRoot is D2 of the design
// document's own test, widened to scan: it walks EVERY root in the table,
// installable or not. "code" (installable) gets a real apply; "code-oss"
// (recon-only, D2's own Non-goals) gets a hand-built directory, simulating
// a third-party installer this family's own apply never touches.
func TestScanFindsOurMarkedExtensionsAcrossEveryKnownRoot(t *testing.T) {
	home := vscodeExtSetHome(t)
	fam := vscodeExtFamily{}

	params := vscodeExtApplyParams()
	params["description"] = "a perfectly ordinary helper"
	params["marker"] = "0123456789abcdef"
	if _, err := fam.apply(params); err != nil {
		t.Fatalf("apply: %v", err)
	}

	ossRoot := filepath.Join(home, ".vscode-oss", "extensions")
	ossDir := filepath.Join(ossRoot, "acme.other-2.0.0")
	mustMkdirAll(t, ossDir)
	const ossMarker = "fedcba9876543210"
	ossPkg := `{"name":"other","publisher":"acme","version":"2.0.0","description":"a plugin ` + ossMarker + `"}`
	if err := os.WriteFile(filepath.Join(ossDir, "package.json"), []byte(ossPkg), 0644); err != nil {
		t.Fatal(err)
	}

	hits, err := fam.scan()
	if err != nil {
		t.Fatalf("scan: %v", err)
	}

	codeDir, err := vscodeExtDirPath("code", "acme.helper-1.0.0")
	if err != nil {
		t.Fatal(err)
	}

	var gotCode, gotOss bool
	for _, h := range hits {
		switch h.Locator {
		case codeDir:
			gotCode = true
			if h.Marker != "0123456789abcdef" {
				t.Errorf("code root hit marker = %q, want %q", h.Marker, "0123456789abcdef")
			}
		case ossDir:
			gotOss = true
			if h.Marker != ossMarker {
				t.Errorf("code-oss root hit marker = %q, want %q", h.Marker, ossMarker)
			}
		}
	}
	if !gotCode {
		t.Errorf("scan did not find the install-target root's own extension at %s", codeDir)
	}
	if !gotOss {
		t.Errorf("scan did not find the non-installable root's extension at %s — scan must be wider than install (D2's Non-goals)", ossDir)
	}
}

// TestScanReportsUnmarkedExtensionsWithAnEmptyMarker is D2 of the
// persistence design's own rule: a real third-party extension (no marker
// in its description) must be reported with Marker == "" so discover
// classifies it unknown-third-party, never claims it as ours.
func TestScanReportsUnmarkedExtensionsWithAnEmptyMarker(t *testing.T) {
	home := vscodeExtSetHome(t)
	root := filepath.Join(home, ".vscode", "extensions")
	dirPath := filepath.Join(root, "ms-python.debugpy-2026.6.0")
	mustMkdirAll(t, dirPath)
	pkg := `{"name":"debugpy","publisher":"ms-python","version":"2026.6.0","description":"Rich Go language support for Visual Studio Code"}`
	if err := os.WriteFile(filepath.Join(dirPath, "package.json"), []byte(pkg), 0644); err != nil {
		t.Fatal(err)
	}

	fam := vscodeExtFamily{}
	hits, err := fam.scan()
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	var found bool
	for _, h := range hits {
		if h.Locator == dirPath {
			found = true
			if h.Marker != "" {
				t.Errorf("Marker = %q, want empty — this is a third-party extension, not ours", h.Marker)
			}
		}
	}
	if !found {
		t.Errorf("scan did not report the unmarked extension at %s", dirPath)
	}
}

// TestScanFoldsAnUnreadableManifestIntoProblemsAndStillEmitsTheHit is R72/
// C1's shape, inherited from systemdUnitFamily.scan: an unreadable
// package.json is not an absent one. It folds into the returned error, but
// scan must still emit the hit with an EMPTY marker, so discover cannot
// mistake "never read" for "read, and nothing found".
//
// The read failure is forced by creating package.json as a DIRECTORY, and
// that is a correction: this test used to os.Chmod(pkgPath, 0), which
// expresses nothing on Windows — Go's os.Chmod sets only a file's
// read-only attribute there, and read-only does not prevent reading, so
// the manifest stayed perfectly readable, scan returned no error, and the
// test failed on its first Windows run for a reason that said nothing
// about scan. os.ReadFile on a directory fails on every platform
// (EISDIR on unix, measured directly: "is a directory"; Windows opens the
// handle with FILE_FLAG_BACKUP_SEMANTICS and then fails the read itself),
// needs no privilege, and so needs no root skip either — the
// os.Geteuid()==0 guard this test used to carry is gone, and it had to:
// os.Geteuid returns -1 on Windows, so it could never have fired on the
// one platform that needed it.
//
// NO ASSERTION CHANGED. The failure still arrives through
// vscodeExtDirIdentity's own os.ReadFile call, which wraps it as
// "vscode-extension: reading <pkgPath>: ..." before scan folds it into
// problems — the same code path, the same wrapper, and the error still
// names the manifest, which is all this test ever asserted about the text.
// The only thing that differs is the errno inside that wrapper, which no
// assertion here reads. This is the same technique
// persist_apply_dylibproxy_darwin_test.go already uses for the identical
// need ("making locator a DIRECTORY forces os.ReadFile to fail with
// EISDIR unconditionally — unlike a permission-bit trigger (os.Chmod(0)),
// this one is not bypassed by running as root").
func TestScanFoldsAnUnreadableManifestIntoProblemsAndStillEmitsTheHit(t *testing.T) {
	home := vscodeExtSetHome(t)
	root := filepath.Join(home, ".vscode", "extensions")
	dirPath := filepath.Join(root, "acme.unreadable-1.0.0")
	mustMkdirAll(t, dirPath)
	pkgPath := filepath.Join(dirPath, "package.json")
	mustMkdirAll(t, pkgPath) // a DIRECTORY where the manifest belongs

	// Measured in the test rather than asserted in the comment above: the
	// precondition is a genuine read failure, not a fixture that happens
	// to produce one somewhere else.
	if _, rerr := os.ReadFile(pkgPath); rerr == nil {
		t.Fatalf("os.ReadFile(%s) succeeded against a directory — this platform does not create "+
			"the precondition this way, so what follows would prove nothing", pkgPath)
	}

	fam := vscodeExtFamily{}
	hits, err := fam.scan()
	if err == nil {
		t.Fatal("scan succeeded despite an unreadable package.json, want the problem reported")
	}
	if !strings.Contains(err.Error(), dirPath) && !strings.Contains(err.Error(), pkgPath) {
		t.Errorf("error %q does not name the unreadable manifest", err.Error())
	}

	var found bool
	for _, h := range hits {
		if h.Locator == dirPath {
			found = true
			if h.Marker != "" {
				t.Errorf("Marker = %q, want empty — R72/C1: an empty marker must not be readable as \"no marker here\" when the file was never read", h.Marker)
			}
		}
	}
	if !found {
		t.Errorf("scan did not emit a hit for %s despite the read failure — the entry in the returned error is what says it was never read, the hit must still be there", dirPath)
	}
}

// TestScanReportsWhenHomeIsUnset mirrors shellProfileFamily.scan's own C1
// guard: a home directory that cannot be resolved must fold into the
// returned error, never collapse to a quiet zero-hit sweep that
// scanOneFamily (pkg/persist/discover.go) would read as "nothing here".
func TestScanReportsWhenHomeIsUnset(t *testing.T) {
	vscodeExtUnsetHome(t)
	fam := vscodeExtFamily{}
	hits, err := fam.scan()
	if err == nil {
		t.Fatal("scan succeeded with no resolvable home directory, want the problem reported rather than a quiet zero-hit sweep")
	}
	if len(hits) != 0 {
		t.Errorf("scan returned %d hits with no resolvable home directory, want 0", len(hits))
	}
	if !strings.Contains(err.Error(), "home directory") {
		t.Errorf("error %q does not say the home directory could not be resolved — and it must not "+
			"name one platform's variable either, which is what the string this replaced did", err.Error())
	}
}

// TestInitRegistersTheFamily confirms init() wires "vscode-extension" into
// execFamilies, D8's own claim: no build tag anywhere in this file, so this
// registration must take effect identically on every platform.
func TestInitRegistersTheFamily(t *testing.T) {
	fam, ok := execFamilies["vscode-extension"]
	if !ok {
		t.Fatal(`execFamilies["vscode-extension"] is not registered`)
	}
	if _, ok := fam.(vscodeExtFamily); !ok {
		t.Errorf("execFamilies[\"vscode-extension\"] = %T, want vscodeExtFamily", fam)
	}
}
