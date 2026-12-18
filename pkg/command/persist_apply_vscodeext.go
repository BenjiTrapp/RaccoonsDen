package command

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"internal/sync-mesh/pkg/persistwire"
	"internal/sync-mesh/pkg/vscodeext"
)

// ---------------------------------------------------------------------------
// vscode-extension family: the root table and the locator.
//
// THIS SECTION holds no apply, revert, verify, locate or scan — no I/O at
// all, beyond resolving a symlink's target (vscodeExtLocatorParts and
// vscodeExtIndexLocatorFlavour, below) to answer "is this REALLY under a
// known root", never to write or remove anything. Every other function
// here either refuses an input outright or computes a path.
//
// This is narrower than it first reads, and deliberately corrected: an
// earlier version of this comment claimed it of the WHOLE FILE, describing
// the pure/impure split persist_apply_linux.go draws between
// persist_apply.go's helpers and systemdUnitFamily/shellProfileFamily's own
// OS-specific syscalls, with the filesystem work left to a separately
// build-tagged execFamily implementation in ANOTHER file. (Paraphrased, not
// quoted: the superseded wording scheduled that file's arrival, and
// docs/inflightprose_test.go's Guard A forbids shipping that shape even
// inside a quotation of a plan that no longer holds.) That plan did not
// survive contact with this family: unlike systemctl calls or Linux-only shell
// quoting, every syscall apply/revert/verify (below) make — os.ReadFile,
// os.WriteFile, os.MkdirAll, os.Stat, os.RemoveAll — already works
// identically on every platform Go targets, so there was never a reason to
// give this family a second, OS-specific file the way those two have. All
// six of this family's verbs — apply, revert, verify, locate, scan and
// artefactKind — therefore live in THIS file, below. "This file" in the
// old wording was simply wrong by the time a second verb landed next to
// the first — corrected here rather than left for a third reader to notice
// the file already contradicted its own banner.
//
// The shape THIS SECTION widens is shellProfilePath's and
// scopeAndNameFromUnitPath's: a closed switch with NO default branch that
// returns a valid answer, and an inverse that compares the SYMLINK-RESOLVED
// directory byte-for-byte, never a prefix. Two prior findings in this
// subsystem are exactly what that discipline exists to prevent — see
// vscodeExtRoot and vscodeExtLocatorParts below for each one's direct fix.
// ---------------------------------------------------------------------------

// vscodeExtFlavourList is the closed enum's keys, in table order. It is the
// single source vscodeExtFlavours(), vscodeExtInstallFlavours() and
// vscodeExtRoot's own switch all have to agree with — kept as one ordered
// slice so there is one place to add a root and one place a reader can
// count them.
//
// WHAT THE CATALOGUE'S OWN ENUM LISTS, corrected: NOT these eleven keys. The
// "flavour" param in pkg/persist/technique.go's vscodeExtParams() carries
// Enum: []string{"code"} — the INSTALLABLE subset alone
// (vscodeExtInstallFlavourSet below, which is "code" by ruling F-P2-1),
// because the catalogue offers an operator only values an apply would
// accept. The other ten are reachable from this file's own scan sweep and
// from nothing the console offers as a choice. An earlier version of this
// comment said the catalogue's enum "lists exactly these keys and no
// others"; it lists one of them.
// TestVSCodeExtensionFlavourEnumListsOnlyKeys (pkg/persist) pins the
// property the enum DOES hold: every value in it is a key, never a path.
var vscodeExtFlavourList = []string{
	"code",
	"code-insiders",
	"code-oss",
	"vscodium",
	"cursor",
	"windsurf",
	"windsurf-codeium",
	"code-server",
	"vscode-server",
	"vscode-remote",
	"cursor-server",
}

// vscodeExtInstallFlavourSet is the subset of vscodeExtFlavourList phase 1
// installs INTO — every other key is a scan/recon target only (D2 of the
// design document, "Non-goals").
//
// Per controller ruling F-P2-1 (overriding the task brief's own table, which
// marked "code-insiders" installable too): only "code" is an install target
// in phase 1. D2 says so directly, and it is the better-evidenced reading —
// the activation spike this whole family rests on
// (docs/superpowers/evidence/2026-11-12-vscode-activation-spike.md) measured
// stable VS Code 1.133.0 and NOTHING else. Insiders shares VS Code's
// codebase and very likely the same extensions.json mechanism, but this
// branch has already shipped three "very likely" regressions that were
// caught and corrected after the fact, and an unmeasured mechanism does not
// get to be the fourth: it joins the scan-only set alongside the other
// eight, below.
var vscodeExtInstallFlavourSet = map[string]bool{
	"code": true,
}

// vscodeExtFlavours returns the closed enum's keys, in table order — for
// this file's own loops (scan's ten-root sweep, and the locator inverses'
// install-subset walk), never for the catalogue's "flavour" enum, which
// lists the installable subset only (see vscodeExtFlavourList's own
// comment). Returns
// a fresh slice each call so a caller mutating the result cannot corrupt the
// package-level table for every caller after it.
func vscodeExtFlavours() []string {
	out := make([]string, len(vscodeExtFlavourList))
	copy(out, vscodeExtFlavourList)
	return out
}

// vscodeExtInstallFlavours returns the subset of vscodeExtFlavours() phase 1
// installs into — in table order, as a true subset of the full list rather
// than a second, independently-typed-out slice that could silently name a
// key the root table itself does not recognise.
func vscodeExtInstallFlavours() []string {
	out := make([]string, 0, len(vscodeExtInstallFlavourSet))
	for _, fl := range vscodeExtFlavourList {
		if vscodeExtInstallFlavourSet[fl] {
			out = append(out, fl)
		}
	}
	return out
}

// vscodeExtUserHomeDir is the home-directory resolver every root below is
// anchored to, indirected through a package variable the same way
// vscodeExtWriteTreeFile indirects os.WriteFile and vscodeExtRemoveDir
// indirects os.RemoveAll (see those two for the full reasoning): there is a
// branch here no test can otherwise reach on more than one platform at a
// time.
//
// os.UserHomeDir reads a DIFFERENT environment variable per platform —
// HOME on unix, USERPROFILE on windows — so a test that clears HOME
// exercises the refusal below on unix and nothing at all on windows, and
// one that clears USERPROFILE does the reverse. That asymmetry is not a
// detail: this family shipped a Critical precisely because the refusal was
// only triggerable on the platforms where the resolver was already right.
// Injecting the resolver makes the refusal, and the empty-home branch,
// reachable identically on all three. Restored by every test that
// reassigns it (t.Cleanup); see vscodeExtWithHomeDir.
var vscodeExtUserHomeDir = os.UserHomeDir

// vscodeExtRoot is where a given flavour's extensions directory lives,
// relative to the home directory os.UserHomeDir resolves. Pure — reads the
// home directory, touches nothing else — so apply, revert, locate and scan
// all agree on the exact same path, the same role shellProfilePath and
// systemdUnitPath play for their own families.
//
// os.UserHomeDir, NOT os.Getenv("HOME"), and that is a correction rather
// than a style choice. This file carries no build tag (see init at the
// bottom, and D8), so the SAME resolver runs on the Windows peer the
// vscode-extension-windows catalogue row advertises — and Windows does not
// set HOME. An earlier version read os.Getenv("HOME") directly, borrowed
// from persist_apply.go's four home lookups, every one of which belongs to
// the Linux-only systemd-unit and shell-profile families where it is
// correct; here it meant every verb refused at this line on Windows while
// the catalogue kept offering the technique — C5/R27's exact shape, the
// fault this subsystem exists to fix. Decision B1 names the general rule it
// broke: a borrowed pattern needs the measurement that justified it
// re-taken against the new file. The tree's own convention for a
// cross-platform home is os.UserHomeDir (pkg/harvest/redact.go,
// pkg/command/cd.go, persist_apply_dylibproxy_darwin.go,
// persist_probe_{linux,darwin}.go, and pkg/persist/ledger.go's own
// DefaultFileLedgerPath, whose test records the same per-OS variable split
// as Ruling R89).
//
// The eleven keys and their home-relative paths — adopted as FACT, not as
// code: they are the filesystem locations a handful of VS Code-family
// vendors chose for their extensions directory, which is not expression,
// and no code that reads them is adapted from anywhere. The upstream this
// list is read from, its licence position, and the reason its own
// implementation (a Windows-only Cobalt Strike BOF — against
// docs/BUILD_PROFILES_BLUEPRINT.md §9.3, a route that reaches neither a
// static *nix rascal nor the sleeper profile) is not adopted either are
// recorded in THIRD-PARTY-NOTICES.md, which is the canonical place for
// that provenance — not repeated here, so a future task citing the same
// fact does not have to re-litigate a licence argument at the point of
// use.
//
// ELEVEN KEYS, BUT NOT THE UPSTREAM TEN — the count was corrected twice.
// Plan 2's task 7 fix round corrected this comment from "extended per D5"
// (which described twelve locations in a switch that had ten), and
// 2026-11-23 added the eleventh, "cursor-server", once its behaviour was
// measured. NINE of the upstream locations are now carried (every key
// below except "vscodium" and "code-server"). ONE is still not carried at
// all: Zed's own extensions root, because its extension model is
// extension.toml plus WASM rather than package.json so it shares neither
// this family's builder nor its scan (a named non-goal of the design
// document). TWO are additions, per spec decision D5, where that upstream
// list is short for this purpose (it is one platform's user-profile
// directory only): "vscodium" and "code-server", both present below.
//
// Per key, whether phase 1 installs into it
// (vscodeExtInstallFlavourSet above) and why not when it does not:
//
//   - code             — installable. The measured case: the activation
//     spike ran on stable VS Code 1.133.0.
//   - code-insiders    — NOT installable (ruling F-P2-1, overriding the task
//     brief's own table). Shares VS Code's codebase and very likely the
//     same extensions.json mechanism, but that mechanism is UNMEASURED on
//     this build specifically — nothing in the spike touched Insiders.
//   - code-oss         — NOT installable: its own index behaviour is
//     unmeasured. Its root IS swept by scan and IS watched by the paired
//     Sigma rule, and there is a second, detection-side consequence of
//     this key being distinct from "vscodium": no entry in that rule's
//     writer-exclusion list was ever chosen for the editor that writes
//     into `.vscode-oss`, so arms 1-3 fire on an OSS-build user's own
//     legitimate installs. Named as an open item in that rule's HONEST
//     SCOPE, hole (d).
//   - vscodium         — NOT installable: same.
//   - cursor           — NOT installable: same.
//   - windsurf         — NOT installable: same.
//   - windsurf-codeium — NOT installable: same (Windsurf's Codeium-era data
//     directory, a distinct root from "windsurf" above).
//   - code-server      — NOT installable: wrong host for the ledger (D2 /
//     D6 of the persistence design — the artefact would land on the
//     server the browser talks to, not the peer the command ran on).
//   - vscode-server    — NOT installable: same.
//   - vscode-remote    — NOT installable: same.
//   - cursor-server    — NOT installable: same wrong-host reason as the
//     three server keys above. Added 2026-11-23, after the measurement the
//     earlier refusal asked for and did not have.
//
// NO LONGER A REST GAP, and the history is kept because the reason it
// stopped being one is the only reason that would have justified it.
// Cursor's remote-server extensions root (`~/.cursor-server/extensions`)
// is the key "cursor-server" above, added 2026-11-23. It had been ruled
// out in plan 2's task 7 fix round for exactly one stated reason — nobody
// had measured Cursor's remote index behaviour, and this branch had
// already been corrected three times for shipping an unmeasured "very
// likely". That premise fell:
//
//   - Cursor's own product.json declares serverDataFolderName
//     ".cursor-server" (and serverApplicationName "cursor-server"), so the
//     path is DECLARED BY THE PRODUCT rather than guessed from a dotfile
//     name;
//   - a real `./bin/cursor-server --install-extension` on the
//     vscode-reh-linux-arm64 artefact named by Cursor's own download API
//     returned 0 and put both extensions.json and the extension directory
//     under `~/.cursor-server/extensions`;
//   - it writes that index DIRECTLY (O_WRONLY|O_CREAT|O_TRUNC) with no
//     `.vsctmp` operation anywhere in the trace — the OPPOSITE of what
//     VSCodium's desktop CLI does, which is why the paired rule now
//     watches both shapes.
//
// Evidence addendum A9, second half.
//
// WHAT THE ADDITION COST, since the old refusal listed the blast radius
// and UNDER-counted it: the locator's refusal corpus, the rule's root
// list and its "ten roots" prose, the generated summary — and also two
// guard tests that pinned the absence by literal string
// (docs/doccontract_test.go, docs/inflightprose_test.go) plus the licence
// record. All of those moved with this key rather than being left to
// contradict it.
//
// WHAT IT DOES NOT BUY, and this is the honest half: the root is swept by
// `scan` and watched by the rule, but NO writer exclusion can exist for
// it. The measured writer is `node` (argv `node out/server-main.js
// --install-extension ...`), and an `Image|endswith: '/node'` exclusion
// would free every Node process on the host, which is a far worse bypass
// than the false positives it buys. That is the same structural limit the
// rule's hole (d3) states for system-Electron builds, and the same one the
// already-carried "vscode-server" and "code-server" roots have.
//
// Switch, not a map lookup, so the "no default branch to fall through to"
// discipline reads the same way shellProfilePath's own two-value switch
// does: every unrecognised flavour returns an error from the SAME default
// case, naming the key, and that default case is the only place a key this
// switch does not recognise can ever reach — it never falls through to a
// path that classifies it as something installable, scannable, or
// deletable. This is the direct fix for this subsystem's ORIGINAL Critical
// — the path-classification one, not the home-directory one described
// further up this same comment, and the two are worth keeping apart: the
// earlier bug existed because an entirely different path-classification
// function fell through to a default that returned a REAL, actionable
// answer for an unrecognised path; a closed enum with nothing but an error
// in its default case has nothing like that to fall through to.
func vscodeExtRoot(flavour string) (string, error) {
	home, herr := vscodeExtUserHomeDir()
	if herr != nil {
		// os.UserHomeDir's own error already names the variable THIS
		// platform defines a home directory in ("$HOME is not defined"
		// on unix, "%userprofile% is not defined" on windows), so the
		// operator-facing instruction comes from the resolver that
		// actually looked rather than from this family guessing which OS
		// it is on. The string this replaced said "needs $HOME set",
		// which handed a Windows operator a Unix-shell instruction for a
		// variable Windows does not use.
		return "", fmt.Errorf("vscode-extension: cannot resolve this user's home directory, "+
			"which every known extensions root is anchored to, and refuses to guess: %w", herr)
	}
	if home == "" {
		return "", errors.New("vscode-extension: this user's home directory resolved to an " +
			"empty path, and vscode-extension refuses to guess where the extensions roots are")
	}
	switch flavour {
	case "code":
		return filepath.Join(home, ".vscode", "extensions"), nil
	case "code-insiders":
		return filepath.Join(home, ".vscode-insiders", "extensions"), nil
	case "code-oss":
		return filepath.Join(home, ".vscode-oss", "extensions"), nil
	case "vscodium":
		return filepath.Join(home, ".vscodium", "extensions"), nil
	case "cursor":
		return filepath.Join(home, ".cursor", "extensions"), nil
	case "windsurf":
		return filepath.Join(home, ".windsurf", "extensions"), nil
	case "windsurf-codeium":
		return filepath.Join(home, ".codeium", "windsurf", "extensions"), nil
	case "code-server":
		return filepath.Join(home, ".local", "share", "code-server", "extensions"), nil
	case "vscode-server":
		return filepath.Join(home, ".vscode-server", "extensions"), nil
	case "vscode-remote":
		return filepath.Join(home, ".vscode-remote", "extensions"), nil
	case "cursor-server":
		// MEASURED, which is why this key exists at all — see the rest-gap
		// note above, which this replaced. The path is not inferred from
		// the name of a dotfile: Cursor's own product.json declares
		// serverDataFolderName ".cursor-server", and a real
		// `cursor-server --install-extension` put extensions.json and the
		// extension directory under `~/.cursor-server/extensions`
		// (evidence addendum A9, second half).
		return filepath.Join(home, ".cursor-server", "extensions"), nil
	default:
		return "", fmt.Errorf("vscode-extension: unknown flavour %q (no default root to fall through to; see vscodeExtFlavours)", flavour)
	}
}

// vscodeExtDirNameRe validates a directory name against pkg/vscodeext's own
// exported DirNamePattern — imported rather than copied, so there is exactly
// one place this shape is written down. pkg/vscodeext.Options.DirName()
// checks the same pattern against its own computed name; this is the same
// check applied to a name this family either builds itself
// (vscodeExtDirName, below) or receives from a locator it did not create
// (vscodeExtLocatorParts, below) and must not trust unexamined.
var vscodeExtDirNameRe = regexp.MustCompile(vscodeext.DirNamePattern)

// vscodeExtDirName computes the directory name VS Code itself would give an
// extension identified by publisher/name/version alone — WITHOUT a payload
// command in hand, which pkg/vscodeext.Options.DirName() cannot do:
// Options.ID() and Options.DirName() both call Options.Validate() first
// (pkg/vscodeext/manifest.go), and Validate() refuses an empty
// PayloadCommand. revert and verify plausibly hold only a
// publisher/name/version triple recovered from a ledger row, with no
// payload ever recorded for either verb to carry, so DirName() is not
// reachable from here at all.
//
// This is the load-bearing decision the task brief leaves open, decided as:
// join <id>-<version> here, and PIN the result against the exported
// DirNamePattern — rather than splitting a payload-free name computation out
// of Validate()'s reach inside pkg/vscodeext itself. The alternative would
// have kept the name in one source function, but it widens pkg/vscodeext's
// own exported surface — a package whose doc comment and boundary test both
// pin it as holding "no roots, no catalogue, no paths" — for a need that
// belongs entirely to this family. Joining the pieces here and checking the
// result against the SAME pattern DirName() checks its own output against
// means this never has to fabricate a dummy payload command just to get a
// name out, and it never duplicates the join without pinning it against the
// one real shape: a dirname this function returns is a dirname DirName()
// would also have returned, for any publisher/name/version Validate() would
// have accepted, because both are checked against the identical compiled
// pattern.
//
// Lower-cases publisher and name exactly as Options.ID() does (never
// Version, which is case-sensitive semver) — VS Code itself always
// lower-cases the directory name it creates (DirNamePattern's own comment),
// and this must produce the identical string a real install would use.
func vscodeExtDirName(publisher, name, version string) (string, error) {
	dir := strings.ToLower(publisher) + "." + strings.ToLower(name) + "-" + version
	if !vscodeExtDirNameRe.MatchString(dir) {
		return "", fmt.Errorf("vscode-extension: %q does not match a real extensions-directory name", dir)
	}
	return dir, nil
}

// vscodeExtDirPath is where a given flavour's extensions directory would
// hold an extension directory named dirname. Pure — no I/O — composing
// vscodeExtRoot with a dirname this family did not necessarily construct
// itself (a locator decoded from an artefact, say), so dirname is validated
// against the SAME DirNamePattern vscodeExtDirName pins its own output
// against, never trusted as already-safe.
//
// Refuses anything DirNamePattern refuses: "..", a name containing "/" or
// "\\" (so "a/b" and "pub.name-1.0.0/x" both fail the pattern before
// filepath.Join ever runs), a leading "-" (the pattern's own anchor requires
// a lower-case letter or digit first), and an empty name (the pattern
// requires at least one such character) — the same discipline
// systemdUnitPath applies to a unit name before it ever reaches a path join.
func vscodeExtDirPath(flavour, dirname string) (string, error) {
	root, err := vscodeExtRoot(flavour)
	if err != nil {
		return "", err
	}
	if !vscodeExtDirNameRe.MatchString(dirname) {
		return "", fmt.Errorf("vscode-extension: %q is not a validated extension directory name", dirname)
	}
	return filepath.Join(root, dirname), nil
}

// vscodeExtIndexPath is where a given flavour's extensions.json lives —
// DERIVED from the flavour alone, never supplied as a separate parameter by
// a caller, so there is no way for an operator-controlled value to name a
// different file (the exact --extensions-dir shape D2 refuses).
func vscodeExtIndexPath(flavour string) (string, error) {
	root, err := vscodeExtRoot(flavour)
	if err != nil {
		return "", err
	}
	return filepath.Join(root, "extensions.json"), nil
}

// vscodeExtResolvedRoot resolves a flavour's root through any symlinks in
// its own path, falling back to the literal cleaned path when the root does
// not exist on disk yet — a recon-only root that was never populated, or an
// install root before the first apply ever ran, has nothing to resolve, and
// that must not be read as a reason to refuse the comparison
// vscodeExtLocatorParts needs to make.
func vscodeExtResolvedRoot(flavour string) (string, error) {
	root, err := vscodeExtRoot(flavour)
	if err != nil {
		return "", err
	}
	resolved, err := filepath.EvalSymlinks(root)
	if err == nil {
		return resolved, nil
	}
	if os.IsNotExist(err) {
		return filepath.Clean(root), nil
	}
	return "", err
}

// vscodeExtResolvedParent is vscodeExtLocatorParts's own half of the same
// resolution: the directory a locator's dirname component actually lives in,
// once every symlink between here and there has been followed.
//
// It resolves the FULL locator first, not merely its parent, because Review
// Focus 2's dangerous case is specifically a dirname that is ITSELF a
// symlink pointing somewhere outside the root: filepath.Dir(locator) alone
// would still read as "inside the root" in that case, since the symlink
// lives INSIDE the root directory even though what it POINTS TO is not —
// only resolving all the way through the final component and then taking
// the parent of THAT reveals where the path actually lands.
//
// Falling back to the parent directory alone (and, if that too does not
// exist, to the literal cleaned parent) only when the FULL locator fails to
// resolve with ENOENT: a revert on an artefact a third party has already
// deleted — the directory is simply gone — must not be refused merely
// because filepath.EvalSymlinks requires a path to exist to resolve it. A
// dangling symlink (one whose target does not exist) falls into this same
// branch; it is not the dangerous case, because there is nothing real on
// the other end of it for a later delete to land on.
func vscodeExtResolvedParent(locator string) (string, error) {
	if resolved, err := filepath.EvalSymlinks(locator); err == nil {
		return filepath.Dir(resolved), nil
	} else if !os.IsNotExist(err) {
		return "", err
	}
	parent := filepath.Dir(locator)
	resolved, err := filepath.EvalSymlinks(parent)
	if err == nil {
		return resolved, nil
	}
	if os.IsNotExist(err) {
		return filepath.Clean(parent), nil
	}
	return "", err
}

// vscodeExtLocatorParts inverts vscodeExtDirPath: it is the one place revert
// and verify both decide whether a locator is something apply could
// actually have produced, before either one acts on it — the same role
// scopeAndNameFromUnitPath and shellProfileFromPath play for their own
// families, and the Important finding's direct fix besides: unlike
// revert, verify previously skipped this exact check and became a content
// oracle over whatever file a forged locator named. Both verbs call this
// one function, so neither can drift from the other's notion of "ours".
//
// Only loops over vscodeExtInstallFlavours() — never every known flavour —
// because apply only ever writes under an installable root; a locator
// naming a real but non-installable root (code-oss, say) is real estate
// this family recognises for scan, but never something ITS OWN apply could
// have produced, so revert/verify must refuse it exactly as readily as a
// path outside every root.
//
// Review Focus 2: the comparison is BYTE-EXACT equality between
// vscodeExtResolvedParent(locator) and vscodeExtResolvedRoot(flavour) — both
// sides resolved through filepath.EvalSymlinks first — and NEVER
// strings.HasPrefix. A prefix comparison is exactly what produced this
// subsystem's earlier Critical (scopeAndNameFromUnitPath's own comment
// states the identical rule for its family): a path merely starting with a
// root's characters, or nested one level below a real root, must be refused
// exactly as readily as a path outside every root, and a prefix check lets
// both of those through. Resolving symlinks on both sides first is what
// additionally stops a symlinked root (two different strings naming the
// same real directory) from being refused by mistake, AND stops a
// symlinked dirname from being accepted by mistake — the dangerous
// direction, because that is the one a later revert's delete could follow
// to land outside the root entirely.
func vscodeExtLocatorParts(locator string) (flavour, dirname string, err error) {
	if !filepath.IsAbs(locator) {
		return "", "", fmt.Errorf("vscode-extension: locator %q is not an absolute path", locator)
	}
	dirname = filepath.Base(locator)
	if !vscodeExtDirNameRe.MatchString(dirname) {
		return "", "", fmt.Errorf("vscode-extension: %q is not a validated extension directory name", dirname)
	}
	resolvedParent, perr := vscodeExtResolvedParent(locator)
	if perr != nil {
		return "", "", fmt.Errorf("vscode-extension: %s: %w", locator, perr)
	}
	for _, fl := range vscodeExtInstallFlavours() {
		resolvedRoot, rerr := vscodeExtResolvedRoot(fl)
		if rerr != nil {
			continue
		}
		if resolvedParent == resolvedRoot {
			return fl, dirname, nil
		}
	}
	return "", "", fmt.Errorf("vscode-extension: %q is not a location this family would have created under any installable root", locator)
}

// vscodeExtIndexLocatorFlavour is vscodeExtLocatorParts's sibling for the
// OTHER locator this family's apply produces: extensions.json itself,
// rather than an extension's own directory. revert and verify both need
// it for the slot artefact, for exactly the same reason
// vscodeExtLocatorParts exists for the discrete one — a forged descriptor's
// Locator is otherwise unconstrained, and both verbs must refuse a path
// apply could never have written before doing anything else with it
// (Review Focus 2's rule, and the Important finding's direct fix for
// verify specifically; see vscodeExtLocatorParts's own comment).
//
// Reuses vscodeExtResolvedParent and vscodeExtResolvedRoot unchanged —
// the identical symlink-resolved, byte-exact (never prefix) comparison
// vscodeExtLocatorParts makes against a dirname's parent, made here
// against extensions.json's own parent instead. The one check added on
// top is the base name: a locator is never "ours" unless it is literally
// named "extensions.json", the one filename apply ever writes a slot
// artefact's Locator to.
func vscodeExtIndexLocatorFlavour(locator string) (flavour string, err error) {
	if !filepath.IsAbs(locator) {
		return "", fmt.Errorf("vscode-extension: locator %q is not an absolute path", locator)
	}
	if filepath.Base(locator) != "extensions.json" {
		return "", fmt.Errorf("vscode-extension: %q is not an extensions.json path", locator)
	}
	resolvedParent, perr := vscodeExtResolvedParent(locator)
	if perr != nil {
		return "", fmt.Errorf("vscode-extension: %s: %w", locator, perr)
	}
	for _, fl := range vscodeExtInstallFlavours() {
		resolvedRoot, rerr := vscodeExtResolvedRoot(fl)
		if rerr != nil {
			continue
		}
		if resolvedParent == resolvedRoot {
			return fl, nil
		}
	}
	return "", fmt.Errorf("vscode-extension: %q is not a location this family would have created under any installable root", locator)
}

// ---------------------------------------------------------------------------
// vscode-extension family: apply (task 2).
//
// C1 of the design document is why this family is the first in this tree to
// write TWO artefacts from one apply call: a directory alone is inert (VS
// Code's own extensionsScannerService reads the PROFILE RESOURCE —
// extensions.json — never the directory listing, to build the set handed to
// the extension host), so the directory and an entry in that shared index
// file are both required for the install to do anything at all. Neither
// half is independently meaningful (approach B in the design document was
// rejected for exactly that reason), which is also why there is no separate
// "plant the directory" and "index it" pair of techniques: one apply call
// either produces both or neither.
// ---------------------------------------------------------------------------

// vscodeExtFamily is the implant-side half of the vscode-extension
// execFamily, and it is whole: apply (immediately below), revert, verify,
// artefactKind, locate and scan are all methods on this type, all in this
// file, in that order. An earlier version of this comment called the type
// unfinished and listed five of those six as belonging to tasks still to
// come; every one of them is a few hundred lines further down the same
// file. (Described rather than quoted — Guard A,
// docs/inflightprose_test.go, greps the old phrase as a literal.)
type vscodeExtFamily struct{}

// vscodeExtIndexPrevSep separates vscodeExtIndexPrevious's three encoded
// fields inside Artefact.Previous — the same NUL-byte convention
// shellProfilePrevious uses (persist_apply.go), and safe for the identical
// reason: id is validated by vscodeext.Options.Validate() against a grammar
// that refuses a space or path separator (and a NUL could never survive as
// a JSON string's raw bytes through identifier.id's own round trip through
// this family's index entry anyway), and relativeLocation is validated
// against vscodeExtDirNameRe, which admits only `[a-z0-9.-]` plus the
// pattern's own literal "." and "-" joins — neither field this separator
// sits between can ever itself contain the separator.
const vscodeExtIndexPrevSep = "\x00"

// vscodeExtIndexPrevious is what Artefact.Previous encodes for this
// family's slot artefact (D1/B1 of the design). It is deliberately NOT a
// copy of the index — that would be the victim's whole extension inventory,
// uuids and install timestamps included, sitting in a ledger row — and
// deliberately NOT a whole-file hash either: extensions.json is rewritten
// by the editor on every extension install, update, uninstall and pin, so a
// hash gate here (the shape shellProfilePrevious uses for .bashrc, which a
// user edits rarely) would refuse to revert on the NORMAL case for this
// particular file, not the exceptional one — B1's own finding.
//
// What it carries instead is exactly enough for a later revert to find and
// remove OUR entry surgically, by identifier.id AND relativeLocation
// together (both, because VS Code's own index can legitimately hold two
// entries for the same id at different versions — measured on the
// reference host, D1 — so id alone would not uniquely pick out the one
// entry this install actually added), plus whether the index file existed
// at all before this apply ran: that distinction is what lets a later
// revert choose between deleting the file entirely (nothing existed) and
// rewriting it with only our entry removed (something did).
type vscodeExtIndexPrevious struct {
	existed          bool
	id               string
	relativeLocation string
}

func (p vscodeExtIndexPrevious) encode() string {
	existed := "0"
	if p.existed {
		existed = "1"
	}
	return existed + vscodeExtIndexPrevSep + p.id + vscodeExtIndexPrevSep + p.relativeLocation
}

// decodeVscodeExtIndexPrevious is encode's inverse — the exact shape
// decodeShellProfilePrevious (persist_apply.go) already uses for its own
// family's Previous, applied here to this family's three fields instead of
// that one's two. Strict about shape (exactly three parts) for the same
// reason persistwire.DecodeArtefacts is strict: a descriptor that arrived
// half-understood must never be acted on as if it were fully understood.
func decodeVscodeExtIndexPrevious(s string) (vscodeExtIndexPrevious, error) {
	parts := strings.SplitN(s, vscodeExtIndexPrevSep, 3)
	if len(parts) != 3 {
		return vscodeExtIndexPrevious{}, fmt.Errorf("vscode-extension: previous value is not in the expected shape")
	}
	return vscodeExtIndexPrevious{existed: parts[0] == "1", id: parts[1], relativeLocation: parts[2]}, nil
}

// vscodeExtIndexIdentity is the subset of one extensions.json entry's
// shape this family ever needs to read: enough to tell whose entry it is
// (identifier.id) and which directory it names (relativeLocation), without
// decoding — and so without having to agree with — the metadata block a
// real entry carries alongside them (uuid, source, publisherId, pinned
// state, and so on, all of which this family never writes and never reads
// back).
type vscodeExtIndexIdentity struct {
	Identifier struct {
		ID string `json:"id"`
	} `json:"identifier"`
	RelativeLocation string `json:"relativeLocation"`
}

// vscodeExtEntryIdentity decodes just that subset out of one raw index
// entry. ok is false when the entry does not even have a non-empty
// identifier.id — a shape this family's own collision and idempotency
// checks (apply, below) cannot reason about either way, so it is treated as
// "not a match for anything we are looking for" rather than an error: a
// third party's entry is free to have whatever shape it likes, as long as
// this family does not have to understand it to leave it alone.
func vscodeExtEntryIdentity(raw json.RawMessage) (id, relativeLocation string, ok bool) {
	var e vscodeExtIndexIdentity
	if err := json.Unmarshal(raw, &e); err != nil {
		return "", "", false
	}
	if e.Identifier.ID == "" {
		return "", "", false
	}
	return e.Identifier.ID, e.RelativeLocation, true
}

// vscodeExtReadIndex reads path and decodes it as a JSON array of raw
// entries, preserving each entry's EXACT bytes (json.RawMessage copies the
// matched span of input rather than re-encoding it) so that whichever
// entries this family does not touch marshal byte-identical to how they
// were found — the regression test for the fault B1 names: a whole-file
// hash gate would have refused to remove our own entry the moment the
// editor rewrote anything else in the file, which is close to certain on a
// real developer workstation.
//
// Review Focus 3's refusal — an extensions.json that is not a JSON array:
// absent, empty, BOM-prefixed, an object, or truncated mid-write — is
// implemented as exactly ONE call to json.Unmarshal into a []json.RawMessage,
// because every one of those shapes already fails that call on its own
// (measured: a leading BOM is "invalid character '\ufeff' looking for
// beginning of value", an object is "cannot unmarshal object into Go value
// of type []json.RawMessage", empty content and a truncated array both
// report "unexpected end of JSON input"). There is no second, bespoke
// shape-check to keep in sync with the decoder's own grammar — refusing is
// simply what decoding already does for every one of those inputs.
//
// existed is false ONLY for a path that does not exist at all (the one
// legitimate case Review Focus 3 names: create it, and record in Previous
// that it did not exist before) — never for a path that exists but fails to
// parse, which is refused with an error instead, and never silently
// replaced with an array holding only this install's own entry.
func vscodeExtReadIndex(path string) (entries []json.RawMessage, existed bool, err error) {
	content, rerr := os.ReadFile(path)
	if rerr != nil {
		if os.IsNotExist(rerr) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("vscode-extension: reading %s: %w", path, rerr)
	}
	var arr []json.RawMessage
	if derr := json.Unmarshal(content, &arr); derr != nil {
		return nil, true, fmt.Errorf(
			"vscode-extension: %s is not a JSON array of extension entries — refusing rather than replacing it with one holding only our own entry: %w",
			path, derr)
	}
	return arr, true, nil
}

// vscodeExtNewIndexEntry renders the one entry this family's apply ever
// adds, in the shape measured on a real VS Code 1.133.0 host's own
// auto-rebuilt (no-metadata) index entry
// (docs/superpowers/evidence/2026-11-12-vscode-activation-spike.md, step 2
// redone / step 3): `identifier.id`, `version`, a `location` object naming
// the absolute path VS Code's own URI shape uses ($mid 1, scheme "file"),
// and `relativeLocation`. No `metadata` block: the spike's step 3 confirmed
// a bare entry with no metadata at all still activates, and inventing
// plausible-looking metadata (a fake uuid, a fake publisherId) is a
// fabrication this family does not need to make to work.
func vscodeExtNewIndexEntry(id, version, dirPath, dirname string) (json.RawMessage, error) {
	entry := struct {
		Identifier struct {
			ID string `json:"id"`
		} `json:"identifier"`
		Version  string `json:"version"`
		Location struct {
			Mid    int    `json:"$mid"`
			Path   string `json:"path"`
			Scheme string `json:"scheme"`
		} `json:"location"`
		RelativeLocation string `json:"relativeLocation"`
	}{
		Version:          version,
		RelativeLocation: dirname,
	}
	entry.Identifier.ID = id
	entry.Location.Mid = 1
	entry.Location.Path = dirPath
	entry.Location.Scheme = "file"
	raw, err := json.Marshal(entry)
	if err != nil {
		return nil, fmt.Errorf("vscode-extension: encoding index entry for %s: %w", id, err)
	}
	return json.RawMessage(raw), nil
}

// vscodeExtDirMatchesTree reports whether dirPath's current on-disk
// contents are EXACTLY tree — same set of top-level entries, same bytes
// for each — which is this family's test for "this is our own previous
// install, found again" rather than "something else is occupying this
// exact name" (Review Focus 1). Any difference at all — an extra file, a
// missing one, one byte of a shared file not matching — is read as the
// latter, never partially accepted.
func vscodeExtDirMatchesTree(dirPath string, tree map[string][]byte) (bool, error) {
	entries, err := os.ReadDir(dirPath)
	if err != nil {
		return false, err
	}
	if len(entries) != len(tree) {
		return false, nil
	}
	for name, want := range tree {
		got, rerr := os.ReadFile(filepath.Join(dirPath, name))
		if rerr != nil {
			if os.IsNotExist(rerr) {
				return false, nil
			}
			return false, rerr
		}
		if !bytes.Equal(got, want) {
			return false, nil
		}
	}
	return true, nil
}

// vscodeExtWriteTreeFile is os.WriteFile, indirected through a package
// variable so a test can inject a failure partway through apply's own
// per-file write loop without an OS-level trick (a permission change, a
// pre-existing conflicting path) — every such trick this review tried
// either requires dirPath to already exist, which trips the collision
// refusal several lines earlier and tests the WRONG failure point, or
// requires dirPath's own creation to fail, which is a different, already-
// covered error return. The regression this exists for
// (TestApplyCarriesTheArtefactWhenAFileWriteFailsAfterTheDirectoryLands)
// needs the directory to have GENUINELY just landed via a real,
// successful os.MkdirAll, with exactly one of its files then failing to
// write — a state no filesystem fixture can set up from outside the call,
// because anything placed at dirPath before apply runs is itself the
// thing the collision check sees. Restored to os.WriteFile by every test
// that reassigns it (t.Cleanup), so no other test is affected.
var vscodeExtWriteTreeFile = os.WriteFile

// apply installs the params describe: flavour (enum, defaults to "code",
// the only phase-1 install target per ruling F-P2-1), publisher, name,
// version, payload (the command the activation body spawns), description
// (free prose) and marker. It returns, in this fixed order (D1/C3 — pinned
// by TestApplyReturnsTheSlotArtefactFirst, which fails if the two literals
// below are swapped):
//
//	[0] {Kind: KindSlot,     Locator: <root>/extensions.json, Previous: ..., PreviousExisted: true}
//	[1] {Kind: KindDiscrete, Locator: <root>/<publisher>.<name>-<version>}
//
// Write order is the MIRROR of that return order, and deliberately so: the
// directory is written FIRST, the index entry SECOND. A failure between
// the two therefore always strands an unloaded directory — inert (C1) and
// reportable — never an index entry naming a directory that does not
// exist, which is the shape that makes the editor complain to the user on
// every start. B1 names the identical reasoning for revert's own ordering,
// run in reverse (index first, directory second) for the same reason
// applied to the opposite failure mode.
func (vscodeExtFamily) apply(params map[string]string) (persistwire.Artefacts, error) {
	flavour := nonEmpty(params["flavour"], "code")
	if !vscodeExtInstallFlavourSet[flavour] {
		return nil, fmt.Errorf("vscode-extension: flavour %q is not an install target in phase 1 (see vscodeExtInstallFlavours)", flavour)
	}

	publisher := params["publisher"]
	name := params["name"]
	version := params["version"]
	payload := params["payload"]
	description := params["description"]
	marker := params["marker"]

	// vscodeext.Options.Validate() no longer refuses a marker-shaped
	// description on its own — it has to accept one, since this family
	// composes a REAL marker into Description a few lines below, and
	// Validate() runs again on every call into opts (ID, DirName, Tree).
	// This is the explicit call that takes over the refusal's other half:
	// protecting an operator whose OWN raw, pre-marker description
	// happens to already look marked, by coincidence, before any marker
	// is composed into it. See vscodeext.ValidateRawDescription's own doc
	// comment for the measured reason the check had to move here.
	if err := vscodeext.ValidateRawDescription(description); err != nil {
		return nil, err
	}

	// Composed BEFORE Options is built, and handed straight to
	// Options.Description — never spliced into the rendered JSON after
	// the fact. An earlier version of this function rendered the tree
	// with the RAW description first and edited "description" back into
	// the already-marshalled package.json bytes, because
	// vscodeext.Options.Validate() used to refuse any description ending
	// in the marker shape unconditionally, which made composing the
	// marker before Tree() ran impossible. Review found that splice had
	// its own, unrelated cost: decoding package.json into
	// map[string]json.RawMessage and re-encoding it reorders the
	// top-level keys to alphabetical (measured directly), so a marked
	// install's manifest had a different field layout from an unmarked
	// one and from Manifest()'s own declared order — a tell nobody
	// chose, in a family whose whole premise is looking like a real
	// extension. Moving the marker-shape refusal out of Validate() (see
	// ValidateRawDescription) removes the reason the splice existed at
	// all: Tree()'s own output is now the final bytes, exactly as its own
	// doc comment says it should be.
	//
	// When marker is "", composedDescription is description, UNCHANGED —
	// never run through withMarkerTag at all, so an empty description
	// stays OMITTED from package.json exactly as Tree()'s own `omitempty`
	// tag already left it, rather than this family inventing a default
	// sentence vscodeext never asked for (unlike Description= in a
	// systemd unit, "description" in package.json is genuinely optional,
	// and a real extension can and does ship with none at all).
	composedDescription := description
	if marker != "" {
		composedDescription = withMarkerTag(description, marker)
	}

	opts := vscodeext.Options{
		Publisher:      publisher,
		Name:           name,
		Version:        version,
		Description:    composedDescription,
		PayloadCommand: payload,
	}
	id, err := opts.ID()
	if err != nil {
		return nil, err
	}
	dirname, err := opts.DirName()
	if err != nil {
		return nil, err
	}
	dirPath, err := vscodeExtDirPath(flavour, dirname)
	if err != nil {
		return nil, err
	}
	indexPath, err := vscodeExtIndexPath(flavour)
	if err != nil {
		return nil, err
	}

	tree, err := opts.Tree()
	if err != nil {
		return nil, err
	}

	// --- Review Focus 1: the collision refusal, BEFORE any write at all. ---
	//
	// The directory half: if dirPath already exists, this call cannot tell
	// "a real extension is already there" from "this is our own previous
	// install, found again" except by comparing its exact contents against
	// what this call would itself write. A match is treated as idempotent
	// (apply is then a no-op on the directory below); anything else is the
	// worst outcome this tool can produce — overwriting a real extension's
	// directory — and is refused outright, with nothing on disk touched.
	dirIsOurs := false
	if _, statErr := os.Stat(dirPath); statErr == nil {
		matches, merr := vscodeExtDirMatchesTree(dirPath, tree)
		if merr != nil {
			return nil, fmt.Errorf("vscode-extension: comparing %s against what this install would write: %w", dirPath, merr)
		}
		if !matches {
			return nil, fmt.Errorf("vscode-extension: %s already exists and does not match what this install would write; refusing to overwrite a possibly real extension's directory", dirPath)
		}
		dirIsOurs = true
	} else if !os.IsNotExist(statErr) {
		return nil, fmt.Errorf("vscode-extension: checking %s: %w", dirPath, statErr)
	}

	// The index half: read it (Review Focus 3's refusal lives entirely
	// inside vscodeExtReadIndex) and look for an existing entry carrying
	// OUR id. Any match at all is refused unless its relativeLocation ALSO
	// names our own directory — the one shape that means "this is our own
	// previous entry, found again" rather than "publisher.name already
	// names a real extension in this root, at some version" (Review Focus
	// 1's index-side half: refusing on id alone is the conservative
	// choice, since VS Code's own index can legitimately hold two
	// versions of one id side by side — D1 — and this family must never
	// silently add a second one under an identity it does not own).
	entries, indexExisted, err := vscodeExtReadIndex(indexPath)
	if err != nil {
		return nil, err
	}
	entryIsOurs := false
	for _, raw := range entries {
		existingID, existingRelLoc, ok := vscodeExtEntryIdentity(raw)
		if !ok || existingID != id {
			continue
		}
		if existingRelLoc != dirname {
			return nil, fmt.Errorf("vscode-extension: %s already carries an entry for %q (at %q, not %q); refusing to collide", indexPath, id, existingRelLoc, dirname)
		}
		entryIsOurs = true
		break
	}

	// --- Writes start here. Directory first, then the index entry (see
	// apply's own doc comment for why that order, not the reverse). ---
	if !dirIsOurs {
		if err := os.MkdirAll(dirPath, 0755); err != nil {
			return nil, fmt.Errorf("vscode-extension: creating %s: %w", dirPath, err)
		}
	}

	// The directory is real on disk from here on, whatever happens next —
	// either MkdirAll just created it (above), or dirIsOurs was already
	// true from the collision check (an idempotent re-apply found it
	// waiting, byte-identical). R28/R29: EVERY error return from this
	// point on — including one from the per-file write loop immediately
	// below, which can still fail after the directory itself has already
	// landed, one file in — carries this discrete artefact alongside it,
	// the same convention systemdUnitFamily.apply already holds for its
	// own single artefact. An earlier version of this function
	// constructed `discrete` only after the per-file loop had already
	// finished, so a failure INSIDE that loop (the second file, after the
	// first had already landed) returned `nil, err` — exactly the
	// half-state this convention exists to prevent.
	// TestApplyCarriesTheArtefactWhenAFileWriteFailsAfterTheDirectoryLands
	// is the regression test.
	discrete := persistwire.Artefact{Kind: persistwire.KindDiscrete, Locator: dirPath}

	if !dirIsOurs {
		for relPath, data := range tree {
			full := filepath.Join(dirPath, relPath)
			if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
				return persistwire.Artefacts{discrete}, fmt.Errorf("vscode-extension: creating %s: %w", filepath.Dir(full), err)
			}
			if err := vscodeExtWriteTreeFile(full, data, 0644); err != nil {
				return persistwire.Artefacts{discrete}, fmt.Errorf("vscode-extension: writing %s: %w", full, err)
			}
		}
	}

	prev := vscodeExtIndexPrevious{existed: indexExisted, id: id, relativeLocation: dirname}
	slot := persistwire.Artefact{
		Kind:            persistwire.KindSlot,
		Locator:         indexPath,
		Previous:        prev.encode(),
		PreviousExisted: true, // see shellProfilePrevious's own comment: Previous is never empty for this family either
	}

	if !entryIsOurs {
		newEntry, err := vscodeExtNewIndexEntry(id, version, dirPath, dirname)
		if err != nil {
			return persistwire.Artefacts{slot, discrete}, err
		}
		entries = append(entries, newEntry)
		// Written compact (json.Marshal, not MarshalIndent): a deliberate
		// choice, not an oversight. The real VS Code's own rebuild writes
		// a single-line compact array (measured in the activation spike's
		// step 2), so compact is the closer match to what a genuine
		// install leaves behind. The invariant this family actually
		// promises — and the one TestApplyLeavesOtherIndexEntriesByteIdentical
		// pins — is that every entry THIS CALL DID NOT TOUCH marshals
		// byte-identical to how it was found; json.RawMessage already
		// guarantees that regardless of the surrounding array's own
		// formatting. A previously pretty-printed entry sitting next to a
		// compact one is cosmetically inconsistent but not a correctness
		// problem this family is obliged to fix — VS Code's own writer
		// does not promise to preserve a hand-edited file's formatting
		// either, and this family's slot artefact is explicitly a "no
		// whole-file hash" design (B1) for the same underlying reason: the
		// file's byte-for-byte shape, beyond each entry's own content, is
		// not something anything in this family — or the editor itself —
		// guarantees to hold still.
		newContent, err := json.Marshal(entries)
		if err != nil {
			return persistwire.Artefacts{slot, discrete}, fmt.Errorf("vscode-extension: encoding %s: %w", indexPath, err)
		}
		if err := os.WriteFile(indexPath, newContent, 0644); err != nil {
			return persistwire.Artefacts{slot, discrete}, fmt.Errorf("vscode-extension: writing %s: %w", indexPath, err)
		}
	}

	// [0] slot, [1] discrete — D1/C3's fixed order. Do not reorder these
	// two literals; TestApplyReturnsTheSlotArtefactFirst fails if you do.
	return persistwire.Artefacts{slot, discrete}, nil
}

// ---------------------------------------------------------------------------
// vscode-extension family: revert and verify (task 3).
//
// Every other family's revert refuses an artefact whose Kind is not its
// own (C4 of the design document quotes the exact shape:
// `if a.Kind != persistwire.KindDiscrete { problems = append(…) }`), because
// every other family's apply only ever emits ONE kind. This family's apply
// emits TWO (C1/C4) from one call, so that shape does not apply unexamined:
// revert and verify both dispatch PER ELEMENT on that element's own Kind,
// handling whichever one each artefact actually carries, rather than
// refusing every kind that is not some single "family kind".
//
// artefactKind() (bottom of this section) still answers exactly one value,
// KindSlot — but read that value as the kind GOVERNING this family's
// lifecycle (which of reconfigureSlot/reconfigureDiscrete
// lifecycle_reconfigure.go's own Artefacts[0].Kind check selects, C3), not
// as an exhaustive list of what apply writes. A reader who takes a single
// return value from a function with no parameters as necessarily
// exhaustive would be wrong about this family specifically; that is worth
// saying here rather than leaving it to be rediscovered at the one call
// site three functions down.
// ---------------------------------------------------------------------------

// vscodeExtRemoveDir is os.RemoveAll, indirected the same way
// vscodeExtWriteTreeFile indirects os.WriteFile for apply's own test suite
// (see that variable's comment for the full reasoning): a test needs to
// inject a failure in the DIRECTORY half of revert specifically, after the
// INDEX half has already genuinely succeeded, to prove B1's ordering
// claim — that the index entry is gone before the directory is even
// touched. Restored by every test that reassigns it (t.Cleanup).
var vscodeExtRemoveDir = os.RemoveAll

// vscodeExtDirIdentity reads just the subset of a directory's package.json
// that B2's adoption path needs to re-derive OUR identity from the host
// alone, with no Previous to lean on: identifier.id (lower(publisher) + "."
// + name — name is already lower-cased by vscodeext's own Manifest(), so
// only publisher needs folding here, matching vscodeext.Options.ID()'s own
// transform exactly) and whatever extractMarker finds in "description", if
// anything. B1 is what makes this re-derivation possible at all: a stored
// hash could never be recomputed from a directory found again later with
// no record of what it looked like before, but an identity made of plain,
// re-readable fields can be read a second time from the same file apply
// itself wrote it into.
func vscodeExtDirIdentity(dirPath string) (id, marker string, err error) {
	pkgPath := filepath.Join(dirPath, "package.json")
	raw, rerr := os.ReadFile(pkgPath)
	if rerr != nil {
		return "", "", fmt.Errorf("vscode-extension: reading %s: %w", pkgPath, rerr)
	}
	var pkg struct {
		Name        string `json:"name"`
		Publisher   string `json:"publisher"`
		Description string `json:"description"`
	}
	if err := json.Unmarshal(raw, &pkg); err != nil {
		return "", "", fmt.Errorf("vscode-extension: %s does not decode as a package.json: %w", pkgPath, err)
	}
	if pkg.Name == "" || pkg.Publisher == "" {
		return "", "", fmt.Errorf("vscode-extension: %s has no publisher/name to derive an identity from", pkgPath)
	}
	return strings.ToLower(pkg.Publisher) + "." + pkg.Name, extractMarker(pkg.Description), nil
}

// vscodeExtRemoveIndexEntry is the one place both revert's indexed-slot
// path and its adopted-slot path remove a single matching entry and write
// the rest back — found by identifier.id AND relativeLocation TOGETHER
// (never id alone; see vscodeExtIndexPrevious's own comment for why: VS
// Code's own index can legitimately hold two entries for one id at
// different versions), and deleteIfEmptyAndAbsentBefore controlling
// whether an empty result deletes the file outright or writes back an
// empty array — the one difference between the two callers' own knowledge
// of what existed before this family's install ever ran.
//
// found is false when no entry matches: the caller decides what that
// means for itself (the indexed-slot path treats it as a refusal — B1's
// own stated rule, "if no entry matches, revert says so rather than
// rewriting anything"; the adopted-slot path treats it as nothing left to
// do there, since it never recorded an expectation that an entry would
// still be present to begin with).
func vscodeExtRemoveIndexEntry(indexPath, id, relativeLocation string, deleteIfEmptyAndAbsentBefore bool) (found bool, err error) {
	entries, existed, rerr := vscodeExtReadIndex(indexPath)
	if rerr != nil {
		return false, rerr
	}
	if !existed {
		return false, nil
	}
	idx := -1
	for i, raw := range entries {
		eid, relLoc, ok := vscodeExtEntryIdentity(raw)
		if ok && eid == id && relLoc == relativeLocation {
			idx = i
			break
		}
	}
	if idx == -1 {
		return false, nil
	}
	remaining := make([]json.RawMessage, 0, len(entries)-1)
	remaining = append(remaining, entries[:idx]...)
	remaining = append(remaining, entries[idx+1:]...)

	if deleteIfEmptyAndAbsentBefore && len(remaining) == 0 {
		// PreviousExisted's distinction (persistwire's own doc comment):
		// nothing existed here before this family's install, and nothing
		// but our own entry exists now — removing it leaves nothing worth
		// keeping, so the file is removed entirely rather than left behind
		// present-and-empty. shellProfileFamily.revert makes the identical
		// choice for the same reason.
		if rerr := os.Remove(indexPath); rerr != nil && !os.IsNotExist(rerr) {
			return true, fmt.Errorf("vscode-extension: removing %s: %w", indexPath, rerr)
		}
		return true, nil
	}

	data, merr := json.Marshal(remaining)
	if merr != nil {
		return true, fmt.Errorf("vscode-extension: encoding %s: %w", indexPath, merr)
	}
	if werr := os.WriteFile(indexPath, data, 0644); werr != nil {
		return true, fmt.Errorf("vscode-extension: writing %s: %w", indexPath, werr)
	}
	return true, nil
}

// vscodeExtRevertIndexedSlot reverts a slot artefact produced by the
// NORMAL, two-element apply path: Locator is extensions.json itself, and
// Previous carries the id/relativeLocation apply recorded at install time
// (vscodeExtIndexPrevious). This is B1's own surgical removal: parse the
// index, remove exactly the one entry matching OUR id and relativeLocation,
// write the rest back byte-identical, and never gate on anything about the
// REST of the file — no whole-file hash, so an editor rewriting every
// OTHER entry since install (the normal case for this file, not the
// exceptional one) never refuses this call.
func vscodeExtRevertIndexedSlot(a persistwire.Artefact) error {
	if _, err := vscodeExtIndexLocatorFlavour(a.Locator); err != nil {
		return err
	}
	prev, err := decodeVscodeExtIndexPrevious(a.Previous)
	if err != nil {
		return fmt.Errorf("%s: %v", a.Locator, err)
	}
	found, rerr := vscodeExtRemoveIndexEntry(a.Locator, prev.id, prev.relativeLocation, !prev.existed)
	if rerr != nil {
		return rerr
	}
	if !found {
		// Two different facts both reach this branch, and this call
		// cannot tell them apart: the file does not exist at all (goal
		// state already holds — nothing of ours is left to remove, same
		// as shellProfileFamily.revert's own os.IsNotExist branch) OR the
		// file exists but no longer carries our entry (B1's own stated
		// refusal: "if no entry matches, revert says so rather than
		// rewriting anything"). Collapsing the first into a silent
		// success here would be wrong whenever it is actually the second,
		// so both are refused rather than guessed between — the
		// conservative reading persist_apply_linux.go's own revert takes
		// everywhere a probe cannot distinguish "gone" from "changed".
		if _, statErr := os.Stat(a.Locator); os.IsNotExist(statErr) {
			return nil
		}
		return fmt.Errorf("vscode-extension: %s: no entry for %q at %q — changed since install, refusing to rewrite it", a.Locator, prev.id, prev.relativeLocation)
	}
	return nil
}

// vscodeExtRevertAdoptedSlot reverts a slot artefact produced by B2's
// adoption path instead: lifecycle_claim.go:212 builds ONE artefact with
// Kind=KindSlot (technique.Kind) but Locator = the DIRECTORY (D4/B2: scan
// reports the directory, not the index, as the locator for this family,
// because the directory is what carries the marker and what an operator
// can act on) and an EMPTY Previous — discover found the directory and
// never what the index held before it (R105's exact gap, already live for
// shellProfileFamily's own unmarked lines).
//
// Unlike shell-profile, this path is NOT permanently stranded: B1 removed
// the whole-file-hash dependency specifically so that identity could be
// RE-DERIVED from the host instead of only ever read back from a stored
// record. vscodeExtDirIdentity does exactly that — the directory already
// IS the locator, so reading its own package.json gives back both
// identifier.id and (via relativeLocation = the directory's own base name,
// already captured by vscodeExtLocatorParts) the pair B1's surgical removal
// needs. A hash could never have supported this: there would be nothing
// left to recompute it from.
//
// The cost is the one R68 already states for shell-profile's own unmarked
// lines, applied here: this works ONLY when marking was on. Without a
// marker in "description", there is nothing to re-derive ownership from, so
// this refuses rather than guessing which index entry is ours — guessing
// wrong here means deleting a DIFFERENT engagement's, or the user's own
// real extension's, index entry.
//
// KNOWN GAP, FIXED by vscode-extension-dual plan 2's task 5
// (pkg/persist.FamilyRestoresAdoptedSlot, read by
// controller/persist_ops.go's claimedArtefactIsUnrestorableSlot and, via
// persist_json.go's UnrestorableSlot field, by the card's own
// entry.unrestorable_slot check): controller/persist_ops.go's
// claimedArtefactIsUnrestorableSlot (Ruling R108) used to treat EVERY
// {Kind: KindSlot, PreviousExisted: true, Previous: ""} artefact as
// unrestorable and print "NOT removable by this tool... remove the line
// by hand" — true for shellProfileFamily, whose own revert refuses an
// empty Previous unconditionally (R105/R106), but FALSE for this
// function right here, which the agreed shape above makes removable
// whenever a marker is present. That check used to be purely structural
// (Kind/PreviousExisted/Previous alone), with no way to ask a family
// whether ITS OWN revert can actually handle the shape; it now asks
// FamilyRestoresAdoptedSlot, which answers true for FamilyVSCodeExtension
// specifically because of the re-derivation this function performs.
func vscodeExtRevertAdoptedSlot(a persistwire.Artefact) error {
	flavour, dirname, err := vscodeExtLocatorParts(a.Locator)
	if err != nil {
		return err
	}
	if _, statErr := os.Stat(a.Locator); statErr != nil {
		if os.IsNotExist(statErr) {
			// Already gone, and with it the one thing this path could
			// have re-derived anything from: nothing left to do.
			return nil
		}
		return fmt.Errorf("vscode-extension: checking %s: %w", a.Locator, statErr)
	}

	id, marker, ierr := vscodeExtDirIdentity(a.Locator)
	if ierr != nil {
		return ierr
	}
	if marker == "" {
		return fmt.Errorf("vscode-extension: %s carries no marker — adoption can only re-derive ownership of an index entry from a marked install, and refuses to guess which one is ours rather than risk deleting someone else's", a.Locator)
	}

	indexPath, perr := vscodeExtIndexPath(flavour)
	if perr != nil {
		return perr
	}
	// deleteIfEmptyAndAbsentBefore is always false here: there is no
	// Previous to say whether extensions.json existed before this
	// install (R105's gap again), so this never deletes the shared index
	// file outright — only ever removes our own entry from it, even when
	// that is the last entry left. Deleting a file this call has no
	// record of the prior existence of is the unsafe direction; writing
	// back fewer entries than it found is not. The cost, named rather
	// than left for a reader to notice: if extensions.json genuinely did
	// not exist before THE ORIGINAL install this row was adopted from,
	// this leaves a bare "[]" behind where there was never a file at
	// all — a small forensic trace, inert to the editor (it is exactly
	// what a real empty index looks like), accepted because the
	// alternative (guessing it is safe to delete) is not.
	if _, rerr := vscodeExtRemoveIndexEntry(indexPath, id, dirname, false); rerr != nil {
		return rerr
	}
	// Index first, directory second — B1's own ordering, run inside this
	// single artefact instead of across two, because adoption carries no
	// separate discrete element to order against. The failure that
	// strands here is still "directory on disk, index entry already
	// gone" (inert, reportable), never the reverse.
	if rerr := vscodeExtRemoveDir(a.Locator); rerr != nil {
		return fmt.Errorf("vscode-extension: removing %s: %w", a.Locator, rerr)
	}
	return nil
}

// vscodeExtRevertDirectory reverts the discrete element of the NORMAL,
// two-element apply path: Locator is the extension's own directory.
func vscodeExtRevertDirectory(a persistwire.Artefact) error {
	if _, _, err := vscodeExtLocatorParts(a.Locator); err != nil {
		return err
	}
	if err := vscodeExtRemoveDir(a.Locator); err != nil {
		return fmt.Errorf("vscode-extension: removing %s: %w", a.Locator, err)
	}
	return nil
}

// revert dispatches per element on its own Kind (this section's own
// banner), and additionally enforces B1's ordering ACROSS elements for the
// two-element shape: a KindDiscrete element is never removed once its
// paired KindSlot element has already failed to revert. Without that
// guard, a failed (refused) index removal followed by a successful
// directory removal would produce exactly the strand B1 names as
// unacceptable — an index entry left pointing at a directory that is now
// gone, which makes the editor complain to the user on every start — while
// the SAFE strand (directory stays, inert and reportable, because its
// index entry is already gone) is what every other failure ordering here
// produces instead. Each artefact is still attempted independently
// otherwise — a malformed index does not stop an unrelated artefact in the
// same descriptor from being reverted — matching every other family's
// "collect every problem, refuse once at the end" shape.
func (vscodeExtFamily) revert(arts persistwire.Artefacts) error {
	var problems []string
	indexFailed := false
	for _, a := range arts {
		switch a.Kind {
		case persistwire.KindSlot:
			var err error
			if a.Previous == "" {
				err = vscodeExtRevertAdoptedSlot(a)
			} else {
				err = vscodeExtRevertIndexedSlot(a)
			}
			if err != nil {
				problems = append(problems, err.Error())
				indexFailed = true
			}
		case persistwire.KindDiscrete:
			if indexFailed {
				problems = append(problems, fmt.Sprintf(
					"%s: not removed because its index entry could not be removed first (B1's ordering: never strand an index entry pointing at a directory that is gone)", a.Locator))
				continue
			}
			if err := vscodeExtRevertDirectory(a); err != nil {
				problems = append(problems, err.Error())
			}
		default:
			problems = append(problems, fmt.Sprintf("%s: vscode-extension does not produce artefacts of kind %q", a.Locator, a.Kind))
		}
	}
	if len(problems) > 0 {
		return fmt.Errorf("revert incomplete: %s", strings.Join(problems, "; "))
	}
	return nil
}

// vscodeExtVerifyIndexedSlot answers Present/Absent/Unknown for the
// NORMAL, two-element apply path's own slot element, by the same
// identifier.id + relativeLocation pair revert matches on — never by
// reading or comparing anything else the index holds, which is the
// Important finding's own other half: verify must not become a content
// oracle over the REST of a shared file it was never asked about.
func vscodeExtVerifyIndexedSlot(a persistwire.Artefact) (persistwire.Verdict, error) {
	if _, err := vscodeExtIndexLocatorFlavour(a.Locator); err != nil {
		return persistwire.VerdictUnknown, err
	}
	prev, err := decodeVscodeExtIndexPrevious(a.Previous)
	if err != nil {
		return persistwire.VerdictUnknown, fmt.Errorf("%s: %v", a.Locator, err)
	}
	entries, existed, rerr := vscodeExtReadIndex(a.Locator)
	if rerr != nil {
		// A malformed index means this call cannot tell whether our entry
		// is in it — the read-only twin of vscodeExtRevertIndexedSlot's
		// own refusal, but verify never writes anything, so "cannot tell"
		// is Unknown here rather than a blocking error (the same
		// "permission denied or similar" reasoning shellProfileFamily.verify
		// and systemdUnitFamily.verify both already apply to their own
		// unreadable-file case).
		return persistwire.VerdictUnknown, nil
	}
	if !existed {
		return persistwire.VerdictAbsent, nil
	}
	for _, raw := range entries {
		id, relLoc, ok := vscodeExtEntryIdentity(raw)
		if ok && id == prev.id && relLoc == prev.relativeLocation {
			return persistwire.VerdictPresent, nil
		}
	}
	return persistwire.VerdictAbsent, nil
}

// vscodeExtVerifyAdoptedSlot answers Present/Absent/Unknown for B2's
// adoption shape: Locator is the directory (D4), Previous is empty, and —
// unlike the revert side of this same shape — there is no ownership
// question to settle here at all. Verify never deletes anything, so it
// never needs the marker vscodeExtRevertAdoptedSlot refuses without: "is
// there a directory at this locator" is answerable by os.Stat alone,
// after the SAME locator check every other verb in this family makes
// before touching the filesystem.
//
// This is also what makes `persist remove` converge on an adopted row for
// this family specifically (unlike shell-profile's permanently-stranded
// one, R105): removeEntry (lifecycle.go) calls Verify with this SAME
// artefact right after Remove succeeds, expecting VerdictAbsent before it
// will mark the row removed. Once vscodeExtRevertAdoptedSlot has deleted
// the directory, os.Stat here correctly reports it gone.
func vscodeExtVerifyAdoptedSlot(a persistwire.Artefact) (persistwire.Verdict, error) {
	if _, _, err := vscodeExtLocatorParts(a.Locator); err != nil {
		return persistwire.VerdictUnknown, err
	}
	_, statErr := os.Stat(a.Locator)
	switch {
	case statErr == nil:
		return persistwire.VerdictPresent, nil
	case os.IsNotExist(statErr):
		return persistwire.VerdictAbsent, nil
	default:
		return persistwire.VerdictUnknown, nil
	}
}

// vscodeExtVerifyDirectory answers Present/Absent/Unknown for the NORMAL,
// two-element apply path's own discrete element.
func vscodeExtVerifyDirectory(a persistwire.Artefact) (persistwire.Verdict, error) {
	if _, _, err := vscodeExtLocatorParts(a.Locator); err != nil {
		return persistwire.VerdictUnknown, err
	}
	_, statErr := os.Stat(a.Locator)
	switch {
	case statErr == nil:
		return persistwire.VerdictPresent, nil
	case os.IsNotExist(statErr):
		return persistwire.VerdictAbsent, nil
	default:
		return persistwire.VerdictUnknown, nil
	}
}

// verify answers B3's own question — "is there still something of ours
// here that remove has to deal with" — not "is the extension loading",
// which EncodeVerdictReply has no reason field to carry back through this
// reply shape at all (that functional question surfaces through
// scan/discover instead, which report both locators separately).
//
// So this family's rule, differing from every single-artefact family's own
// present/absent/unknown collapse: Present when ANY element is CONFIRMED
// Present, full stop — that one confirmation is dominant over every other
// element's own state, Unknown included, and the loop below runs to
// completion before answering rather than returning the moment it meets
// the first Unknown. An earlier version of this function did return
// early on the first Unknown, which breaks exactly the case B1 already
// names as the normal one for this file: apply succeeds, the editor later
// crashes mid-rewrite of extensions.json leaving it truncated (Unknown for
// the slot element, read first — [0] is always the slot, D1/C3), while the
// extension's own directory sits untouched and fully Present. The early-
// return version answered Unknown for that row, and
// lifecycle_reconfigure.go:191 refuses anything that is not affirmatively
// Present — so a single mid-write crash, not even a successful rewrite,
// would have blocked reconfigure on the row PERMANENTLY, which is the
// exact failure B3 exists to avoid. TestVerifyIsPresentWhenOneElementIsUnknownButAnotherIsPresent
// is this regression's own test.
//
// Only once no element was confirmed Present does the half-present
// question collapse further: Unknown if any element could not be
// confirmed either way (a malformed/truncated index, a permission
// problem, or similar — "could not look" must never be read as "it is
// gone", persistwire.Verdict's own convention), and Absent only when
// EVERY element was cleanly confirmed Absent. That ordering — Present,
// then Unknown, then Absent — is the three-way priority this function
// actually implements; a reader should take the code below, not this
// sentence alone, as the source of truth for it.
//
// A hard refusal — a forged or stale descriptor's locator does not check
// out (the Important finding's own direct fix — this is where verify
// checks the locator BEFORE any read, the one thing its earlier version
// skipped that revert, right above, never did), or an artefact of a Kind
// this family never produces — is NOT folded into that three-way
// priority: it returns Unknown immediately, carrying the error, and never
// waits to see whether some other element would have been Present. That
// is deliberate and distinct from the "could not look" case above: a
// malformed index is still an honest attempt to read OUR OWN artefact and
// participates in the per-element priority; a bad locator means this
// descriptor cannot be trusted to be about this family's own artefacts at
// all, and no other element's answer can fix that.
func (vscodeExtFamily) verify(arts persistwire.Artefacts) (persistwire.Verdict, error) {
	if len(arts) == 0 {
		return persistwire.VerdictUnknown, fmt.Errorf("no artefacts in descriptor")
	}
	anyPresent := false
	anyUnknown := false
	for _, a := range arts {
		var v persistwire.Verdict
		var err error
		switch a.Kind {
		case persistwire.KindSlot:
			if a.Previous == "" {
				v, err = vscodeExtVerifyAdoptedSlot(a)
			} else {
				v, err = vscodeExtVerifyIndexedSlot(a)
			}
		case persistwire.KindDiscrete:
			v, err = vscodeExtVerifyDirectory(a)
		default:
			err = fmt.Errorf("vscode-extension: does not produce artefacts of kind %q", a.Kind)
		}
		if err != nil {
			return persistwire.VerdictUnknown, err
		}
		switch v {
		case persistwire.VerdictPresent:
			anyPresent = true
		case persistwire.VerdictUnknown:
			anyUnknown = true
		}
	}
	if anyPresent {
		return persistwire.VerdictPresent, nil
	}
	if anyUnknown {
		return persistwire.VerdictUnknown, nil
	}
	return persistwire.VerdictAbsent, nil
}

// artefactKind reports the persistwire.ArtefactKind that GOVERNS this
// family's lifecycle (lifecycle_reconfigure.go's own Artefacts[0].Kind
// check, C3) — KindSlot, because this family's slot element is always
// Artefacts[0] (D1/C3, pinned by TestApplyReturnsTheSlotArtefactFirst) and
// so is what reconfigure actually branches on.
//
// It is NOT an exhaustive list of what apply writes: this family's own
// apply emits BOTH KindSlot and KindDiscrete from one call (C1/C4), and
// FamilyArtefactKind (persist_apply.go) — this value's one caller — has no
// way to answer with more than one value, because it "takes no parameters
// to tell them apart" (the exact phrase dllProxyFamily's own catalogue
// comment uses for the identical limitation, persist/technique.go). Where
// dllProxyFamily resolves that by registering under TWO executor keys, one
// per kind, this family does not: B4 of the design document gives
// "vscode-extension" ONE key for three platform rows, all declaring
// Technique.Kind = KindSlot to agree with the single value returned here.
// A reader reaching for this function to learn what revert or verify must
// be prepared to handle would be wrong to treat it as the full answer —
// see this section's own banner, and revert's dispatch immediately above,
// for what actually governs that.
func (vscodeExtFamily) artefactKind() persistwire.ArtefactKind { return persistwire.KindSlot }

// ---------------------------------------------------------------------------
// vscode-extension family: locate and scan (task 4).
// ---------------------------------------------------------------------------

// vscodeExtArgvOverridePath is where a flavour's argv.json would live —
// "next to" the extensions root, in the SAME data-folder directory as
// "extensions" itself. This is not a guess: C1 of the design document
// measured dataFolderName ".vscode" directly on the reference host, and
// that folder is the parent of "extensions" (~/.vscode/extensions) —
// argv.json is VS Code's own home for flags that must be set before
// startup (including "extensions-dir"), and it lives as a sibling of the
// extensions directory inside that same data folder, not inside it.
func vscodeExtArgvOverridePath(root string) string {
	return filepath.Join(filepath.Dir(root), "argv.json")
}

// vscodeExtConfiguredExtensionsDirOverride is B6/D2's own detection: a
// host whose argv.json carries a non-empty "extensions-dir" key has a
// PERSISTENTLY CONFIGURED override, and this family will never install
// there (D2 — accepting an operator-supplied extensions directory recreates
// the exact shape that produced this subsystem's Critical: an arbitrary
// path revert will later delete a directory under).
//
// Returns (overrideReason, "") when an override is confirmed —
// overrideReason names it and locate refuses immediately. Returns ("",
// uncertainReason) when the file exists but could not be read as JSON
// even after vscodeExtStripArgvComments' best-effort normalisation —
// locate does NOT refuse on this alone (see its own doc comment for why);
// uncertainReason is folded into the final Reason as a caveat instead.
// Returns ("", "") when nothing was found, confidently (absent file, or a
// cleanly parsed file with no "extensions-dir" key).
//
// What this does NOT detect, named rather than left to be rediscovered: a
// ONE-OFF `--extensions-dir` passed on the command line for a single
// launch. B6 is explicit about why — the running-process half would need
// cross-platform process enumeration, and this tree has no such helper;
// building three per-OS implementations for one feasibility signal is not
// phase 1's job. That gap is real and is not papered over here: a
// configured-but-overridden-this-once host reports Feasible: true, and an
// apply against it may land somewhere the editor never reads from. The
// ten-root sweep that partially compensates (an operator can still SEE the
// artefact via scan even if locate missed the one-off override) lives in
// this family's own scan, not here — locate answers a question about ONE
// prospective locator (B6's own distinction).
//
// A read failure (absent, unreadable) is treated as "nothing found,
// confidently" — this probe was never guaranteed to be able to read a file
// it does not even have access to, and that is inside the declared blind
// spot. A PARSE failure, after stripping, is a DIFFERENT and DISTINCT gap
// from the command-line blind spot above — see
// vscodeExtStripArgvComments' own doc for the measurement this corrects
// and why it is not safe to fold a parse failure into "nothing found"
// either.
func vscodeExtConfiguredExtensionsDirOverride(root string) (overrideReason, uncertainReason string) {
	path := vscodeExtArgvOverridePath(root)
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", ""
	}
	var argv struct {
		ExtensionsDir string `json:"extensions-dir"`
	}
	if jerr := json.Unmarshal(vscodeExtStripArgvComments(raw), &argv); jerr != nil {
		return "", fmt.Sprintf(
			"could not determine whether %s configures \"extensions-dir\" — it did not parse as JSON even after stripping full-line // comments and trailing commas (%v); treat this host's --extensions-dir status as unverified",
			path, jerr)
	}
	if argv.ExtensionsDir == "" {
		return "", ""
	}
	return fmt.Sprintf(
		"vscode-extension: %s configures \"extensions-dir\": %q — this family will not install into a custom extensions directory (D2); "+
			"a one-off --extensions-dir on the command line is a DECLARED BLIND SPOT this probe cannot see (B6: no cross-platform process-enumeration helper in this tree)",
		path, argv.ExtensionsDir), ""
}

// vscodeExtArgvCommentRe strips a FULL-LINE "//" comment: a line whose
// first non-whitespace characters are "//" is removed in its entirety.
// Measured, not assumed — a reference host's own ~/.vscode/argv.json
// (shipped by VS Code 1.133.0, never hand-edited) opens with SEVEN such
// lines before the opening brace, and every one of its example keys is
// commented out the same way. encoding/json refuses every one of them
// ("invalid character '/' looking for beginning of value", measured
// directly against this exact file), so without this strip,
// vscodeExtConfiguredExtensionsDirOverride read every real installation's
// own argv.json as a parse failure — and the EARLIER version of this file
// folded that failure into "", the SAME answer as "no override is
// configured", which means B6's detection was silently inert on every real
// host, including one with a genuinely configured override. That is a
// DIFFERENT gap from the one-off command-line case this family already
// names as a declared blind spot (B6): this one is a parse failure on the
// file's OWN shape, not a signal this tree has no helper for at all, and
// conflating the two understated what was actually broken.
//
// Anchored to LINE START (the `(?m)^[ \t]*` prefix), never a bare
// substring strip: a legitimate value containing "//" elsewhere on a line
// (a URL inside some other key, say) must never be truncated by this
// normalisation, only a line that IS a comment, in full.
var vscodeExtArgvCommentRe = regexp.MustCompile(`(?m)^[ \t]*//.*$`)

// vscodeExtArgvTrailingCommaRe strips a trailing comma immediately before
// a closing brace or bracket — cheap insurance for a HAND-EDITED
// argv.json specifically (adding a key and leaving the comma behind the
// line above it is the single most common mistake with this file's
// shape), not an attempt at a general JSON5/JSONC parser.
var vscodeExtArgvTrailingCommaRe = regexp.MustCompile(`,(\s*[}\]])`)

// vscodeExtStripArgvComments is the BEST-EFFORT normalisation applied
// before encoding/json ever sees argv.json's bytes: strip every full-line
// "//" comment, then collapse a trailing comma left dangling before a
// closing brace or bracket. "Best-effort" is not a hedge-word here — it is
// the exact boundary of what this strips, stated so the residual gap is
// not confused with the one it closes: an INLINE comment that shares a
// line with a real value (`"extensions-dir": "/x", // like this`) is NOT
// full-line, so this strip leaves it untouched, and the resulting parse
// failure is the honest "could not determine" case
// vscodeExtConfiguredExtensionsDirOverride folds into a Reason caveat
// rather than silently reading as "no override". Fixing THAT gap would
// need a real JSONC tokenizer (distinguishing a "//" inside a quoted
// string value from one starting a comment), which is more machinery than
// one feasibility signal justifies — the same proportionality argument B6
// already makes for not building cross-platform process enumeration for
// this same signal.
func vscodeExtStripArgvComments(raw []byte) []byte {
	stripped := vscodeExtArgvCommentRe.ReplaceAll(raw, nil)
	return vscodeExtArgvTrailingCommaRe.ReplaceAll(stripped, []byte("$1"))
}

// vscodeExtRunningEditorCaveat is Review Focus 4's own answer, chosen
// deliberately NOT to claim a signal this tree does not have. B6 already
// states there is no cross-platform process-enumeration helper here, and
// "a process named Code is running" would be a weak signal even if one
// existed: false positives from an unrelated binary sharing the name,
// false negatives from a different flavour's process name or an editor
// that exits between this check and its own next write. A lock file (for
// instance Chromium's own "SingletonLock" convention inside a user-data
// directory) would be a narrower, stronger claim — but its exact shape and
// reliability for THIS editor's data directory has never been measured in
// this branch; no spike touched it. Asserting detection this task never
// built would be exactly the overclaim the task brief warns against.
//
// So: this is UNCONDITIONAL advisory prose, appended to every locate reply
// that gets far enough to answer Feasible at all — never a probe result,
// and never gated on anything this function checked. It states a fact
// about the MECHANISM (the editor owns extensions.json and may rewrite it
// from its own in-memory state on its next write, dropping an entry this
// family just added — C1/B1 of the design document) rather than a claim
// about whether that editor happens to be running right now. A reader
// must not take its presence in Reason as proof locate checked for a
// running editor; it checked nothing of the kind.
const vscodeExtRunningEditorCaveat = "the editor that owns this extensions directory may be running and could rewrite extensions.json from its own in-memory state on its next write, dropping this entry — this is a standing caveat about the mechanism, not a live detection of a running editor (no cross-platform process-enumeration helper exists in this tree, B6)"

// vscodeExtLocateOccupancy is Review Focus 1's probe half: is dirPath or
// indexPath ALREADY occupied by something that would collide with the
// install locate describes — checked independently for both artefacts
// this family's apply would write (D1/C1's own two-artefact shape), the
// same two checks apply's own refusal makes (see apply's "Review Focus 1"
// comment above) but performed here WITHOUT writing anything, so the
// console can ask before committing to an install.
//
// This deliberately does not make apply's own refusal redundant. apply
// refuses a real collision on its own, independently, because `persist
// apply` is directly invocable and must not assume the console's probe
// ran first (the same reasoning every other family's apply/locate pair in
// this file already carries). locate existing is a courtesy to the
// console, not a substitute for apply's own guard.
//
// "Occupied" here means "something is already there", full stop — NOT
// "something OTHER than our own previous install is there". A directory
// that already matches byte-for-byte what THIS apply would write (the
// idempotent re-apply case apply's own vscodeExtDirMatchesTree handles)
// still reports occupied=true: locate answers "is the name taken", a
// question the execFamily interface's own doc states is asked
// independently of "would an apply with these params work", and conflating
// the two here would silently narrow that contract for this family alone.
//
// R71/R78's asymmetry governs every branch that cannot get a clean
// answer, following systemdUnitOccupied's own reasoning for the Linux
// family: an os.Stat failure that is not ENOENT (permission denied, most
// plausibly — a root-owned or otherwise-restricted extensions directory)
// and a malformed extensions.json (vscodeExtReadIndex's own refusal, which
// this function surfaces rather than treats as "no entries") both report
// occupied=true with a reason saying the check could not run, rather than
// occupied=false. The wrong directions are not symmetric: a false
// "occupied" costs the operator a rename to a different name (recoverable);
// a false "free" proceeds to install over whatever is actually there and,
// on remove, deletes something this family never created (not recoverable
// by the operator at all).
func vscodeExtLocateOccupancy(dirPath, indexPath, id string) (occupied bool, detail string) {
	var reasons []string

	switch _, statErr := os.Stat(dirPath); {
	case statErr == nil:
		reasons = append(reasons, "occupied by "+dirPath)
	case os.IsNotExist(statErr):
		// Nothing at the directory: no occupancy signal from this axis.
	default:
		reasons = append(reasons, fmt.Sprintf("could not determine occupancy, refusing conservatively (%s: %v)", dirPath, statErr))
	}

	entries, existed, rerr := vscodeExtReadIndex(indexPath)
	switch {
	case rerr != nil:
		reasons = append(reasons, fmt.Sprintf("could not determine occupancy, refusing conservatively (%s: %v)", indexPath, rerr))
	case existed:
		for _, raw := range entries {
			eid, _, ok := vscodeExtEntryIdentity(raw)
			if ok && eid == id {
				reasons = append(reasons, fmt.Sprintf("%s already carries an entry for %q", indexPath, id))
				break
			}
		}
	}

	if len(reasons) == 0 {
		return false, ""
	}
	return true, strings.Join(reasons, "; ")
}

// vscodeExtNearestExistingAncestor walks up from path (path itself
// included) to the first component that exists on disk, and reports both
// which one that was and whether it is a DIRECTORY. found is false only
// when nothing up to the filesystem root exists.
//
// It lives in this untagged file, not in either build-tagged half, because
// it asks nothing platform-specific: os.Stat and filepath.Dir behave
// identically everywhere, and the fact it establishes — "the first thing
// that already exists on this path is a plain file" — is a filesystem
// shape, not a permission question. Both halves of vscodeExtDirWritable
// call it so that neither can drift from the other about where the climb
// stops; before it existed they stopped in two different places for the
// same input, and both got the answer wrong (see vscodeExtDirWritable's
// own comment in either sibling).
//
// Any stat error is treated as "not here, keep climbing" — the identical
// behaviour dirCreatable (persist_access_unix.go) has always had, kept
// deliberately rather than refined: an EACCES partway up means this probe
// cannot see that component either way, and changing how that case
// resolves is a separate question from the one this helper was added for.
func vscodeExtNearestExistingAncestor(path string) (ancestor string, isDir, found bool) {
	for {
		if info, err := os.Stat(path); err == nil {
			return path, info.IsDir(), true
		}
		parent := filepath.Dir(path)
		if parent == path {
			return "", false, false
		}
		path = parent
	}
}

// locate answers probe-locator's two independent questions for this
// family (execFamily's own doc comment) — "would an apply with these
// params work" (Feasible) and "is the name it would use already taken"
// (Occupied) — without writing anything.
//
// Refusals, in the order checked, each returning Feasible: false (the zero
// value) with a Reason naming why:
//
//   - the root cannot be resolved at all — either this user's home
//     directory cannot be resolved (vscodeExtRoot's own refusal, through
//     os.UserHomeDir, which reads HOME on unix and USERPROFILE on windows)
//     or flavour is not one of this family's
//     known keys at all (a TYPO, named by vscodeExtRoot's own "unknown
//     flavour" error). This is checked BEFORE the install-target check
//     below on purpose: an unrecognised key and a real-but-non-installable
//     one are different facts, and reusing the install-target wording for
//     both (an earlier version of this function did exactly that, by
//     checking vscodeExtInstallFlavourSet first) would tell an operator who
//     mistyped a flavour "not an install target in phase 1" — true of
//     "code-server", false of "cod".
//   - flavour resolves to a REAL root but is not an install target in
//     phase 1 (ruling F-P2-1) — code-server, cursor, and the rest of
//     vscodeExtFlavours() minus vscodeExtInstallFlavours().
//   - D2/B6: this host's argv.json CONFIRMS a configured "extensions-dir".
//     (Uncertain — argv.json exists but could not be parsed even after
//     vscodeExtStripArgvComments — is NOT a refusal here; see below.)
//   - the publisher/name/version triple cannot produce a validated
//     extensions-directory name (vscodeExtDirName's own refusal).
//
// Once none of those fire, Feasible comes from vscodeExtDirWritable
// (persist_apply_vscodeext_unix.go / persist_apply_vscodeext_windows.go) —
// the two build-tagged dispatchers, each of which refuses a path whose
// nearest existing ancestor is a FILE (this family's own check, shared
// between them as vscodeExtNearestExistingAncestor, because nothing can be
// created under a plain file on any platform) and otherwise hands the
// WRITE-PERMISSION question to an EXISTING, already-tested primitive
// (dirCreatable / windowsDirCreatable) rather than a third such probe
// invented for this family alone — and Occupied/its own half of Reason
// come from vscodeExtLocateOccupancy, which reports Occupied: true (never
// false) whenever occupancy could not be determined cleanly (R71/R78).
//
// Reason is built in FOUR parts, in order, each appended only when it has
// something to say: the base writability verdict (always present), the
// occupancy detail (only when occupied), the argv.json UNCERTAIN caveat
// (only when the file could not be parsed — see
// vscodeExtConfiguredExtensionsDirOverride's own doc for why this is a
// caveat here and not a refusal: unlike a false "occupied", a false
// "feasible" here produces an INERT install, not a destructive one — the
// operator loses nothing on disk, the extension simply never activates
// because the real editor reads a different root), and the running-editor
// caveat (vscodeExtRunningEditorCaveat, ALWAYS present on this path,
// regardless of every other verdict — it is advisory prose about the
// mechanism, not a probe result any of the others could supersede).
//
// The residual gap vscodeExtDirWritable's own two implementations each
// carry, stated here because a reader of THIS function's claim should see
// it without having to open a third file: windowsDirCreatable's own doc
// names its probe (CreateFile with GENERIC_WRITE) as a conservative stand-
// in, never an exact answer — a DACL granting the narrower add-file right
// but not the broader GENERIC_WRITE this probe asks for reports infeasible
// for a directory a file could, in fact, be created in. That is the SAFE
// direction (infeasible when really feasible, never the reverse), and it
// is the entire margin of error windows inherits from an existing,
// already-reviewed primitive — not a new one introduced here.
//
// The gap that is NOT residual any more, recorded here because this
// function is where it surfaced: Feasible used to answer true for a path
// whose ancestor is a plain FILE, on BOTH platforms, by two different
// routes (see either half's own comment). os.MkdirAll — the exact call
// apply makes — refuses such a path with ENOTDIR, so that was Feasible
// being wrong in the unsafe direction, not conservative. Both halves now
// refuse it. The SHARED leaf dirCreatable (persist_access_unix.go) still
// has the same hole for the systemd-unit and shell-profile families that
// also call it; narrowing the fix to this family was deliberate, since
// that leaf's other callers are not this family's to change.
func (vscodeExtFamily) locate(params map[string]string) (locateResult, error) {
	flavour := nonEmpty(params["flavour"], "code")

	root, err := vscodeExtRoot(flavour)
	if err != nil {
		return locateResult{Reason: err.Error()}, nil
	}

	if !vscodeExtInstallFlavourSet[flavour] {
		return locateResult{Reason: fmt.Sprintf("vscode-extension: flavour %q is not an install target in phase 1 (see vscodeExtInstallFlavours)", flavour)}, nil
	}

	overrideReason, uncertainReason := vscodeExtConfiguredExtensionsDirOverride(root)
	if overrideReason != "" {
		return locateResult{Reason: overrideReason}, nil
	}

	publisher := params["publisher"]
	name := params["name"]
	version := params["version"]
	dirname, err := vscodeExtDirName(publisher, name, version)
	if err != nil {
		return locateResult{Reason: err.Error()}, nil
	}
	id := strings.ToLower(publisher) + "." + strings.ToLower(name)
	dirPath := filepath.Join(root, dirname)
	indexPath := filepath.Join(root, "extensions.json")

	occupied, occReason := vscodeExtLocateOccupancy(dirPath, indexPath, id)
	feasible := vscodeExtDirWritable(dirPath)

	reason := reasonIf(feasible, "vscode-extension location writable", "vscode-extension location not writable")
	if occReason != "" {
		reason += "; " + occReason
	}
	if uncertainReason != "" {
		reason += "; " + uncertainReason
	}
	reason += "; " + vscodeExtRunningEditorCaveat

	return locateResult{Feasible: feasible, Occupied: occupied, Reason: reason}, nil
}

// scan walks EVERY root vscodeExtFlavours() names — installable or not —
// deliberately wider than apply's own install surface (D2 of the design
// document, "Non-goals": code-oss, vscodium, cursor, windsurf and the rest
// are real, enumerable recon targets even though phase 1 never installs
// into them). discover exists for exactly the case where the ledger is
// gone, and an artefact sitting in a root this phase cannot install into
// is still an artefact an operator needs to see.
//
// For each root that resolves, every DIRECTORY entry (never a file —
// "extensions.json" itself, and VS Code's own ".obsolete" bookkeeping
// file, are both filtered out by the IsDir() check alone, with no
// name-pattern filter needed) is read through vscodeExtDirIdentity, which
// returns the marker found in its package.json's "description" by SHAPE
// (extractMarker/markerTagRe, D4) — empty for a real third-party extension,
// so discover classifies unknown-third-party rather than claiming it (D2
// of the persistence design).
//
// R72/C1's own rule, inherited from systemdUnitFamily.scan: an unreadable
// (or absent, or malformed) package.json is NOT an absent extension — the
// directory itself is real, and a human operator who sees this family's
// `scan` output needs to know it is there even when this probe could not
// read what is inside it. So a read failure folds into the returned error
// (not silently dropped), and the hit is still emitted, with Marker left
// empty — never read by a caller as "read, and nothing found there".
//
// A home directory that cannot be resolved fails EVERY root alike
// (vscodeExtRoot's own refusal), so rather than repeating the identical
// fact once per flavour, this reports it exactly once, the same C1 discipline shellProfileFamily.scan already
// applies to its own single-root failure.
func (vscodeExtFamily) scan() ([]scanHit, error) {
	var hits []scanHit
	var problems []string
	anyRootResolved := false

	for _, flavour := range vscodeExtFlavours() {
		root, err := vscodeExtRoot(flavour)
		if err != nil {
			continue
		}
		anyRootResolved = true

		entries, derr := os.ReadDir(root)
		if derr != nil {
			if !os.IsNotExist(derr) {
				// A recon-only root with restrictive permissions, say —
				// real estate this family recognises but cannot currently
				// read. Folded into problems rather than silently skipped.
				problems = append(problems, fmt.Sprintf("%s: %v", root, derr))
			}
			continue // genuinely absent root: nothing here to report either way
		}

		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			dirPath := filepath.Join(root, e.Name())
			_, marker, ierr := vscodeExtDirIdentity(dirPath)
			if ierr != nil {
				// R72/C1: fold the read failure in, but the hit below is
				// still emitted with marker == "" — the entry in problems
				// is what tells discover this marker was never actually
				// read, as opposed to read and found empty.
				problems = append(problems, fmt.Sprintf("%s: %v", dirPath, ierr))
			}
			hits = append(hits, scanHit{Locator: dirPath, Marker: marker})
		}
	}

	if !anyRootResolved {
		problems = append(problems, "vscode-extension: this user's home directory could not be "+
			"resolved, cannot anchor any known root")
	}

	if len(problems) > 0 {
		return hits, fmt.Errorf("%s", strings.Join(problems, "; "))
	}
	return hits, nil
}

// init registers this family under its single executor key. Unlike
// systemd-unit (persist_apply_linux.go / persist_apply_other.go) and the
// dll/dylib-proxy families, THIS file carries no build tag at all: D8 of
// the design document states the reason directly — a directory, a
// package.json and a JSON edit under the user's own home directory behave
// identically on every host OS Go targets, so there is no per-platform
// variant for a build tag to choose between HERE. Checked directly against this file's two
// possible near neighbours: persist_apply_other.go (gated `!linux`) exists
// specifically to stand in for a mechanism that genuinely IS platform-
// bound (systemd units do not exist off Linux) with an honest "not
// applicable here" implementation on every verb — this family needs no
// such stand-in, because every verb in THIS file already works unmodified
// on windows and darwin.
//
// THE COST OF THAT, paid once already and worth naming where the decision
// is: "no build tag" means a mistake in the shared body reaches EVERY
// platform, and nothing about the file's own shape flags it. The
// home-directory resolver is exactly that — vscodeExtRoot read
// os.Getenv("HOME"), which is correct on the two platforms a developer and
// CI actually read output from and refuses everything on the third. The
// sentence immediately above ("every verb in THIS file already works
// unmodified on windows and darwin") was itself false for as long as that
// held, which is the kind of claim this arrangement makes easy to write and
// hard to notice. A change to anything in this file that touches a path, an
// environment variable or a separator has to be re-read against windows
// specifically; see vscodeExtRoot's own comment for the one that was not.
//
// The one piece of this family that IS platform-specific is locate's own
// writability probe, Feasible's one input besides occupancy: it lives in
// two small, build-tagged siblings — persist_apply_vscodeext_unix.go
// (`!windows`) and persist_apply_vscodeext_windows.go (`windows`) — each
// of which reuses an EXISTING, already-tested primitive
// (dirCreatable / windowsDirCreatable) for the write-permission question
// rather than introducing a new probe of its own. The one thing they do
// NOT delegate is the file-ancestor refusal, and that is shared BETWEEN
// them rather than written twice: vscodeExtNearestExistingAncestor, in
// THIS untagged file, because "the first existing component of this path
// is a plain file" is a filesystem shape os.Stat answers identically
// everywhere. That split is this family's one necessary departure from
// "no build tag at all", stated here rather than left for a reader of
// those two files alone to notice the exception this paragraph's own
// opening sentence would otherwise overstate.
func init() { execFamilies["vscode-extension"] = vscodeExtFamily{} }
