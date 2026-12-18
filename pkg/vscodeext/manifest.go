// Package vscodeext renders a VS Code extension manifest and validates the
// values that go into it. It holds no technique data, no filesystem paths and
// no catalogue entry, and imports nothing from this repository — a test pins
// that (boundary_test.go, mirroring pkg/persistwire's own boundary test).
//
// The reason is dual use, and both consumers now exist. The Initial-Access
// half — controller's /api/initaccess/vscodeext, over this package's own
// VSIX() and LureURI() (vsix.go) — packages this package's output as a
// .vsix behind a vscode:// lure; the persistence family
// (pkg/command/persist_apply_vscodeext.go's vscodeExtFamily) drops the
// identical tree into an editor's extensions directory. Importing from either side of this repository would
// make the package usable from only one of its two consumers, which defeats
// the point of sharing it.
//
// Validate, DirName and ID are deliberately narrow (Ruling F3 of this task's
// brief): they refuse what would make the rendered manifest unusable, or what
// would let a directory name and an install-time lure disagree about which
// extension they name (Ruling F4). Icon *validation* belongs to the
// Initial-Access side's own VSIX() renderer, not here (Ruling F3); what this
// file does with an icon is name its path in package.json's "icon" field,
// which VS Code reads to render it, under an `omitempty` tag so the
// persistence half — which has no icon — still gets a manifest.
//
// MITRE ATT&CK technique IDs and the operator-facing rest-gap text live in
// the sibling package pkg/vscodeext/iameta, not here. Design decision B8
// names pkg/command — the implant — as an importer of this package for its
// renderer, and D10 of the persistence design treats a new technique-
// identifying string entering the implant binary as a measured regression;
// two ATT&CK ID literals sitting in this package would be exactly that, no
// matter how small, the moment pkg/command links it. Keeping them in a
// package only controller/ imports is what makes the "holds no technique
// data" claim at the top of this doc comment true on a plain reading,
// rather than true of everything in this package except the one function
// nobody checked.
package vscodeext

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// Main is the extension's entry point: both the package.json "main" field
// this package writes, and the second key of the file tree Tree() (vsix.go)
// writes it under. It is a package constant rather than an Options field
// because nothing downstream has a reason to place the activation script
// anywhere else, and a free-form path would let the rendered manifest and the
// written tree name two different files for it (Ruling F2).
const Main = "./extension.js"

// DefaultEngineRange is the engines.vscode value Manifest renders when
// Options.EngineRange is left empty. "^1.74.0" is the value the activation
// spike's own hand-written test manifest used (see
// docs/superpowers/evidence/2026-11-12-vscode-activation-spike.md); it is
// carried over as a working default, not a measured lower bound for this
// family's real activation-API surface — the design leaves that bound an
// open question, which is exactly why EngineRange is settable rather than
// fixed (Ruling F2).
const DefaultEngineRange = "^1.74.0"

// DefaultActivationEvent is the single activation event Manifest renders
// when Options.ActivationEvents is left empty. "onStartupFinished" is a
// plain VS Code activation-event vendor value — the same class as Main
// above, not a MITRE technique ID, a technique name, or operator-facing
// rest-gap prose, so it carries none of what this package's own doc comment
// says it must not hold. Singular, because it is one string: Manifest wraps
// it in a one-element slice at the point of use.
//
// It exists because the alternative is not a copy nit: ActivationEvents is
// rendered with `omitempty`, so an empty slice omits the field from
// package.json entirely, and per VS Code's own semantics an extension with
// no activationEvents and no other trigger generally never activates — it
// installs cleanly and then does nothing, which is the "claims an install
// that did not take" failure this project treats as a defect rather than a
// wording issue. Applied here, in Manifest, rather than in either consumer's
// own caller, so both the Initial-Access builder and plan 2's persistence
// half get it without either one having to remember to.
const DefaultActivationEvent = "onStartupFinished"

// DirNamePattern is the shape of a real VS Code extensions-directory name:
// "<publisher>.<name>-<version>", optionally followed by a semver prerelease
// suffix and then up to two more hyphen-joined segments (VS Code appends
// "-darwin-arm64" and similar to platform-specific builds). It is lower-case
// only, because VS Code always lower-cases the directory name it creates —
// this must be matched against DirName()'s own output, which has already
// been through ID()'s lower-casing, and never against a raw Options.Publisher
// or Options.Name, which may legitimately carry mixed case (Ruling F4: the
// reference host's own boto3typed.boto3-ide-0.6.0/package.json declares
// "publisher": "Boto3typed" while its directory is "boto3typed"). Exported so
// the persistence family validates a locator against this exact string
// rather than a second, possibly-drifted copy — which it does:
// pkg/command/persist_apply_vscodeext.go compiles vscodeExtDirNameRe from
// this constant and checks every dirname it builds or receives against it.
const DirNamePattern = `^[a-z0-9][a-z0-9-]*\.[a-z0-9][a-z0-9.-]*-[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(-[a-z0-9]+(-[a-z0-9]+)?)?$`

var dirNameRe = regexp.MustCompile(DirNamePattern)

// semverRe is deliberately stricter than npm's own semver grammar: exactly
// three dot-separated numeric components, plus an optional free-form
// prerelease suffix. It exists to refuse the shapes that would make a
// rendered directory name ambiguous ("1.0", "1.0.0.1") or that a human typo
// produces ("v1.0.0") — not to implement semver precedence or build-metadata
// handling in full.
var semverRe = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$`)

// markerSuffixRe recognises the same marker shape pkg/command/persist_apply.go's
// markerTagRe looks for in a systemd Description= value: a bare
// 16-hex-character token at the end of the string, with optional leading
// whitespace. This package cannot import that one directly — persist_apply.go
// lives in pkg/command, which is console-side and off limits to a package the
// persistence implant also links, the identical import-boundary argument this
// package's own doc comment makes for itself (B8). The two regexps have to be
// kept equal by hand: if persist_apply.go's marker shape ever changes, this
// one needs the same edit.
var markerSuffixRe = regexp.MustCompile(`(?:^|\s)[0-9a-f]{16}$`)

// Options is everything a caller supplies to render one manifest.
type Options struct {
	Publisher   string
	Name        string
	Version     string
	DisplayName string
	Description string

	// EngineRange is the manifest's engines.vscode constraint. Rendered as
	// DefaultEngineRange when left empty (Ruling F2).
	EngineRange string

	// ActivationEvents is the manifest's activationEvents array. Rendered as
	// []string{DefaultActivationEvent} when left empty, so a caller never
	// gets a manifest the omitempty tag would otherwise strip the field
	// from entirely (see Manifest's own comment and DefaultActivationEvent).
	ActivationEvents []string

	// PayloadCommand is what the activation body spawns. Validate requires
	// it to be non-empty: an empty one renders a spawn of an empty shell
	// command, which installs and does nothing (see Validate's own comment).
	PayloadCommand string

	// Icon and IconName are consumed by VSIX(), which validates them, and by
	// Manifest(), which names the packaged icon's path in package.json's
	// "icon" field when Icon is non-empty — VS Code resolves an extension's
	// icon from that field, so an icon packaged without it is a dead file.
	// Both are optional: the field is rendered `omitempty`, so the
	// persistence family, which has no icon to give an extension, still gets
	// a manifest (Ruling F3).
	Icon     []byte
	IconName string
}

// Validate refuses exactly three things, and only these three (Ruling F3 —
// icon validation belongs to VSIX() (vsix.go), not here; the
// description-marker check that used to be a fourth now lives in
// ValidateRawDescription below, not here — see its own doc comment for the
// measured reason it had to move):
//
//   - a Publisher or Name that is empty, or that contains a space or a path
//     separator ("/" or "\"). A mixed-case Publisher is NOT refused: the
//     reference host's own boto3typed.boto3-ide-0.6.0/package.json declares
//     "publisher": "Boto3typed" while its own directory is lower-cased
//     "boto3typed" — mixed case is the normal real-world shape the
//     marketplace itself serves, not a defect (Ruling F4). What this refuses
//     is only what a directory name or an extension id genuinely cannot hold.
//   - a Version that is not major.minor.patch with an optional free-form
//     prerelease suffix.
//   - an empty (or whitespace-only) PayloadCommand. ActivationBody marshals
//     it into spawn(…, {shell: true, …}) verbatim, so an empty one renders
//     an empty-argument `sh -c` — an extension that installs, activates and
//     silently does nothing, which is the "claims an install that did not
//     take" failure this project grades a defect. The check lives here
//     rather than in either consumer for the reason DefaultActivationEvent's
//     comment gives for the same decision: the Initial-Access handler and
//     plan 2's apply both get it without either one having to remember to,
//     and a browser-side guard protects only the one caller that happens to
//     be a browser.
func (o Options) Validate() error {
	if err := validateIdentifierPart("publisher", o.Publisher); err != nil {
		return err
	}
	if err := validateIdentifierPart("name", o.Name); err != nil {
		return err
	}
	if !semverRe.MatchString(o.Version) {
		return fmt.Errorf("vscodeext: version %q is not major.minor.patch (with an optional -prerelease suffix)", o.Version)
	}
	if strings.TrimSpace(o.PayloadCommand) == "" {
		return errors.New("vscodeext: the payload command is empty — the activation body would spawn an empty shell command, so the extension would install and do nothing")
	}
	return nil
}

// ValidateRawDescription refuses a description that already ends in what
// reads as this tool's own marker tag (see markerSuffixRe) — the structural
// half of keeping a rendered manifest from carrying a cross-engagement grep
// target in a field a human reader is meant to read as ordinary prose (D4's
// own argument for using "description" at all).
//
// This check used to live inside Validate() itself. It had to move here,
// as its own function, because of a measured contradiction between this
// package and the persistence design that reuses it: D4/B8 (the plan 2
// design document) describe plan 2's apply composing
// withMarkerTag(description, marker) — which, once marker is non-empty,
// produces a string that itself ends in the 16-hex marker shape — and
// handing that composed value to Options.Description before calling
// Tree(). But Tree() calls Manifest() and ActivationBody(), both of which
// call Validate() first, and Validate() with this check still inside it
// refused EVERY description a real marker had actually been composed
// into — checked directly against this build, not inferred from reading
// either document: `Options{..., Description: "shipped for this
// engagement " + sixteenHexChars}.Validate()` returned `vscodeext:
// description "..." ends in what reads as this tool's own 16-hex marker
// tag` in every case where a marker was present, which is the one case
// that matters. Leaving the check inside Validate() meant the design's
// own described call shape could never compile against this package's
// real behaviour.
//
// The fix keeps the check — its purpose (protecting a human reader from a
// description that merely LOOKS marked by coincidence) survives the
// measurement intact — but moves it to run exactly once, on the RAW,
// PRE-MARKER description, at each of this package's two consumers' own
// composition sites, before a marker (if any) is appended:
//
//   - pkg/command's vscodeExtFamily.apply calls this on the operator's raw
//     "description" param, then composes withMarkerTag(raw, marker) and
//     sets Options.Description to the result before calling Tree() —
//     which Validate() now accepts unconditionally, marker or not.
//   - controller's handleInitAccessVSCodeExt calls this on the raw
//     "description" request field directly, because the Initial-Access
//     path never composes a marker into anything (D6: it has no Marker
//     parameter to pass) — but an operator's own description could still
//     coincidentally end in a 16-hex-looking token, and this is the one
//     place left that would still catch it.
//
// The cost of the move, stated rather than left to be discovered: B8's
// "the IA path cannot mark" guarantee used to be structural — it had no
// Marker field to pass, full stop. The guarantee that a REAL marker never
// reaches Options.Description unexamined is now an explicit call at each
// composition site instead of something the type system enforces on its
// own — a property a future third call site could simply forget, not one
// it is incapable of getting wrong. Each of the two existing call sites
// has its own test asserting the refusal actually reaches it (this
// package's TestValidateRefusesDescriptionThatWouldReadAsMarked targets
// this function directly; pkg/command and controller each carry their own
// HTTP/apply-level regression test) — that pair of tests is the whole of
// what now stands in for the structural guarantee.
func ValidateRawDescription(description string) error {
	if markerSuffixRe.MatchString(description) {
		return fmt.Errorf("vscodeext: description %q ends in what reads as this tool's own 16-hex marker tag", description)
	}
	return nil
}

// validateIdentifierPart refuses what would make value unusable as half of a
// directory name or an extension id: empty, or carrying a space or a path
// separator. It does not refuse on case — see Validate's own comment and
// Ruling F4 for why that would refuse manifests the real marketplace serves.
func validateIdentifierPart(field, value string) error {
	if value == "" {
		return fmt.Errorf("vscodeext: %s is empty", field)
	}
	if strings.ContainsAny(value, " /\\") {
		return fmt.Errorf("vscodeext: %s %q contains a space or a path separator", field, value)
	}
	return nil
}

// ID returns "<publisher>.<name>", lower-cased. This is the single source
// DirName, and LureURI (vsix.go), both derive from, so a directory name
// and an install-time lure can never disagree about which extension they
// name (Ruling F4): whatever casing Validate accepted, ID folds to one
// canonical form before anything downstream reads it.
func (o Options) ID() (string, error) {
	if err := o.Validate(); err != nil {
		return "", err
	}
	return strings.ToLower(o.Publisher) + "." + strings.ToLower(o.Name), nil
}

// DirName returns the directory name VS Code itself would give this
// extension: ID()-<version>. It re-checks the built string against
// DirNamePattern — applied here, to the already-lower-cased output of ID(),
// never to Publisher or Name directly (see DirNamePattern's own comment) — as
// a second gate against a character Validate's narrower space/separator
// check happens to let through (an "_" or "@" in Publisher, say) but that a
// real extensions-directory name cannot hold.
func (o Options) DirName() (string, error) {
	id, err := o.ID()
	if err != nil {
		return "", err
	}
	dir := id + "-" + o.Version
	if !dirNameRe.MatchString(dir) {
		return "", fmt.Errorf("vscodeext: %q does not match a real extensions-directory name", dir)
	}
	return dir, nil
}

// manifestName is the lower-cased "name" every identity document this
// package renders has to agree on: package.json's "name" and
// extension.vsixmanifest's Identity Id. It is a function rather than two
// strings.ToLower calls because that is exactly how the two diverged once —
// Manifest() lower-cased and vsixManifestXML() did not, so one .vsix
// carried name "helper" against Identity Id="Helper" for the mixed-case
// input Ruling F4 legalises. Every one of the 29 real manifests captured
// from the reference host gives "name" in lower-case regardless of what
// that extension's own "publisher" field does.
func (o Options) manifestName() string {
	return strings.ToLower(o.Name)
}

// manifestEngines is package.json's "engines" object.
type manifestEngines struct {
	VSCode string `json:"vscode"`
}

// manifestJSON is package.json's shape as this package writes it. "icon" is
// `omitempty`, which is what lets the persistence half — which never
// renders a marketplace page and has no icon — still get a manifest, the
// same way "displayName" two lines up is already handled.
type manifestJSON struct {
	Name             string          `json:"name"`
	Publisher        string          `json:"publisher"`
	Version          string          `json:"version"`
	DisplayName      string          `json:"displayName,omitempty"`
	Description      string          `json:"description,omitempty"`
	Icon             string          `json:"icon,omitempty"`
	Engines          manifestEngines `json:"engines"`
	Main             string          `json:"main"`
	ActivationEvents []string        `json:"activationEvents,omitempty"`
}

// Manifest renders package.json. Publisher keeps the operator's original
// casing — real marketplace manifests do (Ruling F4). Name is lower-cased
// through manifestName, the single source extension.vsixmanifest's own
// Identity Id reads too. engines.vscode falls back to DefaultEngineRange
// when EngineRange is empty, and activationEvents falls back to
// []string{DefaultActivationEvent} when ActivationEvents is empty — an
// extension with no activation event and nothing else triggering it
// generally never activates, so leaving the field absent (what `omitempty`
// would otherwise do) would hand back a dud artefact rather than a working
// default. "icon" names the path Tree() writes a non-empty Icon to, and is
// absent otherwise.
func (o Options) Manifest() ([]byte, error) {
	if err := o.Validate(); err != nil {
		return nil, err
	}
	engineRange := o.EngineRange
	if engineRange == "" {
		engineRange = DefaultEngineRange
	}
	activationEvents := o.ActivationEvents
	if len(activationEvents) == 0 {
		activationEvents = []string{DefaultActivationEvent}
	}
	icon := ""
	if len(o.Icon) > 0 {
		icon = iconPath
	}
	m := manifestJSON{
		Name:             o.manifestName(),
		Publisher:        o.Publisher,
		Version:          o.Version,
		DisplayName:      o.DisplayName,
		Description:      o.Description,
		Icon:             icon,
		Engines:          manifestEngines{VSCode: engineRange},
		Main:             Main,
		ActivationEvents: activationEvents,
	}
	return json.MarshalIndent(m, "", "  ")
}
