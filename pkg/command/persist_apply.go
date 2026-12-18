package command

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"

	"internal/sync-mesh/pkg/persistwire"
)

// execFamily is the implant-side half of one mechanism FAMILY — systemd
// units, shell profiles, and so on. The console (pkg/persist) resolves a
// technique down to a family key (Technique.Executor) and concrete
// parameters; this binary dispatches on that key alone and holds no table of
// techniques, so the catalogue's unit names, paths and MITRE IDs never ship
// inside it. See pkg/persist/technique.go for why that import boundary
// exists, and pkg/persistwire/artefact.go for the descriptor apply produces
// and revert/verify consume.
type execFamily interface {
	// apply installs whatever params describe and returns the artefact(s)
	// it left behind — the only record of where to find them again.
	apply(params map[string]string) (persistwire.Artefacts, error)
	// revert undoes exactly what the artefact describes.
	revert(art persistwire.Artefacts) error
	// verify reports whether the artefact is still present. Unknown is a
	// real answer, not an error: a probe that could not look must not be
	// read as "it is gone" (persistwire.Verdict).
	verify(art persistwire.Artefacts) (persistwire.Verdict, error)
	// locate answers, without writing anything, "would an apply with these
	// params work" AND "is the name it would use already taken". The two
	// are asked separately on purpose — overwriting something already on
	// the host and then deleting it during cleanup is the worst outcome
	// this tool can produce.
	locate(params map[string]string) (locateResult, error)
	// scan lists every locator this family recognises on the host, with any
	// engagement marker found on it, so Discover (console-side) can tell
	// our own artefacts from a third party's.
	scan() ([]scanHit, error)
	// artefactKind reports the persistwire.ArtefactKind this family's apply
	// writes — KindDiscrete for a brand-new file, KindSlot for an edit to
	// one that already exists. It is the console's only way to know this
	// BEFORE an install runs (FamilyArtefactKind, below): the field apply
	// actually sets on its own returned Artefacts only exists on an
	// artefact an install already produced.
	artefactKind() persistwire.ArtefactKind
}

// locateResult is probe-locator's answer. Feasible and Occupied are
// independent facts about the SAME prospective locator, never collapsed into
// one: a mechanism can be available (feasible) at a name that is already
// taken (occupied), and the console must see both to refuse safely.
type locateResult struct {
	Feasible bool
	Occupied bool
	Reason   string
}

// scanHit is one locator scan found at a family's locations.
type scanHit struct {
	Locator string
	Marker  string // "" when no engagement marker tag was found
}

// execFamilies is the whole table this binary carries: one entry per
// Technique.Executor key the catalogue can send. Each *_linux.go / *_other.go
// file registers its own entries from init(), gated by the same build tags
// that gate the implementation, so a platform that cannot run a family never
// links in the code that would try it.
var execFamilies = map[string]execFamily{}

// nonEmpty returns v, or def when v is empty — the shape every "console
// supplied nothing" fallback in this file takes.
func nonEmpty(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

// splitSubcommand separates persist's first word (install, apply, scan, …)
// from the rest of the line. strings.Fields (used by the pre-existing
// install/remove/status/probe dispatch in persist.go) would also split a
// quoted value inside the rest, so the new verbs cannot reuse it past the
// subcommand itself.
func splitSubcommand(args string) (sub, rest string) {
	args = strings.TrimSpace(args)
	for i, r := range args {
		if r == ' ' || r == '\t' || r == '\n' {
			return args[:i], strings.TrimSpace(args[i:])
		}
	}
	return args, ""
}

// parseKVFlags tokenizes raw honouring quotes (splitArgs, reident.go) and
// returns every --name=value pair as a map. Only the "=" form is accepted: a
// bare "--name value" would be ambiguous once a value could itself start
// with "--", which a path or description param may legitimately do.
func parseKVFlags(raw string) (map[string]string, error) {
	toks, err := splitArgs(raw)
	if err != nil {
		return nil, err
	}
	out := make(map[string]string, len(toks))
	for _, t := range toks {
		if !strings.HasPrefix(t, "--") {
			return nil, fmt.Errorf("unexpected argument %q (want --flag=value)", t)
		}
		eq := strings.IndexByte(t, '=')
		if eq < 0 {
			return nil, fmt.Errorf("flag %q needs a value (want --flag=value)", t)
		}
		out[t[2:eq]] = t[eq+1:]
	}
	return out, nil
}

func execKeyAndParams(raw string) (string, map[string]string, error) {
	flags, err := parseKVFlags(raw)
	if err != nil {
		return "", nil, err
	}
	key := flags["exec"]
	if key == "" {
		return "", nil, errors.New("--exec=<key> is required")
	}
	delete(flags, "exec")
	return key, flags, nil
}

func lookupExecFamily(key string) (execFamily, error) {
	fam, ok := execFamilies[key]
	if !ok {
		return nil, fmt.Errorf("no such executor %q", key)
	}
	return fam, nil
}

// FamilyArtefactKind is the family's own declaration of what its apply
// writes, for a technique whose executor key is registered on this
// platform. ok is false for an unregistered key — never collapsed into
// either KindDiscrete or KindSlot, both of which are real answers a real
// family gave; an unregistered key gave none (three-state discipline). The
// controller (persist_kind_agreement_test.go) compares this against the
// catalogue's own Technique.Kind so the two declarations cannot drift
// apart with nothing failing (spec decision B5).
func FamilyArtefactKind(key string) (persistwire.ArtefactKind, bool) {
	fam, ok := execFamilies[key]
	if !ok {
		return "", false
	}
	return fam.artefactKind(), true
}

func requireExecAndArtefact(flags map[string]string) (key, artefact string, err error) {
	key = flags["exec"]
	if key == "" {
		return "", "", errors.New("--exec=<key> is required")
	}
	artefact = flags["artefact"]
	if artefact == "" {
		return "", "", errors.New("--artefact=<descriptor> is required")
	}
	return key, artefact, nil
}

// persistApplyVerb installs whatever params describe for the given family
// and prints the resulting descriptor as the LAST output line, prefixed
// "artefact=", so a caller that only reads the final line still gets it.
//
// R29/R30: when fam.apply fails AFTER it already wrote something real (the
// unit file landed, systemctl then rejected it), it returns that artefact
// alongside the error rather than discarding it. handler.go's shared
// "error: "+err.Error() reply convention is deliberately left untouched
// (ruling R30: it serves every command's async error path, and there is no
// structured channel at this layer regardless), so the only way the
// descriptor can survive to the console is folded into the error TEXT
// itself, using the exact same line persistwire.EncodeArtefactLine renders
// for the success body — one renderer for both shapes, so they cannot
// disagree about what that line looks like.
func persistApplyVerb(raw string) (string, error) {
	key, params, err := execKeyAndParams(raw)
	if err != nil {
		return "", fmt.Errorf("persist apply: %w", err)
	}
	fam, err := lookupExecFamily(key)
	if err != nil {
		return "", fmt.Errorf("persist apply: %w", err)
	}
	arts, err := fam.apply(params)
	if err != nil {
		if len(arts) > 0 {
			return "", fmt.Errorf("persist apply %s: %w\n%s", key, err, persistwire.EncodeArtefactLine(arts))
		}
		return "", fmt.Errorf("persist apply %s: %w", key, err)
	}
	if len(arts) == 0 {
		// R32's mirror on the success side: EncodeArtefactLine(nil) renders
		// a syntactically valid but empty line, and ParseArtefactLine now
		// correctly refuses to treat it as a descriptor — but a caller
		// reading the PLAIN TEXT ("applied foo") without parsing it would
		// still see an unqualified "applied", with nothing anywhere to
		// remove. No family does this today (every apply() either returns
		// at least one artefact or an error), but the verb itself must not
		// rely on that holding forever: a success report that is not
		// something remove can act on is exactly the anti-goal this whole
		// subsystem exists to prevent, whether it arrives via an error
		// path or this one.
		return "", fmt.Errorf("persist apply %s: succeeded but produced no artefact; nothing for remove to act on", key)
	}
	return fmt.Sprintf("applied %s\n%s", key, persistwire.EncodeArtefactLine(arts)), nil
}

func persistRevertVerb(raw string) (string, error) {
	flags, err := parseKVFlags(raw)
	if err != nil {
		return "", fmt.Errorf("persist revert: %w", err)
	}
	key, artStr, err := requireExecAndArtefact(flags)
	if err != nil {
		return "", fmt.Errorf("persist revert: %w", err)
	}
	fam, err := lookupExecFamily(key)
	if err != nil {
		return "", fmt.Errorf("persist revert: %w", err)
	}
	arts, err := persistwire.DecodeArtefacts(artStr)
	if err != nil {
		return "", fmt.Errorf("persist revert %s: %w", key, err)
	}
	if err := fam.revert(arts); err != nil {
		return "", fmt.Errorf("persist revert %s: %w", key, err)
	}
	return persistwire.EncodeRevertedReply(key), nil
}

func persistVerifyVerb(raw string) (string, error) {
	flags, err := parseKVFlags(raw)
	if err != nil {
		return "", fmt.Errorf("persist verify: %w", err)
	}
	key, artStr, err := requireExecAndArtefact(flags)
	if err != nil {
		return "", fmt.Errorf("persist verify: %w", err)
	}
	fam, err := lookupExecFamily(key)
	if err != nil {
		return "", fmt.Errorf("persist verify: %w", err)
	}
	arts, err := persistwire.DecodeArtefacts(artStr)
	if err != nil {
		return "", fmt.Errorf("persist verify %s: %w", key, err)
	}
	verdict, err := fam.verify(arts)
	if err != nil {
		return "", fmt.Errorf("persist verify %s: %w", key, err)
	}
	return persistwire.EncodeVerdictReply(verdict), nil
}

func persistProbeLocatorVerb(raw string) (string, error) {
	key, params, err := execKeyAndParams(raw)
	if err != nil {
		return "", fmt.Errorf("persist probe-locator: %w", err)
	}
	fam, err := lookupExecFamily(key)
	if err != nil {
		return "", fmt.Errorf("persist probe-locator: %w", err)
	}
	res, err := fam.locate(params)
	if err != nil {
		return "", fmt.Errorf("persist probe-locator %s: %w", key, err)
	}
	return persistwire.EncodeLocateReply(res.Feasible, res.Occupied, res.Reason), nil
}

func persistScanVerb(raw string) (string, error) {
	// scan takes no params beyond --exec; execKeyAndParams still fits the
	// shared flag grammar, so a stray flag is reported the same way the
	// other verbs report one, not silently accepted.
	key, params, err := execKeyAndParams(raw)
	if err != nil {
		return "", fmt.Errorf("persist scan: %w", err)
	}
	if len(params) > 0 {
		return "", fmt.Errorf("persist scan: takes no params beyond --exec, got %v", params)
	}
	fam, err := lookupExecFamily(key)
	if err != nil {
		return "", fmt.Errorf("persist scan: %w", err)
	}
	hits, err := fam.scan()
	if err != nil {
		if len(hits) > 0 {
			// R48: scan() can return hits AND an error — one directory of
			// several unreadable, the other fine — and discover (console-
			// side, pkg/persist) is the tool for when the ledger is gone,
			// so losing the hits here hands the operator nothing instead
			// of half the answer, at the exact moment half the answer is
			// all they have. Folded into the error text with the SAME
			// renderer the success body below uses, so the two shapes
			// cannot disagree about what a scan line looks like — the
			// R29/R30 discipline persistApplyVerb already holds for its
			// own artefact line, applied here to scan's hits.
			return "", fmt.Errorf("persist scan %s: %w\n%s", key, err, persistwire.EncodeScanLines(wireScanHits(hits)))
		}
		return "", fmt.Errorf("persist scan %s: %w", key, err)
	}
	if len(hits) == 0 {
		return persistwire.NoLocatorsFoundReply(key), nil
	}
	return persistwire.EncodeScanLines(wireScanHits(hits)), nil
}

// wireScanHits converts this file's own scanHit — the execFamily
// interface's internal shape — to persistwire.ScanHit, the wire shape
// EncodeScanLines renders. Kept as two types rather than one: scanHit is
// this binary's private contract with its registered families and must
// not grow a persistwire dependency merely to describe itself.
func wireScanHits(hits []scanHit) []persistwire.ScanHit {
	out := make([]persistwire.ScanHit, len(hits))
	for i, h := range hits {
		out[i] = persistwire.ScanHit{Locator: h.Locator, Marker: h.Marker}
	}
	return out
}

// ---------------------------------------------------------------------------
// systemd-unit family: the pure, OS-independent pieces.
//
// The render function and the path/marker helpers below hold no systemctl
// calls and touch no filesystem, so they are unit-testable on every
// platform — exactly how darwinPlistContent (persist.go) is already tested
// without launchctl. persist_apply_linux.go and persist_apply_other.go add
// the OS-specific half: actually writing the unit and driving systemctl, or
// honestly refusing to.
// ---------------------------------------------------------------------------

// systemdUnitPath is where a systemd-unit artefact for scope/name would
// live. Pure — no I/O — so apply, revert, locate and scan all agree on the
// exact same path instead of three constructions slowly drifting apart.
func systemdUnitPath(scope, name string) (string, error) {
	if name == "" {
		return "", errors.New("systemd-unit needs a name")
	}
	// name travels as a bare file-name component; a path separator or ".."
	// would let it escape the directory below instead of naming a unit in
	// it. The console's own KindName validation already refuses this, but
	// the renderer is the last place that can stop a directly-invoked
	// `persist apply` (one that bypassed Resolve) from writing outside the
	// intended directory.
	if strings.ContainsAny(name, `/\`) || name == "." || name == ".." {
		return "", fmt.Errorf("systemd-unit name %q is not a safe unit name", name)
	}
	switch scope {
	case "system":
		return filepath.Join("/etc/systemd/system", name+".service"), nil
	case "user":
		// Resolve (pkg/persist) deliberately keeps "~/" symbolic because it
		// runs on the operator's machine, not this host; expanding it here
		// against an EMPTY HOME would silently turn a user-scoped unit into
		// a root-scoped one, so refusing is the only honest option — the
		// bug this replaces (persist.go's older linuxUnitPath fell back to
		// /root).
		home := os.Getenv("HOME")
		if home == "" {
			return "", errors.New("systemd-unit scope=user needs $HOME set, and refuses to guess")
		}
		return filepath.Join(home, ".config", "systemd", "user", name+".service"), nil
	default:
		return "", fmt.Errorf("systemd-unit scope must be %q or %q, got %q", "user", "system", scope)
	}
}

// markerTagRe recognises the marker systemdUnitContent embeds in
// Description=: a bare 16-hex-character TOKEN at the end of the string,
// recoverable by SHAPE alone. I5: the earlier "[marker:xxxx]" bracketed
// label was itself a fixed, cross-engagement, cross-deployment string —
// "[marker:" and "]" never change between installs — which is a signature
// that finds this tool's artefacts anywhere, independent of the hex value
// inside it. A bare token at the end of an otherwise ordinary description
// carries the same information without being a grep target on its own.
// The optional leading whitespace means a description ending in the token
// is matched whether or not withMarkerTag had any other text to prepend it
// to; anchored to end-of-string so a human description that happens to
// CONTAIN 16 hex characters in the middle is never misread as carrying one.
var markerTagRe = regexp.MustCompile(`(?:^|\s)([0-9a-f]{16})$`)

// systemdUnitDefaultDescription is the plausible default Description=
// value systemdUnitContent uses when description is empty. I-7 (final
// review): "description" is now a declared catalogue Param (KindText, no
// Default, not Randomize — pkg/persist/technique.go's unitParams), so an
// operator who wants a per-engagement sentence can set one, and Resolve
// no longer refuses the key as unknown. What this does NOT close: an
// operator who leaves it unset — which is also every direct `persist
// apply` invocation, since that path bypasses the catalogue and Resolve
// entirely — still gets THIS exact sentence, every time, on every
// deployment. `^Description=background helper service [0-9a-f]{16}$` is
// one grep that finds this tool's units wherever that is true. Before
// I5, an empty description defaulted to the single word "service", which
// combined with the bracketed marker label meant Description= carried
// NOTHING but the tag itself; this mundane, plausible sentence gives the
// field something ordinary to say regardless of whether a marker is
// appended to it — but deliberately NOT a random one: a random string in
// a Description= field is itself a signature, and plausible PROSE is the
// point, which only a human can supply. linux_systemd_unit_persistence.yml's
// own HONEST SCOPE names this residual explicitly, the same honesty the
// paired shell-profile rule already gives its own unrandomised fields.
const systemdUnitDefaultDescription = "background helper service"

// withMarkerTag appends the marker to a human description as a bare token
// (see markerTagRe), or returns description (defaulted when empty) with no
// token appended when marker is "".
func withMarkerTag(description, marker string) string {
	if description == "" {
		description = systemdUnitDefaultDescription
	}
	if marker == "" {
		return description
	}
	return description + " " + marker
}

// extractMarker is withMarkerTag's inverse: it pulls the marker back out of
// a Description value, or "" when no trailing token is present (a third
// party's unit, or ours before a marker existed).
func extractMarker(description string) string {
	m := markerTagRe.FindStringSubmatch(description)
	if m == nil {
		return ""
	}
	return m[1]
}

// unitDescriptionRe matches the Description= line of a rendered unit body.
var unitDescriptionRe = regexp.MustCompile(`(?m)^Description=(.*)$`)

// unitDescription reads the Description= value out of a unit file's text,
// so scan can report what apply wrote without re-parsing the whole INI-like
// format.
func unitDescription(body string) string {
	m := unitDescriptionRe.FindStringSubmatch(body)
	if m == nil {
		return ""
	}
	return m[1]
}

// refuseUnitFieldInjection rejects a value that would change what the
// rendered unit says rather than merely how it reads: a newline injects a
// second unit-file directive; '"' closes the quotes ExecStart= is wrapped
// in; '\' starts a systemd quoted-string escape sequence (so a literal
// backslash is not actually literal once it is inside those quotes); '$'
// triggers ExecStart='s own environment-variable substitution; '%' triggers
// specifier expansion wherever %-specifiers are honoured, which is not only
// ExecStart= — Description= supports them too.
//
// This exists at the renderer, independently of pkg/persist's validator,
// for the same reason systemdUnitPath refuses an unsafe name: `persist
// apply` is directly invocable and does not have to have gone through
// Resolve first. A value that already passed Resolve's wider refusal list
// trivially passes this narrower one too; one that did not still cannot
// inject a line, close a quote, or expand a substitution. Refusing rather
// than escaping matches pkg/persist/resolve.go's own rule: the same value
// needs different escaping in ExecStart= than in Description=, so no single
// escape function is right for both, and a silently altered value would
// render a unit that does not say what was asked for.
const unitFieldRefused = `"\$%`

func refuseUnitFieldInjection(field, value string) error {
	for _, r := range value {
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' || strings.ContainsRune(unitFieldRefused, r) {
			return fmt.Errorf("%s: character %q is refused rather than escaped", field, r)
		}
	}
	return nil
}

// systemdUnitContent renders a .service unit body. Pure: no systemctl, no
// filesystem, and no validation of its own — callers (systemdUnitFamily.apply)
// run refuseUnitFieldInjection on payload, description and marker first, so
// this function can stay a straightforward formatter.
//
// payload is wrapped in double quotes unconditionally regardless of
// validation, and that quoting is a second line of defence, not just
// spacing support. systemd treats "-", "@", "+", "!" and ":" as ExecStart=
// PREFIX characters when they are the very first byte of the field —
// ignore-exit-status, argv[0] override, run with full privileges, and so on
// (systemd.service(5), "Command Lines") — and the shared validator
// (pkg/persist/resolve.go) does not constrain a leading one of those in a
// path value. That is deliberately this renderer's job rather than the
// validator's (see the task report for the full reasoning): quoting makes
// the byte systemd reads right after "ExecStart=" always our own '"', never
// the payload's, so a resolved payload of "-/opt/x" is read as a literal
// path, never as "ignore this unit's exit status".
func systemdUnitContent(payload, description, marker string) string {
	desc := withMarkerTag(description, marker)
	return fmt.Sprintf(`[Unit]
Description=%s
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart="%s"
Restart=always
RestartSec=30

[Install]
WantedBy=default.target
`, desc, payload)
}

// scopeAndNameFromUnitPath inverts systemdUnitPath: it is the one place
// revert decides whether a locator is something apply could actually have
// produced, before os.Remove acts on it. It compares the locator's
// DIRECTORY against the two exact absolute directories systemdUnitPath can
// produce — never a prefix or substring match — and refuses anything that
// matches neither, including a path nested below one of them or merely
// sharing its leading characters. Revert must never delete something this
// family did not create; a forged or malformed locator (a directly-invoked
// `persist revert`, bypassing the console entirely) is exactly the input
// this guards against.
func scopeAndNameFromUnitPath(locator string) (scope, name string, err error) {
	dir := filepath.Dir(locator)
	base := filepath.Base(locator)
	name = strings.TrimSuffix(base, ".service")
	if name == base || name == "" {
		return "", "", fmt.Errorf("%s: not a .service unit path", locator)
	}

	const systemDir = "/etc/systemd/system"
	if dir == systemDir {
		return "system", name, nil
	}
	if home := os.Getenv("HOME"); home != "" {
		if userDir := filepath.Join(home, ".config", "systemd", "user"); dir == userDir {
			return "user", name, nil
		}
	}
	return "", "", fmt.Errorf("%s: not a systemd-unit location this family would have created "+
		"(expected %s or $HOME/.config/systemd/user)", locator, systemDir)
}

// withOccupiedLocator appends which locator a prospective install collided
// with, when occupied is true. ProbeVerdict (pkg/persist/executor.go)
// carries no separate locator field by design, and its own doc (R77) says
// Reason MUST name the collision when Occupied is true FOR AN ACTUAL MATCH
// — this is the only place either family's locate() can write that down
// for that case, since reasonIf's own text only ever described
// feasibility, never occupancy. Only call this where occupied=true really
// does mean "something was found at locator": R77's other case, occupancy
// that could not be determined at all, has no locator to name and must
// not be run through this helper (see systemdUnitOccupied's own detail
// strings, which are built by hand for exactly that reason).
func withOccupiedLocator(occupied bool, locator, reason string) string {
	if !occupied {
		return reason
	}
	return reason + "; occupied by " + locator
}

// statExists reports whether path exists, swallowing the distinction between
// "absent" and "could not check" — callers that need that distinction use
// os.Stat directly (see systemdUnitFamily.verify in persist_apply_linux.go).
// It exists for the probe-only call sites (locate, scan) where any non-nil
// stat error means "nothing occupies this name".
func statExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// ---------------------------------------------------------------------------
// shell-profile family: the pure, OS-independent pieces.
//
// This family's artefact is a KindSlot, not a KindDiscrete one like
// systemd-unit's: the locator is a file that already belongs to the user
// (.bashrc, .zshrc), and the install is a single appended line, not a new
// file. Every piece below is pure — no filesystem, no shell — so it is
// unit-testable on every platform; persist_apply_linux.go adds the thin I/O
// layer (os.ReadFile/os.WriteFile) that calls these to actually read and
// write the profile file.
// ---------------------------------------------------------------------------

// shellProfilePath is where a shell-profile artefact for the given profile
// would live. Pure — reads $HOME, touches nothing else — so apply, revert,
// locate and scan all agree on the exact same path instead of drifting
// apart.
//
// Only "bashrc" and "zshrc" are handled. "profile-d" is refused by name:
// /etc/profile.d/x.sh is a brand-new file in a root-owned directory, not an
// edit to one that already exists — a KindDiscrete artefact, not the slot
// this family produces. R27 removed "profile-d" from the catalogue
// (pkg/persist/technique.go) for exactly this reason — this family's
// executor key could never have installed it — but the refusal stays here,
// independently of the catalogue: `persist apply` is directly invocable,
// and a second, discrete-producing path for "profile-d" belongs in a
// family built for that shape, not bolted onto this one. See the task
// report for the reasoning in full.
func shellProfilePath(profile string) (string, error) {
	home := os.Getenv("HOME")
	if home == "" {
		return "", errors.New("shell-profile needs $HOME set, and refuses to guess")
	}
	switch profile {
	case "bashrc":
		return filepath.Join(home, ".bashrc"), nil
	case "zshrc":
		return filepath.Join(home, ".zshrc"), nil
	default:
		return "", fmt.Errorf("shell-profile profile must be %q or %q, got %q", "bashrc", "zshrc", profile)
	}
}

// shellProfileFromPath inverts shellProfilePath: it is the one place revert
// decides whether a locator is something apply could actually have
// produced, before anything acts on it — the same role scopeAndNameFromUnitPath
// plays for systemd-unit, for the same reason: a forged or malformed
// locator (a directly-invoked `persist revert`, bypassing the console
// entirely) must never be rewritten.
//
// The comparison is an EXACT match against the two full paths
// shellProfilePath can produce, never a prefix or substring check. A unit
// name is one component inside a known directory, so that family's
// invariant is "which directory, exactly"; a shell profile has no such
// sub-structure to nest something under, so "exactly" here means the whole
// path, byte for byte — "$HOME/.bashrc2" or "$HOME/.bashrc/evil" must be
// refused exactly as readily as a path under someone else's home.
func shellProfileFromPath(locator string) (profile string, err error) {
	home := os.Getenv("HOME")
	if home == "" {
		return "", errors.New("shell-profile needs $HOME set, and refuses to guess")
	}
	switch locator {
	case filepath.Join(home, ".bashrc"):
		return "bashrc", nil
	case filepath.Join(home, ".zshrc"):
		return "zshrc", nil
	default:
		return "", fmt.Errorf("%s: not a shell-profile location this family would have created "+
			"(expected $HOME/.bashrc or $HOME/.zshrc)", locator)
	}
}

// shellProfileLineRefused is the one character shellProfileLine's quoting
// does not neutralise. shellProfileLine wraps payload in SINGLE quotes, and
// POSIX shells interpret nothing at all inside single quotes except the
// quote character itself — not '$', not '`', not '\', not ';', '&', '|',
// '<', '>', '(' or ')'. refuseUnitFieldInjection's much larger set exists
// because ExecStart="%s" uses DOUBLE quotes, which bash's own
// $()/$VAR-expansion and backslash-escaping still interpret even once
// quoted; reusing that set here unexamined would refuse characters that
// cannot do anything in THIS context, and would still miss the one that
// can: a literal "'" closes the quoting early, so whatever follows it runs
// as live shell syntax rather than being read as part of the path.
const shellProfileLineRefused = `'`

// refuseShellProfileLineInjection rejects a value that would change what the
// rendered profile line says, or how many physical lines it occupies,
// rather than merely how it reads.
//
// Control characters (newline chief among them) and the Unicode
// line/paragraph separators are refused not because they would escape the
// single quotes — a literal embedded newline stays part of the quoted
// string in POSIX shell syntax — but because they would turn one managed
// line into two on disk, which breaks this family's own bookkeeping:
// containsShellProfileLine and stripShellProfileLine both assume the
// inserted text is exactly one line, and idempotency (apply) and byte-exact
// undo (revert) both depend on that assumption holding.
//
// This exists at the renderer, independently of pkg/persist's validator,
// for the same reason shellProfilePath refuses an unknown profile: `persist
// apply` is directly invocable and must not assume Resolve ran first.
func refuseShellProfileLineInjection(field, value string) error {
	for _, r := range value {
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' || strings.ContainsRune(shellProfileLineRefused, r) {
			return fmt.Errorf("%s: character %q is refused rather than escaped", field, r)
		}
	}
	return nil
}

// shellProfileLine renders the one line this family ever inserts. payload
// is wrapped in single quotes unconditionally, regardless of validation —
// that quoting is a second line of defence, not just spacing support (the
// same relationship systemdUnitContent's unconditional ExecStart="%s" quote
// has to refuseUnitFieldInjection), and it is what keeps a payload
// containing a space ("/home/user/My Documents/agent") one shell word
// instead of two. The trailing "&" backgrounds it, so a login shell is not
// left blocked waiting for the payload to exit. The marker, when present,
// is appended as a bare "#" comment holding ONLY the 16-hex-character
// token itself (I5: not "# marker:xxxx" — that fixed label was a
// correlatable signature across every engagement and deployment on its
// own, independent of the hex value after it): bash treats everything
// after "#" to the end of the line as inert text, so the marker never
// needs — and must never receive — the quoting the payload gets, and scan
// can recover it by shape alone without touching the quoted part at all.
func shellProfileLine(payload, marker string) string {
	line := "'" + payload + "' &"
	if marker != "" {
		line += " # " + marker
	}
	return line
}

// shellProfileMarkerRe recognises the bare marker shellProfileLine
// appends after "#", as a 16-hex-character token — not a fixed label like
// the earlier "# marker:xxxx" comment (I5) — anchored to end-of-line
// because that comment always runs to the end of the line that holds it.
var shellProfileMarkerRe = regexp.MustCompile(`#\s*([0-9a-f]{16})\s*$`)

// extractShellProfileMarker is shellProfileLine's inverse for the marker
// half: it returns the token from a line carrying one, or "" when line
// carries none — a third party's line, or ours from before a marker
// existed.
func extractShellProfileMarker(line string) string {
	m := shellProfileMarkerRe.FindStringSubmatch(line)
	if m == nil {
		return ""
	}
	return m[1]
}

// containsShellProfileLine reports whether line appears, in full, as one of
// content's own newline-delimited lines — anywhere in the file, not only as
// the trailing line stripShellProfileLine expects. verify uses this looser
// check because the mechanism it reports on is active (every new shell
// still sources this line) regardless of where in the file it sits.
// stripShellProfileLine's stricter, position-exact check exists for revert,
// which must know it can undo exactly this line and nothing else — a
// different, narrower question than "is it still here".
func containsShellProfileLine(content []byte, line string) bool {
	for _, l := range strings.Split(string(content), "\n") {
		if l == line {
			return true
		}
	}
	return false
}

// appendShellProfileLine adds line as a new, trailing line in original,
// always inserting exactly one separating newline — even when original is
// empty, which produces a leading blank line in a freshly created profile
// file (cosmetically slightly odd; harmless, since bash ignores blank
// lines). That unconditional separator, not tidiness, is the point: a
// conditional rule ("only add a newline if one is not already there")
// cannot be inverted from the result alone, because the result alone
// cannot say which case produced it, and stripShellProfileLine must be able
// to invert this without being told anything about original's own shape.
func appendShellProfileLine(original []byte, line string) []byte {
	out := make([]byte, 0, len(original)+1+len(line)+1)
	out = append(out, original...)
	out = append(out, '\n')
	out = append(out, line...)
	out = append(out, '\n')
	return out
}

// stripShellProfileLine is appendShellProfileLine's inverse: given the
// current bytes and the line that was inserted, it returns what original
// must have been, or ok=false when current does not have the exact shape
// appendShellProfileLine would have produced for some original — current
// does not end with "line\n", or what remains before it does not end with
// the separating "\n" appendShellProfileLine always adds. Either is "this
// file did not end in exactly what was installed", which revert and
// apply's idempotency check both treat as "cannot safely tell what
// changed", never as licence to guess.
func stripShellProfileLine(current []byte, line string) (original []byte, ok bool) {
	suffix := []byte(line + "\n")
	if !bytes.HasSuffix(current, suffix) {
		return nil, false
	}
	rest := current[:len(current)-len(suffix)]
	// appendShellProfileLine never produces a bare "line\n" with nothing
	// before the separator it always adds, so an empty rest here means
	// current was not actually produced by it.
	if len(rest) == 0 || rest[len(rest)-1] != '\n' {
		return nil, false
	}
	return rest[:len(rest)-1], true
}

// shellProfileContentHash is sha256, hex-encoded, over a file's raw bytes.
// Used only to detect whether content changed, never to restore it — see
// shellProfilePrevious for why a hash is carried instead of a copy.
func shellProfileContentHash(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// shellProfilePrevious is what Artefact.Previous encodes for this family —
// never the file's actual prior content. Storing someone's whole .bashrc
// would be both a privacy problem (it is their file, with their content)
// and stale by the time revert runs, since they may have edited it since
// install; a hash lets revert VERIFY nothing else changed without ever
// holding a copy of what did not change. This is a deliberate design
// decision from the plan, not an optimisation.
//
// existed records whether the file was there at all before this install,
// kept distinct from hash: sha256("") is the same value whether the file
// was absent or present-but-empty, yet revert's two outcomes for those
// differ (delete the file entirely, or write back an empty one) — the same
// distinction PreviousExisted exists to carry in persistwire's own model.
//
// It cannot be carried in Artefact's own top-level PreviousExisted field
// instead: persistwire's decode refuses a non-empty Previous paired with
// PreviousExisted: false (artefact.go's validate), and this family's
// Previous is never empty — it always carries at least a hash and the
// inserted line, both of which revert needs even when the file did not
// exist before (to tell a third party's later edit of the newly-created
// file from the file simply being gone). So this family always sets the
// top-level PreviousExisted to true, and keeps the real existed/absent
// distinction inside this encoding instead. See the task report for the
// full reasoning.
type shellProfilePrevious struct {
	existed bool
	hash    string
	line    string
}

// shellProfilePrevSep separates shellProfilePrevious's three fields inside
// Artefact.Previous. A NUL byte is safe as a separator here specifically
// because neither field can ever contain one: hash is hex, and line is
// built by shellProfileLine from values refuseShellProfileLineInjection has
// already refused every control character (NUL included) in.
const shellProfilePrevSep = "\x00"

func (p shellProfilePrevious) encode() string {
	existed := "0"
	if p.existed {
		existed = "1"
	}
	return existed + shellProfilePrevSep + p.hash + shellProfilePrevSep + p.line
}

// decodeShellProfilePrevious is encode's inverse. It is strict about shape
// (exactly three parts) for the same reason persistwire.DecodeArtefacts is
// strict: a descriptor that arrived half-understood must never be acted on
// as if it were fully understood.
func decodeShellProfilePrevious(s string) (shellProfilePrevious, error) {
	parts := strings.SplitN(s, shellProfilePrevSep, 3)
	if len(parts) != 3 {
		return shellProfilePrevious{}, fmt.Errorf("shell-profile: previous value is not in the expected shape")
	}
	return shellProfilePrevious{existed: parts[0] == "1", hash: parts[1], line: parts[2]}, nil
}
