// Package persist holds the persistence-technique catalogue and, in later
// files, the lifecycle that installs, removes and reconfigures what it names.
//
// The catalogue is console-side by construction. Thirty technique definitions
// are a large block of plaintext strings (unit names, paths, MITRE IDs), and
// shipping them inside the implant would add a static surface that the build
// profiles work exists to remove. So this package must not be imported from
// pkg/command: the implant is handed resolved parameters on its command line
// and nothing else.
//
// Comments across this package (and pkg/command, pkg/persistwire, pkg/store,
// controller/ and static/) cite a numbered `Ruling R<n>` decided during this
// subsystem's two planning rounds. The planning ledger those numbers were
// decided in is gitignored and was never committed; every number actually
// cited in shipped code resolves instead at
// docs/superpowers/rulings-persistence.md, one line per ruling —
// docs/doccontract_test.go's TestEveryCitedRulingResolvesInTheRegister keeps
// that true.
package persist

import "internal/sync-mesh/pkg/persistwire"

// Platform is where a technique runs. The host operating systems are probed by
// the implant; kubernetes and docker are reached through their APIs.
type Platform string

const (
	PlatformLinux      Platform = "linux"
	PlatformWindows    Platform = "windows"
	PlatformDarwin     Platform = "darwin"
	PlatformKubernetes Platform = "kubernetes"
	PlatformDocker     Platform = "docker"
)

// Family is the detection-rule family a technique belongs to: one Sigma rule
// documents, for every technique in the family, which selection catches it.
type Family string

const (
	FamilySystemdUnit  Family = "systemd-unit"
	FamilyShellProfile Family = "shell-profile"
	// FamilyDllProxy and FamilyDylibProxy are the proxy-library plan's two
	// families (spec §8.2). Each backs TWO registered executor keys — the
	// discrete/phantom key and the "-slot" key — because one execFamily
	// implementation genuinely serves both artefact kinds and
	// artefactKind() takes no parameters to tell them apart (spec §8.3).
	// That is why the two "-slot" catalogue rows below are the first in
	// this catalogue where Executor != string(Family): see their own
	// comment, at the Catalogue() rows, for the cost that asymmetry has.
	FamilyDllProxy   Family = "dll-proxy"
	FamilyDylibProxy Family = "dylib-proxy"
	// FamilyVSCodeExtension is the vscode-extension-dual plan's own family
	// (spec B4): a directory, a package.json and a JSON edit under the
	// user's own home directory (os.UserHomeDir, not one platform's
	// environment variable),
	// identical on every host OS this family runs on (D8) — so, unlike
	// the two proxy families above, it needs no per-OS executor split.
	// It still needs THREE catalogue rows below, one per persist.Platform
	// value, because Platform has no cross-platform member; all three
	// share the ONE executor key "vscode-extension" (pkg/command's
	// vscodeExtFamily, registered with no build tag at all).
	FamilyVSCodeExtension Family = "vscode-extension"
)

// Scope is the privilege a technique wants. It is advisory: whether the
// technique is actually feasible is the executor's probe to answer, never the
// catalogue's.
type Scope string

const (
	ScopeUser  Scope = "user"
	ScopeAdmin Scope = "admin"
	ScopeRoot  Scope = "root"
	ScopeRBAC  Scope = "rbac"
)

// Kind says what a Param's value means, which decides how it is validated and
// how the card renders its input.
type Kind string

const (
	KindPath     Kind = "path"
	KindName     Kind = "name"
	KindTrigger  Kind = "trigger"
	KindSchedule Kind = "schedule"
	KindEnum     Kind = "enum"
	KindBool     Kind = "bool"
	KindDuration Kind = "duration"
	// KindWinPath is KindPath's Windows sibling, not a replacement for it
	// (spec §8.7, C12): KindPath's refusal set made every real Windows path
	// unresolvable — '\' is the path separator there, not injection, and
	// "Program Files (x86)" is a real directory name — but loosening
	// KindPath itself would change what a Linux or macOS technique accepts
	// because a Windows one needed it to. See resolve.go's validate() for
	// the branch and its own refusal set.
	KindWinPath Kind = "winpath"
	// KindText is free-form, human-readable prose — a systemd unit's
	// Description= is its first and, today, only user (I-7, final
	// review). It is deliberately NOT KindName: a plausible sentence
	// needs spaces and ordinary punctuation, which KindName's
	// identifier-only rule (built for unit/task names, not prose) would
	// refuse outright. It is also deliberately NOT KindPath: reusing a
	// path's refusal set for a field that is not a path would refuse
	// characters (`!`) for no reason specific to this field, and would
	// mislabel what the value IS to the next reader of the catalogue.
	// validate()'s own rule for it refuses only the characters that
	// would change what a RENDERED FIELD says rather than how it reads
	// — the same, narrower principle persist_apply.go's own
	// refuseUnitFieldInjection already applies independently at the
	// implant for this exact field, because `persist apply` is directly
	// invocable without going through Resolve first.
	KindText Kind = "text"
)

// Kinds returns the nine Kind values — the one place this package
// enumerates every Kind constant. Ruling R117 (persistence card review,
// round 2): the card's own per-kind renderer (static/graph.gohtml,
// TestFormRendersAnInputPerParamKind) ranges over this instead of keeping
// its own hand-written copy of the nine strings — the exact drift ruling
// R116's Tiers() already closed for Tier, applied here to Kind. See
// TestKindsListsExactlyTheNineConstants for what this slice is pinned
// against, and for what it still cannot catch (Go has no reflection over a
// const block, the same inherent limit Tiers() documents).
func Kinds() []Kind {
	return []Kind{KindPath, KindName, KindTrigger, KindSchedule, KindEnum, KindBool, KindDuration, KindWinPath, KindText}
}

// Param is one operator-visible input to a technique.
type Param struct {
	Name     string
	Kind     Kind
	Default  string
	Required bool
	// Enum is the closed set a KindEnum value must come from. A param that
	// carries technique identity lists only that technique's own value, so
	// the operator cannot contradict the ID, Scope and Risk.
	Enum []string
	// Randomize generates the value per engagement. A fixed unit or task name
	// is a cross-deployment correlation IOC; this is what removes it.
	Randomize bool
	// Secret values are never stored in cleartext and never rendered into a
	// definition that lands on disk.
	Secret bool
	// Note is one sentence the card renders under the field, for a param
	// whose VALUE has to satisfy something no Kind can express.
	//
	// It exists because of the final review's Critical 1: the proxy
	// families' `library`, `payload` and `backup-suffix` are bound by an
	// AGREEMENT WITH A SEPARATE CONSOLE COMMAND (the `proxylib` verb's
	// own --forward-to and --payload) that the schema cannot check and the
	// operator could not previously have known about from the card at all.
	// apply now refuses a mismatch before it touches anything, but a
	// refusal the operator cannot anticipate is a worse surface than a
	// sentence that tells them the one thing they must get right.
	//
	// Deliberately a free-text field on the PARAM rather than a lookup
	// keyed on technique ID in the card's own JavaScript: the form is
	// required to have no per-technique branch (static's own
	// TestFormHasNoPerTechniqueBranch), and the catalogue is where every
	// other fact about a param already lives.
	Note string
}

// Technique is one row of the catalogue.
type Technique struct {
	ID       string // matches the persist probe name wherever a probe exists
	Platform Platform
	Family   Family
	Scope    Scope
	Params   []Param
	MITRE    []string
	Risk     string // "low" | "medium" | "high", the ProbeResult vocabulary
	// Detection is the path of the paired Sigma rule, or "no rule: <reason>".
	// An explicit reason keeps a gap visible instead of leaving a blank.
	Detection string
	// Executor is the implant-side executor key. Keys are per family, not per
	// technique, so several techniques share one.
	Executor string
	BOF      string // optional second path, e.g. "gporoll"
	// Kind says whether the artefact this technique installs is its own
	// file (KindDiscrete) or a slot in a file that already belongs to
	// someone else (KindSlot) — which decides whether reconfigure can
	// install before removing, or has to degrade to remove-then-install
	// with a named exposure window, which the operator should know BEFORE
	// installing.
	//
	// It is declared here, on the catalogue row, rather than derived from
	// Family or read off an existing Artefact, because of WHEN the card
	// needs it: before any install exists, so no Artefact (which is the
	// only place persistwire.ArtefactKind otherwise lives) exists yet to
	// read it from. A controller-side Family-to-kind mapping would answer
	// the "before" requirement too, but at the cost of putting the same
	// fact in two places able to drift apart with nothing failing — the
	// family (pkg/command) is what actually decides and writes the kind,
	// so a derived second copy of that decision is a second place the
	// truth lives (spec decision B5). Checked against the executor's own
	// declaration and its own real output by
	// controller/persist_kind_agreement_test.go and
	// pkg/command/persist_apply_linux_test.go.
	Kind persistwire.ArtefactKind
}

const (
	systemdUnitRule     = "detection/sigma/linux_systemd_unit_persistence.yml"
	shellProfileRule    = "detection/sigma/linux_shell_profile_persistence.yml"
	dllProxyRule        = "detection/sigma/windows_dll_proxy_persistence.yml"
	dylibProxyRule      = "detection/sigma/macos_dylib_proxy_persistence.yml"
	vscodeExtensionRule = "detection/sigma/vscode_extension_persistence.yml"
)

// proxyDiscreteParams builds the dll-proxy/dylib-proxy families' params for
// the phantom/weak (KindDiscrete) rows: position, host-binary, library and
// payload — all five are on-target PATHS, so all five vary by platform the
// same way: pathKind is KindWinPath on the windows row and KindPath on the
// darwin row (spec §8.7/C12 — resolve.go's two refusal sets).
//
// payload was KindPath, unconditionally, through this task's first round:
// spec §8.2's own bullet reads "`payload` (`KindPath`, required)" with no
// platform split. That bullet predates §8.7/KindWinPath — it was written
// before the kind existed to split on — and a required param that refuses
// every real Windows path (KindPath's pathRefused set includes '\', the
// Windows path separator) is not a defensible reading of anything once
// KindWinPath exists. Review round 2 caught this: a technique with
// dll-proxy-phantom/dll-proxy-replace's four OTHER path params correctly
// on KindWinPath still had `payload` refusing `C:\Windows\Temp\p.exe`
// outright. Fixed by giving payload the same pathKind as the rest; see the
// task report for the full correction and the RED/GREEN that proved it.
//
// position is deliberately given no Default and never Randomize: spec §2.5
// forbids inventing a hijack position, so the only legitimate source of a
// value is the operator's own finding (dllhunt/dylibscan).
func proxyDiscreteParams(pathKind Kind) []Param {
	return []Param{
		{Name: "position", Kind: pathKind, Required: true},
		{Name: "host-binary", Kind: pathKind, Required: true},
		// library is the sixth param: the on-target path of the proxy the
		// operator already built with the `proxylib` console verb and
		// staged onto the target by hand. It MUST be declared, never
		// appended by an install path, because pkg/persist.Resolve
		// refuses any input key a technique does not list (resolve.go) —
		// an undeclared key would never reach the implant at all, and the
		// family would be handed nothing to install. Declaring it here,
		// rather than deriving it from genuine/position, is the param
		// schema's own expression of spec's insistence that "the planting
		// is a separate, explicitly operator-initiated act recorded in
		// the ledger": there is no file-transfer mechanism in this plan
		// for Resolve to reach for instead.
		{
			Name: "library", Kind: pathKind, Required: true,
			Note: "the proxy you already built with `proxylib` and staged onto the target by " +
				"hand. apply reads it before touching anything and refuses it unless its " +
				"architecture matches host-binary and its forward target is exactly " +
				"basename(genuine) + backup-suffix.",
		},
		{
			Name: "payload", Kind: pathKind, Required: true,
			Note: "must be the SAME path you passed to `proxylib --payload`: the payload is " +
				"compiled INTO the library on the console, so this param cannot change what a " +
				"staged proxy launches — apply refuses a library that was not built with it.",
		},
	}
}

// proxySlotParams is proxyDiscreteParams' replace/slot sibling: the same
// five params, plus genuine (required only here — the phantom case has no
// genuine library to move aside) and backup-suffix.
//
// backup-suffix IS OPERATOR-SUPPLIED AND REQUIRED, NOT Randomize, and
// that is the final review's Critical 1 resolved at the only place it can
// be: the agreement between the console's build and the implant's install
// has to be EXPRESSIBLE before it can be checked.
//
// What the agreement is. The console's `proxylib` verb bakes the forward
// target into the proxy at build time (--forward-to, which must be
// basename(genuine) + backup-suffix); the install, later, renames the
// genuine library to exactly that name. If the two disagree, the proxy
// forwards to a file nothing will ever create, and the application the
// operator chose to hijack stops starting the next time anything loads
// it — through this family's own mechanism, after an apply that reported
// success.
//
// Why Randomize had to go. The library must be BUILT AND STAGED BEFORE
// the install runs, and Resolve draws a Randomize value AT install time
// (resolve.go's own precedence loop). So a randomised backup-suffix is a
// value the operator "typically never sees" — this comment said exactly
// that, in its previous form — and therefore cannot pass to --forward-to.
// On the obvious path (fill the card, leave the randomised param alone)
// the two sides disagreed by construction. With the install-side check
// now in place (requireDllProxyLibraryMatchesInstall /
// requireDylibProxyLibraryMatchesInstall), keeping Randomize would not
// have broken hosts any more — it would have made the default path refuse
// EVERY install instead, which is a feature that does not work rather
// than one that works dangerously.
//
// The alternative, and why it was not chosen. The review offered a second
// option: have the install DERIVE ForwardTo. It cannot — the forward
// target is compiled into bytes the install only copies; it is not a
// parameter the install passes to anything. "Derive" there can only mean
// "derive what it should be and refuse a library that disagrees", which
// is the check that now exists regardless, and which on its own leaves
// the operator holding an unguessable token. So both halves are needed
// and only this one is a choice.
//
// What this costs, stated rather than glossed. Param.Randomize exists to
// remove cross-deployment correlation IOCs (spec §8.2), and that
// protection is now the operator's to provide: there is deliberately no
// Default, so nothing fixed ships in the catalogue and no install happens
// without the operator typing a value, but two engagements reusing the
// same token is a correlatable artefact this schema can no longer
// prevent. The card's param text says so.
func proxySlotParams(pathKind Kind) []Param {
	return append(proxyDiscreteParams(pathKind),
		Param{Name: "genuine", Kind: pathKind, Required: true},
		Param{
			Name: "backup-suffix", Kind: KindName, Required: true,
			Note: "appended to the genuine library's own name to form the backup. The proxy " +
				"must have been built with `proxylib --forward-to <basename(genuine)+this>` — " +
				"apply refuses a library that forwards anywhere else, because that proxy would " +
				"forward to a file this install never creates and the host program would stop " +
				"starting. Use a fresh value per engagement: reusing one is correlatable.",
		},
	)
}

// vscodeExtParams builds the vscode-extension family's six params. Shared,
// unmodified, across all three platform rows below — unlike unitParams'
// and profileParams' own per-platform closures, there is nothing to close
// over here, because D8 states the mechanism itself (a directory, a
// package.json, a JSON edit under the user's own home directory, resolved
// through os.UserHomeDir) has no per-OS variant for a param to carry.
//
// Controller ruling F-P2-2 OVERRIDES the task brief's own text for
// publisher, name and version: the brief's first draft marked publisher
// and name Randomize: true, following unitParams' own "name" field.
// Measured against what Randomize actually produces (resolve.go's
// randomToken(): ten characters, a letter then letters-or-digits,
// randomLen = 10) — syntactically legal everywhere, so nothing would have
// refused it — the result is an extension literally titled
// "k3jf8d9s2a.m4nd8f7s1q" in the victim's own Extensions sidebar. A unit
// name is never rendered anywhere a human looks; publisher and name are
// rendered in EXACTLY the UI this family's whole premise depends on
// looking unremarkable in (D4's own cost admission). That is the
// deciding difference from unitParams' "name", and the same argument
// proxySlotParams' own backup-suffix already makes: a value rendered in
// a UI the victim looks at must come from the operator, never from this
// schema. version joins the same rule for the same reason — a random
// version number is exactly as conspicuous in the sidebar as a random
// name would be, and it additionally could not satisfy
// vscodeext.DirNamePattern's major.minor.patch shape even if it tried:
// randomToken() produces none of the dots that pattern requires.
//
// The cost, stated rather than glossed, the way proxySlotParams' own
// backup-suffix states it for the identical reason: Param.Randomize
// exists to remove cross-deployment correlation IOCs, and that
// protection is now the operator's to provide for publisher, name AND
// version — there is deliberately no Default on any of the three, so
// nothing fixed ships in the catalogue and no install happens without
// the operator typing a value, but two engagements reusing the same
// "acme.helper" pair is a correlatable artefact this schema can no
// longer prevent. Each Note below says so.
func vscodeExtParams() []Param {
	return []Param{
		{Name: "payload", Kind: KindPath, Required: true},
		{
			Name: "flavour", Kind: KindEnum, Default: "code",
			// Enum lists INSTALLABLE keys only (pkg/command's
			// vscodeExtInstallFlavours(), which is ["code"] alone per
			// ruling F-P2-1) — never the full ten-root table, which
			// lives in pkg/command (B8). TestVSCodeExtensionFlavourEnumListsOnlyKeys
			// pins that no value here carries a "/" or a "." — the
			// shape a PATH would have and a KEY never does — so a
			// root's own path cannot be copied back into this enum by
			// mistake.
			Enum: []string{"code"},
		},
		{
			Name: "publisher", Kind: KindName, Required: true,
			Note: "the extension's publisher id, shown in the Extensions sidebar. Required, " +
				"with no default and NOT randomised (ruling F-P2-2): a random string here is " +
				"rendered directly in a UI the victim looks at, which is a worse signature than " +
				"a plausible, operator-chosen pair would be. Use a fresh publisher/name pair per " +
				"engagement — reusing one is correlatable.",
		},
		{
			Name: "name", Kind: KindName, Required: true,
			Note: "the extension's own name, shown alongside publisher in the Extensions " +
				"sidebar. Required, with no default and NOT randomised, for the identical " +
				"reason publisher is not: a random token here is a conspicuous title, not an " +
				"inconspicuous one.",
		},
		{
			Name: "version", Kind: KindName, Required: true,
			Note: "must be major.minor.patch (vscodeext.DirNamePattern's own shape, which " +
				"randomToken() does not produce) — and, like publisher/name, operator-supplied " +
				"rather than randomised: a random version number is as conspicuous in the " +
				"sidebar as a random name would be.",
		},
		{
			Name: "description", Kind: KindText,
			// Unlike unitParams' own description, leaving this one empty
			// does NOT fall back to a shared default sentence: this
			// family's apply (pkg/command/persist_apply_vscodeext.go)
			// deliberately does not invent one, because package.json's
			// "description" is genuinely optional (omitempty) and a
			// real extension can and does ship with none at all — D4's
			// own plan text describes a shared-default-sentence grep
			// for this field, which is NOT what was built; see this
			// task's report for that discrepancy. What is still true,
			// and still worth a fresh sentence per engagement: a BLANK
			// description next to a marked install is itself a notable
			// shape against the free-prose descriptions D4 measured on
			// every real sampled extension, and a random string here
			// would be its own signature regardless.
			Note: "shown as the extension's own subtitle in the Extensions sidebar (D4). Left " +
				"empty, apply omits it from package.json entirely rather than inventing a " +
				"shared sentence — but every real extension sampled for this family's design " +
				"carries free prose here, so a blank one next to a marked install is still a " +
				"notable shape. Set a fresh, plausible sentence per engagement. Deliberately " +
				"NOT randomised: a random string in a description is itself a signature.",
		},
	}
}

// Catalogue returns the techniques. It builds the table on every call so a
// caller that edits a returned Technique, or its Params, cannot change what
// the next caller sees. Linux-only until the proxy-library plan added the
// first Windows and darwin rows (spec §8.2) — Platform is still read by
// every caller that cares, so nothing here assumed Linux-only would have
// been silently wrong, but the comment that used to claim it would have
// been.
func Catalogue() []Technique {
	// The executor is family-level, so the implant cannot tell systemd-user
	// from systemd-system, or bashrc from zshrc, by key alone. The technique's
	// identity therefore travels as a defaulted enum param.
	unitParams := func(scope string) []Param {
		return []Param{
			{Name: "payload", Kind: KindPath, Required: true},
			{Name: "name", Kind: KindName, Randomize: true},
			{Name: "scope", Kind: KindEnum, Default: scope, Enum: []string{scope}},
			{
				Name: "description", Kind: KindText,
				Note: "shown as Description= in the unit file. Left empty, EVERY install " +
					"shares the same literal sentence (pkg/command/persist_apply.go's " +
					"systemdUnitDefaultDescription) — a cross-deployment correlation IOC the " +
					"paired Sigma rule's HONEST SCOPE names by grep. Deliberately NOT " +
					"randomised: a random string here is itself a signature; set a fresh, " +
					"plausible sentence per engagement instead.",
			},
		}
	}
	profileParams := func(profile string) []Param {
		return []Param{
			{Name: "payload", Kind: KindPath, Required: true},
			{Name: "profile", Kind: KindEnum, Default: profile, Enum: []string{profile}},
		}
	}

	return []Technique{
		{
			ID:        "systemd-user",
			Platform:  PlatformLinux,
			Family:    FamilySystemdUnit,
			Scope:     ScopeUser,
			Params:    unitParams("user"),
			MITRE:     []string{"T1543.002"},
			Risk:      "low",
			Detection: systemdUnitRule,
			Executor:  "systemd-unit",
			Kind:      persistwire.KindDiscrete,
		},
		{
			ID:        "systemd-system",
			Platform:  PlatformLinux,
			Family:    FamilySystemdUnit,
			Scope:     ScopeRoot,
			Params:    unitParams("system"),
			MITRE:     []string{"T1543.002"},
			Risk:      "medium",
			Detection: systemdUnitRule,
			Executor:  "systemd-unit",
			Kind:      persistwire.KindDiscrete,
		},
		{
			ID:        "bashrc",
			Platform:  PlatformLinux,
			Family:    FamilyShellProfile,
			Scope:     ScopeUser,
			Params:    profileParams("bashrc"),
			MITRE:     []string{"T1546.004"},
			Risk:      "medium",
			Detection: shellProfileRule,
			Executor:  "shell-profile",
			Kind:      persistwire.KindSlot,
		},
		{
			// zshrc is probed the same as bashrc (persist_probe_linux.go);
			// Risk is the bashrc one because it is the same edit to a
			// per-user file.
			ID:        "zshrc",
			Platform:  PlatformLinux,
			Family:    FamilyShellProfile,
			Scope:     ScopeUser,
			Params:    profileParams("zshrc"),
			MITRE:     []string{"T1546.004"},
			Risk:      "medium",
			Detection: shellProfileRule,
			Executor:  "shell-profile",
			Kind:      persistwire.KindSlot,
		},
		// "profile-d" is deliberately absent. /etc/profile.d/x.sh is a new
		// file (KindDiscrete), not a slot in a file that already belongs to
		// someone else, so FamilyShellProfile — this family, built for the
		// slot shape — correctly refuses to install it
		// (TestShellProfilePathAcceptsBashrcAndZshrcAndRefusesProfileD,
		// pkg/command/persist_apply_test.go). A catalogue entry persist
		// install can never carry out is the exact fault this subsystem
		// exists to fix (R27), so it must not be listed here. profile-d
		// belongs with a discrete-file family instead, not this one.
		{
			ID:        "dll-proxy-phantom",
			Platform:  PlatformWindows,
			Family:    FamilyDllProxy,
			Scope:     ScopeUser,
			Params:    proxyDiscreteParams(KindWinPath),
			MITRE:     []string{"T1574.001"},
			Risk:      "medium",
			Detection: dllProxyRule,
			Executor:  "dll-proxy",
			Kind:      persistwire.KindDiscrete,
		},
		{
			// Executor ("dll-proxy-slot") != string(Family) ("dll-proxy")
			// — the first row in this catalogue where that equality does
			// not hold, and deliberately so (spec §8.3): dllProxyFamily is
			// ONE implementation serving TWO artefact kinds, and
			// artefactKind() takes no parameters to tell them apart, so
			// two registered keys is how FamilyArtefactKind keeps
			// answering a single truthful value per KEY.
			//
			// The cost, stated exactly rather than gestured at:
			// executorKeyForRemoval (lifecycle.go) falls back from
			// Technique.Executor to string(Technique.Family) ONLY once
			// ByID misses — which happens only once a technique has been
			// REMOVED from the catalogue. So if a future release drops
			// this row, its already-installed ledger entries resolve to
			// executor key "dll-proxy" (the family string) instead of
			// "dll-proxy-slot", and Remove would dispatch a KindDiscrete
			// revert against a KindSlot artefact. That revert REFUSES —
			// every family's own revert rejects an artefact whose Kind is
			// not its own (dllProxyFamily.revert's own check) — so the row
			// STRANDS rather than deleting the wrong thing, which is the
			// safe direction. The safety comes from the KIND CHECK, not
			// from the KEY: the key is the thing that would be wrong.
			ID:        "dll-proxy-replace",
			Platform:  PlatformWindows,
			Family:    FamilyDllProxy,
			Scope:     ScopeUser,
			Params:    proxySlotParams(KindWinPath),
			MITRE:     []string{"T1574.001"},
			Risk:      "high",
			Detection: dllProxyRule,
			Executor:  "dll-proxy-slot",
			Kind:      persistwire.KindSlot,
		},
		{
			ID:        "dylib-proxy-weak",
			Platform:  PlatformDarwin,
			Family:    FamilyDylibProxy,
			Scope:     ScopeUser,
			Params:    proxyDiscreteParams(KindPath),
			MITRE:     []string{"T1574.004"},
			Risk:      "medium",
			Detection: dylibProxyRule,
			Executor:  "dylib-proxy",
			Kind:      persistwire.KindDiscrete,
		},
		{
			// Same Executor/Family asymmetry as dll-proxy-replace above,
			// for the identical reason (spec §8.4 inherits §8.3's two-key
			// resolution unchanged) — see that row's comment for the cost
			// stated in full; it is not repeated here verbatim to avoid
			// two copies of the same sentence drifting apart.
			ID:        "dylib-proxy-replace",
			Platform:  PlatformDarwin,
			Family:    FamilyDylibProxy,
			Scope:     ScopeUser,
			Params:    proxySlotParams(KindPath),
			MITRE:     []string{"T1574.004"},
			Risk:      "high",
			Detection: dylibProxyRule,
			Executor:  "dylib-proxy-slot",
			Kind:      persistwire.KindSlot,
		},
		// Three rows, one executor key (B4): the vscode-extension family's
		// own implementation is OS-independent (D8), but persist.Platform
		// has no cross-platform value, so three rows is the shape even
		// though all three dispatch to the SAME vscodeExtFamily. All three
		// share Params (vscodeExtParams, above), MITRE, Scope and Risk.
		//
		// Kind is persistwire.KindSlot on all three — the kind that
		// GOVERNS this family's lifecycle (reconfigure's
		// Artefacts[0].Kind branch, since this family's slot element is
		// always first, D1/C3), not an exhaustive list of what apply
		// writes: apply itself (pkg/command's vscodeExtFamily.apply)
		// returns a KindSlot index entry at [0] AND a KindDiscrete
		// directory at [1] from one call. The narrowing from "two kinds
		// produced" to "one kind declared" is forced by the same
		// limitation the dll-proxy/dylib-proxy rows' own comment states
		// for FamilyArtefactKind — a function with no parameters can only
		// ever answer one value per registered key — except this family
		// resolves it with ONE key for the whole family rather than a
		// second "-slot" key, because (unlike those two) one
		// vscodeExtFamily implementation does not ALSO need to answer as
		// a bare KindDiscrete family for some other technique: every row
		// here is the composite shape. controller/persist_kind_agreement_test.go
		// checks this declaration against command.FamilyArtefactKind("vscode-extension"),
		// which is the same KindSlot value for the same reason. Said here
		// too, not only on the family side, because a reader of this
		// catalogue alone sees only this row.
		{
			ID:        "vscode-extension-linux",
			Platform:  PlatformLinux,
			Family:    FamilyVSCodeExtension,
			Scope:     ScopeUser,
			Params:    vscodeExtParams(),
			MITRE:     []string{"T1176.002"},
			Risk:      "medium",
			Detection: vscodeExtensionRule,
			Executor:  "vscode-extension",
			Kind:      persistwire.KindSlot,
		},
		{
			ID:        "vscode-extension-windows",
			Platform:  PlatformWindows,
			Family:    FamilyVSCodeExtension,
			Scope:     ScopeUser,
			Params:    vscodeExtParams(),
			MITRE:     []string{"T1176.002"},
			Risk:      "medium",
			Detection: vscodeExtensionRule,
			Executor:  "vscode-extension",
			Kind:      persistwire.KindSlot,
		},
		{
			ID:        "vscode-extension-darwin",
			Platform:  PlatformDarwin,
			Family:    FamilyVSCodeExtension,
			Scope:     ScopeUser,
			Params:    vscodeExtParams(),
			MITRE:     []string{"T1176.002"},
			Risk:      "medium",
			Detection: vscodeExtensionRule,
			Executor:  "vscode-extension",
			Kind:      persistwire.KindSlot,
		},
	}
}

// ByID returns the technique with the given ID.
func ByID(id string) (Technique, bool) {
	for _, t := range Catalogue() {
		if t.ID == id {
			return t, true
		}
	}
	return Technique{}, false
}

// FamilyRestoresAdoptedSlot reports whether FAMILY's own revert can
// restore a slot artefact adopted with no Previous recorded — the exact
// {Kind: KindSlot, PreviousExisted: true, Previous: ""} shape
// ClaimFound's fresh-claim path writes for any KindSlot technique
// (lifecycle_claim.go, "Clause 4" comment), because discover found the
// artefact's own FILE or DIRECTORY and never what it looked like before
// this engagement's install ran.
//
// This is the required fix this task's own rows make necessary.
// controller/persist_ops.go's claimedArtefactIsUnrestorableSlot (Ruling
// R108) used to treat EVERY artefact of that shape as permanently
// stranded and print Ruling R106's "NOT removable by this tool... you
// must remove the line by hand" sentence for it — true, and the only
// family in the catalogue, when it was written: shellProfileFamily's own
// revert calls decodeShellProfilePrevious on the empty Previous, and
// that decode refuses on its own three-part shape check BEFORE the file
// is ever opened, because a hash and a line genuinely cannot be
// re-derived from a bare discovery (R105's gap). It stopped being true
// for every family the moment THIS family's rows became reachable:
// vscodeExtRevertAdoptedSlot (pkg/command/persist_apply_vscodeext.go)
// CAN restore that exact shape, by re-deriving identifier.id from the
// claimed directory's own package.json and relativeLocation from the
// directory's own base name — refusing only when no engagement marker
// is present. That re-derivation is possible precisely because decision
// B1 removed this family's whole-file-hash gate: a hash could never be
// recomputed from a directory found again later with no record of what
// it looked like before, but plain, re-readable fields can be read a
// second time from the same file apply itself wrote them into.
//
// So "is this shape restorable" is a question only the FAMILY can
// answer — the artefact's structural shape alone does not determine it.
// This function is the catalogue's own declaration of that answer, one
// bool per family, read by claimedArtefactIsUnrestorableSlot (and, via
// persist_json.go's UnrestorableSlot field, by the card's identical
// `entry.unrestorable_slot` check) before either one decides whether to
// print Ruling R106's sentence.
//
// Why the declaration lives here, not as a controller-side lookup
// straight into pkg/command: the production controller binary must
// never import pkg/command (TestPersistCommandPackageNotImportedByProductionController,
// Ruling R67) — only its _test.go files may, which is exactly why
// command.FamilyArtefactKind answers the analogous "what Kind does apply
// write" question through a package controller's TESTS reach but its
// PRODUCTION code cannot. The family itself is where this fact is
// actually decided (vscodeExtRevertAdoptedSlot's own code is the one
// true source), so a second, catalogue-side copy of that decision is
// the identical B5 trade Technique.Kind already makes for the same
// reason — accepted there because the alternative (letting Kind be
// read off an Artefact) does not exist before an install does, and
// accepted here because the alternative (asking pkg/command directly)
// is an import the production binary is not allowed to carry at all.
//
// The cost, stated plainly: this is a second place the same fact
// could drift from the family's real behaviour — a family whose revert
// changes to one or the other side of this line without this function
// being updated to match. controller/persist_unrestorable_slot_test.go
// pins both directions this task knows about (false for
// vscode-extension, true for shell-profile) against the predicate that
// reads this function; the REAL agreement between that answer and the
// family's actual revert is proven independently by
// pkg/command/persist_apply_vscodeext_test.go's
// TestRevertWorksFromAnAdoptedRowWithNoPrevious and
// controller/persist_claim_revert_linux_test.go's
// TestClaimedSlotRevertRefusesAndLeavesTheFileByteUnchanged — the same
// division of labour persist_kind_agreement_test.go already draws
// between a catalogue declaration and a family's real output.
func FamilyRestoresAdoptedSlot(f Family) bool {
	switch f {
	case FamilyVSCodeExtension:
		return true
	default:
		return false
	}
}
