package command

// Tier classifies every name NewHandler registers into the exact exposure the
// Rust core (milestone 4) must decide about: carry the command itself, carry
// the module loader that fetches it, or neither. See
// docs/CAPABILITY_MODULE_CONTRACT.md §11 for the deriving rule in prose and the
// full table with per-command reasons; this file is the same classification as
// data, so a test (tiers_test.go) can hold the two together.
//
// The rule, restated here because tiers_test.go quotes it:
//
//	Tier A — a thin wrapper: imports only the Go standard library,
//	         golang.org/x/sys/{unix,windows} (the Go team's own
//	         syscall-extension package — extended stdlib, not a capability),
//	         trivial repo helpers (a package whose own job, in full, is a
//	         narrow OS/crypto wrapper — logger, signing, morph, persistwire,
//	         appbundle's quarantine xattr helper — never a capability with an
//	         identity of its own elsewhere in this table), and/or a THIN use
//	         of a facility the core carries anyway, as a dumb conduit rather
//	         than an implementation of that facility: download/upload open
//	         one PSK-derived libp2p stream and copy framed bytes through
//	         pkg/node — they do not implement the mesh, they use the one the
//	         core already carries for Tier B/C's own sake (design §9's "mesh
//	         ... in the core"). This is the rule's one genuine distinction
//	         between a wrapper and the facility itself — see Tier C's last
//	         clause.
//	Tier B — needs a repo package that IS deliverable as a Class II capability
//	         module (pkg/capmod/plan's VerdictDeliverable, minus the commands
//	         and subcommands that verdict's own exclusions name).
//	Tier C — needs a repo package that is NOT deliverable: a VerdictBakedOnly
//	         group, the VerdictPlane group (bof — the module loader IS the
//	         plane, so it is resident by a different argument than Tier A's),
//	         one of VerdictDeliverable's own named exclusions (smb, rly,
//	         bloodhound), a core (ungated) command whose dependency is
//	         neither thin nor part of the module system at all (a
//	         library-heavy OS integration with no capset group of its own),
//	         OR a command whose job IS a facility the core carries rather
//	         than a thin use of one: socks/forward ARE the pivoting logic
//	         built on the mesh, exfil IS a whole alternate exfil channel
//	         (pkg/lots) built on it — the facility, not a conduit through it.
//
// A command that genuinely straddles the line is named as an exception in a
// comment on its row rather than forced into a tier that fits only partly —
// see "info" and "persist" below, and docs/CAPABILITY_MODULE_CONTRACT.md §11
// for the reasoning behind each.
//
// RULED 2026-11-17: the counts below (20 Tier A / 20 Tier B / 27 Tier C) are
// the ones in force, checked by tiers_test.go's
// TestTierCountsMatchTheGoverningSpec as a hard assertion. They disagree with
// the governing design's original 24/10/33 estimate
// (2026-11-11-dual-core-capability-modules-design.md §9); that estimate
// predated this tree — specifically pkg/capmod/plan's manifest and the
// finer-grained split of `recon` into twelve command names — and is kept
// alongside this measurement in §9 rather than overwritten. See
// docs/CAPABILITY_MODULE_CONTRACT.md §11 for the ruling and the full
// accounting.
//
// RULED 2026-11-17, fix round 1 (R7): `bootstage` moved from A to C.
// bootstage_linux.go calls bofCache.Fetch/IsVerified (bofcache.go, a
// `!nocap_bof` file that imports pkg/bof), and bootstage_other.go says so
// outright: ESP staging "needs ... the `bof` capability (payload staging)".
// Needing pkg/bof is exactly the evidence that put `runrefl` and the whole
// `bof` group in Tier C; consistency puts `bootstage` there too. Counts moved
// from 21/20/26 to 20/20/27.
type Tier string

const (
	// TierA — the thin OS/stdlib wrappers (and thin conduits through a core
	// facility — see the rule above). This is the Rust core's command
	// surface for milestone 4 (design §9's "the Tier A commands").
	TierA Tier = "A"
	// TierB — deliverable as a Class II capability module. Not carried by the
	// Rust core directly; reached through the module loader (design §9's
	// "the module loader, both classes").
	TierB Tier = "B"
	// TierC — needs a repo package that cannot be delivered: baked-only,
	// Class I (bof, the plane itself), one of Class II's own named
	// exclusions, core infrastructure (mesh/pivoting) outside the module
	// system entirely, or a command that IS a core facility rather than a
	// thin conduit through one.
	TierC Tier = "C"
)

// tierTable is every name NewHandler registers, exactly once. Grouped the way
// handler.go and handler_caps.go are: core first (handler.go, never gated),
// then one block per capability group in registerOptional's order. Within a
// gated group the split against pkg/capmod/plan's manifest.go is authoritative
// — that file is the already-landed, tree-derived verdict per command, not a
// re-guess from prose.
var tierTable = map[string]Tier{
	// --- Core commands (handler.go) — never gated, so a capset verdict does
	// --- not apply; the split here is a direct read of each file's imports.

	"download": TierA, // a thin conduit: one PSK-derived libp2p stream
	// (pkg/command/filehandler.go imports pkg/logger, pkg/node and
	// libp2p/core/{network,protocol}; fileProtocolID derives the id via
	// node.DeriveProtocolID), then a framed read/write of file bytes. It
	// USES the mesh the core carries anyway; it does not implement pivoting
	// or a second transport the way socks/forward/exfil below do. A Rust
	// core still has to port this conduit, not just stdlib file I/O — see
	// docs/CAPABILITY_MODULE_CONTRACT.md §11's rule for the distinction.
	"upload":  TierA, // same conduit as download, same *FileHandler
	"pwd":     TierA, // stdlib only
	"cd":      TierA, // stdlib only
	"ls":      TierA, // stdlib only
	"hash":    TierA, // stdlib only (crypto/md5,sha1,sha256)
	"env":     TierA, // stdlib only
	"ps":      TierA, // stdlib + os/exec
	"lsjson":  TierA, // stdlib only
	"peek":    TierA, // stdlib only
	"mkdir":   TierA, // stdlib only
	"kill":    TierA, // stdlib + pkg/logger (trivial: formats and emits a line)
	"purge":   TierA, // same file as kill; same helper
	"scan":    TierA, // stdlib only (net, crypto/rand, sync — a bare TCP scanner)
	"run":     TierA, // stdlib; delegates to the same-package ShellCommand
	"retime":  TierA, // stdlib only (flag/io/sync) — updates in-process sleep config
	"reident": TierA, // stdlib only (flag/io/sync) — updates in-process HTTP
	// identity
	"gatekeeper": TierA, // stdlib + pkg/appbundle.Quarantine/ClearQuarantine. appbundle
	// also carries .app-bundle *building* code (kitgen/pkg/smbserve consume
	// that half); gatekeeper reaches only the two-function xattr helper, which
	// is the trivial half and the only half that would need porting.
	"morph": TierA, // stdlib + pkg/morph (sha256 digest + verify + self-replace-exec)
	// + pkg/morph's own dependency, pkg/signing (stdlib crypto/ed25519 against a
	// baked key). Both are narrow, single-purpose wrappers with no capability
	// identity of their own — unlike bof below, morph is not itself the module
	// plane, it is the *older*, simpler reshape primitive design §Intent lists
	// alongside it.
	"persist": TierA, // stdlib (os/exec, os, path/filepath) + pkg/persistwire,
	// a trivial wire-codec helper for the `--wire` probe reply, across
	// install/remove/status/probe/apply/revert/verify/probe-locator/scan/facts
	// on linux/darwin/windows via systemctl/schtasks/launchctl/registry.
	//
	// NAMED EXCEPTION: the Windows DLL-proxying `persist apply` technique
	// (persist_apply_dllproxy_windows.go) additionally imports pkg/dllhunt and
	// pkg/pegraph — which are themselves Tier B commands elsewhere in this
	// table (`dllhunt`, `pegraph`) — to locate a hijack-candidate DLL. That is
	// not a trivial helper by this file's own bar. `persist` is classified A on
	// the dominant shape (nine of its ten verbs, and two of its three
	// platforms, touch nothing but the OS); the one sub-technique that
	// disagrees is named here rather than forcing the whole command to C or
	// inventing a fourth tier for one verb. See task-1-report.md.

	"info": TierC, // pkg/evasion.DomainName (passive AD domain read) and
	// pkg/buildtag.ProfileName/Caps (the whole capability-profile identity
	// system). Both are repo packages with a identity and a footprint of their
	// own beyond this one call, not single-purpose helpers in the sense
	// `morph`/`logger`/`persistwire` are — and the milestone-4 PLAN's own
	// Task 12 treats `info` as needing dedicated, separate work rather than
	// falling out of the Tier A command loop, which corroborates this read
	// independently of the import analysis. See task-1-report.md.
	"tunnel": TierC, // pkg/tunnel: ligolo-IWA Chrome-extension deploy, profile
	// patching, SWBN handling — library-heavy, ungated, and not part of the
	// module system at all.
	"runrefl": TierC, // stdlib + golang.org/x/sys/unix (Linux fileless ELF exec,
	// extended stdlib per the rule above — not the reason this is C) on
	// Linux; stdlib + pkg/bof (the Class I plane) on Windows
	// (reflect_windows.go, gated out to a stub under nocap_bof). NAMED
	// EXCEPTION: this is a cross-platform straddle — Linux alone would read
	// as Tier A. Classified C because the Windows implementation, which is
	// the primary reason the command exists (Linux already has `run --bof`'s
	// memfd path), needs the same non-deliverable plane `bof`'s own commands
	// need. See task-1-report.md.
	"bootstage": TierC, // bootstage_linux.go calls bofCache.Fetch/IsVerified
	// (bofcache.go, a `!nocap_bof` file importing pkg/bof) to supply the
	// staged payload, and bootstage_other.go states the dependency outright:
	// "needs Linux/UEFI and the `bof` capability (payload staging)". Same
	// non-deliverable Class I plane as the `bof` group and `runrefl`'s
	// Windows half — not a thin OS wrapper, whatever its own file's stdlib
	// imports suggest in isolation. Ruled 2026-11-17, fix round 1 (R7); was
	// misclassified TierA in the initial table.
	"socks": TierC, // IS the pivoting logic (pkg/socks) built on pkg/node —
	// not a thin conduit through the mesh the way download/upload are, it
	// implements a SOCKS proxy over it. Resident by the design's own "mesh
	// stays in the core" scoping, not part of the deliverable-module system.
	"forward": TierC, // same as socks — a port-forward implementation on
	// pkg/node, not a conduit through it.
	"exfil": TierC, // pkg/lots + pkg/node + pkg/transport — a whole alternate
	// exfil/C2 channel (the LoTS/polling plane) built on the mesh, not a use
	// of it; core infrastructure, not deliverable.

	// --- Gated commands (registerOptional / handler_caps.go). The verdict
	// --- split below is read directly from pkg/capmod/plan/manifest.go,
	// --- which is this tree's own already-committed, tested answer to
	// --- "which commands in a deliverable group are actually delivered" —
	// --- not a re-derivation from the design doc's prose.

	// recon group — VerdictDeliverable, Class II, module id "capmod-recon".
	// Every command the manifest lists for this group:
	"spray":     TierB,
	"recon":     TierB,
	"ldap":      TierB,
	"winrm":     TierB,
	"wql":       TierB,
	"security":  TierB,
	"tcc":       TierB,
	"dylibscan": TierB,
	"relayscan": TierB,
	"pegraph":   TierB,
	"weblogs":   TierB,
	"dllhunt":   TierB,
	// recon's own named exclusion — present in the gated group, absent from
	// the manifest's Commands list, so it stays baked-only:
	"bloodhound": TierC, // streams loot through the core's FileHandler; no
	// host service carries a stream (manifest.go's own comment).

	// lateral group — VerdictDeliverable, Class II, module id "capmod-lateral".
	"netshare-search": TierB,
	"deploy":          TierB,
	"validate":        TierB,
	"discover":        TierB,
	// lateral's own named exclusions:
	"smb": TierC, // a stateful smbclient session; a session does not survive
	// a process boundary.
	"rly": TierC, // configures a long-lived relay transport on the core's own
	// libp2p identity, which a child process does not have.

	// creds group — VerdictDeliverable, Class II, module id "capmod-creds".
	// One command name; BakedOnlySubcommands (sam, lsa, dcc2, secrets) are
	// sub-flags of this same command, enforced by the module itself
	// (pkg/capmod/modkit), not a separate registered name, so they do not get
	// a row of their own. harvest stays B on the strength of the rest of the
	// command.
	"harvest": TierB,

	// cloud, vmloot, mail groups — VerdictDeliverable, Class II, one command
	// each, no exclusions.
	"cloud":      TierB,
	"vmloot":     TierB,
	"spearphish": TierB,

	// bof group — VerdictPlane, Class I. The module loader IS the plane; it
	// is resident for a different reason than Tier A ("the module loader,
	// both classes" is design §9's own separate scope item, distinct from
	// "the Tier A commands").
	"bof":         TierC,
	"runbof":      TierC,
	"busybof":     TierC,
	"bof-preload": TierC,
	"bof-run":     TierC,
	"bof-list":    TierC,
	"bof-flush":   TierC,
	"getsystem":   TierC,

	// media, tap, relay, netintel, ioring, privesc groups — VerdictBakedOnly.
	"screen":     TierC,
	"clipboard":  TierC,
	"intercept":  TierC,
	"proxy":      TierC,
	"logtap":     TierC,
	"relay":      TierC,
	"netintel":   TierC,
	"ringreaper": TierC,
	"privesc":    TierC,
}

// TierOf returns the tier of a registered command name, and whether the table
// carries one at all. A name absent from the table is a gap: the Rust core's
// deliverable for that command is undefined (see tiers_test.go).
func TierOf(name string) (Tier, bool) {
	t, ok := tierTable[name]
	return t, ok
}
