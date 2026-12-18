package main

// The operator surface for pkg/persist's catalogue-driven lifecycle: the
// REPL verbs an operator actually types. Tasks 1-13 built the lifecycle;
// Task 14a (persist.go, this package) built the mesh adapters that let it
// reach a live peer; nothing before this file called any of it from the
// REPL. install/remove/reconfigure/discover/ledger are handled here,
// console-side, through pkg/persist — Ruling R57. probe and every other
// implant-side verb (status/apply/revert/verify/probe-locator/scan/facts)
// keep going straight to the peer, unchanged, through
// persistLegacyPeerCmd — the exact dispatch the old blanket `persist` case
// in repl.go used for everything, kept verbatim for the verbs that still
// want it.
//
// Every function below that talks to the mesh takes a meshClient
// parameter rather than reaching for the package-level `client` global
// directly — persist.go's own seam (newMeshExecutor, gatherHostFacts,
// meshScanSource), applied here too so this file's dispatch logic can be
// driven by persist_adapters_test.go's fakeMesh instead of a live socket.
//
// Comments in this file (and its persist_*.go siblings) citing a numbered
// `Ruling R<n>` resolve at docs/superpowers/rulings-persistence.md (see
// pkg/persist/technique.go's package doc for why that file, not the
// gitignored planning ledger, is the one to check).

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"internal/sync-mesh/pkg/attack"
	"internal/sync-mesh/pkg/audit"
	"internal/sync-mesh/pkg/keyderiv"
	"internal/sync-mesh/pkg/persist"
	"internal/sync-mesh/pkg/persistwire"
	"internal/sync-mesh/pkg/tui"
)

// Flag names reserved by the operator surface itself — never a catalogue
// param name, so they must never reach persist.Resolve's "unknown param"
// check when folded into the catalogue values map it is given.
const (
	flagStaged           = "staged"
	flagAcceptNoCallback = "accept-no-callback"
	flagAll              = "all"
	flagConfirm          = "confirm"
	// flagJSON is catalogue's and ledger's own switch to the typed wire
	// shape (controller/persist_json.go) — review finding 9: was a bare
	// "json" literal in two files before this constant existed.
	flagJSON = "json"
)

// persistConsoleVerbs is every verb the catalogue-driven lifecycle claims
// console-side (Ruling R57) — exactly what runPersistMesh's and
// runPersistWebOp's own switches below dispatch to a real pkg/persist
// call, as opposed to the legacy, implant-side verbs in
// persistLegacyVerbs. This is the ONE list every surface that advertises
// "what persist can do" now reads — the REPL's completion table
// (complete_flags.go's subcommandTable), that table's web mirror
// (static/graph.gohtml's own `subcommands`), cmdhelp.go's synopsis, and
// both ⌘ Commands palettes (static/filebrowser.gohtml,
// static/graph.gohtml's commandRegistry) — rather than each keeping its
// own copy, which is how `install, remove, status` ended up advertised in
// five separate places years after the REPL grew reconfigure, discover,
// ledger and verify-callback (Ruling R81).
//
// Two DIFFERENT tests keep this list honest, catching the two DIFFERENT
// ways it could drift from the dispatch (Ruling R83 — the first alone
// only caught one direction):
//
//   - TestPersistConsoleVerbsMatchTheDispatch (persist_verb_surfaces_test.go)
//     drives runPersistWebOp with every verb THIS LIST claims and checks
//     its own `handled` verdict — catching a verb named here that the
//     switch does not actually handle.
//   - TestRunPersistMeshSwitchCaseLabelsMatchTheClassification and
//     TestRunPersistWebOpSwitchCaseLabelsMatchConsoleVerbsOnly read the
//     switch statements' own case labels via AST and require them to
//     equal this list (plus persistLegacyVerbs for the REPL's switch,
//     which also case-lists the legacy verbs) — catching the OPPOSITE
//     mistake: a case added to a switch with nothing added here, which
//     the first test cannot see at all, because nothing would ever call
//     runPersistWebOp with a string nobody put on either list.
var persistConsoleVerbs = []string{"install", "remove", "reconfigure", "discover", "ledger", "verify-callback", "adopt", "catalogue"}

// persistLegacyVerbs is persistLegacyPeerCmd's own case list — the
// unchanged, implant-side verbs Ruling R57 left alone, and
// runPersistMesh's switch case-lists all eight of them explicitly (one
// multi-label case). runPersistWebOp's switch has NO case for any of
// them — they fall to its `default`, which is how it hands them back to
// the generic peer dispatch unhandled (Ruling R75) — so the two switches'
// case sets are checked against DIFFERENT targets, not against each
// other; see TestRunPersistMeshSwitchCaseLabelsMatchTheClassification vs.
// TestRunPersistWebOpSwitchCaseLabelsMatchConsoleVerbsOnly.
//
// apply, revert, verify, probe-locator, scan and facts are real and
// still dispatchable by hand; they are deliberately NOT completion/
// palette-advertised (persistAdvertisedVerbs below only adds probe and
// status, the two cmdhelp.go's own synopsis already documents) — Tab not
// suggesting them is not an oversight, and this guard must not treat it
// as one.
var persistLegacyVerbs = []string{"probe", "status", "apply", "revert", "verify", "probe-locator", "scan", "facts"}

// persistAdvertisedVerbs is the exact set every completion table and
// palette must equal: every console verb, plus the two legacy verbs
// cmdhelp.go's own synopsis documents (`persist probe | persist status`)
// — derived from persistConsoleVerbs rather than written out a second
// time, so the two cannot drift from each other the way the five
// surfaces drifted from the dispatch.
func persistAdvertisedVerbs() []string {
	out := append([]string{}, persistConsoleVerbs...)
	return append(out, "probe", "status")
}

// runPersist is the `case "persist":` entry point repl.go calls. It is a
// thin wrapper over runPersistMesh so the REPL always dispatches through
// the live package-level client, while tests drive runPersistMesh
// directly with a scripted fake.
func runPersist(args []string) {
	runPersistMesh(client, args)
}

// runPersistMesh is the REPL's own dispatch, and every print below goes to
// os.Stdout — the one destination a piped REPL actually has. Ruling R80:
// this is deliberately NOT shared with the web dispatch
// (runPersistWebOp, below) by swapping os.Stdout around a call. The
// controller serves the REPL and the web server in one process at once
// (the demo starts it as `{ …; sleep infinity; } | controller …`), so a
// piped REPL and an HTTP handler can both be live at the same moment;
// stealing the process-global os.Stdout for the duration of a web request
// would interleave with or steal whatever the REPL is printing right then.
// Every command function below instead takes its own io.Writer, and this
// function is the one place that writer is os.Stdout; runPersistWebOp
// passes a private buffer instead.
//
// Peer resolution is the other half of why this is not shared code: this
// function resolves a peer from the REPL's own package-level
// `selectedPeer` (via persistSelectedPeer / the direct read for ledger),
// which is NOT the same thing as the peer a web request names in its own
// req.ID — see runPersistWebOp's doc.
func runPersistMesh(mesh meshClient, args []string) {
	if len(args) == 0 {
		printPersistUsage(os.Stdout)
		return
	}
	sub := strings.ToLower(args[0])
	rest := args[1:]
	// Finding 1 (final review, parked under R146, unparked): runPersistWebOp
	// has decoded this exact "b64:" convention since Task 10 — a value
	// pcEncode (static/graph.gohtml) or an operator typed by hand survives
	// /api/exec's naive strings.Fields split intact. This console dispatch
	// never ran the same decode, even though it is the one place an
	// operator who hits persistFlags' tokenisation limits (a multi-word
	// value typed unquoted) has to turn to the SAME escape hatch the web
	// path already documents — and a script piping commands into this
	// REPL's stdin (the production demo's own `{ …; } | controller`
	// shape) has no shell-quoting layer of its own to lean on either.
	// Decoding here, with the identical call runPersistWebOp already
	// makes, closes that gap with the mechanism that already exists
	// rather than inventing a second one. A decode failure is printed and
	// refused outright, never silently passed through as a literal
	// "b64:…" value.
	rest, derr := persistDecodeArgsFlagValues(rest)
	if derr != nil {
		fmt.Fprintln(os.Stdout, tui.Err("persist "+sub+": "+derr.Error()))
		return
	}
	switch sub {
	case "help":
		printPersistUsage(os.Stdout)
	case "install":
		peer, ok := persistSelectedPeer(os.Stdout)
		if !ok {
			return
		}
		persistInstallCmd(os.Stdout, mesh, peer, rest)
	case "remove":
		peer, ok := persistSelectedPeer(os.Stdout)
		if !ok {
			return
		}
		persistRemoveCmd(os.Stdout, mesh, peer, rest)
	case "reconfigure":
		peer, ok := persistSelectedPeer(os.Stdout)
		if !ok {
			return
		}
		persistReconfigureCmd(os.Stdout, mesh, peer, rest)
	case "discover":
		peer, ok := persistSelectedPeer(os.Stdout)
		if !ok {
			return
		}
		persistDiscoverCmd(os.Stdout, mesh, peer, rest)
	case "adopt":
		peer, ok := persistSelectedPeer(os.Stdout)
		if !ok {
			return
		}
		persistAdoptCmd(os.Stdout, mesh, peer, rest)
	case "ledger":
		// No peer required (Ruling R57) — but still scoped to one if
		// `use <peerID>` set it, exactly as persistLedgerCmd always did
		// when it read this itself; the read just moved up to the
		// caller so the web dispatch below can supply its OWN peer
		// (req.ID) through the same parameter instead.
		mu.RLock()
		peer := selectedPeer
		mu.RUnlock()
		persistLedgerCmd(os.Stdout, mesh, peer, rest)
	case "catalogue":
		// No peer required either (Ruling R57, decision 2: "no peer
		// means no probe, not no catalogue") — scoped to one if
		// `use <peerID>` set it, the same read ledger makes above.
		mu.RLock()
		peer := selectedPeer
		mu.RUnlock()
		persistCatalogueCmd(os.Stdout, mesh, peer, rest)
	case "verify-callback":
		persistVerifyCallbackCmd(os.Stdout, mesh, rest)
	case "probe", "status", "apply", "revert", "verify", "probe-locator", "scan", "facts":
		// Unchanged legacy/implant-side passthrough (Ruling R57): these
		// verbs are not claimed by the console-side lifecycle above, and
		// are not deleted — deleting them is plan-2 scope, once Windows
		// and macOS have catalogue coverage of their own.
		peer, ok := persistSelectedPeer(os.Stdout)
		if !ok {
			return
		}
		persistLegacyPeerCmd(os.Stdout, mesh, peer, args)
	default:
		printPersistUsage(os.Stdout)
	}
}

// runPersistWebOp is /api/exec's own entry point for `persist …`
// (controller/graph.go), closing Ruling R75: before this existed, EVERY
// `persist …` typed in the web console fell straight through to the
// generic peer-command dispatch and landed, as a raw string, on the
// implant's legacy one-technique-per-OS install — the exact thing this
// catalogue-driven lifecycle was built to replace.
//
// peer is req.ID — the web console's OWN peer selection (whichever peer
// tab is open), which Ruling R80 is explicit must never be conflated
// with the REPL's package-level `selectedPeer`. Those are two independent
// selections; a web request naming no peer must refuse outright rather
// than silently acting on whatever host the REPL happens to have
// selected right now, which could be a different, unrelated engagement
// target.
//
// handled is false for every verb this console-side lifecycle does not
// claim — the legacy/implant-side passthrough (probe, status, apply,
// revert, verify, probe-locator, scan, facts) and anything unrecognised.
// graph.go's caller lets those fall through to the generic peer-command
// dispatch unchanged, exactly as they did before this function existed:
// those verbs already work correctly that way (they are genuine implant
// commands), and routing them through persistLegacyPeerCmd instead would
// swap their web-dispatch timeout and command-queue tracking for
// persist_ops.go's own simpler ones — a behaviour change to a surface
// this fix does not need to touch.
func runPersistWebOp(mesh meshClient, peer string, args []string) (output string, handled bool, err error) {
	var buf bytes.Buffer
	if len(args) == 0 {
		printPersistUsage(&buf)
		return buf.String(), true, nil
	}
	sub := strings.ToLower(args[0])
	rest := args[1:]
	// Task 10 / decision B2: decode every encoded flag value and
	// positional BEFORE any verb handler below ever sees `rest`, so every
	// verb THIS FUNCTION CLAIMS (the switch below) benefits and no verb
	// handler has to remember to do it itself (the same reasoning as
	// Task 4's refusal in removeEntry — see persist_encode.go). Finding 4
	// (review round 1): this is NOT "every verb" without qualification —
	// for a verb this switch does not claim (the legacy implant-side
	// passthrough: probe/status/apply/revert/verify/probe-locator/scan/
	// facts), this still decodes `rest` for the REFUSAL's sake — a
	// damaged b64: value reaching one of those verbs is still refused
	// right here — but the decoded slice is then discarded: `handled`
	// comes back false below, and graph.go's caller dispatches the
	// ORIGINAL req.Command string, not this decoded `rest`, to the
	// generic peer fallback. A GOOD encoded value is therefore never
	// delivered on that path — it has no reason to be, since the card's
	// command builder only ever needs to encode values for the
	// console-side verbs this switch actually claims.
	//
	// A decode failure is returned as handled=true so the card shows the
	// refusal directly: handled=false here would hand the raw, still-
	// encoded `persist install … --payload=b64:!!!!` string to the
	// generic peer dispatch, which sends it to the implant's own legacy
	// PersistCommand — the unrecorded path Ruling R57 exists to keep an
	// operator out of.
	rest, derr := persistDecodeArgsFlagValues(rest)
	if derr != nil {
		return "", true, fmt.Errorf("persist %s: %w", sub, derr)
	}
	requirePeer := func() (string, error) {
		if peer == "" {
			return "", fmt.Errorf("persist %s needs a peer — open a peer's tab in the console first", sub)
		}
		return peer, nil
	}
	switch sub {
	case "help":
		printPersistUsage(&buf)
	case "install":
		p, perr := requirePeer()
		if perr != nil {
			return "", true, perr
		}
		persistInstallCmd(&buf, mesh, p, rest)
	case "remove":
		p, perr := requirePeer()
		if perr != nil {
			return "", true, perr
		}
		persistRemoveCmd(&buf, mesh, p, rest)
	case "reconfigure":
		p, perr := requirePeer()
		if perr != nil {
			return "", true, perr
		}
		persistReconfigureCmd(&buf, mesh, p, rest)
	case "discover":
		p, perr := requirePeer()
		if perr != nil {
			return "", true, perr
		}
		persistDiscoverCmd(&buf, mesh, p, rest)
	case "adopt":
		p, perr := requirePeer()
		if perr != nil {
			return "", true, perr
		}
		persistAdoptCmd(&buf, mesh, p, rest)
	case "ledger":
		// No peer required (Ruling R57): scopes to peer when the web
		// console has one selected, exactly as the REPL scopes to
		// `selectedPeer` when `use` set one — but never refuses for
		// lack of one.
		persistLedgerCmd(&buf, mesh, peer, rest)
	case "catalogue":
		// No peer required either (Ruling R57, decision 2) — scopes to
		// peer when one is selected, the same as ledger above, but the
		// catalogue itself is never withheld for lack of one.
		persistCatalogueCmd(&buf, mesh, peer, rest)
	case "verify-callback":
		persistVerifyCallbackCmd(&buf, mesh, rest)
	default:
		return "", false, nil
	}
	return buf.String(), true, nil
}

// printPersistUsage lists every verb this command understands. A bare
// `persist install` with no technique reaches persistInstallCmd's own
// usage branch (which lists the catalogue) rather than this function —
// this one is only for the top-level `persist` itself, so an operator who
// types nothing else is never left guessing which verbs exist at all
// (Ruling R57 — a silent fallback to the legacy one-technique-per-OS
// install is precisely the drift this plan exists to prevent).
func printPersistUsage(w io.Writer) {
	fmt.Fprintln(w, tui.Section("persist — catalogue-driven host persistence"))
	fmt.Fprintln(w, "  "+tui.Cmd("persist install <technique> [--param=value ...] [--staged] [--accept-no-callback]")+tui.Gray+
		"  --staged: payload built via cmd/stub with a baked PSK"+tui.Reset)
	fmt.Fprintln(w, "  "+tui.Cmd("persist remove <entry-id>")+tui.Gray+"  |  "+tui.Reset+tui.Cmd("persist remove --all --confirm"))
	fmt.Fprintln(w, "  "+tui.Cmd("persist reconfigure <entry-id> --param=value [...] [--staged] [--accept-no-callback]"))
	fmt.Fprintln(w, "  "+tui.Cmd("persist discover"))
	fmt.Fprintln(w, "  "+tui.Cmd("persist adopt <locator>")+tui.Gray+"  takes a FOUND artefact into the ledger so teardown can reach it — does NOT touch the host"+tui.Reset)
	fmt.Fprintln(w, "  "+tui.Cmd("persist ledger [--all] [--json]"))
	fmt.Fprintln(w, "  "+tui.Cmd("persist verify-callback <entry-id> [--window=<duration>]")+tui.Gray+"  waits for a NEW check-in; absent is not proof it is broken"+tui.Reset)
	fmt.Fprintln(w, "  "+tui.Cmd("persist catalogue [--json]")+tui.Gray+"  every technique + its evidence tier — "+tui.Reset+
		tui.Cmd("--json")+tui.Gray+" adds live feasibility with a peer selected, as the typed shape /api/exec hands the card, no prose mixed in"+tui.Reset)
	fmt.Fprintln(w, "  "+tui.Cmd("persist probe")+tui.Gray+"   read-only, peer-side, unchanged"+tui.Reset)
	fmt.Fprintln(w, "  "+tui.Cmd("persist status")+tui.Gray+"  legacy peer-side check of the OLD one-technique-per-OS install — "+tui.Reset+
		tui.Cmd("persist ledger")+tui.Gray+" is the authoritative teardown view, this is NOT"+tui.Reset)
	fmt.Fprintln(w)
	fmt.Fprintln(w, tui.Gray+"  catalogue: "+persistCatalogueList()+tui.Reset)
}

// persistCatalogueList renders every technique ID the catalogue currently
// ships, sorted so the listing is stable to read across calls.
func persistCatalogueList() string {
	techs := persist.Catalogue()
	ids := make([]string, len(techs))
	for i, t := range techs {
		ids[i] = t.ID
	}
	sort.Strings(ids)
	return strings.Join(ids, ", ")
}

// ---------------------------------------------------------------------------
// ATT&CK tagging — Task 15 / Ruling R63. persist's own command-line mapping
// (attack.IDs) was retired for this command: a bare `persist` is a
// feasibility probe (must tag nothing) and install/remove/reconfigure/
// discover/adopt/verify-callback carry real catalogue techniques that a
// keyword scan over the command line could never see honestly (family-level
// executor keys like "systemd-unit" don't name the technique; "shell-
// profile" doesn't even contain a matchable keyword). These four helpers
// are the "catalogue in hand" each audit call site below actually has, and
// every one of them routes through attack.TagPersistInstall so an id this
// package's own catalogue cannot name is never claimed.
// ---------------------------------------------------------------------------

// persistTechniqueMITRE resolves an installed ledger entry's catalogue
// technique and returns the MITRE ids TagPersistInstall approves for the
// audit entry. A technique renamed or dropped from the catalogue since this
// row was installed — the same case executorKeyForRemoval already has to
// tolerate (pkg/persist/lifecycle.go) — yields no tags rather than an error
// the caller has to handle; it is an audit enrichment, not a gate on the
// action itself.
func persistTechniqueMITRE(techniqueID string) []string {
	technique, ok := persist.ByID(techniqueID)
	if !ok {
		return nil
	}
	return attack.TagPersistInstall(technique.ID, technique.MITRE)
}

// persistEntryMITRE is persistTechniqueMITRE for a ledger row known only by
// its entry ID — Remove's and Reconfigure's own input. It opens the ledger
// just far enough to read the row's TechniqueID before the real
// Remove/Reconfigure call reopens it to act; any failure here (no usable
// ledger, no such row) yields no tags rather than duplicating the error the
// real call reports moments later.
func persistEntryMITRE(id string) []string {
	db, dbDamage, dbErr := persistDBArgs()
	ledger, _, _, err := persist.SelectLedger(db, dbDamage, dbErr, openFilePersistLedger)
	if err != nil {
		return nil
	}
	entry, err := ledger.Get(id)
	if err != nil {
		return nil
	}
	return persistTechniqueMITRE(entry.TechniqueID)
}

// persistFilterMITRE is persistEntryMITRE's sibling for `persist remove
// --all`: the union of every matched entry's technique MITRE ids, so the
// sweep's audit event names everything it is about to act on rather than
// nothing. Same best-effort contract: a failure to open or list the ledger
// yields no tags.
func persistFilterMITRE(filter persist.Filter) []string {
	db, dbDamage, dbErr := persistDBArgs()
	ledger, _, _, err := persist.SelectLedger(db, dbDamage, dbErr, openFilePersistLedger)
	if err != nil {
		return nil
	}
	entries, err := ledger.List(filter)
	if err != nil {
		return nil
	}
	var ids []string
	for _, e := range entries {
		ids = append(ids, persistTechniqueMITRE(e.TechniqueID)...)
	}
	return dedupStrings(ids)
}

// persistCatalogueMITRE unions every catalogue technique's MITRE ids, for
// Discover's audit event. This is NOT scoped to the host's platform: it
// mirrors persist.Discover itself, which sweeps every family in
// Catalogue() with no Technique.Platform filter of its own
// (pkg/persist/discover.go's byFamily loop) — the catalogue is Linux-only
// today, so the two decisions happen to coincide, but the point is that
// this helper claims exactly what the real sweep does, no more and no
// less. If persist.Discover ever starts filtering by platform, this must
// filter the same way at the same time, or the audit tag would claim
// MORE than the sweep it is labelling actually covered.
func persistCatalogueMITRE() []string {
	var ids []string
	for _, t := range persist.Catalogue() {
		ids = append(ids, attack.TagPersistInstall(t.ID, t.MITRE)...)
	}
	return dedupStrings(ids)
}

// persistSelectedPeer is the REPL's own first check for every
// console-side verb that needs a live peer: Install, Remove, Reconfigure
// and Discover all dispatch to one (R57), and without one selected there
// is no host to fingerprint, probe or act on. It reads the package-level
// `selectedPeer` a REPL `use <peerID>` sets — the web dispatch
// (runPersistWebOp) does NOT call this; it has its own peer (req.ID) and
// its own refusal, because the two selections are not the same thing
// (Ruling R80). The warning text matches every other case in repl.go
// (dllhunt, bootstage, the pre-existing persist passthrough) exactly, by
// house style.
func persistSelectedPeer(w io.Writer) (string, bool) {
	mu.RLock()
	peer := selectedPeer
	mu.RUnlock()
	if peer == "" {
		fmt.Fprintln(w, tui.Warn("No peer selected. Use "+tui.Cmd("use <peerID>")+tui.Yellow+" first"))
		return "", false
	}
	return peer, true
}

// persistFlags parses "--k=v", "--k v" and bare "--flag" tokens, mirroring
// egressFlags (egress.go) — the same shape every other REPL command with
// a flag surface already uses.
func persistFlags(args []string) (flags map[string]string, pos []string) {
	flags = map[string]string{}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "--") {
			pos = append(pos, a)
			continue
		}
		k := strings.TrimPrefix(a, "--")
		if eq := strings.IndexByte(k, '='); eq >= 0 {
			flags[k[:eq]] = k[eq+1:]
			continue
		}
		if i+1 < len(args) && !strings.HasPrefix(args[i+1], "--") {
			flags[k] = args[i+1]
			i++
		} else {
			flags[k] = ""
		}
	}
	return flags, pos
}

// persistExtraPositionalsErr is Finding 1 (final review, parked under
// Ruling R146, unparked): persistFlags understands no quoting of its
// own, so a multi-word param value typed bare —
// `--description=Backup synchronization helper` — splits into a flag
// holding only the first word plus bare positionals trailing it.
// persistInstallCmd and persistReconfigureCmd used to silently drop
// those extra positionals via `pos[1:]`, which is the worst outcome
// available here: the host would end up with "Backup" recorded as if
// the operator had asked for exactly that, with no warning at all.
//
// Refusing instead, loudly and by name, is Ruling R78's own "refuse
// rather than silently corrupt" applied to this parser. The message
// names both ways to carry a real multi-word value through unmangled:
// quoting — which this console's own tokeniser (pkg/ipc.ParseInput)
// already understands, so --param="a whole sentence" already works
// here today — and the "b64:" encoding runPersistMesh and
// runPersistWebOp both decode (persist_encode.go), for the one surface
// (the web terminal's plain strings.Fields split) where quoting alone
// is not enough.
func persistExtraPositionalsErr(verb string, pos []string) string {
	return fmt.Sprintf(
		"persist %s: %d unexpected extra word(s) after %q: %q — this parser has no quoting of its own, "+
			"so a multi-word value is never silently joined into the flag that precedes it; wrap it in quotes "+
			"(--param=\"a whole sentence\", understood by this console) or encode it (--param=b64:<base64>, "+
			"decoded on both this console and the web terminal) instead",
		verb, len(pos)-1, pos[0], strings.Join(pos[1:], " "))
}

// persistFlagBool reports whether name is present in flags at all —
// presence, not its value, is what every boolean flag here means
// (--staged, --accept-no-callback, --all, --confirm).
func persistFlagBool(flags map[string]string, name string) bool {
	_, ok := flags[name]
	return ok
}

// persistCatalogueParams returns flags with the operator-surface's own
// control flags removed, so the result is safe to hand to
// persist.Resolve/Reconfigure as catalogue param values: Resolve refuses
// any key it does not recognise as one of the technique's own Params,
// and --staged/--accept-no-callback/etc. are never catalogue params.
// flagJSON is stripped too (review finding 9) even though install/
// reconfigure — this function's only callers — never accept it from a
// real operator today: it is a reserved operator-surface flag name by
// the const block's own doc, so it belongs on every strip list that
// exists for that reason, not only the ones a current call path
// happens to exercise.
func persistCatalogueParams(flags map[string]string) map[string]string {
	out := make(map[string]string, len(flags))
	for k, v := range flags {
		switch k {
		case flagStaged, flagAcceptNoCallback, flagAll, flagConfirm, flagJSON:
			continue
		}
		out[k] = v
	}
	return out
}

// persistEngagementKey derives Opts/DiscoverOpts/ReconfigureOpts'
// EngagementKey from $MESH_PSK, the same source and the same
// argon2id-then-HKDF schedule storeKey() (store.go) and intelapi.go's
// key already use — a fresh label ("persist/v1") so this key is
// independent of either of theirs (keyderiv's whole point: domain
// separation per labelled subkey). Marker/Resolve both refuse an empty
// key outright, so an unset PSK surfaces as persist's own clear refusal
// rather than a silent nil here.
func persistEngagementKey() []byte {
	psk := os.Getenv("MESH_PSK")
	if psk == "" {
		return nil
	}
	k := keyderiv.Key32(psk, "persist/v1")
	return k[:]
}

// persistTargetFor is Finding 7: Discover guards Engagement, EngagementKey
// and the fingerprint, but not Target — and an empty Target on both sides
// matches on locator alone. peer is always non-empty here (every caller
// already passed persistSelectedPeer's own check), so this never returns
// "": the host's own reported hostname when the implant has one, the
// live peer identity otherwise.
func persistTargetFor(facts persist.HostFacts, peer string) string {
	if facts.Hostname != "" {
		return facts.Hostname
	}
	return peer
}

// weakFingerprintNote is Finding 6, rendered at the surface rather than
// buried in pkg/persist: persist.FingerprintFacts parses the contributing
// fact names back out of the key, so the basis is readable — this says so
// plainly whenever it rests on nothing harder to collide than a hostname
// or boot-platform string. Returns "" only when the fingerprint is strong
// (machine-id or a primary MAC contributed); an unparseable string is
// treated as an UNKNOWN basis, never a strong one (I7 — mirrors
// pkg/persist/discover.go's fingerprintCaveat, which states the identical
// rule: when in doubt, do not read as confident). No caller does anything
// different for the unparseable case today, so folding it in here, rather
// than leaving it for "its own caller" to report, is the only place this
// ever actually reaches the operator.
func weakFingerprintNote(fp string) string {
	facts, ok := persist.FingerprintFacts(fp)
	if !ok {
		return "this host's fingerprint could not be parsed, so its basis is unknown — treat any match on it as a lead, not a certainty."
	}
	for _, f := range facts {
		if f == persist.FactMachineID || f == persist.FactPrimaryMAC {
			return ""
		}
	}
	return fmt.Sprintf("this host's fingerprint rests on %s alone, which can collide across distinct hosts "+
		"(e.g. two containers from the same image) — a remove keyed on the collision can touch the OTHER host's artefact. Treat any match on it as a lead, not a certainty.",
		strings.Join(facts, ", "))
}

// persistWarnUnsetNoteParams is Finding 2 (final review, parked under
// Ruling R146, unparked): persist.Param.Note is the one place the
// catalogue states a REAL residual that depends on the operator's own
// input — systemd-unit's "description" is the first case (I-7): left
// blank, EVERY install writes the identical fixed sentence
// (pkg/command/persist_apply.go's systemdUnitDefaultDescription), one
// grep across every engagement. The card already renders every param's
// Note under its own field in the generated install form, unconditionally
// (static/graph.gohtml's pcParamRow) — this console path had no
// equivalent moment at all: persistCatalogueHumanListing (persist_json.go)
// prints only (id, evidence tier), and cmdhelp.go's `persist` entry never
// named `description` either, so the operator most likely to leave the
// field blank — the one typing a bare `persist install` at the console,
// never opening the card — was also the one who never saw why that
// mattered.
//
// Dumping every technique's full param schema into `persist catalogue`
// was weighed and rejected: a listing that explains every param of every
// technique becomes unreadable, and an unreadable warning is not a
// warning (it would also duplicate the SAME residual across however many
// techniques share unitParams, rather than naming it once where it is
// actually relevant). Warning here instead, at the one moment the risk
// is concrete — an install or reconfigure about to leave a Note-carrying
// param unset — says it exactly once, to exactly the operator about to
// cause it, with exactly the parameter name attached.
//
// input is the operator's OWN raw map (persistCatalogueParams' output),
// checked before persist.Resolve folds in a Randomize value or a
// Default: a param that resolves to a non-empty Default is not the case
// this exists for (description deliberately carries no Default, exactly
// so a blank value falls through to the implant's shared sentence
// instead — see persist.Catalogue's own comment). A Required param left
// blank also matches here and is warned about before Resolve's own hard
// failure on it — the Note is addressed to the operator who has not
// supplied it yet, and printing it a few lines before that refusal is a
// hint, not a false claim that the install will proceed.
func persistWarnUnsetNoteParams(w io.Writer, t persist.Technique, input map[string]string) {
	for _, p := range t.Params {
		if p.Note == "" || input[p.Name] != "" {
			continue
		}
		fmt.Fprintln(w, tui.Warn(fmt.Sprintf("%s: %s", p.Name, p.Note)))
	}
}

// persistEntryTechnique is persistTechniqueMITRE for a ledger row known
// only by its entry ID — persistReconfigureCmd's own input, mirroring the
// best-effort ledger peek persistEntryMITRE already makes for the audit
// tag: any failure to open the ledger or find the row yields ok=false
// rather than duplicating the error the real persist.Reconfigure call
// below will report anyway.
func persistEntryTechnique(id string) (persist.Technique, bool) {
	db, dbDamage, dbErr := persistDBArgs()
	ledger, _, _, err := persist.SelectLedger(db, dbDamage, dbErr, openFilePersistLedger)
	if err != nil {
		return persist.Technique{}, false
	}
	entry, err := ledger.Get(id)
	if err != nil {
		return persist.Technique{}, false
	}
	return persist.ByID(entry.TechniqueID)
}

// printPersistDamage is Finding 2: Install, Remove, Reconfigure and
// RemoveAll all hand back a *persist.DamagedError, and a damaged ledger is
// still a usable one. damage.Error() already renders the path and every
// unreadable row; this is the one place every console-side verb below
// surfaces it rather than dropping it on the floor.
func printPersistDamage(w io.Writer, damage *persist.DamagedError) {
	if damage == nil {
		return
	}
	fmt.Fprintln(w, tui.Warn(damage.Error()))
}

// persistAnnotateLookupErr is Finding 5's distinction ("unlisted, not
// absent") applied to a direct ledger.Get failure: when the ledger that
// was just opened also reported damage, an ID that comes back "not
// found" may in truth be unlisted because some OTHER row's backend
// failed to open — annotateIfBackendFailed (pkg/persist/lifecycle.go)
// already makes this distinction for persist.Remove/Reconfigure/Install,
// but a caller reading the ledger directly (verify-callback has no
// other reason to call ledger.Get) gets none of that for free. damage is
// already printed by printPersistDamage just above every call site that
// uses this; this only has to say the two are not unrelated facts.
//
// Gated on errors.Is(err, persist.ErrNotFound), exactly as
// annotateIfBackendFailed gates its own identical clause: ledger.Get's
// OTHER failure mode, ErrUnreadable, means THIS row itself parsed but is
// damaged — found, not unlisted — and appending "may be unlisted rather
// than genuinely absent" to that case would contradict what the error
// already says.
func persistAnnotateLookupErr(err error, damage *persist.DamagedError) string {
	if !errors.Is(err, persist.ErrNotFound) || damage == nil || len(damage.Rows) == 0 {
		return err.Error()
	}
	return fmt.Sprintf("%s (the ledger above also reports %d unreadable row(s) — this ID may be unlisted rather than genuinely absent)", err.Error(), len(damage.Rows))
}

// printPersistErr is Finding 8: a dispatch that timed out waiting for a
// reply can still have completed on the host (D4 — the ledger is written
// as intent before the dispatch for exactly this reason), which is a
// different fact from a genuine refusal. errors.Is against
// errMeshDispatchTimeout (persist.go), never a substring match on the
// text "timeout" — an implant-side error whose own message happens to
// contain that word must not be read the same way.
func printPersistErr(w io.Writer, err error) {
	if err == nil {
		return
	}
	if errors.Is(err, errMeshDispatchTimeout) {
		fmt.Fprintln(w, tui.Warn("dispatch timed out waiting for a reply — the ledger already recorded intent "+
			"before the dispatch, so the host MAY have completed this anyway; re-check with `persist ledger` "+
			"once the peer reconnects ("+err.Error()+")"))
		return
	}
	fmt.Fprintln(w, tui.Err(err.Error()))
}

// printPersistEntry renders one ledger row. VerifiedAt is deliberately
// never rendered (Finding 11): nothing in this codebase writes it today
// (Tasks 12 and 13 ruled that the facts it would carry are returned to
// the caller instead) — a column that is always empty is worse than no
// column, so it is left off rather than shown as a permanent blank.
// State itself IS rendered as-is, whatever persist.States() currently
// enumerates: hiding a value would be its own kind of false claim.
func printPersistEntry(w io.Writer, e persist.Entry) {
	fmt.Fprintf(w, "  %sid=%s%s technique=%s family=%s state=%s\n", tui.Bold, e.ID, tui.Reset, e.TechniqueID, e.Family, e.State)
	if e.Peer != "" || e.Target != "" {
		fmt.Fprintf(w, "    peer=%s target=%s\n", e.Peer, e.Target)
	}
	if !e.InstalledAt.IsZero() {
		by := e.InstalledBy
		if by == "" {
			by = "(unknown)"
		}
		fmt.Fprintf(w, "    installed=%s by=%s\n", e.InstalledAt.Format(time.RFC3339), by)
	}
	if !e.RemovedAt.IsZero() {
		fmt.Fprintf(w, "    removed=%s\n", e.RemovedAt.Format(time.RFC3339))
	}
	if len(e.Artefacts) > 0 {
		locs := make([]string, len(e.Artefacts))
		for i, a := range e.Artefacts {
			locs[i] = a.Locator
		}
		fmt.Fprintf(w, "    artefacts=%s\n", strings.Join(locs, ", "))
	}
	if note := weakFingerprintNote(e.Fingerprint); note != "" {
		fmt.Fprintln(w, "    "+tui.Gray+note+tui.Reset)
	}
}

// printReconfigureWindow is the dispatch's own instruction: Reconfigure's
// ExposureWindow is operator-critical output, not a detail, because a
// slot reconfigure removes the old value before the new one is confirmed
// present. End zero means the window is still open — the host may
// genuinely have nothing installed for this entry right now — which is
// said in words, not left for the operator to infer from a zero
// time.Time.
func printReconfigureWindow(w io.Writer, win *persist.ReconfigureWindow) {
	if win == nil {
		return
	}
	if win.End.IsZero() {
		fmt.Fprintln(w, tui.Warn(fmt.Sprintf(
			"exposure window OPEN since %s — the old slot was cleared and the new value was never confirmed present; this host currently has NOTHING installed for this entry until you retry",
			win.Start.Format(time.RFC3339))))
		return
	}
	fmt.Fprintf(w, "  %sexposure window:%s %s → %s (%s)\n", tui.Gray, tui.Reset,
		win.Start.Format(time.RFC3339), win.End.Format(time.RFC3339), win.End.Sub(win.Start))
}

// ---------------------------------------------------------------------------
// persist install
// ---------------------------------------------------------------------------

func persistInstallCmd(w io.Writer, mesh meshClient, peer string, args []string) {
	flags, pos := persistFlags(args)
	if len(pos) == 0 {
		// Ruling R57: a bare `persist install` with no technique prints
		// usage listing the catalogue, never the legacy fallback.
		fmt.Fprintln(w, tui.Warn("usage: persist install <technique> [--param=value ...] [--staged] [--accept-no-callback]"))
		fmt.Fprintln(w, "  "+tui.Gray+"catalogue: "+persistCatalogueList()+tui.Reset)
		return
	}
	techID := pos[0]
	if len(pos) > 1 {
		fmt.Fprintln(w, tui.Err(persistExtraPositionalsErr("install", pos)))
		return
	}
	technique, found := persist.ByID(techID)
	if !found {
		fmt.Fprintln(w, tui.Err("no such technique "+tui.Cmd(techID)+" — catalogue: "+persistCatalogueList()))
		return
	}
	staged := persistFlagBool(flags, flagStaged)
	acceptNoCallback := persistFlagBool(flags, flagAcceptNoCallback)
	params := persistCatalogueParams(flags)
	persistWarnUnsetNoteParams(w, technique, params)

	facts, err := gatherHostFacts(mesh, peer)
	if err != nil {
		fmt.Fprintln(w, tui.Err("reading host facts: "+err.Error()))
		return
	}
	fp := persist.Fingerprint(facts)
	if fp == "" {
		fmt.Fprintln(w, tui.Err("no host fact was available to fingerprint "+tui.Peer(peer)+" — install refused"))
		return
	}
	if note := weakFingerprintNote(fp); note != "" {
		fmt.Fprintln(w, tui.Warn(note))
	}

	db, dbDamage, dbErr := persistDBArgs()
	eng := getActiveEngagement()
	target := persistTargetFor(facts, peer)

	fmt.Fprintf(w, "  %s⟳%s Installing %s%s%s on %s...\n", tui.Yellow, tui.Reset, tui.Cyan, techID, tui.Reset, tui.Peer(peer))
	if auditLog != nil {
		auditLog.LogTechniques(audit.EventCommandSent, peer, "persist install", techID, attack.TagPersistInstall(technique.ID, technique.MITRE))
	}
	ctx := withPeer(context.Background(), peer)
	result, ierr := persist.Install(ctx, persist.Opts{
		Technique:        technique,
		Params:           params,
		EngagementKey:    persistEngagementKey(),
		Engagement:       eng,
		Facts:            facts,
		Peer:             peer,
		Target:           target,
		InstalledBy:      operatorName,
		DB:               db,
		DBDamage:         dbDamage,
		DBErr:            dbErr,
		OpenFile:         openFilePersistLedger,
		PayloadCheck:     payloadCheckForBuild(staged),
		AcceptNoCallback: acceptNoCallback,
	})
	printPersistDamage(w, result.Damage)
	if ierr != nil {
		printPersistErr(w, ierr)
		// D4's whole reason for existing: the intent row is written
		// before the dispatch, specifically so a timeout that may still
		// complete on the host leaves something to check. Naming the ID
		// here turns "it may still be installed" into a one-step
		// follow-up instead of a second search through `persist ledger`.
		if errors.Is(ierr, errMeshDispatchTimeout) && result.Entry.ID != "" {
			fmt.Fprintln(w, "  "+tui.Gray+"intent recorded as "+result.Entry.ID+
				" — check `persist ledger` or `persist verify-callback "+result.Entry.ID+"` once the peer reconnects"+tui.Reset)
		}
		return
	}
	fmt.Fprintln(w, tui.Ok("installed"))
	printPersistEntry(w, result.Entry)
}

// ---------------------------------------------------------------------------
// persist remove
// ---------------------------------------------------------------------------

// persistRemoveCmd's --all path is deliberately scoped to the SELECTED
// peer's host (Filter{Engagement, Fingerprint}), not every host in the
// engagement in one sweep: persist.RemoveAll takes a single ctx reused
// for EVERY entry its own loop processes (lifecycle.go), so a ctx
// carrying one peer dispatches every entry's revert to THAT peer — correct
// only when every matched row genuinely belongs to that peer's host. A
// true multi-host sweep would need the console to loop over every live
// peer itself, fingerprinting each and issuing one RemoveAll per host; that
// is a real capability this task does not build (it would need its own
// design and testing), so this scopes to the one host the operator has
// actually selected, which is also the one ctx carries. An unscoped
// Filter{} dispatched through a single peer's context would be the unsafe
// alternative: an entry belonging to some OTHER host would still get a
// revert command sent to THIS peer, which could act on whatever happens to
// exist at that locator on the wrong machine.
func persistRemoveCmd(w io.Writer, mesh meshClient, peer string, args []string) {
	flags, pos := persistFlags(args)
	all := persistFlagBool(flags, flagAll)
	confirm := persistFlagBool(flags, flagConfirm)

	if all {
		persistRemoveAllCmd(w, mesh, peer, confirm)
		return
	}

	if len(pos) == 0 {
		fmt.Fprintln(w, tui.Warn("usage: persist remove <entry-id> | persist remove --all --confirm"))
		return
	}
	id := pos[0]

	// Ruling R91: persist.Remove refuses a row that does not belong to
	// THIS host's fingerprint — the same cross-host guard
	// persistRemoveAllCmd already computes below. gatherHostFacts +
	// persist.Fingerprint is the identical computation persistInstallCmd
	// and persistRemoveAllCmd both already make before dispatching.
	facts, err := gatherHostFacts(mesh, peer)
	if err != nil {
		fmt.Fprintln(w, tui.Err("reading host facts: "+err.Error()))
		return
	}
	fp := persist.Fingerprint(facts)
	if fp == "" {
		fmt.Fprintln(w, tui.Err("no host fact was available to fingerprint "+tui.Peer(peer)+" — remove refused"))
		return
	}
	// Ruling R102: this fingerprint's EQUALITY is now load-bearing for the
	// wrong-host refusal, so a weak basis must be said out loud here too,
	// exactly as persistRemoveAllCmd already does for its own sweep.
	if note := weakFingerprintNote(fp); note != "" {
		fmt.Fprintln(w, tui.Warn(note))
	}

	db, dbDamage, dbErr := persistDBArgs()
	opts := persist.RemoveOpts{DB: db, DBDamage: dbDamage, DBErr: dbErr, OpenFile: openFilePersistLedger, TargetFingerprint: fp}
	if auditLog != nil {
		auditLog.LogTechniques(audit.EventCommandSent, peer, "persist remove", id, persistEntryMITRE(id))
	}
	ctx := withPeer(context.Background(), peer)
	// Captured before the call, same as the --all path below: a row
	// already StateRemoved comes back from removeEntry with a nil
	// error (lifecycle.go's idempotency guard), indistinguishable from
	// one this call just removed unless RemovedAt is compared against a
	// point in time captured before the call ran.
	start := time.Now()
	result, rerr := persist.Remove(ctx, id, opts)
	printPersistDamage(w, result.Damage)
	if rerr != nil {
		printPersistErr(w, rerr)
		return
	}
	if result.Entry.RemovedAt.After(start) {
		fmt.Fprintln(w, tui.Ok("removed"))
	} else {
		fmt.Fprintln(w, tui.Info(fmt.Sprintf("already removed on %s — nothing to do in this call", result.Entry.RemovedAt.Format(time.RFC3339))))
	}
	printPersistEntry(w, result.Entry)
}

// persistRemoveAllCmd requires an explicit, separate --confirm before it
// runs anything: the confirmation gate below is checked FIRST, before
// any mesh round trip at all (not even gathering host facts) — the
// dllhunt pattern (repl.go:1310) is "warn before it runs"; this verb
// goes one step further and refuses to run at all without that second
// flag, because tearing down every entry for a host is the most
// destructive thing this tool does and a single --all typo must not be
// enough to trigger it. --confirm, not --yes: `route test --confirm`
// (raccroute.go) is this controller's own established spelling for a
// destructive-action gate, and an operator who already knows it should
// not have to learn a second name for the same kind of switch on the
// most destructive verb in this file.
//
// Ruling R59: the scope decision above (one host, not the engagement)
// must be visible to the operator, not only to the next reader of this
// file's comments. An operator who runs this, reads "nothing left" and
// walks away believing the whole engagement is clean has been told
// something the data does not support — so every exit this function can
// take while a peer is in hand — the pre-run warning, the nothing-matched
// case, AND the post-run summary — names the host it actually covered
// and points at `persist ledger --all` for the rest. It also surfaces a
// weak fingerprint (Finding 6: this is the one verb that acts on every
// row a fingerprint matches in a single call) and, in ad-hoc mode, says
// plainly that no engagement filter is in effect rather than naming a
// scope narrower than the one the filter below actually applies
// (Important 2).
func persistRemoveAllCmd(w io.Writer, mesh meshClient, peer string, confirm bool) {
	eng := getActiveEngagement()
	pointer := "run `persist ledger --all` for the engagement-wide view"
	// List treats an empty Filter.Engagement as NO filter at all
	// (pkg/persist/ledger.go) — in ad-hoc mode there is no engagement
	// named "(ad-hoc)" to scope to; the filter below matches this
	// fingerprint's rows across EVERY engagement. Saying "in engagement
	// \"(ad-hoc)\"" would itself be the dangerous direction R59 was
	// issued over: a prompt naming a scope NARROWER than what actually
	// runs.
	adHoc := eng == ""
	// otherHostsClause names what the REST of the ledger is scoped by,
	// for the two messages below that talk about hosts this call did
	// NOT touch — "in engagement %q" when one is active, nothing at all
	// in ad-hoc mode, where there is no engagement to name and the
	// messages above already say plainly that no engagement filter was
	// in effect.
	otherHostsClause := fmt.Sprintf(" in engagement %q", eng)
	if adHoc {
		otherHostsClause = ""
	}
	engClause := fmt.Sprintf("in engagement %q", eng)
	if adHoc {
		engClause = "with NO engagement filter in effect (no active engagement) — matching this host's fingerprint across EVERY engagement's rows, not one"
	}
	if !confirm {
		fmt.Fprintln(w, tui.Warn(fmt.Sprintf(
			"persist remove --all will dispatch a revert for EVERY ledger entry recorded for %s — THIS HOST ONLY, not every host — %s, and mark each row removed. "+
				"This cannot be undone from here. Other hosts are untouched by this call; %s. Re-run with --confirm to proceed.",
			peer, engClause, pointer)))
		return
	}
	if adHoc {
		fmt.Fprintln(w, tui.Warn("no active engagement — this sweep has NO engagement filter in effect and may match this host's fingerprint across every engagement's rows, not just one"))
	}

	facts, err := gatherHostFacts(mesh, peer)
	if err != nil {
		fmt.Fprintln(w, tui.Err("reading host facts: "+err.Error()))
		return
	}
	fp := persist.Fingerprint(facts)
	if fp == "" {
		fmt.Fprintln(w, tui.Err("no host fact was available to fingerprint "+tui.Peer(peer)+" — remove --all refused"))
		return
	}
	// Finding 6 names the hazard by name: "a remove keyed on the
	// collision can touch the other host's artefact." This is that
	// remove — the one verb that acts on every row the fingerprint
	// matches in a single call, so a collision here has the widest
	// blast radius of any verb in this file.
	if note := weakFingerprintNote(fp); note != "" {
		fmt.Fprintln(w, tui.Warn(note))
	}

	db, dbDamage, dbErr := persistDBArgs()
	opts := persist.RemoveOpts{DB: db, DBDamage: dbDamage, DBErr: dbErr, OpenFile: openFilePersistLedger, TargetFingerprint: fp}
	// Built once and reused for both the audit tag below and the real
	// sweep: two separate literals here could drift, and the tag would
	// then stop describing the sweep it is labelling.
	filter := persist.Filter{Engagement: eng, Fingerprint: fp}
	if auditLog != nil {
		auditLog.LogTechniques(audit.EventCommandSent, peer, "persist remove", "--all --confirm", persistFilterMITRE(filter))
	}
	ctx := withPeer(context.Background(), peer)
	// Captured before the call: Finding 3's own guidance for telling a row
	// this call removed apart from one that was already StateRemoved
	// before it started — both come back with a nil Result.Err, and
	// RemovedAt is the only field that differs between them.
	start := time.Now()
	results, damage, rerr := persist.RemoveAll(ctx, filter, opts)
	printPersistDamage(w, damage)
	if rerr != nil {
		printPersistErr(w, rerr)
		return
	}
	if len(results) == 0 {
		// R59: this is the exact "nothing left" moment the ruling warns
		// about — without the scope said here too, a clean result for
		// ONE host reads as a clean engagement. otherHostsClause is
		// already "" in ad-hoc mode (R61): there is no engagement to
		// name there, and the earlier "no engagement filter" line
		// already said so.
		fmt.Fprintln(w, tui.Info(fmt.Sprintf("no entries matched for %s — this says nothing about any OTHER host%s; %s", peer, otherHostsClause, pointer)))
		return
	}

	// RemoveAll's own aggregate error is nil even when every entry
	// failed (Finding 3): the per-entry Result.Err is iterated here
	// explicitly, rather than trusting the absence of an aggregate error
	// to mean success.
	removedNow, alreadyClean, failed := 0, 0, 0
	for _, r := range results {
		label := fmt.Sprintf("%s (%s)", r.Entry.ID, r.Entry.TechniqueID)
		switch {
		case r.Err != nil:
			failed++
			if errors.Is(r.Err, errMeshDispatchTimeout) {
				fmt.Fprintln(w, "  "+tui.Warn(label+": dispatch timed out — may still be installed: "+r.Err.Error()))
			} else {
				fmt.Fprintln(w, "  "+tui.Err(label+": "+r.Err.Error()))
			}
		case r.Entry.RemovedAt.After(start):
			removedNow++
			fmt.Fprintln(w, "  "+tui.Ok("removed "+label))
		default:
			alreadyClean++
			fmt.Fprintln(w, "  "+tui.Info(label+" was already removed before this call"))
		}
	}
	fmt.Fprintf(w, "  %d removed now, %d already clean, %d failed (of %d) for %s\n", removedNow, alreadyClean, failed, len(results), peer)
	fmt.Fprintln(w, "  "+tui.Gray+"scope: "+peer+" only — other hosts"+otherHostsClause+" were NOT touched by this call; "+pointer+"."+tui.Reset)
}

// ---------------------------------------------------------------------------
// persist reconfigure
// ---------------------------------------------------------------------------

func persistReconfigureCmd(w io.Writer, mesh meshClient, peer string, args []string) {
	flags, pos := persistFlags(args)
	if len(pos) == 0 {
		fmt.Fprintln(w, tui.Warn("usage: persist reconfigure <entry-id> --param=value [...] [--staged] [--accept-no-callback]"))
		return
	}
	id := pos[0]
	if len(pos) > 1 {
		fmt.Fprintln(w, tui.Err(persistExtraPositionalsErr("reconfigure", pos)))
		return
	}
	staged := persistFlagBool(flags, flagStaged)
	acceptNoCallback := persistFlagBool(flags, flagAcceptNoCallback)
	changes := persistCatalogueParams(flags)
	// Finding 2 (final review, parked under R146, unparked): same
	// Note-driven warning persistInstallCmd prints, applied to a
	// reconfigure's own `changes` map. The technique is not known from
	// the command line here (only the entry ID is) — persistEntryTechnique
	// is persistEntryMITRE's own best-effort ledger peek, reused rather
	// than duplicated, and its failure (unreadable ledger, no such row)
	// is silently skipped: the real persist.Reconfigure call below
	// reports that failure properly either way.
	if technique, ok := persistEntryTechnique(id); ok {
		persistWarnUnsetNoteParams(w, technique, changes)
	}

	// Ruling R91: persist.Reconfigure refuses a row that does not belong
	// to THIS host's fingerprint, the same cross-host guard
	// persistRemoveCmd/persistRemoveAllCmd both apply — Reconfigure writes
	// to the host (installing the new artefact) before it ever reaches a
	// removal, so this must be computed and passed exactly like a remove.
	facts, err := gatherHostFacts(mesh, peer)
	if err != nil {
		fmt.Fprintln(w, tui.Err("reading host facts: "+err.Error()))
		return
	}
	fp := persist.Fingerprint(facts)
	if fp == "" {
		fmt.Fprintln(w, tui.Err("no host fact was available to fingerprint "+tui.Peer(peer)+" — reconfigure refused"))
		return
	}
	// Ruling R102: this fingerprint's EQUALITY is now load-bearing for the
	// wrong-host refusal, so a weak basis must be said out loud here too.
	if note := weakFingerprintNote(fp); note != "" {
		fmt.Fprintln(w, tui.Warn(note))
	}

	db, dbDamage, dbErr := persistDBArgs()
	opts := persist.ReconfigureOpts{
		EngagementKey:     persistEngagementKey(),
		InstalledBy:       operatorName,
		DB:                db,
		DBDamage:          dbDamage,
		DBErr:             dbErr,
		OpenFile:          openFilePersistLedger,
		PayloadCheck:      payloadCheckForBuild(staged),
		AcceptNoCallback:  acceptNoCallback,
		TargetFingerprint: fp,
	}
	if auditLog != nil {
		auditLog.LogTechniques(audit.EventCommandSent, peer, "persist reconfigure", id, persistEntryMITRE(id))
	}
	ctx := withPeer(context.Background(), peer)
	result, rerr := persist.Reconfigure(ctx, id, changes, opts)
	printPersistDamage(w, result.Damage)
	printReconfigureWindow(w, result.ExposureWindow)
	if rerr != nil {
		printPersistErr(w, rerr)
		return
	}
	fmt.Fprintln(w, tui.Ok("reconfigured"))
	printPersistEntry(w, result.Entry)
}

// ---------------------------------------------------------------------------
// persist discover
// ---------------------------------------------------------------------------

func persistDiscoverCmd(w io.Writer, mesh meshClient, peer string, args []string) {
	facts, err := gatherHostFacts(mesh, peer)
	if err != nil {
		fmt.Fprintln(w, tui.Err("reading host facts: "+err.Error()))
		return
	}
	eng := getActiveEngagement()
	// Finding 7: Target is never left empty, even though Discover itself
	// does not guard it — an empty Target on both sides would match on
	// locator alone.
	target := persistTargetFor(facts, peer)
	db, dbDamage, dbErr := persistDBArgs()
	// Minor (compounds C1): dbDamage was computed but never printed on
	// this path — a zero-hit sweep on a damaged ledger used to print
	// "nothing found" with no mention of the damage at all. printPersistDamage
	// is the house convention every other verb already uses for the same
	// *DamagedError shape (Finding 2).
	printPersistDamage(w, dbDamage)

	if auditLog != nil {
		auditLog.LogTechniques(audit.EventCommandSent, peer, "persist discover", "", persistCatalogueMITRE())
	}
	fmt.Fprintf(w, "  %s⟳%s Sweeping known persistence locations on %s...\n", tui.Yellow, tui.Reset, tui.Peer(peer))
	found, derr := persist.Discover(context.Background(), persist.DiscoverOpts{
		Engagement:    eng,
		EngagementKey: persistEngagementKey(),
		Target:        target,
		Facts:         facts,
		Peer:          peer,
		Scan:          meshScanSource{mesh: mesh},
		DB:            db,
		DBDamage:      dbDamage,
		DBErr:         dbErr,
		OpenFile:      openFilePersistLedger,
	})
	if derr != nil {
		// Discover still returns every Found it managed to classify
		// alongside this: the sweep was incomplete, never empty, so the
		// warning is shown and the results below are still rendered —
		// UNLESS found is also empty, in which case there is nothing
		// below to render and falling through to the ordinary "nothing
		// found" line would print an affirmative clean result for a
		// sweep that never actually completed. Discover's own four hard
		// refusals (no scan source, no engagement, no engagement key, no
		// fingerprint) land here too (persist.Discover returns (nil,
		// error) for each) — this is also the verb the spec designates
		// as the recovery path for when the ledger itself is gone, so a
		// false-clean reading here is the worst place in this file for
		// it to happen.
		fmt.Fprintln(w, tui.Warn(derr.Error()))
		if len(found) == 0 {
			fmt.Fprintln(w, tui.Warn("the sweep above did not complete — this is NOT a statement that the host is clean"))
			return
		}
	}
	if len(found) == 0 {
		fmt.Fprintln(w, tui.Info("nothing found at any catalogue-known position"))
		return
	}
	for _, f := range found {
		line := fmt.Sprintf("[%s] %s", f.Ownership, f.Locator)
		if f.TechniqueID != "" {
			line += " (" + f.TechniqueID + ")"
		}
		switch f.Ownership {
		case persist.OwnOursConfirmed:
			fmt.Fprintln(w, "  "+tui.Ok(line))
		case persist.OwnOursLikely:
			fmt.Fprintln(w, "  "+tui.Warn(line))
		default:
			// unknown-third-party: reported, never claimed (Finding 10).
			fmt.Fprintln(w, "  "+tui.Info(line))
		}
		// Why is mandatory on every Found, and is rendered in full here —
		// never shortened to the Ownership tag alone. The operator is
		// about to decide whether to delete this, and "because" is the
		// whole point (Finding 10); an unknown-third-party verdict in
		// particular must not read as an invitation to delete someone
		// else's autostart entry as if it were ours.
		fmt.Fprintln(w, "      "+tui.Gray+f.Why+tui.Reset)
	}
}

// ---------------------------------------------------------------------------
// persist adopt — Task 6, design decision C4. The operator-facing name
// stays "adopt"; the Go function it calls is ClaimFound, named
// deliberately differently so the two cannot be confused in code — and
// the read-side Adopt was renamed to RepointToPeer in Task 5 to clear the
// way for this name.
// ---------------------------------------------------------------------------

// persistAdoptCmd needs a peer, like install: it re-runs persist.Discover
// for the selected peer — the EXACT sweep `persist discover` runs, not a
// cheaper partial one — and claims whichever Found's Locator matches the
// operator's argument exactly. It deliberately never lets the operator
// type in an Ownership or TechniqueID: that would be the operator
// asserting a classification this tool's own job is to make. It never
// touches the host — the only mesh round trips are gatherHostFacts and
// Discover's own scan, both read-only, exactly as Discover's own doc
// states.
//
// An unmatched locator names what the sweep DID see (never "no such
// locator"), so an operator who mistyped a path can correct it without
// running `discover` again. unknown-third-party is refused HERE, before
// ClaimFound is ever called — B4/D2/Ruling R68's rule that such an
// artefact is reported and never actionable, enforced at the verb as
// well as in the lifecycle (ClaimFound's own identical refusal is the
// test's real guard either way; refusing early here means a third-party
// finding never even reaches the ledger-backend call). The refusal
// renders the finding's own Why verbatim: Why is mandatory on every
// Found, and ClaimFound deliberately drops it (Ruling R106) — this and
// `persist discover` are the two places it survives to the operator.
// The success path renders it too (every claim, not only the refused
// ones): a ledger row discover classified ours-likely because it is a
// StateRemoved row seen present again carries a Why written specifically
// to flag that ("this needs investigation, not a routine adopt") — losing
// it behind a bare "adopted" would swallow exactly the warning the
// catalogue wrote this verb's own Why text for.
//
// Ruling R108 (correcting this function's own first version, which gated
// on the catalogue technique's Kind alone): once a claim succeeds, the
// unrestorable-slot sentence is gated on the RESULTING row's own artefact
// shape, not on Kind. ClaimFound's lift branch (findClaimedRow) can hand
// back an EXISTING, healthy installed slot row for the same locator —
// Previous recorded at install time, reverts normally — and Kind alone
// cannot tell that apart from a fresh claim whose Previous was never
// recorded. claimedArtefactIsUnrestorableSlot checks the actual artefact:
// KindSlot with PreviousExisted true and an empty Previous, the one shape
// ClaimFound's fresh-claim path writes and an install never does.
func persistAdoptCmd(w io.Writer, mesh meshClient, peer string, args []string) {
	_, pos := persistFlags(args)
	if len(pos) == 0 {
		fmt.Fprintln(w, tui.Warn("usage: persist adopt <locator>"))
		return
	}
	locator := pos[0]

	facts, err := gatherHostFacts(mesh, peer)
	if err != nil {
		fmt.Fprintln(w, tui.Err("reading host facts: "+err.Error()))
		return
	}
	fp := persist.Fingerprint(facts)
	if fp == "" {
		fmt.Fprintln(w, tui.Err("no host fact was available to fingerprint "+tui.Peer(peer)+" — adopt refused"))
		return
	}
	// Ruling R102: this fingerprint's basis matters for adopt exactly as
	// it does for discover — the row adopt writes is keyed on it.
	if note := weakFingerprintNote(fp); note != "" {
		fmt.Fprintln(w, tui.Warn(note))
	}

	eng := getActiveEngagement()
	target := persistTargetFor(facts, peer)
	db, dbDamage, dbErr := persistDBArgs()

	fmt.Fprintf(w, "  %s⟳%s Sweeping known persistence locations on %s to adopt %s%s%s...\n",
		tui.Yellow, tui.Reset, tui.Peer(peer), tui.Cyan, locator, tui.Reset)
	found, derr := persist.Discover(context.Background(), persist.DiscoverOpts{
		Engagement:    eng,
		EngagementKey: persistEngagementKey(),
		Target:        target,
		Facts:         facts,
		Peer:          peer,
		Scan:          meshScanSource{mesh: mesh},
		DB:            db,
		DBDamage:      dbDamage,
		DBErr:         dbErr,
		OpenFile:      openFilePersistLedger,
	})
	if derr != nil {
		// Same discipline as persistDiscoverCmd: an incomplete sweep is
		// shown, and the results it DID manage to classify are still
		// usable — UNLESS there are none, in which case there is
		// nothing left to match the operator's locator against at all.
		fmt.Fprintln(w, tui.Warn(derr.Error()))
		if len(found) == 0 {
			// Finding 3 (review round): neither persist.Discover nor
			// this early return ever reaches ClaimFound, so nothing
			// else in this function will print dbDamage on this path —
			// unlike the success/claim-refusal path below, which gets
			// it for free from result.Damage. Printed here rather than
			// unconditionally at the top specifically so it is never
			// printed twice once ClaimFound's own Result.Damage takes
			// over.
			printPersistDamage(w, dbDamage)
			fmt.Fprintln(w, tui.Warn("the sweep above did not complete — adopt has nothing to match "+tui.Cmd(locator)+" against"))
			return
		}
	}

	var match *persist.Found
	var seen []string
	for i := range found {
		if found[i].Locator == locator {
			match = &found[i]
			break
		}
		seen = append(seen, found[i].Locator)
	}
	if match == nil {
		// Finding 3: same reasoning as above — this branch never
		// reaches ClaimFound either, so a damaged ledger on a
		// zero-match sweep would otherwise print "the sweep found
		// nothing" with no mention that the ledger itself could not be
		// fully trusted — the exact false-clean shape this project
		// keeps closing, in the one verb that exists for recovering a
		// ledger that is in trouble.
		printPersistDamage(w, dbDamage)
		// Named what the sweep DID see — never "no such locator" — so a
		// typo can be corrected from this output alone.
		if len(seen) == 0 {
			fmt.Fprintln(w, tui.Err("no artefact at "+tui.Cmd(locator)+" — the sweep found nothing at any catalogue-known position"))
		} else {
			fmt.Fprintln(w, tui.Err("no artefact at "+tui.Cmd(locator)+" — the sweep DID find: "+strings.Join(seen, ", ")))
		}
		return
	}

	if match.Ownership == persist.OwnUnknownThirdParty {
		// Finding 3: this branch never reaches ClaimFound either.
		printPersistDamage(w, dbDamage)
		// B4/D2/Ruling R68, enforced here rather than only in
		// ClaimFound's own identical refusal (TestPersistAdoptRefusesAnUnknownThirdPartyLocator's
		// whole point): an artefact whose ownership cannot be
		// established is reported and never claimed.
		fmt.Fprintln(w, tui.Err("refusing to adopt "+tui.Cmd(locator)+" — ownership is unknown-third-party: "+
			"an artefact with no basis for ownership must never become something teardown can delete"))
		fmt.Fprintln(w, "      "+tui.Gray+match.Why+tui.Reset)
		return
	}

	// The audit tag is keyed on THIS ONE technique, resolved from the
	// matched finding's TechniqueID before ClaimFound runs —
	// persistEntryMITRE needs a ledger entry ID adopt does not have yet,
	// and persistCatalogueMITRE is the whole-catalogue union
	// persistDiscoverCmd uses because its sweep covers every family;
	// adopt touches exactly one. persistTechniqueMITRE is that exact
	// "one technique ID in hand" shape — verify-callback already uses it
	// for the identical reason — so there is no need to re-resolve
	// persist.ByID and call attack.TagPersistInstall a second time here;
	// Ruling R108's fix (above) means Kind is no longer needed up front
	// either. Logged before ClaimFound, matching every other site in
	// this file (R65).
	if auditLog != nil {
		auditLog.LogTechniques(audit.EventCommandSent, peer, "persist adopt", locator, persistTechniqueMITRE(match.TechniqueID))
	}

	result, cerr := persist.ClaimFound(context.Background(), persist.ClaimOpts{
		Found:      *match,
		Engagement: eng,
		Facts:      facts,
		Peer:       peer,
		Target:     target,
		ClaimedBy:  operatorName,
		DB:         db,
		DBDamage:   dbDamage,
		DBErr:      dbErr,
		OpenFile:   openFilePersistLedger,
	})
	printPersistDamage(w, result.Damage)
	if cerr != nil {
		printPersistErr(w, cerr)
		return
	}
	fmt.Fprintln(w, tui.Ok("adopted"))
	printPersistEntry(w, result.Entry)
	// Finding 2 (review round): rendered for EVERY claim, not only the
	// third-party refusal above — discoverCmd's own doc states the same
	// rule ("Why is rendered in full here — never shortened to the
	// Ownership tag alone"), and an ours-confirmed Why is informative
	// too ("the engagement marker recovered from X matches what
	// technique Y derives for target Z"). What is never defensible is
	// dropping the ours-likely sentence discover.go wrote specifically
	// for THIS verb — a StateRemoved row seen present again — which a
	// bare "adopted" used to swallow entirely.
	if match.Why != "" {
		fmt.Fprintln(w, "      "+tui.Gray+match.Why+tui.Reset)
	}
	if claimedArtefactIsUnrestorableSlot(result.Entry, match.Locator) {
		// Ruling R106's own sentence, rendered at the moment of
		// adoption because there is nowhere on Entry or Artefact for
		// it to live: discover found the FILE, not the line, and never
		// the hash of the rest of the file at install time, so
		// shellProfileFamily.revert fails at decodeShellProfilePrevious
		// before it opens anything, and removeEntry reports this row
		// STRANDED rather than restoring or deleting anything.
		fmt.Fprintln(w, tui.Warn("this claimed slot is reachable by `persist remove` afterward, "+
			"but NOT removable by this tool — the original content around the claimed line was never "+
			"recorded by discover, so a revert will be refused before it opens anything. You must remove "+
			"the line by hand at "+tui.Cmd(match.Locator)+"."))
	}
}

// claimedArtefactIsUnrestorableSlot is Ruling R108: whether the artefact
// recorded at locator is the EXACT unrestorable shape ClaimFound's
// fresh-claim path writes for a KindSlot technique — PreviousExisted true
// with an empty Previous (pkg/persist/lifecycle_claim.go's own
// construction site) — rather than gating on the catalogue technique's
// Kind alone. Kind alone is true for a HEALTHY installed slot row too
// (Previous non-empty, recorded at install time, reverts normally), which
// ClaimFound's own lift branch (findClaimedRow) can hand back unchanged
// when a claim matches an existing row — printing R106's sentence for
// that row would be the opposite error the dispatch forbids, arriving by
// the lift path instead of a fresh claim.
//
// vscode-extension-dual plan 2, task 5's own required fix: the shape
// alone is necessary but no longer SUFFICIENT. It was sufficient when
// shell-profile was the only family in the catalogue whose revert could
// ever see this shape, because that family's revert genuinely cannot
// restore it (R105's gap). The moment the vscode-extension family's own
// rows became reachable, that stopped being true FOR EVERY FAMILY:
// vscodeExtRevertAdoptedSlot (pkg/command) can restore the identical
// shape by re-deriving ownership from the claimed directory's own
// package.json, so the un-narrowed check would print R106's "NOT
// removable by this tool" sentence for a row this tool WOULD have
// removed. persist.FamilyRestoresAdoptedSlot is the catalogue's own
// per-family answer to "is this shape restorable by THAT family's
// revert" — see its own doc comment for why the question is asked
// there rather than of pkg/command directly (Ruling R67: the production
// controller binary must never import it).
func claimedArtefactIsUnrestorableSlot(e persist.Entry, locator string) bool {
	for _, a := range e.Artefacts {
		if a.Locator != locator {
			continue
		}
		return a.Kind == persistwire.KindSlot && a.PreviousExisted && a.Previous == "" &&
			!persist.FamilyRestoresAdoptedSlot(e.Family)
	}
	return false
}

// ---------------------------------------------------------------------------
// persist ledger
// ---------------------------------------------------------------------------

// persistLedgerCmd needs no selected peer (Ruling R57: it is the
// authoritative teardown view of this console's own record, not a
// peer-side check) — with one selected and --all not given, it scopes to
// that host; otherwise it shows every row matching Filter.Engagement.
// That is NOT always "the active engagement's ledger": List treats an
// empty Filter.Engagement as no filter at all (pkg/persist/ledger.go), so
// in ad-hoc mode (no active engagement) this lists every row from every
// engagement that ever used this ledger — UNLESS a host is also scoped
// (the normal `use <peer>` then `persist ledger` workflow), in which
// case it is still narrowed to that one host's fingerprint. Both facts
// are said together, after scoping has actually run, not before: naming
// only "no active engagement" without saying the host-scope held would
// claim a breadth wider than the filter actually has — the mirror image
// of the ad-hoc understatement remove --all was fixed for, and the more
// dangerous direction for a "nothing is here" reading in the verb this
// plan designates as the authoritative teardown view.
//
// peer is resolved by the caller rather than read from the package-level
// `selectedPeer` here: the REPL (runPersistMesh) passes that global's
// current value, while the web dispatch (runPersistWebOp) passes the
// web console's own peer (req.ID) — an empty string either way means
// "scope to nothing", never a refusal, since this verb needs no peer at
// all.
func persistLedgerCmd(w io.Writer, mesh meshClient, peer string, args []string) {
	flags, _ := persistFlags(args)
	all := persistFlagBool(flags, flagAll)
	if persistFlagBool(flags, flagJSON) {
		// persist_json.go's own path: NOTHING may be written to w on
		// this branch except the one JSON object persistLedgerJSONCmd
		// itself writes — see that file's header doc for why.
		persistLedgerJSONCmd(w, mesh, peer, all)
		return
	}

	db, dbDamage, dbErr := persistDBArgs()
	ledger, damage, _, err := persist.SelectLedger(db, dbDamage, dbErr, openFilePersistLedger)
	if err != nil {
		fmt.Fprintln(w, tui.Err(err.Error()))
		return
	}
	printPersistDamage(w, damage)

	eng := getActiveEngagement()
	filter := persist.Filter{Engagement: eng}
	hostScoped := false
	if !all && peer != "" {
		// A failure to scope degrades to showing every matching row
		// rather than refusing outright — this verb's whole point is to
		// stay usable as a recovery path — but that widening is said
		// out loud rather than silently handed to the operator as if it
		// were the scoped view they asked for. Worded without "in the
		// engagement": in ad-hoc mode there is none, and the eng == ""
		// notice below already covers that half of the scope on its own.
		facts, ferr := gatherHostFacts(mesh, peer)
		switch {
		case ferr != nil:
			fmt.Fprintln(w, tui.Warn("could not read host facts for "+tui.Peer(peer)+"; showing every matching entry instead of scoping to this host ("+ferr.Error()+")"))
		case persist.Fingerprint(facts) == "":
			fmt.Fprintln(w, tui.Warn("no host fact was available to fingerprint "+tui.Peer(peer)+"; showing every matching entry instead of scoping to this host"))
		default:
			filter.Fingerprint = persist.Fingerprint(facts)
			hostScoped = true
		}
	}
	// Said AFTER the scoping block above, not before: whether the host
	// scope actually held changes which claim is honest. "No active
	// engagement" alone, in the normal `use <peer>` workflow, would
	// claim this lists every host's rows when the fingerprint filter
	// still narrows it to one.
	if eng == "" {
		if hostScoped {
			fmt.Fprintln(w, tui.Warn("no active engagement — but still scoped to "+tui.Peer(peer)+"'s fingerprint; this does NOT cover any other host"))
		} else {
			fmt.Fprintln(w, tui.Warn("no active engagement — this lists every engagement's rows in this ledger, not just one"))
		}
	}

	entries, lerr := ledger.List(filter)
	if lerr != nil {
		fmt.Fprintln(w, tui.Err(lerr.Error()))
		return
	}
	if len(entries) == 0 {
		fmt.Fprintln(w, tui.Info("no ledger entries match"))
		return
	}
	suffix := "ies"
	if len(entries) == 1 {
		suffix = "y"
	}
	fmt.Fprintln(w, tui.Header(fmt.Sprintf("Persistence ledger — %d entr%s", len(entries), suffix)))
	for _, e := range entries {
		printPersistEntry(w, e)
	}
}

// ---------------------------------------------------------------------------
// persist verify-callback — Ruling R58 / carried Finding 12. Decision D1
// names this the proof level artefact read-back cannot reach ("a family
// with only an artefact-level round trip is not accepted as working"),
// and Task 17's script runs it once per family — this file is what
// makes that step reachable at all; persist.VerifyCallback (Task 12) and
// meshCheckinSource (14a) already did the hard part.
// ---------------------------------------------------------------------------

// defaultVerifyCallbackWindow is chosen so VerifyCallback's own guarantee
// of at least two polls at persist.callbackPollInterval (2s, a package
// variable private to pkg/persist) can actually observe something
// instead of just padding a single poll: a window of one or two seconds
// is a guaranteed negative dressed as a measurement (the exact finding
// this constant exists to close). 90s is long enough to span one
// reconnect/retry cycle on a reasonably healthy mesh without making an
// operator wait minutes for the common, fast case; --window overrides it
// for a persistence mechanism whose trigger (a reboot, a login, a
// scheduled task) is known to be slower than that.
const defaultVerifyCallbackWindow = 90 * time.Second

func persistVerifyCallbackCmd(w io.Writer, mesh meshClient, args []string) {
	flags, pos := persistFlags(args)
	if len(pos) == 0 {
		fmt.Fprintln(w, tui.Warn("usage: persist verify-callback <entry-id> [--window=<duration>]"))
		return
	}
	id := pos[0]
	window := defaultVerifyCallbackWindow
	if winStr, present := flags["window"]; present && winStr != "" {
		d, derr := time.ParseDuration(winStr)
		if derr != nil {
			fmt.Fprintln(w, tui.Err("--window: "+derr.Error()))
			return
		}
		window = d
	}

	db, dbDamage, dbErr := persistDBArgs()
	ledger, damage, _, err := persist.SelectLedger(db, dbDamage, dbErr, openFilePersistLedger)
	if err != nil {
		fmt.Fprintln(w, tui.Err(err.Error()))
		return
	}
	printPersistDamage(w, damage)

	// Read ahead of VerifyCallback's own internal Get only to recover
	// the row's Peer, so meshCheckinSource's baseline seeding
	// (baselinePeerHint) can include the peer that actually installed
	// this row even if it is not the one currently connected — see that
	// type's own doc. VerifyCallback re-reads the row itself; this read
	// is not relied on for anything VerifyCallback also decides.
	entry, gerr := ledger.Get(id)
	if gerr != nil {
		fmt.Fprintln(w, tui.Err(persistAnnotateLookupErr(gerr, damage)))
		return
	}

	// The whole verdict below is fingerprint-matched, not just the
	// negative direction (Finding 6): a weak fingerprint is exactly as
	// relevant to a false Present (an unrelated session that merely
	// shares this fingerprint) as it is to anything else in this file,
	// and is worth knowing before waiting out the window, not only
	// after.
	if note := weakFingerprintNote(entry.Fingerprint); note != "" {
		fmt.Fprintln(w, tui.Warn(note))
	}

	fmt.Fprintf(w, "  %s⟳%s Waiting up to %s for %s to check in (NEW invocation, not the current session)...\n",
		tui.Yellow, tui.Reset, window, tui.Cmd(id))
	if auditLog != nil {
		auditLog.LogTechniques(audit.EventCommandSent, entry.Peer, "persist verify-callback", id, persistTechniqueMITRE(entry.TechniqueID))
	}
	seen := newMeshCheckinSource(mesh, entry.Peer)
	verdict, verr := persist.VerifyCallback(context.Background(), ledger, id, window, seen)
	printVerifyCallbackVerdict(w, verdict, verr)
}

// printVerifyCallbackVerdict is Finding 12's second half: the check-in
// source is conservative by construction (meshCheckinSource's own doc —
// it can MISS a check-in and report Absent, and can never invent one), so
// a negative here is not proof the persistence does not work. The
// positive direction is not exempt either: meshCheckinSource's own doc
// states that an UNRELATED session sharing this exact fingerprint,
// connecting after the first poll, reads identically to a genuine
// check-in — "a positive result should still be read as 'likely', not
// cryptographically certain." Both caveats have to live where the
// operator actually reads the result, not only in a comment.
func printVerifyCallbackVerdict(w io.Writer, verdict persistwire.Verdict, err error) {
	if err != nil {
		printPersistErr(w, err)
		return
	}
	switch verdict {
	case persistwire.VerdictPresent:
		fmt.Fprintln(w, tui.Ok("callback observed — a NEW invocation matching this host's fingerprint checked in during the window. "+
			"Read this as LIKELY, not certain: an unrelated session that merely shares this exact fingerprint and connects "+
			"after the first poll would look identical to this check (see the weak-fingerprint note above, if one was printed)."))
	case persistwire.VerdictAbsent:
		fmt.Fprintln(w, tui.Warn("no callback observed in the window — this is NOT proof the persistence is broken. "+
			"The check-in source is conservative by construction: it can MISS a check-in that already happened "+
			"(it only recognises one it watched arrive AFTER this call started watching) and it can never invent "+
			"one that did not. A negative here may simply mean the trigger (reboot/timer/login) has not fired yet, "+
			"or fired before this call started. Treat this as unconfirmed, not disproven — retry with a longer "+
			"--window or once the trigger has had a real chance to fire."))
	default:
		fmt.Fprintln(w, tui.Warn("callback verdict unknown — the check could not be completed either way (see the error above, if any); this is not a negative result"))
	}
}

// ---------------------------------------------------------------------------
// legacy / implant-side passthrough — unchanged behaviour (Ruling R57).
// ---------------------------------------------------------------------------

// persistLegacyPeerCmd is the exact dispatch the old blanket `persist`
// case in repl.go used for every subcommand, generalised to the verbs
// that still want it: probe (read-only, unchanged — the spec is explicit
// that probing is read-only by design) and the rest of the implant's own
// verb set, kept because deleting them is plan-2 scope.
func persistLegacyPeerCmd(w io.Writer, mesh meshClient, peer string, args []string) {
	persistCmd := strings.TrimSpace("persist " + strings.Join(args, " "))
	fmt.Fprintf(w, "  %s⟳%s Running persist %s%s%s on %s...\n", tui.Yellow, tui.Reset, tui.Cyan, args[0], tui.Reset, tui.Peer(peer))
	if auditLog != nil {
		auditLog.Log(audit.EventCommandSent, peer, persistCmd, "")
	}
	cmdID, err := mesh.Send("send", peer, persistCmd)
	if err != nil {
		fmt.Fprintln(w, tui.Err(err.Error()))
		return
	}
	if cmdID == "" {
		return
	}
	resp, err := mesh.WaitAsync(cmdID, 30*time.Second)
	if err != nil {
		if err.Error() == "timeout" {
			fmt.Fprintf(w, "  %s[%s]%s Command sent. Output will appear asynchronously.\n", tui.Gray, cmdID, tui.Reset)
		} else {
			fmt.Fprintln(w, tui.Err(err.Error()))
		}
		return
	}
	if resp != "" {
		fmt.Fprintln(w, resp)
	}
}
