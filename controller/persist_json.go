package main

// The typed read path through /api/exec (Task 9, plan "Approaches,
// chosen 1 with one addition"). Reusing /api/exec for every persist verb
// means the card has no second server surface to keep in sync with this
// one — but pure reuse collides with proof item 10 the moment the card
// needs structured data: without a typed reply it would have to either
// duplicate pkg/persist's catalogue in JavaScript (the anti-goal) or
// scrape one out of command prose. `persist catalogue --json` and
// `persist ledger --json` are the one addition that resolves that
// without a second server surface: the verb's output travels THROUGH
// /api/exec, typed, and is independently useful typed in the terminal
// too.
//
// THE HAZARD THIS FILE EXISTS TO CLOSE. Every other verb in
// persist_ops.go prints through tui.* helpers that emit ANSI colour
// codes, and several print BEFORE the main body (printPersistDamage,
// weakFingerprintNote wrapped in tui.Warn). webText (graph.go) only
// strips ANSI; it does not rescue a body that has a banner line in
// front of the JSON. So on every --json path in this file, NOTHING may
// be written to the writer except the one json.Marshal'd object — no
// damage line, no weak-fingerprint warning, no section header. Every
// fact those lines would have carried on the human path instead travels
// INSIDE the struct: persistLedgerJSON.Damage (the *DamagedError this
// package never drops on any other verb — Ruling R16/R19/R20),
// persistHostJSON.WeakFingerprintNote (Ruling R111), and ProbeError (the
// probe's own refusal, Ruling R100).
//
// Every builder below (persistTechniqueToJSON, persistParamToJSON,
// persistEntryToJSON, persistDamageToJSON) is pure: a pkg/persist value
// in, a wire struct out, no writer, no I/O. Only persistCatalogueCmd and
// persistLedgerJSONCmd touch w, and each writes exactly once.
import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"sort"
	"strings"
	"time"

	"internal/sync-mesh/pkg/persist"
	"internal/sync-mesh/pkg/persistwire"
	"internal/sync-mesh/pkg/tui"
)

// ---------------------------------------------------------------------------
// catalogue wire shapes
// ---------------------------------------------------------------------------

// persistParamJSON is persist.Param on the wire. Secret is a SCHEMA flag
// the card needs to know not to render a value into something it sends
// back — it is never a value itself (see persistEntryJSON.Values' own
// doc for the guarantee that a Secret param's VALUE never reaches this
// file at all).
type persistParamJSON struct {
	Name      string   `json:"name"`
	Kind      string   `json:"kind"`
	Default   string   `json:"default"`
	Required  bool     `json:"required"`
	Randomize bool     `json:"randomize"`
	Secret    bool     `json:"secret"`
	Enum      []string `json:"enum,omitempty"`
	// Note is persist.Param.Note — one sentence the card renders under
	// the field for a param bound by an agreement no Kind can express
	// (the proxy families' library/payload/backup-suffix; see that
	// field's own doc comment). omitempty because most params have none,
	// and an empty string in the JSON would read as "there is a note and
	// it is blank".
	Note string `json:"note,omitempty"`
}

// persistRuleJSON is pkg/persist/opsec.go's RuleSummary on the wire.
// Present only when RuleSummaryFor says ok (a technique paired with a
// rule nobody has detonated against yet) — nil, never a zero struct,
// otherwise, so the card can tell "no paired rule" from "a rule with
// empty fields" without a second signal.
type persistRuleJSON struct {
	Path    string   `json:"path"`
	Title   string   `json:"title"`
	Level   string   `json:"level"`
	Covered string   `json:"covered"`
	Gaps    []string `json:"gaps,omitempty"`
}

// persistDetonationJSON is opsec.go's Detonation on the wire. Present
// whenever Evidence carries one, at TierMeasured or at TierPairedRule
// with nothing fired — the card needs both: "detonated, something
// fired" and "detonated, nothing fired" must not render identically to
// "never detonated" (decision C3).
type persistDetonationJSON struct {
	Stack string   `json:"stack"`
	RanAt string   `json:"ranAt"`
	Fired []string `json:"fired,omitempty"`
	Note  string   `json:"note"`
}

// persistTechniqueJSON is persist.Technique plus its own evidence
// (Tier/Rule/Detonation, from persist.EvidenceFor/RuleSummaryFor) —
// everything the catalogue column (Task 12) and the generated install
// form (Task 13) need, so neither has to re-derive anything the server
// already knows from a copy of the catalogue in JavaScript.
type persistTechniqueJSON struct {
	ID        string             `json:"id"`
	Platform  string             `json:"platform"`
	Family    string             `json:"family"`
	Scope     string             `json:"scope"`
	Kind      string             `json:"kind"`
	Risk      string             `json:"risk"`
	Detection string             `json:"detection"`
	Executor  string             `json:"executor"`
	BOF       string             `json:"bof"`
	MITRE     []string           `json:"mitre,omitempty"`
	Params    []persistParamJSON `json:"params"`

	Tier       string                 `json:"tier"`
	Rule       *persistRuleJSON       `json:"rule,omitempty"`
	Detonation *persistDetonationJSON `json:"detonation,omitempty"`
}

// persistProbedJSON is one `persist probe --wire` verdict, joined
// against the catalogue. Feasible is *bool, never bool (the plan's own
// three-state rule, Review Focus 3) — but the carrier of "not probed"
// is ROW ABSENCE, not a nil pointer: a probe reply is a complete
// verdict set (persistwire.ParseProbeReply's own doc) or it is refused
// outright, so there is never a partial reply to read a nil feasibility
// out of for one name while another gets a real value. Ruling R112
// keeps the pointer anyway, reserved for a future probe reply shape
// that reports an explicitly INDETERMINATE verdict for a name it does
// otherwise recognise — a different fact from "this name never
// appeared in the reply at all", which absence already covers. Today
// every element of Probed therefore has a non-nil Feasible; "not
// probed" for a given technique means "look it up in Probed by name and
// find nothing", never "find an entry with Feasible == nil". InCatalogue
// is what makes C2's one honest class visible: a probed technique the
// catalogue does not ship at all (crontab-user, xdg-autostart, rc-local,
// ssh-authorized on Linux today) is reported here with InCatalogue=false,
// never silently dropped — "the tool recommends techniques it cannot
// perform" is this plan's founding complaint, and hiding the mismatch
// would be the opposite of fixing it.
type persistProbedJSON struct {
	Name        string `json:"name"`
	Feasible    *bool  `json:"feasible"`
	Reason      string `json:"reason"`
	Risk        string `json:"risk"`
	InCatalogue bool   `json:"in_catalogue"`
}

// persistCatalogueJSON is persistCatalogueCmd's --json body — the WHOLE
// body; see this file's own header doc for why nothing else may share
// the writer. Peer echoes back whichever peer (possibly "") the probe
// was attempted against, so the card never has to track that
// separately. ProbeError is set, and Probed left EMPTY (never nil —
// review finding 5: `json:"probed"` has no omitempty, so a nil slice
// would serialise as `null` and a naive `data.probed.length` would
// throw), for every reason feasibility could not be established: no
// peer selected (decision 2 — Techniques is still fully populated), a
// dispatch failure, or a probe reply ParseProbeReply refused as
// incomplete (Ruling R100's version-skew path).
//
// PeerPlatform is final-review I-2/I-3's own fix: the SAME three-state
// answer persistwire.ParseProbeReply returns (a GOOS string, or "" for
// "the implant did not say" — ParseProbeReply's own doc), echoed onto
// the wire so the card never has to GUESS the peer's platform from
// node metadata the way the deleted pcPeerOS() used to (a client-side
// substring ladder on node.os/details.os — see that deleted function's
// final doc comment in the git history for the cost of guessing: it
// mis-filed every macOS peer under the Windows tab once already, and
// its closest sibling vncViewerOsToken has its own, separate history of
// shipping a Linux binary to a Mac for the identical reason). PeerPlatform
// is "" in EVERY case Probed is empty (no peer selected, a dispatch
// failure, or an unparseable reply) — there is nothing to name a
// platform FROM in those cases — and otherwise is exactly what
// ParseProbeReply returned, including "" for an older implant that
// predates the platform= line. The card's own job, given "", is to say
// "platform unknown" rather than default to any one tab (pcUnknownPlatformHeader).
type persistCatalogueJSON struct {
	Techniques   []persistTechniqueJSON `json:"techniques"`
	Probed       []persistProbedJSON    `json:"probed"`
	Peer         string                 `json:"peer"`
	PeerPlatform string                 `json:"peer_platform"`
	ProbeError   string                 `json:"probe_error"`
}

// ---------------------------------------------------------------------------
// ledger wire shapes
// ---------------------------------------------------------------------------

// persistArtefactJSON is ONE element of persist.Entry.Artefacts on the
// wire — the locator and the kind, and deliberately nothing else.
//
// Previous is left off because it is revert's own restore machinery in a
// per-family encoding, not a fact about the artefact that any reader of
// this view could use: shellProfilePrevious encodes existed + a hash of
// the file + the line this install INSERTED (explicitly never the file's
// prior content — see that type's own doc), and this family's
// vscodeExtIndexPrevious encodes existed + the index identity. A consumer
// would need each family's codec to read either one, and putting a hash of
// a third party's file on a browser surface buys nothing for it.
//
// PreviousExisted is left off because it answers nothing on its own here:
// both families above set it true unconditionally, so the question it
// looks like it answers ("can this row still be torn down?") is actually
// answered by persistEntryJSON.UnrestorableSlot — and only for the
// GOVERNING artefact, which is the same narrowing
// claimedArtefactIsUnrestorableSlot already has (it is asked about one
// locator). This list deliberately does not invent a per-element
// restorability flag that nothing in pkg/persist computes.

type persistArtefactJSON struct {
	Locator string `json:"locator"`
	Kind    string `json:"kind"`
}

// persistEntryJSON is one persist.Entry, projected for the record column
// (Task 14).
//
// Artefacts is EVERY artefact the entry carries, in apply's own order —
// design decision B7's deferred follow-up, landed by plan 2's task 7.
// Locator and Kind used to be the whole of this projection, read from
// Artefacts[0], and that was a complete rendering of every family that
// existed when it was written: each returns a ONE-element literal
// (`persistwire.Artefacts{{...}}` / `Artefacts{art}` in
// persist_apply_linux.go, persist_apply_dllproxy_windows.go and
// persist_apply_dylibproxy_darwin.go — checked, not assumed).
// The vscode-extension family emits TWO from one call — a KindSlot entry
// in extensions.json at [0] and the planted KindDiscrete directory at
// [1], in that fixed order (D1/C3) — so a view built from [0] alone named
// the index file and never once mentioned the directory `persist remove`
// has to delete. That is a half-truth on the operator's own teardown
// surface, which is why B7 named the gap rather than shipping it quietly
// and why this field, not a redefinition, closes it.
//
// Locator and Kind therefore keep their EXACT previous meaning: the
// GOVERNING artefact (Artefacts[0] — the one whose Kind drives
// pkg/persist/lifecycle_reconfigure.go's own slot/discrete branch, and
// the one claimedArtefactIsUnrestorableSlot is asked about below). They
// are Artefacts[0]'s own locator and kind, not a summary of the list and
// not a join of it. What reads them, measured rather than assumed: the
// card's pcRecordRow (static/graph.gohtml — `entry.locator`, now also the
// anchor the R106 caveat sentence names by value rather than as "the
// locator above", since a composite row renders more than one line), and
// nothing else in this tree. `persist ledger --json` has exactly one
// in-tree consumer, pcLoadRecord, and otherwise answers to operators and
// their scripts, for whom an added field is additive and a redefined one
// is not — which is why this closes B7's gap by adding.
//
// Values never carries a Secret param's value. Entry.Values is already
// guarded at the one place a row is written — refuseSecretValues, run by
// fileLedger.Add via CheckNewEntry (pkg/persist/ledger.go) AND by
// pkg/store/persistence.go's store-backed Add, so every write path is
// covered, not only the file one — so nothing this package reads back
// out of a Ledger.List/Get call can contain one either; this struct
// just carries whatever the ledger itself already refused to let in.
//
// Engagement is projected per entry, not only once at the top of
// persistLedgerJSON (review finding 3): List's own Filter treats an
// empty Filter.Engagement as "every engagement", so the ad-hoc case can
// hand back a MIXED list — rows from several engagements sharing one
// fingerprint — and without this field the card would have no way to
// even group a mixed list by the engagement each row actually belongs
// to, let alone warn about it.
type persistEntryJSON struct {
	ID          string `json:"id"`
	Engagement  string `json:"engagement,omitempty"`
	TechniqueID string `json:"technique_id"`
	Family      string `json:"family"`
	State       string `json:"state"`
	Locator     string `json:"locator,omitempty"`
	InstalledAt string `json:"installed_at,omitempty"`
	InstalledBy string `json:"installed_by,omitempty"`
	VerifiedAt  string `json:"verified_at,omitempty"`
	RemovedAt   string `json:"removed_at,omitempty"`
	Kind        string `json:"kind,omitempty"`

	// Artefacts is every artefact, in apply's own order; see this struct's
	// own doc for why it exists beside Locator/Kind rather than instead of
	// them. omitempty: an entry with no artefacts at all (an intent row
	// that never installed) has nothing to list, and `[]` in the JSON
	// would read as "artefacts were recorded and there are none of them".
	Artefacts []persistArtefactJSON `json:"artefacts,omitempty"`

	Values map[string]string `json:"values,omitempty"`

	// ForeignToSelectedPeer is a COURTESY flag only — decision 3. It is
	// computed here, server-side, from the row's own Fingerprint against
	// the selected peer's, precisely so the card's disable-on-foreign-row
	// behaviour (Task 14) never has to re-derive a safety-adjacent fact in
	// JavaScript. It is NOT the guard: persist.ErrWrongHost's own lifecycle
	// refusal (Task 4) is what actually stops a cross-host remove/reconfigure
	// even if this flag were wrong, stale, or ignored.
	//
	// *bool, never bool (review finding 1): the comparison has the SAME
	// three states persistProbedJSON.Feasible does — "foreign", "not
	// foreign", and "could not be compared at all" (no peer selected,
	// or the selected peer's fingerprint could not be resolved) — and a
	// plain bool can only ever say false for the third state, which
	// reads identically to a genuine "not foreign". nil is that third
	// state; persistLedgerJSON's own SelectedFingerprint/
	// SelectedFingerprintError/HostScoped say WHY. A courtesy flag that
	// silently collapses to "safe" on exactly the inputs that make it
	// meaningless is worse than no flag — Review Focus 6's own naming
	// of the direction that matters.
	ForeignToSelectedPeer *bool `json:"foreign_to_selected_peer"`

	// UnrestorableSlot is Ruling R106's row half, added by Task 14's own
	// review (R118): a claimed KindSlot artefact — discover found the
	// FILE, not the line, so shellProfileFamily.revert fails at decode
	// and removeEntry reports the row stranded; the operator must remove
	// the line by hand at Locator. Review finding 3 is why this is NOT
	// `Kind == "slot"` projected straight through: Kind alone is true for
	// a HEALTHY installed slot row too (Previous recorded at install
	// time, reverts normally), and claimedArtefactIsUnrestorableSlot's
	// own doc says printing R106's sentence for THAT row "would be the
	// opposite error the dispatch forbids." This reuses that EXACT
	// function — the same one `persist adopt`'s own completion message
	// already calls — rather than writing a second copy of its
	// condition, so the two call sites cannot drift from each other.
	UnrestorableSlot bool `json:"unrestorable_slot"`
}

// persistHostJSON groups persistEntryJSON rows that share one
// fingerprint — one real host, by the ledger's own addressing (Entry's
// own doc: the fingerprint, not the peer, is what survives a rename).
// Target/Peer are the first entry's own values in that group: Peer is
// not last-seen (Entry.Peer's own doc) and Target can differ if a host
// was renamed between installs, so "the first row's own account" is the
// same honest, non-authoritative label the human ledger listing already
// shows per entry — just hoisted once per host group here instead of
// repeated on every row.
type persistHostJSON struct {
	Fingerprint string `json:"fingerprint"`
	Target      string `json:"target,omitempty"`
	Peer        string `json:"peer,omitempty"`

	// WeakFingerprintNote is Ruling R111: weakFingerprintNote(fp),
	// rendered into the struct instead of printed through tui.Warn, which
	// this --json path may never do (see this file's header doc). Empty
	// when the fingerprint rests on a machine-id or a primary MAC — a
	// discriminating basis — and non-empty otherwise, naming the weaker
	// basis it rests on instead, exactly as the human ledger listing
	// already says per row via printPersistEntry.
	WeakFingerprintNote string `json:"weak_fingerprint_note,omitempty"`

	Entries []persistEntryJSON `json:"entries"`
}

// persistLedgerJSON is persistLedgerCmd's --json body.
//
// Error (review finding 2) keeps this struct the ONLY shape a failure
// on this path ever answers with — never the off-contract
// {"error": "..."} writePersistJSONError used to write, which a
// consumer unmarshalling THIS struct would read as a perfectly normal,
// empty, undamaged ledger (hosts:null, damage:null, backend:"") and
// render as "nothing recorded" for a ledger that in fact could not be
// read at all — the false-negative direction this whole plan exists to
// close, reproduced by the error path of the very file meant to close
// it. Damage/DamagePath/Backend are still populated on the SelectLedger-
// succeeded-but-List-failed path, because a damaged ledger is still a
// usable one (Finding 2 / Ruling R16) even when this particular read
// failed.
//
// Damage is the house convention for *persist.DamagedError applied to
// this wire shape: a damaged ledger is still a usable one, so every
// unreadable row is named here rather than the whole report being
// dropped because this path cannot print printPersistDamage's prose.
// DamagePath (review finding 6) is DamagedError.Path itself: Damage's
// own per-row strings only carry a Backend/Path prefix in the
// SelectLedger union case (its own tagged() helper) — a single-backend
// OpenFileLedger's own Unreadable rows carry neither, so without this
// field the common ad-hoc, no-store case names a row and a reason but
// never the file to go fix, where printPersistDamage's header always
// does.
//
// Backend names which ledger backend (persist.BackendStore or
// persist.BackendFile) new records would go to, from SelectLedger's own
// third return value.
//
// Engagement/SelectedFingerprint/SelectedFingerprintError/HostScoped
// (review findings 1 and 3) carry the resolution outcomes the human
// path shouts in prose (persist_ops.go's own "no active engagement" and
// "could not read host facts"/"no host fact was available" notices,
// persistLedgerCmd) and this --json path cannot: Engagement is "" when
// ad-hoc (List's own Filter treats that as "every engagement", so the
// result CAN be a mixed list — see persistEntryJSON.Engagement).
// HostScoped is true only when the selected peer's fingerprint actually
// narrowed filter.Fingerprint (i.e. !all and the fingerprint resolved);
// SelectedFingerprint is that fingerprint when it resolved ("" when no
// peer was selected or it did not); SelectedFingerprintError names WHY
// it did not, distinguishing "could not read host facts at all" from
// "host facts came back but nothing in them could be fingerprinted" —
// the same two sub-cases persist_ops.go:1413-1422 already distinguishes
// for the human reader.
type persistLedgerJSON struct {
	Hosts      []persistHostJSON `json:"hosts"`
	Damage     []string          `json:"damage,omitempty"`
	DamagePath string            `json:"damage_path,omitempty"`
	Backend    string            `json:"backend,omitempty"`
	Error      string            `json:"error,omitempty"`

	Engagement               string `json:"engagement,omitempty"`
	SelectedFingerprint      string `json:"selected_fingerprint,omitempty"`
	SelectedFingerprintError string `json:"selected_fingerprint_error,omitempty"`
	HostScoped               bool   `json:"host_scoped"`
}

// ---------------------------------------------------------------------------
// pure builders — persist.* value in, wire struct out, no I/O.
// ---------------------------------------------------------------------------

func persistParamToJSON(p persist.Param) persistParamJSON {
	return persistParamJSON{
		Name:      p.Name,
		Kind:      string(p.Kind),
		Default:   p.Default,
		Required:  p.Required,
		Randomize: p.Randomize,
		Secret:    p.Secret,
		Enum:      append([]string(nil), p.Enum...),
		Note:      p.Note,
	}
}

// persistTechniqueToJSON projects t plus its own evidence
// (persist.EvidenceFor) and, when one exists, its paired rule's summary
// (persist.RuleSummaryFor) — the technique and the two facts about it
// that live in separate pkg/persist files, joined here once so neither
// consumer (the catalogue column, the generated form) has to make two
// lookups and reassemble them itself.
func persistTechniqueToJSON(t persist.Technique) persistTechniqueJSON {
	params := make([]persistParamJSON, len(t.Params))
	for i, p := range t.Params {
		params[i] = persistParamToJSON(p)
	}
	ev := persist.EvidenceFor(t.ID)
	out := persistTechniqueJSON{
		ID:        t.ID,
		Platform:  string(t.Platform),
		Family:    string(t.Family),
		Scope:     string(t.Scope),
		Kind:      string(t.Kind),
		Risk:      t.Risk,
		Detection: t.Detection,
		Executor:  t.Executor,
		BOF:       t.BOF,
		MITRE:     append([]string(nil), t.MITRE...),
		Params:    params,
		Tier:      string(ev.Tier),
	}
	if ev.Detonation != nil {
		out.Detonation = &persistDetonationJSON{
			Stack: ev.Detonation.Stack,
			RanAt: ev.Detonation.RanAt,
			Fired: append([]string(nil), ev.Detonation.Fired...),
			Note:  ev.Detonation.Note,
		}
	}
	if rs, ok := persist.RuleSummaryFor(t.ID); ok {
		out.Rule = &persistRuleJSON{
			Path:    rs.Path,
			Title:   rs.Title,
			Level:   rs.Level,
			Covered: rs.Covered,
			Gaps:    append([]string(nil), rs.Gaps...),
		}
	}
	return out
}

// persistEntryToJSON projects e. selectedFP is the selected peer's own
// fingerprint ("" when no peer is selected or it could not be
// resolved); ForeignToSelectedPeer is nil in that case (review finding
// 1 — there is nothing to compare against, which is a different fact
// from "compared and found not foreign"), and otherwise set to whether
// e's own Fingerprint differs from selectedFP.
func persistEntryToJSON(e persist.Entry, selectedFP string) persistEntryJSON {
	out := persistEntryJSON{
		ID:          e.ID,
		Engagement:  e.Engagement,
		TechniqueID: e.TechniqueID,
		Family:      string(e.Family),
		State:       string(e.State),
		InstalledBy: e.InstalledBy,
		// maps.Clone, not a bare reference (review finding 7): every
		// other reference field below is defensively copied
		// (append([]string(nil), …) in persistParamToJSON/
		// persistTechniqueToJSON); a caller holding this Entry could
		// otherwise mutate e.Values through what looks like an
		// independent wire struct.
		Values: maps.Clone(e.Values),
	}
	if selectedFP != "" {
		foreign := e.Fingerprint != selectedFP
		out.ForeignToSelectedPeer = &foreign
	}
	if !e.InstalledAt.IsZero() {
		out.InstalledAt = e.InstalledAt.Format(time.RFC3339)
	}
	if !e.VerifiedAt.IsZero() {
		out.VerifiedAt = e.VerifiedAt.Format(time.RFC3339)
	}
	if !e.RemovedAt.IsZero() {
		out.RemovedAt = e.RemovedAt.Format(time.RFC3339)
	}
	if len(e.Artefacts) > 0 {
		// Every artefact, in apply's own order (B7's follow-up): a family
		// that writes two must not be rendered as if it wrote one. The
		// loop is unconditional rather than "only when len > 1" so that
		// the shape a consumer reads never depends on how many artefacts
		// a particular family happens to emit.
		out.Artefacts = make([]persistArtefactJSON, len(e.Artefacts))
		for i, a := range e.Artefacts {
			out.Artefacts[i] = persistArtefactJSON{Locator: a.Locator, Kind: string(a.Kind)}
		}
		// Locator/Kind are the GOVERNING artefact's own, unchanged — see
		// this struct's doc. Artefacts[0] is that artefact for every
		// family: the single one where there is only one, and the slot
		// element where this catalogue's one composite family puts it
		// first on purpose (D1/C3).
		out.Locator = e.Artefacts[0].Locator
		out.Kind = string(e.Artefacts[0].Kind)
		// claimedArtefactIsUnrestorableSlot (persist_ops.go) is the SAME
		// function persistAdoptCmd's own completion message calls — Ruling
		// R108's provenance gate (PreviousExisted true, Previous empty),
		// not Kind alone, narrowed per family by
		// persist.FamilyRestoresAdoptedSlot (plan 2, task 5). Called here
		// with this entry's own first artefact's Locator, matching that
		// function's own "match by locator inside Entry.Artefacts"
		// contract — and deliberately still with [0] only, so that adding
		// Artefacts above changed nothing about what this flag means for
		// any family: it is the GOVERNING artefact's restorability, the
		// same question `persist adopt`'s own sentence answers.
		out.UnrestorableSlot = claimedArtefactIsUnrestorableSlot(e, e.Artefacts[0].Locator)
	}
	return out
}

// persistDamageToJSON renders *persist.DamagedError's rows the same way
// its own Error() does, per row, as one string each — the house
// convention (printPersistDamage) applied to a shape this --json path
// can carry instead of printing. nil in, nil out: "no damage" must stay
// absent from the wire (omitempty), not an empty-but-present array that
// a consumer could mistake for "damage was checked and found none" vs.
// "damage was never checked" — SelectLedger's damage is always checked
// on this path, so the two would not actually differ here, but nil-in
// nil-out keeps this function honest about doing nothing to a nil input
// rather than synthesizing a value for it.
func persistDamageToJSON(damage *persist.DamagedError) []string {
	if damage == nil {
		return nil
	}
	out := make([]string, len(damage.Rows))
	for i, r := range damage.Rows {
		id := r.ID
		if id == "" {
			id = "(no readable id)"
		}
		if r.Backend != "" {
			out[i] = fmt.Sprintf("%s ledger %s, row %d, id %s: %s", r.Backend, r.Path, r.Index, id, r.Reason)
			continue
		}
		out[i] = fmt.Sprintf("row %d, id %s: %s", r.Index, id, r.Reason)
	}
	return out
}

// ---------------------------------------------------------------------------
// writer — the ONE place either --json path in this file touches w.
// ---------------------------------------------------------------------------

// writePersistJSON writes exactly one JSON object to w and nothing else.
// An encode failure (unreachable for the fixed, all-marshalable shapes
// above short of a future field type this file does not use today —
// a channel, a func) still answers with a JSON object rather than
// falling back to any prose: the one rule this whole file exists to
// keep is that the --json path never mixes the two.
func writePersistJSON(w io.Writer, v interface{}) {
	if err := json.NewEncoder(w).Encode(v); err != nil {
		fmt.Fprintf(w, `{"error":%q}`+"\n", err.Error())
	}
}

// ---------------------------------------------------------------------------
// persist catalogue
// ---------------------------------------------------------------------------

// knownTechniqueIDsForPlatform is final-review I-2's own fix:
// buildPersistCatalogueJSON used to build `known` from the WHOLE
// catalogue, unfiltered — persist_probe_darwin.go probes a technique
// named "zshrc" (its own comment: "Shell rc (~/.zshrc default on modern
// macOS)"), and persist.Catalogue()'s own "zshrc" entry is
// Platform: PlatformLinux. The two are unrelated techniques that happen
// to share a name, but the unscoped map could not tell them apart: a
// darwin peer's own "zshrc" probe line matched the Linux-only entry's ID
// string and came back InCatalogue=true — which then vanishes from the
// card entirely (pcRenderCatalogue filters Techniques to the active
// platform tab, where zshrc's own platform never matches "darwin", AND
// filters the uncatalogued list to !in_catalogue, which a false "true"
// excludes from both).
//
// platform == "" is the THIRD state (persistwire.ParseProbeReply's own
// doc: "the implant did not say", not a fourth platform) — an implant
// built before the platform= line existed. There is nothing to scope BY
// in that case, so this falls back to the UNFILTERED whole catalogue:
// the exact pre-fix behaviour, kept ONLY for the one case this fix
// cannot improve on (the peer never told us which platform it is), not
// extended to the case this fix exists to close (a KNOWN, wrong-matched
// platform). The alternative — an empty map whenever platform is
// unknown — would be MORE wrong, not less: it would mark EVERY
// technique a genuinely-current, otherwise-unmodified older implant
// reports as uncatalogued, turning "we cannot scope this" into "this
// build has nothing", a claim the populated catalogue above already
// falsifies.
func knownTechniqueIDsForPlatform(techs []persist.Technique, platform string) map[string]bool {
	known := make(map[string]bool, len(techs))
	for _, t := range techs {
		if platform != "" && string(t.Platform) != platform {
			continue
		}
		known[t.ID] = true
	}
	return known
}

// buildPersistCatalogueJSON is persistCatalogueCmd's pure half: no
// writer, so the probe-dispatch-and-parse logic below is exercised the
// same way every other mesh adapter in this package is, with a scripted
// fakeMesh and no writer at all.
//
// Decision 2 (Review Focus 2, Ruling R57): with peer == "", Techniques
// is already fully populated by the time this check runs, and this
// function returns immediately with ProbeError saying a peer is needed
// — it never refuses the WHOLE catalogue for lack of one.
//
// The probe itself is `persist probe --wire` dispatched through the
// exact mesh path every other adapter in persist.go uses
// (dispatchPeerCommand, at the house meshDispatchTimeout), parsed with
// persistwire.ParseProbeReply. That parser is deliberately stricter than
// its siblings (its own doc: "a probe reply is a COMPLETE verdict set");
// ok == false here — a dispatch error, or a reply that is not a
// complete verdict set (an old rascal still answering in prose, Ruling
// R100) — leaves Probed empty and ProbeError set, which is what a
// caller reads as "every technique's feasibility is, correctly, not
// probed" (Review Focus 3): there is no reply to read a partial
// verdict out of, so nothing here is guessed.
//
// PeerPlatform (final-review I-2/I-3) is whatever ParseProbeReply
// returned alongside the verdict set — including "" for an older
// implant with no platform= line — and `known` is scoped to it via
// knownTechniqueIDsForPlatform, so InCatalogue answers the question
// "does THIS peer's own platform catalogue ship this technique",
// never "does the ID string appear anywhere in the whole catalogue".
func buildPersistCatalogueJSON(mesh meshClient, peer string) persistCatalogueJSON {
	techs := persist.Catalogue()
	out := persistCatalogueJSON{
		Techniques: make([]persistTechniqueJSON, len(techs)),
		// Probed starts as a non-nil, empty slice rather than letting
		// it default to nil — review finding 5: json:"probed" has no
		// omitempty, so a nil slice serialises as the JSON literal
		// null, and a naive `data.probed.length` on the no-peer path
		// (Review Focus 2's own case) would throw. Every return below
		// that does not reach the probe either overwrites this with a
		// real, populated slice or leaves it exactly as this empty one.
		Probed: []persistProbedJSON{},
		Peer:   peer,
	}
	for i, t := range techs {
		out.Techniques[i] = persistTechniqueToJSON(t)
	}

	if peer == "" {
		out.ProbeError = "no peer selected — feasibility is unprobed; select a peer to probe it (the catalogue above does not need one)"
		return out
	}

	reply, err := dispatchPeerCommand(mesh, peer, "persist probe --wire", meshDispatchTimeout)
	if err != nil {
		out.ProbeError = err.Error()
		return out
	}
	platform, lines, ok := persistwire.ParseProbeReply(reply)
	if !ok {
		out.ProbeError = fmt.Sprintf("persist probe --wire reply from %s did not parse as a complete verdict set — feasibility is unprobed for every technique: %q", peer, reply)
		return out
	}
	out.PeerPlatform = platform
	known := knownTechniqueIDsForPlatform(techs, platform)
	out.Probed = make([]persistProbedJSON, len(lines))
	for i, l := range lines {
		feasible := l.Feasible
		out.Probed[i] = persistProbedJSON{
			Name:        l.Name,
			Feasible:    &feasible,
			Reason:      l.Reason,
			Risk:        l.Risk,
			InCatalogue: known[l.Name],
		}
	}
	return out
}

// persistCatalogueHumanListing renders one line per catalogue
// technique, sorted by ID, naming its evidence tier alongside it —
// review finding 10: printPersistUsage's own catalogue line promises
// "every technique + its evidence tier" for BOTH paths, and the
// non-`--json` listing used to keep only the ID half of that promise
// (persistCatalogueList's bare, comma-joined ID string, unchanged and
// still used by printPersistUsage's OWN summary line and
// persistInstallCmd's usage branch, which make no tier promise). This
// function is the dedicated rendering that actually keeps it, built
// from persist.EvidenceFor — the same call buildPersistCatalogueJSON
// makes — so the two paths cannot name a different tier for the same
// technique. Live feasibility (the --json path's other half, which
// needs a peer and a probe dispatch) is deliberately NOT reproduced
// here in prose: the usage line's own wording reserves that to --json.
func persistCatalogueHumanListing() string {
	techs := persist.Catalogue()
	sort.Slice(techs, func(i, j int) bool { return techs[i].ID < techs[j].ID })
	width := 0
	for _, t := range techs {
		if len(t.ID) > width {
			width = len(t.ID)
		}
	}
	var b strings.Builder
	for i, t := range techs {
		if i > 0 {
			b.WriteByte('\n')
		}
		fmt.Fprintf(&b, "  %-*s [%s]", width, t.ID, persist.EvidenceFor(t.ID).Tier)
	}
	return b.String()
}

// persistCatalogueCmd is the `persist catalogue` verb. Without --json it
// lists every technique with its evidence tier (persistCatalogueHumanListing)
// — the same two facts printPersistUsage's own catalogue line promises
// for this verb (review finding 10: an earlier version of this branch
// printed only persistCatalogueList's bare ID line, which did not keep
// that promise). With --json it emits exactly one JSON object and
// NOTHING else: no banner, no prose, matching writePersistJSON's own
// contract, which is this file's whole reason for existing — see the
// file header for the hazard this closes.
func persistCatalogueCmd(w io.Writer, mesh meshClient, peer string, args []string) {
	flags, _ := persistFlags(args)
	if !persistFlagBool(flags, flagJSON) {
		fmt.Fprintln(w, tui.Gray+"catalogue (id, evidence tier):"+tui.Reset)
		fmt.Fprintln(w, persistCatalogueHumanListing())
		return
	}
	writePersistJSON(w, buildPersistCatalogueJSON(mesh, peer))
}

// ---------------------------------------------------------------------------
// persist ledger --json
// ---------------------------------------------------------------------------

// persistLedgerJSONCmd is persistLedgerCmd's --json branch. It mirrors
// the human path's own filter logic (Filter{Engagement: eng}, narrowed
// to the selected peer's fingerprint unless all is set — Ruling R57,
// peer optional either way) but prints NONE of the prose that path uses
// to say so: no "no active engagement" notice, no "could not read host
// facts" warning, no printPersistDamage, no weakFingerprintNote wrapped
// in tui.Warn. Every fact those lines carried travels in the struct
// instead (persistLedgerJSON.Damage/DamagePath/Engagement/
// SelectedFingerprint/SelectedFingerprintError/HostScoped,
// persistHostJSON.WeakFingerprintNote, persistEntryJSON.Engagement) —
// see this file's own header doc, and persistLedgerJSON's own doc, for
// why that split exists at all.
//
// selectedFP resolution (review finding 1) distinguishes the SAME two
// sub-cases the human path's own two warnings do
// (persist_ops.go:1413-1422): a peer whose host facts could not be
// read at all (selectedFingerprintError names the dispatch/read
// failure) versus one whose facts came back but contained nothing
// fingerprintable (selectedFingerprintError says so explicitly, a
// different fact from the first). Either sub-case — or peer == "" —
// leaves selectedFP empty, filter.Fingerprint unset (never narrowed:
// shown unscoped rather than refused, Ruling R57), hostScoped false,
// and every row's ForeignToSelectedPeer nil rather than false: there
// is nothing to compare against, and a plain false here would be the
// exact silent-widen Review Focus 6 names — the courtesy disable
// disabling nothing while rendering a genuinely foreign row as safe.
func persistLedgerJSONCmd(w io.Writer, mesh meshClient, peer string, all bool) {
	db, dbDamage, dbErr := persistDBArgs()
	ledger, damage, backend, err := persist.SelectLedger(db, dbDamage, dbErr, openFilePersistLedger)
	if err != nil {
		// Review finding 2: answer WITH the pinned shape, carrying the
		// failure in its own Error field — never the off-contract
		// {"error": "..."} object a consumer unmarshalling
		// persistLedgerJSON would silently misread as an empty,
		// undamaged, clean ledger (hosts:null, damage:null) instead of
		// a ledger that could not be opened at all. Hosts is seeded
		// non-nil (review round 2, minor 2 — the SAME null-vs-[]
		// hazard finding 5 closed for Probed, reopened here): there
		// genuinely is no ledger to read rows from on this path, but
		// "none" must still be the JSON literal [], never null, or
		// data.hosts.length throws on this failure path exactly as it
		// would have on Probed's.
		writePersistJSON(w, persistLedgerJSON{Error: err.Error(), Hosts: []persistHostJSON{}})
		return
	}

	var selectedFP, selectedFPErr string
	if peer != "" {
		facts, ferr := gatherHostFacts(mesh, peer)
		switch {
		case ferr != nil:
			selectedFPErr = "could not read host facts for " + peer + ": " + ferr.Error()
		case persist.Fingerprint(facts) == "":
			selectedFPErr = "no host fact was available to fingerprint " + peer
		default:
			selectedFP = persist.Fingerprint(facts)
		}
	}

	eng := getActiveEngagement()
	filter := persist.Filter{Engagement: eng}
	hostScoped := !all && selectedFP != ""
	if hostScoped {
		filter.Fingerprint = selectedFP
	}

	entries, lerr := ledger.List(filter)
	if lerr != nil {
		// Same reasoning as the SelectLedger failure above, but this
		// failure happens AFTER a usable ledger was already in hand —
		// damage already known about that ledger must not be dropped
		// just because THIS read also failed (the house convention
		// for *DamagedError, applied even on the error path). Review
		// round 2, minor 1: eng/selectedFP/selectedFPErr/hostScoped
		// are ALL already resolved by this point (above) and were
		// being dropped here — the same shape finding 2 named, one
		// field over. Worse than a silent drop for HostScoped
		// specifically: without this fix, the zero value (false) was
		// emitted on the wire with no omitempty (persistLedgerJSON's
		// own json tag), an AFFIRMATIVE "host_scoped":false that could
		// be untrue on a path where filter.Fingerprint had, in fact,
		// already narrowed — a false claim on a field three later
		// tasks read, not merely a missing one. Hosts is seeded
		// non-nil for the same reason as the branch above.
		writePersistJSON(w, persistLedgerJSON{
			Error:                    lerr.Error(),
			Damage:                   persistDamageToJSON(damage),
			DamagePath:               damagedErrorPath(damage),
			Backend:                  backend,
			Hosts:                    []persistHostJSON{},
			Engagement:               eng,
			SelectedFingerprint:      selectedFP,
			SelectedFingerprintError: selectedFPErr,
			HostScoped:               hostScoped,
		})
		return
	}

	out := persistLedgerJSON{
		Backend:                  backend,
		Damage:                   persistDamageToJSON(damage),
		DamagePath:               damagedErrorPath(damage),
		Engagement:               eng,
		SelectedFingerprint:      selectedFP,
		SelectedFingerprintError: selectedFPErr,
		HostScoped:               hostScoped,
	}
	hosts := map[string]*persistHostJSON{}
	var order []string
	for _, e := range entries {
		h, seen := hosts[e.Fingerprint]
		if !seen {
			h = &persistHostJSON{
				Fingerprint:         e.Fingerprint,
				Target:              e.Target,
				Peer:                e.Peer,
				WeakFingerprintNote: weakFingerprintNote(e.Fingerprint),
			}
			hosts[e.Fingerprint] = h
			order = append(order, e.Fingerprint)
		}
		h.Entries = append(h.Entries, persistEntryToJSON(e, selectedFP))
	}
	// make(..., len(order)) is non-nil even when order is nil (zero
	// rows): len(nil) == 0, and make with a non-negative length never
	// returns nil — so a ledger with no rows at all already serialises
	// Hosts as [], never null, with no extra seeding needed on this
	// success path (review round 2, minor 2's own "decide whether the
	// success path also needs it" — it does not, and this is why).
	out.Hosts = make([]persistHostJSON, len(order))
	for i, fp := range order {
		out.Hosts[i] = *hosts[fp]
	}

	writePersistJSON(w, out)
}

// damagedErrorPath is DamagedError.Path, nil-safe — review finding 6:
// persistDamageToJSON's own per-row strings only carry a Backend/Path
// prefix in SelectLedger's union case (its tagged() helper); a single-
// backend OpenFileLedger's own Unreadable rows carry neither, so
// without this the common ad-hoc, no-store case named a row and a
// reason but never the file to go fix — where printPersistDamage's own
// header line always does.
func damagedErrorPath(damage *persist.DamagedError) string {
	if damage == nil {
		return ""
	}
	return damage.Path
}
