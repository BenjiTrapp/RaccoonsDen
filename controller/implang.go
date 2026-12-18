package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"internal/sync-mesh/pkg/engagement"
)

// THE ONE THING THIS FEATURE PUTS ON DISK, AND WHY IT HOLDS NO PEER ID.
//
// The topology language chip needs to know which implementation a mesh peer
// runs. It learns that by matching the `SelfSHA256` line of an `info` reply the
// console already caused against a ledger of what this console built. The
// ledger is the persistent half; everything keyed on a PEER lives in RAM and is
// gone when the controller stops.
//
// That split is the whole design, and it was not the first one. The first draft
// persisted three layers, two of them keyed on peer IDs. Three adversarial
// reviews (2026-12-09) took it apart:
//
//   - `peerBinaryHashes` (bluecheck.go:53-56) is the controller's existing
//     peer → SHA-256 map and it is deliberately RAM-only. A persisted version
//     would have been the first durable peerID → implant-hash → timestamp table
//     on the operator's box, joinable with bluecheck.json (hash → VT verdict)
//     and audit.jsonl (peer → when) into exactly the attribution table this
//     project avoids by keeping that map in memory.
//   - pkg/engagement/close.go:103-116 tars the WHOLE engagement tree into
//     archives/<name>-<stamp>.tar.gz as plain gzip, clearing only armory/. So
//     engagement-scoping does not bound such a file's lifetime, and the scoping
//     bought none of the OPSEC it was justified with.
//
// What is left here is hash-keyed and peer-free: the same data class as
// bluecheck.json, which already sits at the engagement root, already migrates
// into the encrypted store (pkg/store/migrate.go:47) and already appears in the
// engagement report as IOCs. That is why this file lives beside it and not
// under notes/ — notes/ is operator prose and the target of pkg/engsync's
// Tier-2 notes CRDT.
//
// READ THROUGH, NO IN-MEMORY COPY. Every reader loads the file. That is the
// largest simplification the small form buys: no load hook in
// initEngagementState, no flush in switchEngagement, no snapshot that can
// outlive the engagement it came from, and no question about a row recorded
// while no engagement was open. The peer-notes pattern needs all four
// (engagement.go:321, :356, :382, main.go:746-757) because an operator types a
// note and must see it again immediately; a ledger read once per poll of a file
// with a few hundred rows does not.

const (
	buildLangVersion  = 1
	buildLangFileName = "buildlang.json"
)

// langMu guards this feature's RAM maps and serialises the ledger's
// read-modify-write. One lock for all of it, for the reason adsightings.go:40
// already records about a side effect of this shape: "two details panels opened
// together could both see the domain as new and write two audit lines for one
// domain."
var langMu sync.RWMutex

// buildLangEntry is one ledger row: an artefact this console built, and the
// language it was built in.
type buildLangEntry struct {
	Lang     string `json:"lang"`
	At       string `json:"at"`
	Artifact string `json:"artifact,omitempty"`
}

// buildLangFile is the on-disk shape. Rows are kept RAW on the write path so a
// row written by a newer controller is handed back byte for byte instead of
// being re-marshalled through this version's struct, which would silently drop
// every field this version does not know. Two operators can share an engagement
// tree on different builds — adoptEngagement (engagement.go:266-293)
// materialises another operator's engagement locally and activates it.
type buildLangFile struct {
	V      int                        `json:"v"`
	Builds map[string]json.RawMessage `json:"builds"`
}

// validLang is the allowlist. "" is deliberately absent even though
// buildapi.go's validateLanguage accepts it as the Go path: the ledger stores a
// RESOLVED language, and the caller normalises with orGo() first. An
// unvalidated language reaching the mascot picker is the cheapest possible way
// to draw a wrong chip, which the design calls a failure.
func validLang(s string) bool { return s == "go" || s == "rust" }

// How a mark was learned. These two words are the provenance the tooltip shows
// and the closed set its guard compares against — a test that matched prose
// instead would either fire on a legitimate rewording or be a tautology, which
// is the trap this branch has hit five times
// (scripts/rust_stage_contract_test.go:354-360).
const (
	howOperator = "operator"
	howBuild    = "build"
)

// implMark is the resolved answer for one peer. The ZERO VALUE means "not
// learned" and must draw nothing: goal 3 of the design is that a peer the
// console has not learned about wears nothing, never a guess.
//
// At is carried only for a build mark, from the ledger row. An operator's claim
// has no timestamp because the operator layer is RAM-only and session-scoped —
// its age is bounded by the controller's uptime.
type implMark struct {
	Lang string `json:"lang"`
	How  string `json:"how"`
	At   string `json:"at,omitempty"`
}

// THE RAM HALF. Both maps are guarded by langMu and neither is ever persisted.
//
// peerSelfHash maps a peer ID → the LAST OBSERVED SelfSHA256, filled from the
// `info` replies the console already causes. It is deliberately NOT
// bluecheck.go's peerBinaryHashes: that map is the targeting set for
// runAutoRepair, which pushes a binary plus `morph` to every match
// (bluecheck.go:246, :258), and it is filled from exactly one place — the
// explicit `bluecheck inventory` verb. Writing it from a page render would
// enroll every peer the operator merely LOOKED AT as an unconsented push
// target. This feature reads that map and never writes it.
//
// operatorLang maps a peer ID → the operator's own claim. Session-scoped: the
// control that sets it says so, rather than reporting a save that did not
// happen (which is what setPeerNote does, main.go:739-763).
//
// Neither is cleared on an engagement switch. They describe which peers are
// live on the mesh right now, which a switch does not change, and
// peerBinaryHashes is not cleared there either.
var (
	peerSelfHash = map[string]string{}
	operatorLang = map[string]string{}
)

// recordArtefactLanguage files a finished artefact's language in the ledger, or
// tells the operator why it did not.
//
// IT MAY NOT BE SILENT about a stageless build it skipped. The pattern this
// otherwise copies persists nothing without an engagement and says nothing
// about it (setPeerNote, main.go:739-763, reports "Note saved" either way);
// here that would make the chip look broken rather than scoped. It also may not
// complain about a build where silence is CORRECT — a non-stageless mode — or
// the one line that matters gets lost among lines that do not.
func recordArtefactLanguage(req *buildRequest, outPath, sha string, emit func(buildEvent)) {
	if req == nil || emit == nil {
		return
	}
	// Only the mode whose artefact IS the implant. A staged or nim-loader EXE is
	// itself a running peer whose hash would chip under the language it was
	// BUILT with, not the language of the core it later hosts.
	if req.Mode != modeStagelessName {
		return
	}

	active := getActiveEngagement()
	switch {
	case req.Engagement == "":
		emit(buildEvent{Type: "log", Line: "[*] build language not recorded for the topology chip: " +
			"no engagement was open when this build started"})
		return
	case req.Engagement != active && active == "":
		emit(buildEvent{Type: "log", Line: fmt.Sprintf("[*] build language not recorded for the topology chip: "+
			"this build started under engagement %q and none is active now", req.Engagement)})
		return
	case req.Engagement != active:
		emit(buildEvent{Type: "log", Line: fmt.Sprintf("[*] build language not recorded for the topology chip: "+
			"this build started under engagement %q and %q is active now", req.Engagement, active)})
		return
	}

	// orGo, not req.Language: buildapi.go:211 states that `"" and "go" are the
	// Go path` and validateLanguage accepts "", so the UI's default Go build
	// arrives here with an empty language. Passing it through would be rejected
	// by validLang and NO Go chip would ever appear.
	if err := recordBuildLang(req.Engagement, sha, orGo(req.Language), filepath.Base(outPath)); err != nil {
		emit(buildEvent{Type: "log", Line: "[!] build language not recorded for the topology chip: " + err.Error()})
	}
}

// recordPeerSelfHash notes a peer's LAST OBSERVED binary hash, from an `info`
// reply the console already caused. Nothing extra is sent to learn it.
//
// A value that is not a sha256 is ignored rather than stored: an older rascal
// predates the SelfSHA256 line, and on a target where the running image cannot
// be read both cores omit the three Self* lines rather than guessing. Erasing
// what the console already saw in either case would switch a learned chip off
// on the next poll for no reason the operator could see.
func recordPeerSelfHash(peer, sha string) {
	sha = strings.ToLower(strings.TrimSpace(sha))
	if peer == "" || !isSHA256Hex(sha) {
		return
	}
	langMu.Lock()
	peerSelfHash[peer] = sha
	langMu.Unlock()
}

// blueCheckHashSnapshot copies BlueCheck's inventory. READ ONLY, deliberately:
// see peerSelfHash's comment on why this feature must never write that map.
func blueCheckHashSnapshot() map[string]string {
	peerHashMu.RLock()
	defer peerHashMu.RUnlock()
	out := make(map[string]string, len(peerBinaryHashes))
	for k, v := range peerBinaryHashes {
		out[k] = v
	}
	return out
}

// observedHashes is every peer→hash this console currently believes, with what
// it saw itself winning over BlueCheck's inventory.
//
// Both sources are included so the chip does not depend on which surface the
// operator happened to use: clicking one node fills peerSelfHash, and
// `bluecheck inventory` fills peerBinaryHashes for the whole mesh at once.
func observedHashes() map[string]string {
	out := blueCheckHashSnapshot()
	langMu.RLock()
	defer langMu.RUnlock()
	for k, v := range peerSelfHash {
		out[k] = v
	}
	return out
}

// setOperatorLang records or clears the operator's own claim about a peer. An
// empty language clears it; anything outside the allowlist is refused rather
// than stored, because this layer WINS over the ledger and an unvalidated value
// here would reach the mascot picker directly.
//
// The language is NOT case-normalised, deliberately. buildapi.go's
// validateLanguage (:323) refuses "Rust" with "unknown language Rust" rather
// than quietly accepting it, and an operator-facing API that takes a token in
// one place and refuses the same token in another is the inconsistency worth
// avoiding. A strict gate surfaces a client bug instead of hiding it.
func setOperatorLang(peer, lang string) error {
	peer = strings.TrimSpace(peer)
	if peer == "" {
		return fmt.Errorf("no peer given")
	}
	langMu.Lock()
	defer langMu.Unlock()
	if lang == "" {
		delete(operatorLang, peer)
		return nil
	}
	if !validLang(lang) {
		return fmt.Errorf("unknown language %q (go | rust)", ellipsis(lang, 16))
	}
	operatorLang[peer] = lang
	return nil
}

// resolveAllMarks is the whole answer the pages draw from: peer → resolved mark,
// with peers that resolve to nothing LEFT OUT rather than present and empty.
// The client draws on presence, so an entry with no language would be a blank
// chip — and goal 3 is that a peer the console has not learned about wears
// nothing.
//
// An unreadable or unparseable ledger yields no build marks rather than an
// error to the page: "unavailable" and "not learned" look the same to the
// operator, which is the honest rendering, and the reason is on stderr once.
func resolveAllMarks() map[string]implMark {
	builds, err := loadBuildLang(getActiveEngagement())
	if err != nil {
		langWarn("%v", err)
		builds = map[string]buildLangEntry{}
	}

	// observedHashes takes langMu itself, so it must be called before the hold
	// below rather than inside it.
	hashes := observedHashes()

	langMu.RLock()
	op := make(map[string]string, len(operatorLang))
	for k, v := range operatorLang {
		op[k] = v
	}
	langMu.RUnlock()

	out := make(map[string]implMark, len(hashes)+len(op))
	add := func(peer string) {
		if _, done := out[peer]; done {
			return
		}
		if m := resolveLang(peer, op, hashes, builds); m.Lang != "" {
			out[peer] = m
		}
	}
	for peer := range hashes {
		add(peer)
	}
	// An operator can mark a peer the console never probed, so the claim layer
	// contributes peers of its own.
	for peer := range op {
		add(peer)
	}
	return out
}

// registerImplLangHandlers wires the chip's two routes.
//
// SEPARATE FROM THE BIG MUX BLOCK, following registerADSightingHandlers
// (adsightings.go:89) — whose own header makes the same promise this one has to
// keep: rendering sends nothing. A registration function is also what makes the
// promise testable, since the endpoints can then be driven without booting the
// graph server.
//
// Neither handler calls client.Send, and neither may gain a call that does. The
// way this breaks is a handler that "refreshes" the inventory first:
// refreshBlueCheckInventory loops over peerList sending `info` to every peer
// (bluecheck.go:150), so one helper call would turn drawing a graph into a
// discovery action against the whole mesh.
func registerImplLangHandlers(mux *http.ServeMux) {
	mux.HandleFunc("/api/impl-marks", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resolveAllMarks())
	})

	mux.HandleFunc("/api/impl-mark", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "POST only"})
			return
		}
		var body struct {
			Peer string `json:"peer"`
			Lang string `json:"lang"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "bad request body"})
			return
		}
		if err := setOperatorLang(body.Peer, body.Lang); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}
		// session_only is not decoration: this claim WINS over the ledger, so it
		// is the one whose silent loss would hurt most. The panel renders it
		// rather than reporting a save that did not happen.
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":           true,
			"session_only": true,
		})
	})
}

// resolveLang answers "which implementation does this peer run", from its
// arguments alone.
//
// PURE BY DESIGN. It reads no globals, so the precedence rule can be driven in
// the -short lane that CI actually runs (.github/workflows/ci.yml:715) rather
// than living only in the browser harness, which skips there
// (static/topomark_browser_test.go:46-48). The callers snapshot the globals and
// hand them in.
//
// The operator's claim wins: a human who looked beats a hash match. Clearing it
// removes only that layer and lets the ledger speak again.
//
// Both layers are revalidated here even though the ledger's loader already
// drops a bad language. The resolver is the last gate before a mascot is
// picked, and a chip that is sometimes wrong is the design's third anti-goal.
func resolveLang(peer string, operator, peerHash map[string]string, builds map[string]buildLangEntry) implMark {
	if lang := operator[peer]; validLang(lang) {
		return implMark{Lang: lang, How: howOperator}
	}
	h := peerHash[peer]
	if h == "" {
		return implMark{}
	}
	row, ok := builds[h]
	if !ok || !validLang(row.Lang) {
		// Either this console never built that artefact, or the row is unusable.
		// Both are "not learned", which draws nothing — and this is the branch
		// that makes a morphed peer stop chipping without any expiry rule.
		return implMark{}
	}
	return implMark{Lang: row.Lang, How: howBuild, At: row.At}
}

func buildLangPath(name string) (string, error) {
	return engagement.Path(name, buildLangFileName)
}

// langWarnSeen deduplicates ledger complaints.
//
// The plan said "logging each dropped row once per load". Measured against the
// read path that is wrong: both pages poll /api/impl-marks every 2-10s, and a
// steady-state defect — one hand-edited row with an unknown language — would
// emit a line on every poll for as long as the controller runs. A complaint the
// operator needs once becomes noise that buries the next real one. So each
// distinct complaint is logged once per controller lifetime.
var langWarnSeen sync.Map

func langWarn(format string, a ...any) {
	msg := fmt.Sprintf(format, a...)
	if _, dup := langWarnSeen.LoadOrStore(msg, true); dup {
		return
	}
	fmt.Fprintf(os.Stderr, "Warning: build-language ledger: %s\n", msg)
}

// ellipsis bounds a value from the file before it reaches stderr: the keys are
// whatever is in a file the operator may have edited by hand.
func ellipsis(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// parseBuildLang decodes a ledger for READING. A row this version cannot use is
// dropped and logged; an error means the FILE is unusable, which is a different
// thing from "nothing was ever built" and must not be flattened into an empty
// map — see loadBuildLang's callers, which draw an empty map as "not learned".
func parseBuildLang(b []byte) (map[string]buildLangEntry, error) {
	var file buildLangFile
	if err := json.Unmarshal(b, &file); err != nil {
		return nil, fmt.Errorf("parse %s: %w", buildLangFileName, err)
	}
	out := make(map[string]buildLangEntry, len(file.Builds))
	for k, raw := range file.Builds {
		if !isSHA256Hex(k) {
			langWarn("dropping row %q: key is not a sha256", ellipsis(k, 16))
			continue
		}
		var row buildLangEntry
		if err := json.Unmarshal(raw, &row); err != nil {
			langWarn("dropping row %s: %v", shortHash(k), err)
			continue
		}
		if !validLang(row.Lang) {
			langWarn("dropping row %s: unknown language %q", shortHash(k), ellipsis(row.Lang, 16))
			continue
		}
		out[k] = row
	}
	return out, nil
}

// loadBuildLang returns engagement `name`'s ledger. An empty name is not an
// error: it means there is nothing to read, which resolves to "not learned" and
// draws nothing.
//
// A read error that is not IsNotExist makes the ledger UNAVAILABLE rather than
// stale. loadPeerNotes (engagement.go:95-99) returns early on such an error and
// leaves the previous engagement's data live in memory; because this store is
// read through, there is no previous data to leave behind — but the error is
// still returned rather than swallowed, so a caller cannot mistake an
// unreadable file for an empty one.
func loadBuildLang(name string) (map[string]buildLangEntry, error) {
	if name == "" {
		return map[string]buildLangEntry{}, nil
	}
	p, err := buildLangPath(name)
	if err != nil {
		return map[string]buildLangEntry{}, err
	}
	b, err := os.ReadFile(p)
	if err != nil {
		if os.IsNotExist(err) {
			return map[string]buildLangEntry{}, nil
		}
		return map[string]buildLangEntry{}, err
	}
	rows, err := parseBuildLang(b)
	if err != nil {
		return map[string]buildLangEntry{}, err
	}
	return rows, nil
}

// recordBuildLang adds one artefact's language to engagement `name`'s ledger.
//
// It REFUSES TO WRITE over a file it could not parse. The pattern this would
// otherwise copy (loadPeerNotes → savePeerNotes) substitutes an empty map on a
// parse failure and the next mutation writes that back; for a peer note the
// operator retypes a sentence, here the artefacts are already deployed and
// nothing else in the tree records which language built them.
func recordBuildLang(name, sha, lang, artifact string) error {
	if name == "" {
		return nil
	}
	sha = strings.ToLower(strings.TrimSpace(sha))
	if !isSHA256Hex(sha) {
		return fmt.Errorf("record build language: %q is not a sha256", ellipsis(sha, 16))
	}
	if !validLang(lang) {
		return fmt.Errorf("record build language: unknown language %q (go | rust)", ellipsis(lang, 16))
	}
	p, err := buildLangPath(name)
	if err != nil {
		return err
	}

	langMu.Lock()
	defer langMu.Unlock()

	var file buildLangFile
	b, rerr := os.ReadFile(p)
	switch {
	case rerr == nil:
		if err := json.Unmarshal(b, &file); err != nil {
			return fmt.Errorf("refusing to overwrite an unparseable %s: %w", buildLangFileName, err)
		}
	case !os.IsNotExist(rerr):
		return rerr
	}
	if file.Builds == nil {
		file.Builds = map[string]json.RawMessage{}
	}
	// A file that declares a HIGHER version keeps it: writing this version's
	// number back would claim a downgrade that did not happen, while the rows a
	// newer controller wrote are still sitting there untouched.
	if file.V < buildLangVersion {
		file.V = buildLangVersion
	}

	row, err := json.Marshal(buildLangEntry{
		Lang:     lang,
		At:       time.Now().UTC().Format(time.RFC3339),
		Artifact: artifact,
	})
	if err != nil {
		return err
	}
	file.Builds[sha] = row
	return writeBuildLang(p, file)
}

// writeBuildLang writes the ledger through a temp file in the same directory,
// so a reader on another goroutine never sees a partial file — both pages poll
// the read path while a build can finish at any moment.
//
// The explicit Chmod is not redundant with CreateTemp's 0600: the mode is the
// property under guard, and os.WriteFile (the obvious alternative) applies its
// mode only when it CREATES the file, so an existing 0644 ledger — hand-copied,
// or restored from a close archive — would keep that mode for ever.
func writeBuildLang(p string, file buildLangFile) error {
	dir := filepath.Dir(p)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(file, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+buildLangFileName+"-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }() // a no-op once the rename succeeded
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		return err
	}
	return os.Rename(tmpName, p)
}
