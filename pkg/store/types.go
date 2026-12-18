package store

import "errors"

// ErrNotAvailable is returned by the stub build (tag "nosqlite") from every
// operation. Callers detect it and fall back to the legacy JSON/JSONL model.
var ErrNotAvailable = errors.New("store: SQLite support not built in (nosqlite)")

// APIKeyMeta reports one stored OSINT service credential's presence WITHOUT its
// value — the HTTP layer only ever surfaces set/unset + when it was last set.
type APIKeyMeta struct {
	Name      string `json:"name"`
	Set       bool   `json:"set"`
	UpdatedAt string `json:"updatedAt,omitempty"`
}

// AuditEntry mirrors pkg/audit.Entry for storage. Techniques are stored as a
// comma-joined string in the DB and split back on read.
type AuditEntry struct {
	ID         int64    `json:"id,omitempty"`
	Timestamp  string   `json:"ts"`
	Event      string   `json:"event"`
	Peer       string   `json:"peer,omitempty"`
	Actor      string   `json:"actor,omitempty"`
	Command    string   `json:"cmd,omitempty"`
	Detail     string   `json:"detail,omitempty"`
	Techniques []string `json:"ttps,omitempty"`
}

// AuditFilter is the query filter for QueryAudit. Zero-value fields are ignored.
type AuditFilter struct {
	Event     string
	Peer      string
	Actor     string
	Technique string // substring match against the joined techniques
	Since     string // ts >= Since (RFC3339-ish)
	Until     string // ts <= Until
	Text      string // substring match against cmd or detail
	Limit     int
}

// Note is the operator journal entry (mirror of engagement.Note).
type Note struct {
	ID         string   `json:"id,omitempty"`
	Timestamp  string   `json:"ts"`
	Text       string   `json:"text"`
	Tags       []string `json:"tags,omitempty"`
	Screenshot string   `json:"screenshot,omitempty"`
	Caption    string   `json:"caption,omitempty"`
	Operator   string   `json:"operator,omitempty"`
	Edited     string   `json:"edited,omitempty"`
}

// NoteFilter filters QueryNotes. Zero-value fields are ignored.
type NoteFilter struct {
	Tag   string // exact tag membership
	Text  string // substring match against text
	Since string
	Limit int
}

// Peer is a row in the peer registry.
type Peer struct {
	PeerID     string `json:"peer_id"`
	Hostname   string `json:"hostname,omitempty"`
	OS         string `json:"os,omitempty"`
	Arch       string `json:"arch,omitempty"`
	BinaryHash string `json:"binary_hash,omitempty"`
	FirstSeen  string `json:"first_seen,omitempty"`
	LastSeen   string `json:"last_seen,omitempty"`
}

// BlueCheckRow is a tracked-hash burn state (mirror of bluecheck.Result).
type BlueCheckRow struct {
	Hash        string `json:"hash"`
	Label       string `json:"label,omitempty"`
	Source      string `json:"source,omitempty"`
	Status      string `json:"status"`
	Malicious   int    `json:"malicious"`
	Suspicious  int    `json:"suspicious"`
	PresentInVT bool   `json:"present_in_vt"`
	FirstSeen   string `json:"first_seen,omitempty"`
	LastChecked string `json:"last_checked,omitempty"`
	Alerted     bool   `json:"alerted,omitempty"`
	Err         string `json:"error,omitempty"`
}

// CanaryTripRow is a persisted burn-tripwire trip (mirror of canary.TripEvent),
// deduped by (build_id, reason, token_id, host) with a hit counter. It carries no
// secrets — only decoy-token identity and coarse host context.
type CanaryTripRow struct {
	BuildID   string `json:"build_id"`
	Source    string `json:"source,omitempty"`
	Reason    string `json:"reason"`
	TokenID   string `json:"token_id,omitempty"`
	Host      string `json:"host,omitempty"`
	User      string `json:"user,omitempty"`
	Detail    string `json:"detail,omitempty"`
	Reaction  string `json:"reaction,omitempty"`
	TS        int64  `json:"ts,omitempty"`
	FirstSeen string `json:"first_seen,omitempty"`
	LastSeen  string `json:"last_seen,omitempty"`
	Count     int    `json:"count,omitempty"`
}

// Transfer is a per-peer file-transfer ledger row (mirror of xfer.Record).
type Transfer struct {
	Peer    string `json:"peer"`
	Name    string `json:"name"`
	CacheID string `json:"cache_id,omitempty"`
	Source  string `json:"source,omitempty"`
	Size    int    `json:"size"`
	Signed  bool   `json:"signed"`
	Kind    string `json:"kind"`
	Count   int    `json:"count"`
	Bytes   int64  `json:"bytes"`
	First   string `json:"first_at,omitempty"`
	Last    string `json:"last_at,omitempty"`
}

// Finding is a harvested credential finding (mirror of harvest.Finding + peer).
// Value may hold cleartext credential material — see the store package doc and
// RestGaps(); it only lands here when persistFull is enabled.
type Finding struct {
	ID        int64  `json:"id,omitempty"`
	Timestamp string `json:"ts,omitempty"`
	Peer      string `json:"peer,omitempty"`
	Collector string `json:"collector"`
	Type      string `json:"type,omitempty"`
	Path      string `json:"path,omitempty"`
	Encrypted bool   `json:"encrypted,omitempty"`
	Preview   string `json:"preview,omitempty"`
	Detail    string `json:"detail,omitempty"`
	Value     string `json:"value,omitempty"`
	Source    string `json:"source,omitempty"`
}

// Client is the engagement client organisation.
type Client struct {
	ID      string `json:"id"`
	Company string `json:"company"`
	Address string `json:"address,omitempty"`
	City    string `json:"city,omitempty"`
	State   string `json:"state,omitempty"`
	Zip     string `json:"zip,omitempty"`
	Phone   string `json:"phone,omitempty"`
	Website string `json:"website,omitempty"`
	Notes   string `json:"notes,omitempty"`
}

// Contact is a client point of contact.
type Contact struct {
	ID       string `json:"id"`
	ClientID string `json:"client_id,omitempty"`
	Name     string `json:"name"`
	Title    string `json:"title,omitempty"`
	Email    string `json:"email,omitempty"`
	Phone    string `json:"phone,omitempty"`
	Role     string `json:"role,omitempty"`
	Notes    string `json:"notes,omitempty"`
}

// FindingFilter narrows Findings. Zero-value fields are ignored.
type FindingFilter struct {
	Collector string
	Peer      string
	Type      string
	Text      string // substring match against preview or detail
	Limit     int
}

// MigrateReport summarises a legacy import run.
type MigrateReport struct {
	AuditImported     int      `json:"audit_imported"`
	NotesImported     int      `json:"notes_imported"`
	BlueCheckImported int      `json:"bluecheck_imported"`
	Skipped           int      `json:"skipped"` // malformed lines skipped, non-fatal
	Sources           []string `json:"sources"` // files that were read
}

// ImportReport summarises a scanner-import run.
type ImportReport struct {
	Format   string `json:"format"`
	Findings int    `json:"findings"` // report_findings rows created
	Hosts    int    `json:"hosts"`    // distinct hosts referenced
	Skipped  int    `json:"skipped"`  // entries dropped (informational / unparsable)
}

// ThreatActor is one modeled adversary persona for the engagement's threat
// profile (the APR — Advanced Persistent Racoons). It mirrors the per-actor
// profile card from the threat-intelligence appendix: identity, portrait,
// motto, background bullets, goals ("needs") and detection opportunities
// ("obstacles"), plus a Capability/Intent coordinate + category for placement
// in the Threat Box matrix.
//
// Image is a self-contained data-URL portrait; it lives ONLY inside the
// adiantum-encrypted engagement DB, never on disk as a loose artefact. Needs
// and Obstacles are opaque JSON payloads owned by the web editor (arrays of
// {label, quotes[]}); the store treats them as text and never parses them.
type ThreatActor struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Alias      string `json:"alias,omitempty"`
	Age        string `json:"age,omitempty"`
	Role       string `json:"role,omitempty"`
	Image      string `json:"image,omitempty"` // data:image/...;base64 portrait
	Motto      string `json:"motto,omitempty"`
	Details    string `json:"details,omitempty"`   // newline-separated background bullets
	Needs      string `json:"needs,omitempty"`     // JSON [{label,quotes[]}] — "bad for us"
	Obstacles  string `json:"obstacles,omitempty"` // JSON [{label,quotes[]}] — "helps us detect"
	Category   string `json:"category,omitempty"`  // espionage|destructive|disruptive|cybercrime
	Capability int    `json:"capability"`          // 0..100 — Threat Box Y axis
	Intent     int    `json:"intent"`              // 0..100 — Threat Box X axis
	SortOrder  int    `json:"sort_order,omitempty"`
}

// ThreatGroup is the engagement's overarching threat-actor group (one per
// engagement). It is modeled after a real-world APT for realism, matching the
// "Threat Actor Profile" appendix header, and carries a compact CTI (cyber
// threat intelligence) dossier: attribution, targeting, tradecraft and the
// group's modus operandi / TTPs ("Vorgehensweisen").
//
// The list-shaped fields (Aliases/Sectors/Regions/Tools/CVEs) are JSON string
// arrays; TTPs is JSON [{label,quotes[]}] reusing the actor goal-editor shape
// (label = technique, quotes = procedure notes). All are opaque to the store —
// owned and parsed only by the web editor, like ThreatActor.Needs/Obstacles.
type ThreatGroup struct {
	Name         string `json:"name,omitempty"`
	APR          string `json:"apr,omitempty"` // fictional framework label (e.g. "Advanced Persistent Racoons")
	ModeledAfter string `json:"modeled_after,omitempty"`
	Image        string `json:"image,omitempty"` // group logo data-URL
	Overview     string `json:"overview,omitempty"`
	NotableOps   string `json:"notable_ops,omitempty"`
	// ── CTI dossier ──
	Aliases    string `json:"aliases,omitempty"`    // JSON []string — also-known-as names
	Origin     string `json:"origin,omitempty"`     // attribution: suspected sponsor / country
	Motivation string `json:"motivation,omitempty"` // financial | espionage | hacktivism | ...
	FirstSeen  string `json:"first_seen,omitempty"` // active since (free text / year)
	Confidence string `json:"confidence,omitempty"` // attribution confidence: Low | Medium | High | Unknown
	Sectors    string `json:"sectors,omitempty"`    // JSON []string — targeted industries
	Regions    string `json:"regions,omitempty"`    // JSON []string — targeted geographies
	Tools      string `json:"tools,omitempty"`      // JSON []string — malware families / tooling
	CVEs       string `json:"cves,omitempty"`       // JSON []string — exploited CVEs
	TTPs       string `json:"ttps,omitempty"`       // JSON [{label,quotes[]}] — ATT&CK / Vorgehensweisen
	Modus      string `json:"modus,omitempty"`      // narrative modus operandi / typical kill chain
	References string `json:"references,omitempty"` // newline-separated CTI sources / links
}

// ReportFinding is a structured, operator-authored report writeup.
type ReportFinding struct {
	ID          int64  `json:"id,omitempty"`
	Title       string `json:"title"`
	Category    string `json:"category,omitempty"`
	Severity    string `json:"severity,omitempty"`
	Background  string `json:"background,omitempty"`
	Observation string `json:"observation,omitempty"`
	Affected    string `json:"affected,omitempty"`
	Remediation string `json:"remediation,omitempty"`
	Evidence    string `json:"evidence,omitempty"`
	Peer        string `json:"peer,omitempty"`
	Status      string `json:"status,omitempty"`
	SortOrder   int    `json:"sort_order,omitempty"`
	CreatedAt   string `json:"created_at,omitempty"`
	UpdatedAt   string `json:"updated_at,omitempty"`
}

// ── Report engine (docs/REPORT_ENGINE_BLUEPRINT.md) ──

// ReportProject is the per-engagement LaTeX report project header.
type ReportProject struct {
	// Branding is the Branding JSON document (opaque to the store — pkg/reportdoc
	// owns the shape, the same treatment attack_flow and the pretext workbook get).
	Branding  string `json:"branding"`
	CreatedAt string `json:"created_at,omitempty"`
	UpdatedAt string `json:"updated_at,omitempty"`
	// SyncedAt is when generated files were last rebuilt from the store.
	SyncedAt string `json:"synced_at,omitempty"`
	// Engine names whatever last produced a PDF ("builtin", "tectonic", …), so
	// the UI can say which renderer an artifact came from rather than implying
	// they are interchangeable.
	Engine string `json:"engine,omitempty"`
	// Exists is false when no project has been created for this engagement.
	Exists bool `json:"exists"`
}

// ReportFile is one text file of the report project. Kind is "authored"
// (operator prose, never overwritten by a sync) or "generated".
type ReportFile struct {
	Path      string `json:"path"`
	Kind      string `json:"kind"`
	Body      string `json:"body"`
	Version   int64  `json:"version"`
	UpdatedAt string `json:"updated_at,omitempty"`
	UpdatedBy string `json:"updated_by,omitempty"`
	// TmplHash fingerprints THE TEMPLATE BODY THIS FILE WAS SCAFFOLDED FROM,
	// not the file's current content.
	//
	// WHY IT HAS TO EXIST. Without it, "this project is behind the engine's
	// template" and "the operator edited this file" are indistinguishable:
	// both are just "the stored body differs from today's skeleton". With it
	// the two separate cleanly — if the current body still hashes to the
	// recorded template, nobody has touched it and it can be refreshed
	// safely; if it does not, there is operator work in there and replacing
	// it needs a decision rather than a default.
	//
	// It is written ONLY by the paths that put template content in (scaffold
	// and an explicit template update), never by an operator's own save. That
	// asymmetry is the whole mechanism: an edit deliberately leaves the
	// fingerprint pointing at what the template gave us, which is how the
	// edit becomes detectable.
	//
	// Empty means a project created before this existed: origin unknown, so
	// no refresh can be offered as safe.
	TmplHash string `json:"tmpl_hash,omitempty"`
}

// ReportBuild is the last compiled PDF and the provenance that makes it
// reproducible. PDF is omitted from JSON so a status poll does not ship a
// megabyte; the bytes come from ReportBuildPDF.
type ReportBuild struct {
	Engine        string `json:"engine"`
	EngineVersion string `json:"engine_version,omitempty"`
	Pages         int    `json:"pages"`
	Log           string `json:"log,omitempty"`
	// SourceHash is the hash of the file bodies this PDF was built from. When
	// it no longer matches the project, the preview is stale and the UI says
	// so rather than showing a document that silently predates an edit.
	SourceHash string `json:"source_hash,omitempty"`
	BuiltAt    string `json:"built_at,omitempty"`
	BuiltBy    string `json:"built_by,omitempty"`
	Size       int    `json:"size"`
	Exists     bool   `json:"exists"`
	PDF        []byte `json:"-"`
}

// ReportAsset is one binary asset referenced by \includegraphics. Bytes is
// omitted from JSON: an asset list renders in a file tree, and inlining
// megabytes of PNG into every listing would be gratuitous.
type ReportAsset struct {
	Path    string `json:"path"`
	Mime    string `json:"mime"`
	Size    int    `json:"size"`
	Source  string `json:"source,omitempty"`
	Origin  string `json:"origin,omitempty"`
	AddedAt string `json:"added_at,omitempty"`
	Bytes   []byte `json:"-"`
}
