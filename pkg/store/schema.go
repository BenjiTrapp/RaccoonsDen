//go:build !nosqlite

package store

import "strings"

// initSchema creates every table if absent. It is idempotent (CREATE TABLE IF
// NOT EXISTS) so it runs safely on every Open. Timestamps are RFC3339-ish UTC
// text (strftime '%Y-%m-%dT%H:%M:%fZ') to sort lexicographically and match the
// existing JSONL "ts" convention.
func (s *Store) initSchema() error {
	_, err := s.db.Exec(`
	CREATE TABLE IF NOT EXISTS meta (
		key   TEXT PRIMARY KEY,
		value TEXT
	);

	CREATE TABLE IF NOT EXISTS peers (
		peer_id     TEXT PRIMARY KEY,
		hostname    TEXT,
		os          TEXT,
		arch        TEXT,
		binary_hash TEXT,
		first_seen  TEXT,
		last_seen   TEXT
	);

	CREATE TABLE IF NOT EXISTS audit (
		id         INTEGER PRIMARY KEY AUTOINCREMENT,
		ts         TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
		event      TEXT NOT NULL,
		peer       TEXT,
		actor      TEXT,
		cmd        TEXT,
		detail     TEXT,
		techniques TEXT
	);
	CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit(ts);
	CREATE INDEX IF NOT EXISTS idx_audit_event ON audit(event);
	CREATE INDEX IF NOT EXISTS idx_audit_peer ON audit(peer);

	CREATE TABLE IF NOT EXISTS notes (
		id         TEXT PRIMARY KEY,
		ts         TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
		text       TEXT NOT NULL,
		tags       TEXT,
		screenshot TEXT,
		caption    TEXT,
		operator   TEXT,
		edited     TEXT
	);
	CREATE INDEX IF NOT EXISTS idx_notes_ts ON notes(ts);

	CREATE TABLE IF NOT EXISTS bluecheck (
		hash        TEXT PRIMARY KEY,
		label       TEXT,
		source      TEXT,
		status      TEXT DEFAULT 'unknown',
		malicious   INTEGER DEFAULT 0,
		suspicious  INTEGER DEFAULT 0,
		present_vt  INTEGER DEFAULT 0,
		first_seen  TEXT,
		last_checked TEXT,
		alerted     INTEGER DEFAULT 0,
		error       TEXT
	);

	CREATE TABLE IF NOT EXISTS canary_trips (
		build_id   TEXT NOT NULL,
		source     TEXT,
		reason     TEXT NOT NULL,
		token_id   TEXT DEFAULT '',
		host       TEXT DEFAULT '',
		user       TEXT,
		detail     TEXT,
		reaction   TEXT,
		ts         INTEGER DEFAULT 0,
		first_seen TEXT,
		last_seen  TEXT,
		count      INTEGER DEFAULT 1,
		PRIMARY KEY (build_id, reason, token_id, host)
	);
	CREATE INDEX IF NOT EXISTS idx_canary_last ON canary_trips(last_seen);

	CREATE TABLE IF NOT EXISTS transfers (
		peer_id   TEXT NOT NULL,
		name      TEXT NOT NULL,
		cache_id  TEXT,
		source    TEXT,
		size      INTEGER,
		signed    INTEGER DEFAULT 0,
		kind      TEXT,
		count     INTEGER DEFAULT 0,
		bytes     INTEGER DEFAULT 0,
		first_at  TEXT,
		last_at   TEXT,
		PRIMARY KEY (peer_id, name)
	);

	-- Harvested credential findings. NOTE: this table may hold cleartext
	-- credential material (the "value" column) when a harvest is run with
	-- --full. That material exists on disk ONLY inside this adiantum-encrypted
	-- database, on the operator host. See RestGaps() and the persistFull gate.
	CREATE TABLE IF NOT EXISTS findings (
		id         INTEGER PRIMARY KEY AUTOINCREMENT,
		ts         TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
		peer       TEXT,
		collector  TEXT NOT NULL,
		type       TEXT,
		path       TEXT,
		encrypted  INTEGER DEFAULT 0,
		preview    TEXT,
		detail     TEXT,
		value      TEXT,
		source     TEXT
	);
	CREATE INDEX IF NOT EXISTS idx_findings_collector ON findings(collector);
	CREATE INDEX IF NOT EXISTS idx_findings_peer ON findings(peer);

	-- ── Engagement planning (SQLite, no server, no ORM) ──────────────

	CREATE TABLE IF NOT EXISTS clients (
		id       TEXT PRIMARY KEY,
		company  TEXT NOT NULL,
		address  TEXT,
		city     TEXT,
		state    TEXT,
		zip      TEXT,
		phone    TEXT,
		website  TEXT,
		notes    TEXT
	);

	CREATE TABLE IF NOT EXISTS contacts (
		id         TEXT PRIMARY KEY,
		client_id  TEXT REFERENCES clients(id) ON DELETE CASCADE,
		name       TEXT NOT NULL,
		title      TEXT,
		email      TEXT,
		phone      TEXT,
		role       TEXT DEFAULT 'contact',
		notes      TEXT
	);

	CREATE TABLE IF NOT EXISTS engagement_plan (
		key   TEXT PRIMARY KEY,
		value TEXT
	);
	-- Keys: client_id, charge_code, type, location, focus, objectives,
	--       targets, exclusions, phase (TIBER-EU: preparation|ti|redteam|closure),
	--       start_preparation, end_preparation, start_ti, end_ti,
	--       start_redteam, end_redteam, start_closure, end_closure, outbrief

	CREATE TABLE IF NOT EXISTS report_findings (
		id          INTEGER PRIMARY KEY AUTOINCREMENT,
		title       TEXT NOT NULL,
		category    TEXT,
		severity    TEXT DEFAULT 'medium',
		background  TEXT,
		observation TEXT,
		affected    TEXT,
		remediation TEXT,
		evidence    TEXT,
		peer        TEXT,
		status      TEXT DEFAULT 'draft',
		sort_order  INTEGER DEFAULT 0,
		created_at  TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
		updated_at  TEXT
	);
	CREATE INDEX IF NOT EXISTS idx_report_findings_severity ON report_findings(severity);

	-- ── Threat profile (APR — Advanced Persistent Racoons) ───────────────
	-- Modeled adversary personas for this engagement. The image column is a
	-- data-URL portrait kept only inside this encrypted DB. needs/obstacles are
	-- opaque JSON owned by the web editor. capability/intent (0..100) +
	-- category place each actor in the Threat Box matrix.

	CREATE TABLE IF NOT EXISTS threat_actors (
		id          TEXT PRIMARY KEY,
		name        TEXT NOT NULL,
		alias       TEXT,
		age         TEXT,
		role        TEXT,
		image       TEXT,
		motto       TEXT,
		details     TEXT,
		needs       TEXT,
		obstacles   TEXT,
		category    TEXT,
		capability  INTEGER DEFAULT 50,
		intent      INTEGER DEFAULT 50,
		sort_order  INTEGER DEFAULT 0
	);

	-- One overarching group per engagement (single-row table). The CTI columns
	-- (aliases..references) carry the threat-intel dossier + modus operandi;
	-- list-shaped ones hold opaque JSON owned by the web editor.
	CREATE TABLE IF NOT EXISTS threat_group (
		id            INTEGER PRIMARY KEY CHECK (id = 1),
		name          TEXT,
		apr           TEXT,
		modeled_after TEXT,
		image         TEXT,
		overview      TEXT,
		notable_ops   TEXT,
		aliases       TEXT,
		origin        TEXT,
		motivation    TEXT,
		first_seen    TEXT,
		confidence    TEXT,
		sectors       TEXT,
		regions       TEXT,
		tools         TEXT,
		cves          TEXT,
		ttps          TEXT,
		modus         TEXT,
		references_   TEXT
	);

	-- One free-form attack-flow graph per engagement (single-row table). The doc
	-- column is an opaque JSON document owned by the web Attack Flow Designer —
	-- {nodes:[{id,label,x,y,status,technique,actor,notes,icon}], edges:[{from,to,label}]}.
	-- The store never parses it, exactly like threat needs/obstacles/ttps.
	CREATE TABLE IF NOT EXISTS attack_flow (
		id  INTEGER PRIMARY KEY CHECK (id = 1),
		doc TEXT
	);

	-- OSINT recon graph: a single Maltego-style entity/edge document per
	-- engagement, backing the web-UI Recon card. Shape (UI-owned, never parsed
	-- by the store):
	-- {entities:[{id,type,label,x,y,notes,tags[],source,confidence,firstSeen}],
	--  edges:[{from,to,label}]}, type ∈ person/account/domain/host/ip/netblock/
	-- cert/port/service/org/email/url/asn/breach. Same opaque-doc treatment as
	-- attack_flow; NEVER synced over the mesh.
	CREATE TABLE IF NOT EXISTS recon_graph (
		id  INTEGER PRIMARY KEY CHECK (id = 1),
		doc TEXT
	);

	-- One pretext workbook per engagement (single-row table). The doc column is
	-- an opaque JSON document owned by the web Pretext Designer —
	-- {designs:[{id,name,story,status,source,methods[],goals[],payloads[],levers[],
	--  techniques[],narrative,target,tells[],caution,
	--  flow:[{key,label,say,lever,arc,why}],
	--  objections:[{says,counter,risk}], roles:[{name,does,channel}],
	--  tooling[],updated}]}.
	-- The store never parses it, exactly like attack_flow and recon_graph.
	--
	-- WHY THIS IS SENSITIVE EVEN THOUGH IT IS "JUST TEXT": a finished pretext
	-- names real employees, their manager, their phone number and a script for
	-- deceiving them. It lives only inside this adiantum-encrypted store.db and
	-- is NEVER synced over the mesh.
	CREATE TABLE IF NOT EXISTS pretext_designs (
		id  INTEGER PRIMARY KEY CHECK (id = 1),
		doc TEXT
	);

	-- Opt-in third-party service credentials (Shodan / Censys / BreachDirectory)
	-- the operator chooses to PERSIST as a convenience, so the Recon module has a
	-- second key source besides the $RD_* environment (env always wins). Values
	-- live ONLY inside this adiantum-encrypted store.db, are NEVER synced over the
	-- mesh, NEVER placed on argv, NEVER written to the audit log, and are NEVER
	-- returned to the web UI in cleartext (the API exposes only "set/unset" and
	-- the source). name ∈ the closed set reconKeys in controller/reconapi.go.
	CREATE TABLE IF NOT EXISTS api_keys (
		name       TEXT PRIMARY KEY,
		value      TEXT,
		updated_at TEXT
	);

	-- ── Report engine (docs/REPORT_ENGINE_BLUEPRINT.md) ──────────────────
	-- The engagement's LaTeX report project. One project per engagement, so
	-- report_project is a single pinned row like pretext_designs; the document
	-- itself is a set of files.
	--
	-- branding is the Branding JSON (company, palette, section switches) and is
	-- the ONLY place a client identity is stored — the document body references
	-- macros, never literals, so re-branding rewrites one generated file.

	CREATE TABLE IF NOT EXISTS report_project (
		id         INTEGER PRIMARY KEY CHECK (id = 1),
		branding   TEXT NOT NULL DEFAULT '{}',
		created_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
		updated_at TEXT,
		synced_at  TEXT,
		engine     TEXT
	);

	-- One row per text file. kind decides who owns it: 'authored' is operator
	-- prose that a sync must never touch, 'generated' is rebuilt from the store.
	-- version counts applied CRDT operations and is what lets a reconnecting
	-- editor ask "what did I miss" instead of reloading.
	CREATE TABLE IF NOT EXISTS report_files (
		path       TEXT PRIMARY KEY CHECK (path <> ''),
		kind       TEXT NOT NULL DEFAULT 'authored',
		body       TEXT NOT NULL DEFAULT '',
		version    INTEGER NOT NULL DEFAULT 0,
		created_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
		updated_at TEXT,
		updated_by TEXT
	);
	CREATE INDEX IF NOT EXISTS idx_report_files_kind ON report_files(kind);

	-- Binary assets referenced by \includegraphics. Screenshots pulled from the
	-- notepad land here with source='notepad' and origin=<note id>, so a re-sync
	-- can replace them without disturbing an operator's own upload.
	CREATE TABLE IF NOT EXISTS report_assets (
		path     TEXT PRIMARY KEY CHECK (path <> ''),
		mime     TEXT NOT NULL,
		bytes    BLOB NOT NULL,
		source   TEXT DEFAULT 'upload',
		origin   TEXT,
		added_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
	);
	CREATE INDEX IF NOT EXISTS idx_report_assets_source ON report_assets(source);

	-- The last compiled PDF, one pinned row.
	--
	-- WHY THE OUTPUT IS STORED AT ALL. A preview an operator can reopen after
	-- a restart is worth more than the ~150 KB it costs, and storing it HERE
	-- rather than beside the database keeps the deliverable under the same
	-- encryption as the findings it is made of. The alternative — a PDF in a
	-- cache directory — is the plaintext working tree this whole design
	-- refuses.
	--
	-- source_hash is the hash of the file bodies the PDF was built from, so
	-- the console can answer "is this preview stale?" instead of leaving an
	-- operator to remember whether they edited anything since. engine is
	-- recorded because the built-in renderer and a real TeX engine do not
	-- paginate identically, and an artifact that does not name its engine is
	-- one nobody can reproduce.
	CREATE TABLE IF NOT EXISTS report_build (
		id          INTEGER PRIMARY KEY CHECK (id = 1),
		pdf         BLOB NOT NULL,
		engine      TEXT NOT NULL,
		engine_ver  TEXT,
		pages       INTEGER NOT NULL DEFAULT 0,
		log         TEXT,
		source_hash TEXT,
		built_at    TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
		built_by    TEXT
	);

	-- The CRDT operation log: one row per operation, per file.
	--
	-- WHY A LOG AND NOT JUST THE TEXT. report_files.body stays the readable,
	-- compilable truth and is what a sync, a compile and an export use. This
	-- table is what makes a RECONNECT A REPLAY: a console that lost its socket
	-- mid-paragraph asks "what happened after sequence N" and merges, instead
	-- of reloading and discarding what the operator typed in the meantime.
	--
	-- seq is the log position, assigned by this table and global per file. It
	-- is NOT the CRDT's own identifier — the operation's own id lives inside
	-- the JSON and is what gives convergence. Mixing the two up would make the
	-- log an authority, which is exactly what a CRDT exists not to need; here
	-- it is only a cursor for catching up.
	--
	-- op is the wire form from pkg/rga, verbatim. Stored rather than
	-- re-serialised so a replay cannot differ from what peers received.
	CREATE TABLE IF NOT EXISTS report_ops (
		seq     INTEGER PRIMARY KEY AUTOINCREMENT,
		path    TEXT NOT NULL,
		site    TEXT NOT NULL,
		op      TEXT NOT NULL,
		at      TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
		by      TEXT
	);
	CREATE INDEX IF NOT EXISTS idx_report_ops_path ON report_ops(path, seq);

	-- ── Persistence teardown ledger (docs/superpowers/specs/2026-11-02-persistence-tool-design.md §3) ──
	-- The record "remove" reads to take persistence back off customer hosts, so
	-- losing a row means an artefact stays there for good: technique names are
	-- randomised per engagement and cannot be rediscovered by guessing.
	--
	-- (engagement, fingerprint, technique_id) is deliberately NOT unique. Two
	-- engagements can install the same technique on the same host, and each
	-- needs its own teardown record; uniqueness would make the second install
	-- replace the first one's.
	--
	-- seq, not id, is the primary key because the table is read "in the order
	-- rows were added" and VACUUM, which Close runs at engagement close, may
	-- renumber the implicit rowid of a table that has no INTEGER PRIMARY KEY.
	-- id is the ledger-assigned handle callers use. The spec's columns are
	-- otherwise kept, with fingerprint added (host identity survives a peer
	-- being renamed) and artefacts/installed_at allowed to be empty/0, because
	-- the row is written as an intent before the host has answered.
	--
	-- artefacts is persistwire's Artefacts.Encode() descriptor, base64url text,
	-- never marshalled JSON: Artefact.Previous is the only copy of what a slot
	-- held and may not be UTF-8. params is the resolved non-secret values as a
	-- JSON object. Times are unix nanoseconds, 0 for unset.
	--
	-- No CHECK on state: a row this version cannot read is kept and reported
	-- (see persist.DamagedError), and a CHECK would turn a row written by a
	-- newer version into a failure to open the database at all.
	CREATE TABLE IF NOT EXISTS persistence (
		seq          INTEGER PRIMARY KEY AUTOINCREMENT,
		id           TEXT NOT NULL UNIQUE,
		engagement   TEXT NOT NULL,
		fingerprint  TEXT NOT NULL,
		peer         TEXT NOT NULL DEFAULT '',
		target       TEXT NOT NULL DEFAULT '',
		technique_id TEXT NOT NULL,
		family       TEXT NOT NULL DEFAULT '',
		params       TEXT NOT NULL DEFAULT '',
		artefacts    TEXT NOT NULL DEFAULT '',
		state        TEXT NOT NULL,
		installed_at INTEGER NOT NULL DEFAULT 0,
		installed_by TEXT NOT NULL DEFAULT '',
		verified_at  INTEGER NOT NULL DEFAULT 0,
		removed_at   INTEGER NOT NULL DEFAULT 0
	);
	`)
	if err != nil {
		return err
	}
	return s.migrateSchema()
}

// migrateSchema applies idempotent ALTER TABLE ADD COLUMN steps so engagement
// DBs created before a column existed pick it up on next open. SQLite has no
// ADD COLUMN IF NOT EXISTS, so a "duplicate column name" error is expected and
// ignored; any other error is fatal.
func (s *Store) migrateSchema() error {
	// report_files.tmpl_hash was added after the report engine shipped: it
	// records which template body a file came from, so "behind the engine" can
	// be told from "the operator edited it". A project created before it exists
	// gets an empty value, which reads as "origin unknown".
	if _, err := s.db.Exec("ALTER TABLE report_files ADD COLUMN tmpl_hash TEXT"); err != nil {
		if !strings.Contains(err.Error(), "duplicate column name") {
			return err
		}
	}

	// The CTI columns were added to threat_group after its first release.
	cols := []string{
		"aliases TEXT", "origin TEXT", "motivation TEXT", "first_seen TEXT",
		"confidence TEXT", "sectors TEXT", "regions TEXT", "tools TEXT",
		"cves TEXT", "ttps TEXT", "modus TEXT", "references_ TEXT",
	}
	for _, c := range cols {
		if _, err := s.db.Exec("ALTER TABLE threat_group ADD COLUMN " + c); err != nil {
			if strings.Contains(err.Error(), "duplicate column name") {
				continue
			}
			return err
		}
	}
	return nil
}
