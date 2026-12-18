package main

// HTTP API for the offline MITRE ATT&CK Groups ingest used by the Threat Profile
// editor: search intrusion-sets and pull a group's dossier (aliases, tooling,
// TTPs, best-effort CVEs, references) mapped onto the ThreatGroup fields. This is
// a web-UI feature over HTTP endpoints — NOT a peer command.
//
// The data is an embedded STIX bundle (pkg/attackgroups): fully OFFLINE, no
// phone-home, controller-only. Ingest does NOT persist — the browser drops the
// result into the group form and the operator saves via /api/threat-group. The
// CVE cross-check against OSINT-graph host CVEs is done client-side (the store
// never parses the opaque recon_graph doc), so this endpoint only returns the
// group's own CVEs.

import (
	"net/http"
	"strings"

	"internal/sync-mesh/pkg/attackgroups"
)

// GET /api/attack/groups?q=<substr>&limit=<n> → {groups:[{attack_id,name,aliases}]}
//
// Keyless, offline. Used as the ingest picker (type-to-search). Not engagement-
// gated — the catalog is static reference data, independent of any store.
func handleAttackGroups(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "GET")
		return
	}
	briefs, err := attackgroups.Search(r.URL.Query().Get("q"), 60)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "ATT&CK catalog: "+err.Error())
		return
	}
	if briefs == nil {
		briefs = []attackgroups.GroupBrief{}
	}
	writeJSON(w, map[string]interface{}{"groups": briefs})
}

// POST /api/attack/group {name} → {profile:{...}}
//
// Resolves by ATT&CK id, exact name, or alias and returns the dossier. 404 with
// an actionable message when the name doesn't match a group.
func handleAttackGroupIngest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST")
		return
	}
	var body struct {
		Name string `json:"name"`
	}
	if err := decodeBody(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if strings.TrimSpace(body.Name) == "" {
		writeErr(w, http.StatusBadRequest, "name required (ATT&CK group name, alias, or Gxxxx id)")
		return
	}
	profile, err := attackgroups.Ingest(body.Name)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, map[string]interface{}{"profile": profile})
}
