package main

// HTTP API for the Pretext Designer card (Engagement ▸ 🎬 Pretext Designer).
//
// TWO ENDPOINTS, AND NEITHER OF THEM SENDS ANYTHING. This is an authoring
// surface: /state hands the card the baked library plus the engagement's own
// workbook, /designs writes the workbook back. There is no "deliver" verb here
// on purpose — delivery is spearphish, teamsphish, clickfix, bitb, icalweapon,
// each with its own audit trail and its own OPSEC note. A pretext card that
// could also send the mail would make the quiet part (writing the story) and the
// loud part (touching a target) one click apart.
//
// THE LIBRARY IS READ-ONLY AND BAKED IN. It comes from pkg/pretext, compiled
// into this binary: no fetch, no cache, no sync button, because a library that
// phones home turns opening a card into an attributable request. The operator's
// own drafts are the only thing persisted, and they go into the engagement's
// adiantum-encrypted store.db — never over the mesh.
//
// TECHNIQUE NAMES ARE RESOLVED HERE, NOT IN THE CARD. The ids in the library are
// validated against pkg/attack's catalogue by a test; resolving them to names
// server-side means the card cannot show a technique that does not exist, and
// there is no second technique table in JavaScript to drift.

import (
	"encoding/json"
	"net/http"
	"strings"

	"internal/sync-mesh/pkg/attack"
	"internal/sync-mesh/pkg/pretext"
)

func registerPretextAPI(mux *http.ServeMux) {
	mux.HandleFunc("/api/pretext/state", handlePretextState)
	mux.HandleFunc("/api/pretext/designs", handlePretextDesigns)
}

// handlePretextState returns everything the card paints with in one call: the
// library, the vocabularies it filters on, resolved technique names, and the
// engagement's workbook.
//
// The workbook is served even when the store is unavailable — as "" plus a
// stated reason — because the LIBRARY half of the card is useful with no
// engagement at all, and refusing the whole state would hide it behind a 409.
func handlePretextState(w http.ResponseWriter, _ *http.Request) {
	lib := pretext.Library()

	// Resolve every id the library and the vocabularies can show. A name the
	// card cannot resolve is rendered as the bare id, never invented.
	names := map[string]string{}
	tactics := map[string]string{}
	for _, id := range pretext.TechniqueIDs() {
		if t, ok := attack.Lookup(id); ok {
			names[id] = t.Name
			tactics[id] = t.Tactic
		}
	}

	doc := ""
	storeNote := ""
	if s := getStore(); s != nil {
		d, err := s.GetPretextDesigns()
		if err != nil {
			storeNote = "workbook could not be read: " + err.Error()
		} else {
			doc = d
		}
	} else if getActiveEngagement() == "" {
		storeNote = "No engagement is active, so nothing can be saved. The library below is " +
			"still fully readable — create or switch to an engagement in Settings ▸ Engagement " +
			"to keep a draft."
	} else {
		storeNote = "Engagement store unavailable (set $MESH_PSK, or this is a nosqlite build). " +
			"The library is readable; drafts cannot be persisted."
	}

	writeJSON(w, map[string]interface{}{
		"library":         lib,
		"doc":             doc,
		"active":          getActiveEngagement(),
		"store_note":      storeNote,
		"methods":         pretext.Methods(),
		"goals":           pretext.Goals(),
		"payloads":        pretext.Payloads(),
		"levers":          pretext.Levers(),
		"technique_names": names,
		"technique_tacts": tactics,
	})
}

// handlePretextDesigns is GET the workbook / POST {doc} to replace it.
//
// REPLACE, NOT MERGE. The card holds the whole workbook in memory and writes it
// back after every edit, which is the same contract /api/attack-flow has. It
// means two consoles editing the same engagement's pretexts will last-write-win,
// and that is stated rather than papered over with a revision counter nothing
// else in this store has.
func handlePretextDesigns(w http.ResponseWriter, r *http.Request) {
	s, ok := storeOr409(w)
	if !ok {
		return
	}
	switch r.Method {
	case http.MethodGet:
		doc, err := s.GetPretextDesigns()
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, map[string]interface{}{"doc": doc, "active": getActiveEngagement()})
	case http.MethodPost:
		var body struct {
			Doc string `json:"doc"`
		}
		if err := decodeBody(r, &body); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
			return
		}
		// The doc is opaque to the store, but it still has to BE a document:
		// writing a truncated body would lose the whole workbook silently, and
		// the operator would only find out the next time they opened the card.
		if d := strings.TrimSpace(body.Doc); d != "" && !json.Valid([]byte(d)) {
			writeErr(w, http.StatusBadRequest,
				"workbook is not valid JSON — refusing to overwrite the stored one with it")
			return
		}
		if err := s.SetPretextDesigns(body.Doc); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, map[string]interface{}{"ok": true})
	default:
		writeErr(w, http.StatusMethodNotAllowed, "GET or POST")
	}
}
