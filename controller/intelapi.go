package main

// Operator surface for the threat-intel feed corpus (pkg/intelfeed).
//
// WHERE THE DATABASE LIVES, AND WHY NOT IN THE ENGAGEMENT STORE. The corpus is a
// rolling archive of PUBLIC advisories that outlives any single engagement, so it
// sits beside the engagements rather than inside one: re-fetching thirteen feeds
// per engagement would be waste, and mixing unverified public text into the same
// tables as operator findings would blur which is which.
//
// It is still encrypted, with its own HKDF label ("intelfeed/v1") — so a leaked
// intel corpus cannot open an engagement, and an engagement key cannot read the
// watch list. The feed CONTENT is public; the keywords are not, because a watch
// list states what the operation cares about.
//
// REFRESHING IS AN ACT, NOT A SCHEDULE. Every refresh egresses from this host to
// every enabled source, which is attributable and, on a timer, a recognisable
// pattern. There is no background poller: the operator asks.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"internal/sync-mesh/pkg/intelfeed"
	"internal/sync-mesh/pkg/keyderiv"
)

var (
	intelMu sync.Mutex
	intelDB *intelfeed.DB
	// intelRefreshing guards against two refreshes racing: the second would
	// duplicate the egress for nothing, since the first is already storing.
	intelRefreshing bool
)

// intelPath resolves the corpus file. $RD_INTEL_DB wins, then the engagements
// root's sibling, then the working directory — the same escalation the rest of
// the controller uses for operator-local state.
func intelPath() string {
	if p := strings.TrimSpace(os.Getenv("RD_INTEL_DB")); p != "" {
		return p
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		dir := filepath.Join(home, ".raccoons-den")
		if err := os.MkdirAll(dir, 0o700); err == nil {
			return filepath.Join(dir, "intel.db")
		}
	}
	return "intel.db"
}

// openIntel opens the corpus on first use. A missing PSK is reported as such:
// the watch list is sensitive, so an unencrypted corpus is not offered as a
// convenient fallback.
func openIntel() (*intelfeed.DB, error) {
	intelMu.Lock()
	defer intelMu.Unlock()
	if intelDB != nil {
		return intelDB, nil
	}
	psk := os.Getenv("MESH_PSK")
	if psk == "" {
		return nil, fmt.Errorf("MESH_PSK is not set — the intel corpus stays closed. " +
			"The feed content is public, but the keyword watch list is not, so it is " +
			"never written unencrypted")
	}
	k := keyderiv.Key32(psk, "intelfeed/v1")
	db, err := intelfeed.Open(intelPath(), k[:])
	if err != nil {
		return nil, err
	}
	if f, kw, err := intelfeed.EnsureDefaults(db); err != nil {
		// Seeding is best-effort: a corpus that opened but could not be seeded
		// is still usable, and saying so beats failing the whole feature.
		warnStore("intel: seeding defaults: " + err.Error())
	} else if f > 0 || kw > 0 {
		fmt.Printf("  intel corpus seeded: %d feeds, %d example keywords (%s)\n",
			f, kw, intelPath())
	}
	intelDB = db
	return intelDB, nil
}

func registerIntelAPI(mux *http.ServeMux) {
	mux.HandleFunc("/api/intel/state", handleIntelState)
	mux.HandleFunc("/api/intel/refresh", handleIntelRefresh)
	mux.HandleFunc("/api/intel/feed", handleIntelFeed)
	mux.HandleFunc("/api/intel/keyword", handleIntelKeyword)
	mux.HandleFunc("/api/intel/alert", handleIntelAlert)
	mux.HandleFunc("/api/intel/items", handleIntelItems)
	mux.HandleFunc("/api/intel/prune", handleIntelPrune)
}

func intelErr(w http.ResponseWriter, err error) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
}

// handleIntelState is everything the card needs to render in one call: stats,
// feeds with their last status, the watch list, and the open alerts.
func handleIntelState(w http.ResponseWriter, r *http.Request) {
	db, err := openIntel()
	if err != nil {
		intelErr(w, err)
		return
	}
	stats, err := db.Stats()
	if err != nil {
		intelErr(w, err)
		return
	}
	feeds, err := db.Feeds()
	if err != nil {
		intelErr(w, err)
		return
	}
	kws, err := db.Keywords()
	if err != nil {
		intelErr(w, err)
		return
	}
	openOnly := r.URL.Query().Get("all") != "1"
	alerts, err := db.Alerts(openOnly, 120)
	if err != nil {
		intelErr(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"stats":      stats,
		"feeds":      feeds,
		"keywords":   kws,
		"alerts":     alerts,
		"refreshing": intelIsRefreshing(),
		"socks":      strings.TrimSpace(os.Getenv("RD_INTEL_SOCKS")),
		"categories": []string{"advisory", "vendor", "research", "daily", "news", "exploit"},
		"criticality": []string{string(intelfeed.CritCritical), string(intelfeed.CritHigh),
			string(intelfeed.CritMedium), string(intelfeed.CritLow)},
	})
}

func intelIsRefreshing() bool {
	intelMu.Lock()
	defer intelMu.Unlock()
	return intelRefreshing
}

// handleIntelRefresh fetches. POST only, because it puts requests on the wire
// from this host — a GET would make it reachable from a link.
func handleIntelRefresh(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"POST only — a refresh egresses from this host"}`,
			http.StatusMethodNotAllowed)
		return
	}
	db, err := openIntel()
	if err != nil {
		intelErr(w, err)
		return
	}
	var req struct {
		Only string `json:"only"`
	}
	json.NewDecoder(r.Body).Decode(&req)

	intelMu.Lock()
	if intelRefreshing {
		intelMu.Unlock()
		intelErr(w, fmt.Errorf("a refresh is already running — the second one would repeat "+
			"the same egress for nothing"))
		return
	}
	intelRefreshing = true
	intelMu.Unlock()
	defer func() {
		intelMu.Lock()
		intelRefreshing = false
		intelMu.Unlock()
	}()

	// An explicit SOCKS proxy (the mesh's own exit, or a Tor instance the
	// operator runs) is opt-in: nothing is proxied unless asked, because a
	// default that silently routes traffic somewhere is worse than none.
	client, err := intelfeed.NewClient(strings.TrimSpace(os.Getenv("RD_INTEL_SOCKS")), 25*time.Second)
	if err != nil {
		intelErr(w, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Minute)
	defer cancel()
	sum, err := intelfeed.Refresh(ctx, db, client, intelfeed.RefreshOpts{Only: req.Only})
	if err != nil {
		intelErr(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(sum)
}

// handleIntelFeed adds, toggles or removes a source.
func handleIntelFeed(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"POST only"}`, http.StatusMethodNotAllowed)
		return
	}
	db, err := openIntel()
	if err != nil {
		intelErr(w, err)
		return
	}
	var req struct {
		Action   string `json:"action"` // add | enable | disable | delete
		ID       string `json:"id"`
		Name     string `json:"name"`
		URL      string `json:"url"`
		Category string `json:"category"`
		Kind     string `json:"kind"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		intelErr(w, fmt.Errorf("bad request"))
		return
	}
	switch req.Action {
	case "add":
		err = db.UpsertFeed(intelfeed.Feed{
			Name: strings.TrimSpace(req.Name), URL: strings.TrimSpace(req.URL),
			Category: strings.TrimSpace(req.Category), Kind: intelfeed.Kind(req.Kind),
			Enabled: true,
		})
	case "enable":
		err = db.SetFeedEnabled(req.ID, true)
	case "disable":
		err = db.SetFeedEnabled(req.ID, false)
	case "delete":
		// Items and alerts are deliberately left behind — see pkg/intelfeed/db.go.
		err = db.DeleteFeed(req.ID)
	default:
		err = fmt.Errorf("unknown action %q — have: add, enable, disable, delete", req.Action)
	}
	if err != nil {
		intelErr(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"ok": req.Action})
}

func handleIntelKeyword(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"POST only"}`, http.StatusMethodNotAllowed)
		return
	}
	db, err := openIntel()
	if err != nil {
		intelErr(w, err)
		return
	}
	var req struct {
		Action    string `json:"action"` // add | delete | enable | disable
		ID        string `json:"id"`
		Term      string `json:"term"`
		Crit      string `json:"criticality"`
		Regex     bool   `json:"regex"`
		WholeWord *bool  `json:"whole_word"`
		Note      string `json:"note"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		intelErr(w, fmt.Errorf("bad request"))
		return
	}
	switch req.Action {
	case "add":
		// Whole-word defaults ON for literal terms: "AD" matching "GRADUAL",
		// "READ" and "ADFS" is the fastest way to make a watch list useless.
		whole := true
		if req.WholeWord != nil {
			whole = *req.WholeWord
		}
		crit := intelfeed.Criticality(req.Crit)
		if !crit.Valid() {
			crit = intelfeed.CritMedium
		}
		err = db.UpsertKeyword(intelfeed.Keyword{
			Term: strings.TrimSpace(req.Term), Crit: crit, Regex: req.Regex,
			WholeWord: whole && !req.Regex, Enabled: true, Note: req.Note,
		})
	case "delete":
		err = db.DeleteKeyword(req.ID)
	default:
		err = fmt.Errorf("unknown action %q — have: add, delete", req.Action)
	}
	if err != nil {
		intelErr(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"ok": req.Action})
}

func handleIntelAlert(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"POST only"}`, http.StatusMethodNotAllowed)
		return
	}
	db, err := openIntel()
	if err != nil {
		intelErr(w, err)
		return
	}
	var req struct {
		ID    string `json:"id"`
		Acked bool   `json:"acked"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		intelErr(w, fmt.Errorf("bad request"))
		return
	}
	if err := db.AckAlert(req.ID, req.Acked); err != nil {
		intelErr(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]bool{"acked": req.Acked})
}

func handleIntelItems(w http.ResponseWriter, r *http.Request) {
	db, err := openIntel()
	if err != nil {
		intelErr(w, err)
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	items, err := db.Items(r.URL.Query().Get("feed"), limit)
	if err != nil {
		intelErr(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"items": items})
}

// handleIntelPrune drops old, quiet items. Unacknowledged alerts are never
// pruned (pkg/intelfeed enforces that, not this handler).
func handleIntelPrune(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"POST only"}`, http.StatusMethodNotAllowed)
		return
	}
	db, err := openIntel()
	if err != nil {
		intelErr(w, err)
		return
	}
	var req struct {
		Days int `json:"days"`
	}
	json.NewDecoder(r.Body).Decode(&req)
	if req.Days <= 0 {
		req.Days = 90
	}
	items, alerts, err := db.Prune(time.Duration(req.Days)*24*time.Hour, time.Now())
	if err != nil {
		intelErr(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"items_removed": items, "alerts_removed": alerts, "days": req.Days,
		"note": "unacknowledged alerts and the items they point at are never pruned",
	})
}
