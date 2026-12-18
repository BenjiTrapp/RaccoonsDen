package main

// Active Directory domains the mesh has noticed, held for the console graph.
//
// WHY THIS EXISTS. Every time the console opens a peer's details it already
// asks that peer for `info`, and the reply can now say which domain the host is
// joined to. This file files that sighting so the graph can draw one node per
// domain without anyone sending a single extra command to find it. The parsing
// and the merge live in pkg/adsight; this is only the controller's one store,
// the audit line, and the read-only endpoint.
//
// WHY IN RAM ONLY. A sighting is a claim, not a fact: nothing here re-checks
// it, so a copy that survived a restart would present a stale claim as if it
// were still true. Losing it costs one more `info`. It is deliberately NOT in
// the engagement store or on disk, and it holds no credential — a domain name,
// a DC name and the peer that saw them, nothing that opens a door.
//
// RENDERING SENDS NOTHING. GET /api/ad/sightings reads the store and returns
// it. It holds no mesh client and dispatches no command to any peer; a graph
// that polls it is looking at what the mesh already knew.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"internal/sync-mesh/pkg/adsight"
	"internal/sync-mesh/pkg/audit"
)

var (
	adSightings = adsight.NewStore()

	// adNoteMu makes "is this domain new?" and "add it" one step. Without it
	// two details panels opened together could both see the domain as new and
	// write two audit lines for one domain.
	adNoteMu sync.Mutex
)

// noteADSightings files the sightings and writes ONE audit line per domain that
// was new to the store, not one per sighting: the console polls `info`, and a
// line per poll would bury the one fact worth auditing — that a domain
// appeared.
//
// THE LINE NAMES THE DOMAIN, THE PEER, THE TIER AND THE SOURCE, AND NOTHING
// ELSE. The domain is the finding: a trail that said a domain was learned
// without saying which could not answer what it exists for. Not the evidence
// text, not the DC: those came from a peer and are free text, and no
// credential belongs in a log that may be shipped elsewhere.
func noteADSightings(in []adsight.Sighting) {
	if len(in) == 0 {
		return
	}
	adNoteMu.Lock()
	defer adNoteMu.Unlock()

	known := map[string]bool{}
	for _, d := range adSightings.Domains() {
		known[d.Domain] = true
	}
	if adSightings.Add(in...) == 0 {
		return
	}
	if auditLog == nil {
		return
	}
	for _, d := range adSightings.Domains() {
		if known[d.Domain] {
			continue
		}
		// Every sighting of a new domain came from this call; report the one
		// that set its tier.
		for _, sg := range d.Sightings {
			if sg.Tier == d.Tier {
				auditLog.Log(audit.EventCommandSent, sg.Peer,
					fmt.Sprintf("AD domain %s sighted, tier %s", d.Domain, sg.Tier), sg.Source)
				break
			}
		}
	}
}

// registerADSightingHandlers serves the sightings. Read-only by construction:
// the handler is given no way to reach a peer.
func registerADSightingHandlers(mux *http.ServeMux) {
	mux.HandleFunc("/api/ad/sightings", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, `{"error":"GET only"}`, http.StatusMethodNotAllowed)
			return
		}
		g := adSightings.Graph()
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"domains": adSightings.Domains(),
			"nodes":   g.Nodes,
			"edges":   g.Edges,
			"honesty": adSightings.Honesty(),
		})
	})
}

// adSightState is what the netintel hook must remember between results.
var adSightState = struct {
	mu sync.Mutex
	// lastRun is the last time a peer's netintel output was scanned.
	lastRun map[string]time.Time
}{lastRun: map[string]time.Time{}}

// adSightMinInterval is the floor between scans of one peer's netintel output.
//
// FIFTEEN SECONDS IS A JUDGEMENT, NOT A MEASUREMENT, and it is written here so
// it can be argued with. A netintel run listens for ~35 seconds and returns one
// report, so a human-paced sequence is never skipped; the limit exists for a
// peer that is scripted to loop it. The cost of being too generous is a loop
// re-scanning the same report; too strict, a domain seen in a second report
// moments after the first waits for the next run. Sightings merge by domain, so
// a skipped scan loses an observation, never a domain already known.
const adSightMinInterval = 15 * time.Second

// adSightMaxOutput bounds what is scanned. A passive report is a few KiB; a
// megabyte of it is something else, and its tail is not worth a parser's time.
const adSightMaxOutput = 1 << 20 // 1 MiB

// autoFileADSighting reads a finished netintel result and files the domains it
// names, with the peer that ran it as the observer. It is called from
// cmdQueue.complete beside autoFileLoot, for successful results only: an error
// message is prose, and prose is where a pattern finds things that are not
// there.
//
// IT ONLY READS OUTPUT THAT ALREADY ARRIVED. It dispatches no command and sends
// no packet. It returns at once for any other command, and for a result with no
// peer — a sighting with no observer cannot say who saw it.
func autoFileADSighting(command, peer, output string) {
	if peer == "" || firstWordOf(strings.TrimSpace(command)) != "netintel" {
		return
	}

	adSightState.mu.Lock()
	last, seen := adSightState.lastRun[peer]
	adSightState.mu.Unlock()
	if seen && time.Since(last) < adSightMinInterval {
		return
	}

	if len(output) > adSightMaxOutput {
		output = output[:adSightMaxOutput]
	}
	found := adsight.FromNetintel(peer, []byte(output))
	if len(found) == 0 {
		return // a report that held nothing must not block a richer one
	}

	// The window is spent only now. Re-check under the lock: two results from
	// one peer may both have parsed while neither had stamped.
	adSightState.mu.Lock()
	if last, ok := adSightState.lastRun[peer]; ok && time.Since(last) < adSightMinInterval {
		adSightState.mu.Unlock()
		return
	}
	adSightState.lastRun[peer] = time.Now()
	adSightState.mu.Unlock()

	noteADSightings(found)
}
