package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"internal/sync-mesh/pkg/audit"
	"internal/sync-mesh/pkg/bluecheck"
	"internal/sync-mesh/pkg/canary"
	"internal/sync-mesh/pkg/store"
	"internal/sync-mesh/pkg/tui"
)

// runCanary is the controller-local `canary` command: it surfaces burn-tripwire
// trips recorded in the engagement store. Canaries are BAKED at build time (`kitgen
// generate --canary…` or the web Evasion Builder) and TRIP at runtime on the mesh
// alarm plane; this command is the read-side. It is deliberately local-only (no mesh
// verb) — a trip is an operator alarm, not something to ask an agent about.
func runCanary(args []string) {
	sub := "trips"
	if len(args) > 0 {
		sub = strings.ToLower(args[0])
	}
	switch sub {
	case "help", "-h", "--help":
		fmt.Println(tui.Section("canary — burn tripwires (Sliver-DNS-canary analog)"))
		fmt.Println("  " + tui.Cmd("canary trips") + "   List recorded trips (mesh self-checks + passive DNS/HTTP hits)")
		fmt.Println("  " + tui.Cmd("canary status") + "  Store availability + trip count")
		fmt.Println("  " + tui.Cmd("canary gaps") + "    Honesty rest-gaps — what a tripwire does NOT do")
		fmt.Println()
		fmt.Println(tui.Gray + "  Bake tripwires into a build with `kitgen generate --canary[…]` or the" + tui.Reset)
		fmt.Println(tui.Gray + "  Evasion Builder. Reactions: notify (default) | morph | scrub | all." + tui.Reset)
	case "gaps", "restgaps", "rest-gaps":
		fmt.Println(tui.Section("canary — honesty rest-gaps"))
		for _, g := range canary.RestGaps() {
			fmt.Println("  " + tui.Gray + "• " + g + tui.Reset)
		}
	case "status":
		if engStore == nil {
			fmt.Println(tui.Warn("no engagement store — trips are surfaced in the Operator Log + webhooks but not persisted"))
			return
		}
		trips, err := engStore.CanaryTrips()
		if err != nil {
			fmt.Println(tui.Warn("canary store unavailable: " + err.Error()))
			return
		}
		fmt.Printf("  %sBurn tripwires:%s %d recorded trip(s) in this engagement\n", tui.Bold, tui.Reset, len(trips))
	case "trips", "list", "ls":
		if engStore == nil {
			fmt.Println(tui.Warn("no engagement store — nothing persisted; watch the Operator Log for live trips"))
			return
		}
		trips, err := engStore.CanaryTrips()
		if err != nil {
			fmt.Println(tui.Warn("canary store unavailable: " + err.Error()))
			return
		}
		if len(trips) == 0 {
			fmt.Println(tui.Info("no burn-tripwire trips recorded — quiet is good"))
			return
		}
		fmt.Println(tui.Section(fmt.Sprintf("Burn tripwires — %d trip(s)", len(trips))))
		for _, t := range trips {
			reason := t.Reason
			if t.TokenID != "" && !strings.Contains(reason, ":") {
				reason += ":" + t.TokenID
			}
			loc := t.Host
			if t.User != "" {
				loc = t.User + "@" + t.Host
			}
			hits := ""
			if t.Count > 1 {
				hits = fmt.Sprintf(" %s×%d%s", tui.Yellow, t.Count, tui.Reset)
			}
			fmt.Printf("  %s[%s]%s %s%s%s%s  build=%s  react=%s\n",
				tui.BrightRed, t.Source, tui.Reset, tui.Bold, reason, tui.Reset, hits,
				shortHex(t.BuildID), t.Reaction)
			meta := "      " + tui.Gray + "last " + t.LastSeen
			if loc != "" && loc != "@" {
				meta += "  host=" + loc
			}
			if t.Detail != "" {
				meta += "  (" + t.Detail + ")"
			}
			fmt.Println(meta + tui.Reset)
		}
	default:
		fmt.Println(tui.Err("unknown canary subcommand " + tui.Cmd(sub) + " — try `canary help`"))
	}
}

// shortHex trims a build id for display without losing traceability.
func shortHex(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}

// handleCanaryTrip processes a burn-tripwire trip forwarded up from the operator's
// local rascal over IPC (event "canary_trip"). It is the V5 unify point: a trip is
// surfaced exactly like a BlueCheck burn — Operator Log line + audit event +
// webhook fan-out — and, when the trip's reaction asks for it, drives the SAME
// operator-side auto-repair (rebuild/morph) path BlueCheck uses.
//
// The payload is a canary.TripEvent JSON. It carries no secrets (decoy-token
// identity + coarse host context only), so it is safe to print and audit-log.
func handleCanaryTrip(data string) {
	trip, err := canary.UnmarshalTrip([]byte(data))
	if err != nil {
		return // malformed trip on the wire — ignore quietly
	}
	surfaceCanaryTrip(trip)
}

// surfaceCanaryTrip is the V5 unify body shared by every ingestion path: the mesh
// alarm plane (self trips, via handleCanaryTrip over IPC) AND the loopback
// `/api/canary/hit` endpoint that receives passive DNS/HTTP token detonations
// relayed from the operator's own zone/drop-sink. It performs the four surfacing
// steps; callers only differ in how they obtain the TripEvent.
func surfaceCanaryTrip(trip canary.TripEvent) {
	// 1) Operator Log line (red, like a burn).
	fmt.Printf("\n  %s[!]%s Burn tripwire: %s\n", tui.BrightRed, tui.Reset, trip.Summary())

	// 2) Audit + engagement-store persistence (deduped by build/reason/token/host).
	if auditLog != nil {
		auditLog.Log(audit.EventCanary, "", "canary", trip.Summary())
	}
	if engStore != nil {
		now := time.Now().UTC().Format(time.RFC3339)
		seen := now
		if trip.TS > 0 {
			seen = time.Unix(trip.TS, 0).UTC().Format(time.RFC3339)
		}
		_ = engStore.UpsertCanaryTrip(store.CanaryTripRow{
			BuildID:   trip.BuildID,
			Source:    string(trip.Source),
			Reason:    trip.Reason,
			TokenID:   trip.TokenID,
			Host:      trip.Host,
			User:      trip.User,
			Detail:    trip.Detail,
			Reaction:  trip.Reaction,
			TS:        trip.TS,
			FirstSeen: seen,
			LastSeen:  now,
		})
	}

	// 3) Webhook fan-out to the operator's configured Slack/Discord/Teams targets
	//    (reuses BlueCheck's destinations; no bluecheck audit event is recorded).
	if blueCheck != nil {
		blueCheck.Notify("🐤 Burn tripwire: " + trip.Summary())
	}

	// 4) Reaction. notify is already satisfied by the surfacing above; scrub is a
	//    LOCAL agent action (the agent already self-scrubbed before we heard about
	//    it). morph is operator-driven: kick the same auto-repair BlueCheck runs.
	if reactionHas(trip.Reaction, "morph") {
		triggerCanaryMorph(trip)
	}
}

// handleCanaryHit is the loopback receiver for PASSIVE (V1 DNS / V2 HTTP) token
// detonations. A baked KindDNS/KindHTTP token is a decoy FQDN/URL that encodes the
// token id; when it resolves/fetches, the operator's OWN authoritative zone or
// drop-sink observes it and relays that observation here. The controller then
// surfaces it on the SAME V5 path a mesh self-trip takes (Operator Log + audit +
// webhook + optional morph).
//
// It is a GET or POST JSON/form endpoint on the loopback graph API (like every
// other /api route — no external exposure; the operator tunnels their zone/sink
// webhook to localhost). Passive trips carry no agent-side reaction, so the
// reaction defaults to notify; the operator may request morph via `react` if the
// baked build should be treated as burned.
//
// HONESTY: this endpoint does not, and cannot, verify the hit came from a real
// resolution — it trusts the operator's relay. It is a convenience sink, not an
// authentication boundary; keep it loopback-only. There is no on-target reaction
// for a passive trip (the agent may be long gone or unreachable).
func handleCanaryHit(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	// Accept params from a JSON body (POST) or the query/form (GET or POST form).
	var body struct {
		Token  string `json:"token"`
		Build  string `json:"build"`
		Source string `json:"src"`
		Reason string `json:"reason"`
		Host   string `json:"host"`
		Detail string `json:"detail"`
		React  string `json:"react"`
	}
	if r.Method == http.MethodPost && strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		_ = json.NewDecoder(r.Body).Decode(&body)
	}
	pick := func(v, q string) string {
		if v != "" {
			return v
		}
		return strings.TrimSpace(r.URL.Query().Get(q))
	}
	token := pick(body.Token, "token")
	build := pick(body.Build, "build")
	srcRaw := strings.ToLower(pick(body.Source, "src"))
	reason := pick(body.Reason, "reason")
	host := pick(body.Host, "host")
	detail := pick(body.Detail, "detail")
	react := pick(body.React, "react")

	// Classify the source. Default to DNS (the Sliver-canary-exact case); an
	// explicit src=http selects the drop-sink case.
	src := canary.SourceDNS
	if srcRaw == string(canary.SourceHTTP) || srcRaw == "http" {
		src = canary.SourceHTTP
	}
	if reason == "" {
		if src == canary.SourceHTTP {
			reason = canary.ReasonHTTP
		} else {
			reason = canary.ReasonDNS
		}
	}
	if token == "" && build == "" {
		http.Error(w, `{"error":"need at least one of token or build"}`, 400)
		return
	}

	// Passive trips carry the operator-chosen reaction; notify is the safe default
	// (the agent isn't in the loop for a passive external hit). Fold through the
	// shared parser so "morph"/"all"/etc. normalize identically to a baked spec.
	reaction := "notify"
	if strings.TrimSpace(react) != "" {
		reaction = canary.ParseReaction(react).String()
	}

	trip := canary.TripEvent{
		BuildID:  build,
		Source:   src,
		Reason:   reason,
		TokenID:  token,
		Host:     host,
		Detail:   detail,
		Reaction: reaction,
		TS:       time.Now().Unix(),
	}
	surfaceCanaryTrip(trip)
	json.NewEncoder(w).Encode(map[string]string{"status": "recorded", "reason": trip.Reason, "source": string(trip.Source)})
}

// reactionHas reports whether a compact reaction label (e.g. "notify+morph+scrub")
// contains the given component.
func reactionHas(reaction, want string) bool {
	for _, p := range strings.Split(reaction, "+") {
		if strings.TrimSpace(p) == want {
			return true
		}
	}
	return false
}

// triggerCanaryMorph drives the operator-side rebuild/morph reaction for a trip
// whose reaction includes "morph". It reuses autoBurnHandler by synthesizing a
// BurnEvent from the trip and reading the live BlueCheck rebuild config.
//
// HONESTY / REST-GAP: a canary trip identifies a BUILD (BuildID), not the burned
// SHA-256 hash BlueCheck's peer inventory is keyed on, so the morph-push target
// resolution (findPeersWithHash) will not match and the auto-repair will rebuild +
// sign a fresh variant but log "no peers matched" rather than push. That is the
// honest, safe outcome (P5 blast-radius): the operator gets a ready-to-push variant
// and an explicit note, not an unsolicited fleet-wide push off a heuristic trip.
func triggerCanaryMorph(trip canary.TripEvent) {
	if blueCheck == nil {
		if auditLog != nil {
			auditLog.Log(audit.EventCanary, "", "canary", "morph reaction requested but BlueCheck/rebuild config unavailable — trip was notified only")
		}
		return
	}
	cfg := blueCheck.Config()
	if strings.TrimSpace(cfg.RebuildConfig) == "" {
		if auditLog != nil {
			auditLog.Log(audit.EventCanary, "", "canary", "morph reaction requested but no rebuild spec (set `bluecheck rebuild-config <spec.json>`) — trip was notified only")
		}
		return
	}
	ev := bluecheck.BurnEvent{
		Hash:   trip.BuildID, // not a sha256 → no inventory peer match (documented)
		Label:  "canary:" + trip.Reason,
		Source: "canary",
		Action: bluecheck.OnBurnMorph,
		Config: cfg,
	}
	note, err := autoBurnHandler(context.Background(), ev)
	if auditLog == nil {
		return
	}
	switch {
	case err != nil:
		auditLog.Log(audit.EventCanary, "", "canary", "morph reaction FAILED: "+err.Error())
	case note != "":
		auditLog.Log(audit.EventCanary, "", "canary", "morph reaction: "+note)
	}
}
