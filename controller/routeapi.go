package main

// JSON API for the RaccoonRoute card.
//
// Structured, not scraped: the card gets the planner's own types (pkg/raccroute is
// json-tagged throughout) instead of parsing the terminal rendering. The hook card learned
// that lesson the expensive way — a card that reads human-readable output breaks on every
// change to the wording, and the wording here is the part most likely to change, because it
// carries the reasoning.
//
// Every state-changing path still routes through runRouteOp, so a click and a typed command
// cannot behave differently — including the refusals (`--via` on a command that cannot take
// it, a reachability test without --confirm).

import (
	"encoding/json"
	"net/http"
	"strings"

	"internal/sync-mesh/pkg/raccroute"
)

func registerRouteAPI(mux *http.ServeMux) {
	mux.HandleFunc("/api/route/state", handleRouteState)
	mux.HandleFunc("/api/route/plan", handleRoutePlan)
	mux.HandleFunc("/api/route/relay", handleRouteRelay)
	mux.HandleFunc("/api/route/learn", handleRouteLearn)
	mux.HandleFunc("/api/route/test", handleRouteTest)
	mux.HandleFunc("/api/route/design", handleRouteDesign)
	mux.HandleFunc("/api/route/probe", handleRouteProbe)
	mux.HandleFunc("/api/route/doctrine", handleRouteDoctrine)
	mux.HandleFunc("/api/route/tools", handleRouteTools)
	mux.HandleFunc("/api/route/chains", handleRouteChains)
	mux.HandleFunc("/api/route/script", handleRouteScript)
}

type routeStateView struct {
	Peers []raccroute.Peer `json:"peers"`
	// ViaCapable is the exact set of commands that accept --via, so the card can grey out
	// forward mode for anything else instead of letting the operator discover it from a
	// refusal.
	ViaCapable []string `json:"via_capable"`
	Modes      []string `json:"modes"`
	// Protocols is the tunnelling-tool list for a hop that is NOT a rascal. Shipped from
	// here so the node editor cannot offer a tool the planner has no command for.
	Protocols []string `json:"protocols"`
	Gaps      []string `json:"gaps"`
	Error     string   `json:"error,omitempty"`
}

func handleRouteState(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	st := routeStateView{
		Peers:      []raccroute.Peer{},
		ViaCapable: raccroute.ViaCapableCommands(),
		Modes:      []string{"tunnel", "on-peer", "forward", "relay"},
		Protocols:  raccroute.Protocols(),
		Gaps:       raccroute.RestGaps(),
	}
	peers, err := routePeers()
	if err != nil {
		st.Error = err.Error()
		json.NewEncoder(w).Encode(st)
		return
	}
	if peers != nil {
		st.Peers = peers
	}
	json.NewEncoder(w).Encode(st)
}

func handleRoutePlan(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"POST only"}`, http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Target string   `json:"target"`
		Mode   string   `json:"mode"`
		Chain  []string `json:"chain"`
		Cmd    string   `json:"cmd"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		json.NewEncoder(w).Encode(map[string]string{"error": "bad request"})
		return
	}
	peers, err := routePeers()
	if err != nil {
		json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	// Resolve the short ids the card shows back to full peer ids, the way `use` does.
	chain := make([]string, 0, len(req.Chain))
	for _, c := range req.Chain {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		for _, p := range peers {
			if strings.HasPrefix(p.ID, c) {
				c = p.ID
				break
			}
		}
		chain = append(chain, c)
	}
	mode := raccroute.Mode(strings.TrimSpace(req.Mode))
	if mode == "" {
		mode = raccroute.ModeTunnel
	}
	route, err := raccroute.Plan(req.Target, peers, mode, chain, req.Cmd)
	if err != nil {
		// A refusal is a FINDING here (the --via list, an unknown mode, a target nobody can
		// reach), so it goes back as the reason rather than as a generic failure.
		json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	// The manifest is built from the route being returned, in the same response: a
	// checklist fetched separately could describe a different plan than the one on screen.
	json.NewEncoder(w).Encode(withManifest(route))
}

func handleRouteRelay(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"matrix":    raccroute.RelayMatrix(),
		"kerberos":  raccroute.KerberosMatrix(),
		"coercions": raccroute.Coercions(),
		"notes":     raccroute.RelayNotes(),
	})
}

func handleRouteLearn(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"POST only"}`, http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Peer string `json:"peer"`
		Nets string `json:"nets"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		json.NewEncoder(w).Encode(map[string]string{"error": "bad request"})
		return
	}
	out, err := runRouteOp([]string{"learn", req.Peer, req.Nets})
	if err != nil {
		json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	json.NewEncoder(w).Encode(map[string]string{"output": webText(out)})
}

// handleRouteTest is the one endpoint that puts a packet on the wire. It refuses to do so
// without an explicit confirm, and the card's button asks first — the same two-step the
// terminal has, because a reachability test is attributable to the exit peer.
func handleRouteTest(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"POST only"}`, http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Target  string   `json:"target"`
		Chain   []string `json:"chain"`
		Confirm bool     `json:"confirm"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		json.NewEncoder(w).Encode(map[string]string{"error": "bad request"})
		return
	}
	argv := []string{"test", req.Target}
	if len(req.Chain) > 0 {
		argv = append(argv, "--chain", strings.Join(req.Chain, ","))
	}
	if req.Confirm {
		argv = append(argv, "--confirm")
	}
	out, err := runRouteOp(argv)
	if err != nil {
		json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	json.NewEncoder(w).Encode(map[string]string{"output": webText(out), "confirmed": boolStr(req.Confirm)})
}

func boolStr(b bool) string {
	if b {
		return "1"
	}
	return ""
}

// handleRouteDesign plans a route for a DRAWN design. The hops come from the diagram, so the
// planner does not choose an exit here — the operator already did, by drawing it. What comes
// back is the split that a generic pivot diagram cannot express: hops bound to a rascal need
// NO tunnelling tool (the implant already dialled out), hops that are ordinary hosts each get
// a named external one.
//
// The body is the upstream export format verbatim, so a diagram drawn on
// benjitrapp.github.io/raccoon-route can be planned here without conversion.
func handleRouteDesign(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"POST only"}`, http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Design raccroute.Design `json:"design"`
		Mode   string           `json:"mode"`
		Cmd    string           `json:"cmd"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		json.NewEncoder(w).Encode(map[string]string{"error": "that is not a hop-designer export: " + err.Error()})
		return
	}
	peers, err := routePeers()
	if err != nil {
		json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	mode := raccroute.Mode(strings.TrimSpace(req.Mode))
	if mode == "" {
		mode = raccroute.ModeTunnel
	}
	route, err := raccroute.PlanDesign(req.Design, peers, mode, req.Cmd)
	if err != nil {
		// Refusals are findings here too: two TARGET nodes, a mesh chain asked to pass
		// through a host, --via on a command that cannot take it.
		json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	json.NewEncoder(w).Encode(withManifest(route))
}

// handleRouteTools serves the tunnelling-tool catalogue: the designer's inspector uses it to
// offer only tools that have a playbook, filtered by the hop's OS, and to show what each one
// leaves behind. Optional ?os= and the substitution params render a tool for a concrete hop.
func handleRouteTools(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	q := r.URL.Query()
	if key := q.Get("key"); key != "" {
		tl, ok := raccroute.ToolByKey(key)
		if !ok {
			json.NewEncoder(w).Encode(map[string]string{"error": "no tool " + key})
			return
		}
		sub := raccroute.ToolSubst{
			PivotIP: q.Get("pivot"), PivotUser: q.Get("user"), PivotIface: q.Get("iface"),
			TargetIP: q.Get("target"), TargetPort: q.Get("port"), TargetSubnet: q.Get("subnet"),
		}
		out := map[string]any{"key": tl.Key, "name": tl.Name, "os": tl.OS, "why": tl.Why,
			"artefact": tl.Artefact, "phases": map[string]any{}}
		ph := out["phases"].(map[string]any)
		for _, phase := range []raccroute.ToolPhase{raccroute.PhaseSetup, raccroute.PhaseVerify,
			raccroute.PhaseNextHop, raccroute.PhaseReference} {
			ph[string(phase)] = tl.Render(phase, sub)
		}
		json.NewEncoder(w).Encode(out)
		return
	}
	json.NewEncoder(w).Encode(map[string]any{
		"tools": raccroute.ToolsForOS(q.Get("os")),
		"all":   raccroute.PivotTools(),
	})
}

// handleRouteChains serves the named relay chains with their prerequisites, detections and
// the control that ends each one. The defender column travels with them by design.
func handleRouteChains(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"chains": raccroute.RelayChains()})
}

// handleRouteProbe pulls one peer's own routing table and folds it into the planner. It is a
// FILE READ on the hop — no packets — but it is still a command that runs on somebody's host,
// so it is POST, not GET: a GET would make it reachable from a link.
func handleRouteProbe(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"POST only"}`, http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Peer string `json:"peer"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		json.NewEncoder(w).Encode(map[string]string{"error": "bad request"})
		return
	}
	out, err := runRouteOp([]string{"probe", req.Peer})
	if err != nil {
		json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	// The structured half, so the card can colour the provenance instead of parsing prose.
	peers, _ := routePeers()
	var facts []raccroute.RouteFact
	var verdict raccroute.EgressVerdict
	for _, p := range peers {
		if p.ID == req.Peer || strings.HasPrefix(p.ID, req.Peer) {
			facts = p.Facts
			verdict = raccroute.EgressFromFacts(routeProbedFor(p.ID))
			break
		}
	}
	json.NewEncoder(w).Encode(map[string]any{
		"output": webText(out), "facts": facts, "egress": verdict,
	})
}

// handleRouteDoctrine serves the ordered sequence, the OpSec rules, the egress-shape table
// and the file-transfer options. Static knowledge, deliberately kept apart from the probe's
// measurements — a card that showed them in one list would blur the difference between "this
// is what we read from the host" and "this is what usually holds".
func handleRouteDoctrine(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"phases":   raccroute.Doctrine(),
		"opsec":    raccroute.OpsecRules(),
		"egress":   raccroute.EgressShapes(),
		"transfer": raccroute.TransferOptions(),
		"summary":  raccroute.DoctrineSummary(),
	})
}

// handleRouteScript generates the per-hop scripts for a drawn design. It RETURNS them; it
// never writes to disk — the REPL's --out is the only path that does, and only when asked.
func handleRouteScript(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"POST only"}`, http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Design raccroute.Design `json:"design"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		json.NewEncoder(w).Encode(map[string]string{"error": "that is not a hop-designer export"})
		return
	}
	var peers []raccroute.Peer
	if designHasBinding(req.Design) {
		p, err := routePeers()
		if err != nil {
			json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}
		peers = p
	}
	out, err := raccroute.DesignScripts(req.Design, peers, "")
	if err != nil {
		json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	json.NewEncoder(w).Encode(map[string]any{"scripts": out})
}
