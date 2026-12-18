package main

// Playbook library for the Attack Flow Designer.
//
// WHY THIS EXISTS. The designer is good at recording what happened and feeding it into the
// report, and it starts EMPTY every single time. So the operator who most needs it — the
// one who has not run this kind of operation before — gets a blank canvas and a `+ Node`
// button. A playbook is the opposite: the chain already laid out, each step carrying the
// COMMAND that performs it and the reasoning for its position.
//
// PREPARED, NOT AUTOMATED. Inserting a playbook executes nothing. Every node lands with
// status `planned`, and the operator runs each command and moves the node to done/failed
// by hand. That is not a missing feature: the flow is the document the engagement REPORT is
// built from, and a graph that marked itself done would be a report that wrote itself.
//
// TWO RULES KEEP THESE HONEST, both enforced by tests:
//
//   1. Every technique id must exist in pkg/attack's catalogue. A playbook that invents
//      T1234 would put a fabricated technique straight into a customer report.
//   2. Every command must be a command this toolkit actually has. A prefilled command that
//      does not exist is worse than an empty canvas, because it is believed.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"internal/sync-mesh/pkg/attack"
)

// pbNode is one planned action: what to do, the command that does it, and why it sits here.
type pbNode struct {
	Label string `json:"label"`
	// Cmd is prefilled into the node's notes, which is the field the designer's inspector
	// already labels "Notes (commands / details)". Placeholders are in <angle brackets> so
	// an unsubstituted one is obvious rather than silently wrong.
	Cmd       string `json:"cmd,omitempty"`
	Technique string `json:"technique,omitempty"`
	Why       string `json:"why"`
}

type flowPlaybook struct {
	Key     string   `json:"key"`
	Label   string   `json:"label"`
	Purpose string   `json:"purpose"`
	Nodes   []pbNode `json:"nodes"`
	// Limits is what the playbook does not cover. Part of the playbook for the same reason
	// the hook chains carry theirs: a prepared sequence reads as complete.
	Limits []string `json:"limits"`
}

// flowPlaybooks returns the library. Deliberately few and deliberately END-TO-END: each one
// goes from "no access" to "something in the report", because a playbook that stops at the
// interesting part is where an operation stalls.
func flowPlaybooks() []flowPlaybook {
	return []flowPlaybook{
		{
			Key:     "browser-session",
			Label:   "Stored XSS → browser hook → ride the session",
			Purpose: "Turn one injection point into access to an application, without ever holding a credential. The chain that beats MFA, because the authentication already happened in the victim's browser.",
			Nodes: []pbNode{
				{
					Label: "Find the injection sink", Technique: "T1190",
					Why: "Nothing in this toolkit finds the XSS for you. The hook is POST-exploitation of an " +
						"injection point you already have — a support queue that renders ticket bodies, an " +
						"admin page echoing a header, a log viewer. Record the sink here so the report says " +
						"where the entry point was.",
				},
				{
					Label: "Start the victim-facing listener", Cmd: "hook start --listen 0.0.0.0:8099 --url https://<redirector>/",
					Technique: "T1185",
					Why: "VICTIM-facing, so it must not be the console's port. Front it with a TLS redirector " +
						"if the target page is HTTPS — mixed content means an https:// page will not load an " +
						"http:// script, and that failure is silent in the victim's browser.",
				},
				{
					Label: "Plant the hook in the sink", Cmd: "hook payload --xss",
					Technique: "T1059.007",
					Why: "Prints the drop-in <script> plus injection strings per context (attribute, " +
						"JS string, SVG, Markdown). Pick the one matching the sink you recorded in step 1 — " +
						"the generator hands you the string, finding the sink was your job.",
				},
				{
					Label: "Confirm the hook and read the page", Cmd: "hook step <session> recon 1",
					Technique: "T1217",
					Why: "The recon chain's first step tells you WHERE the payload fired: origin, URL, title, " +
						"language and the JS-readable cookies. The origin is the boundary of everything " +
						"after this, because `mirror` is bounded by the Same-Origin Policy.",
				},
				{
					Label: "Prove the fetch rides the session", Cmd: "hook step <session> session 2 /",
					Technique: "T1539",
					Why: "Fetch something you already know the victim can see. A 200 proves " +
						"credentials:\"include\" attached the HttpOnly cookie you cannot read; a 403 proves " +
						"it did not. One beacon for certainty before you chase the prize.",
				},
				{
					Label: "Walk the application through the victim", Cmd: "hook step <session> session 3 /admin",
					Technique: "T1213",
					Why: "Open the Page Mirror card for this session and follow the links it extracted from " +
						"each response. Every click is a new fetch THROUGH the victim, which is the only " +
						"route that never puts the operator's own address in the target's logs.",
				},
				{
					Label: "Take the part that outlives the tab", Cmd: "hook step <session> session 4",
					Technique: "T1528",
					Why: "A bearer token in localStorage can be used from the operator's own host, where " +
						"none of the hook's limits apply. A cookie cannot. This is the step that turns a " +
						"browser session into persistent access — and into a different detection problem.",
				},
				{
					Label: "Export the evidence", Cmd: "hook loot <session> --json",
					Technique: "T1005",
					Why: "Loot is MEMORY-ONLY and is discarded when the listener stops. Export before you " +
						"stop anything, and record the finding — the engagement report reads this flow, so a " +
						"node left at `planned` reads as work not done.",
				},
			},
			Limits: []string{
				"It does not find the injection point, and it cannot. Everything here assumes you already have one.",
				"The hook dies with the tab. There is no persistence, and a background tab is timer-throttled — a long walk through an application gets slow rather than failing.",
				"Every fetch is logged by the application as the VICTIM's activity, under their account.",
				"A strict CSP (script-src without the hook's origin, or connect-src without the beacon host) stops this at step 3, which is reported rather than failing silently.",
			},
		},
		{
			Key:     "ad-foothold",
			Label:   "Foothold → AD recon → service ticket → lateral",
			Purpose: "The classic path from one domain-joined host to a service account's credential, using what the mesh already carries. Each step is a command that exists; the thinking is in which order they answer each other.",
			Nodes: []pbNode{
				{
					Label: "Situational awareness", Cmd: "info",
					Technique: "T1082",
					Why: "Privilege level and host profile first, because half the later steps are only " +
						"possible elevated — and because running a loud tool from an unprivileged context " +
						"spends your access for nothing.",
				},
				{
					Label: "Map the reachable surface", Cmd: "recon",
					Technique: "T1018",
					Why: "Shares, hosts and installed software before any authenticated query. It is the " +
						"quietest step that still changes what you do next.",
				},
				{
					Label: "Enumerate the directory", Cmd: "ldap",
					Technique: "T1087.002",
					Why: "Users, groups, trusts and — the reason this step matters here — accounts carrying " +
						"a Service Principal Name. That list decides whether the next step is worth its " +
						"noise.",
				},
				{
					Label: "Find the paths that exist", Cmd: "bloodhound",
					Technique: "T1482",
					Why: "Collect once and read the graph: a path from the account you HAVE to the account " +
						"you want is worth more than another credential. This is also the step that most " +
						"often shows that kerberoasting is unnecessary.",
				},
				{
					Label: "Request the service tickets", Cmd: "gopacket getuserspns",
					Technique: "T1558.003",
					Why: "Kerberoasting proper: a TGS for each SPN account, crackable offline. Order matters " +
						"— doing this before the LDAP step means roasting accounts you have no reason to " +
						"want, and every request is a 4769 on the domain controller.",
				},
				{
					Label: "Crack offline, on your own host", Technique: "T1110.002",
					Why: "NO COMMAND HERE ON PURPOSE: this repo ships no password cracker, so this step is " +
						"hashcat or john on the operator's host. Offline, so it costs the target nothing " +
						"observable. A service account with a 20-year-old password is the usual win; a " +
						"managed service account is the usual disappointment, and that is a finding too.",
				},
				{
					Label: "Use it where it is meant to be used", Cmd: "winrm <host> --user <svc> --hash <nt>",
					Technique: "T1021.006",
					Why: "A service credential used from the host it belongs to is quiet; the same credential " +
						"used from a workstation that never touches that service is the anomaly a defender " +
						"keys on. Pick the source host deliberately.",
				},
				{
					Label: "Record it as a finding", Cmd: "finding add",
					Technique: "T1005",
					Why: "The ticket request, the crack and the lateral move are three different findings " +
						"with three different fixes (SPN hygiene, password policy, tiering). Splitting them " +
						"is what makes the report actionable instead of a story.",
				},
			},
			Limits: []string{
				"Kerberoasting needs an account with an SPN and a weak password. A domain using managed service accounts or 25-character passwords ends this path at the crack, which is the correct outcome and should be reported as a strength.",
				"Every TGS request is a 4769 on the domain controller with an encryption type that stands out. This path is NOT quiet — see detection/sigma for the paired rules.",
				"`bloodhound` collection is itself loud (LDAP + SMB fan-out). Running it before you know whether you need it is a common and avoidable mistake.",
				"Nothing here escalates on the host. If `info` says unprivileged, several of these commands will simply refuse — honestly, but they will refuse.",
			},
		},
		{
			Key:     "clickfix-access",
			Label:   "Lure → clipboard execution → implant → mesh",
			Purpose: "Operator-side initial access with this repo's own weaponizers, from building the lure to a rascal that reaches the mesh without a hardcoded bootstrap address.",
			Nodes: []pbNode{
				{
					Label: "Pick the pretext and the brand", Technique: "T1566.002",
					Why: "Decide the story before the tooling: which brand the target actually uses, which " +
						"language they read, and what they were expecting to receive. The designer ships 7 " +
						"brand layouts in 8 languages — the mismatch between brand and language is the " +
						"tell that gets campaigns reported.",
				},
				{
					Label: "Build the ClickFix page", Cmd: "clickfix",
					Technique: "T1204.004",
					Why: "Copy-and-paste execution: the victim pastes the command themselves, which is why " +
						"it survives controls that stop downloads. Use Preview while designing — a live " +
						"build would hijack the operator's own clipboard.",
				},
				{
					Label: "Bake the implant for this operation", Technique: "T1027",
					Why: "`go run ./kitgen generate --profile minimal` on the operator host — a build tool, " +
						"not a console command, which is why no command is prefilled here. Build the agent " +
						"BEFORE the delivery page, because the page has to reference the artefact that " +
						"actually exists. The profile decides capability and size.",
				},
				{
					Label: "Wrap it for delivery", Cmd: "raccdrop",
					Technique: "T1027.006",
					Why: "HTML smuggling assembles the payload in the browser, so the download is a " +
						"same-origin blob rather than an executable crossing the perimeter. A remote PNG " +
						"carrier is the quieter variant where the page itself is already trusted.",
				},
				{
					Label: "Publish a dead drop for the mesh address", Cmd: "deaddrop-encode --image <carrier.png>",
					Technique: "T1102.001",
					Why: "So the implant carries NO bootstrap address: it resolves the mesh from a public " +
						"resolver you control. That removes the one indicator a hardcoded C2 address always " +
						"leaves in the sample — verified resize-tolerant, which matters because every " +
						"platform re-encodes images.",
				},
				{
					Label: "Wait for the first beacon", Cmd: "peers",
					Technique: "T1071.001",
					Why: "Nothing to do here but watch, and that is the point: a lure that never fires is " +
						"the most common outcome of this playbook, and the node staying at `planned` is the " +
						"honest record of it.",
				},
				{
					Label: "Establish the foothold properly", Cmd: "persist",
					Technique: "T1547.001",
					Why: "Only once a peer is live and in scope. Persistence before confirmation is how an " +
						"operation leaves artefacts on a host it never got to use.",
				},
			},
			Limits: []string{
				"ClickFix needs the victim to paste a command. It is social engineering with a technical wrapper, and a trained user simply does not paste.",
				"The lure, the carrier and the implant are three separate artefacts that must agree with each other. Rebuilding one and forgetting the others is the most common failure in this playbook.",
				"Nothing here evades an EDR. The profile and the evasion builder change the shape of the artefact; a behavioural detection on clipboard-driven PowerShell does not care.",
				"The dead drop is only as trustworthy as the host carrying it. A public resolver you do not control can remove the carrier mid-operation.",
			},
		},
	}
}

func flowPlaybookFor(key string) (flowPlaybook, bool) {
	for _, p := range flowPlaybooks() {
		if p.Key == key {
			return p, true
		}
	}
	return flowPlaybook{}, false
}

// flowNode mirrors the designer's node shape exactly (see parseAttackFlow and
// flowAddNodeAt): anything else would be a second schema for the same document.
type flowNode struct {
	ID        string  `json:"id"`
	Label     string  `json:"label"`
	X         float64 `json:"x"`
	Y         float64 `json:"y"`
	Status    string  `json:"status"`
	Technique string  `json:"technique"`
	Actor     string  `json:"actor"`
	Notes     string  `json:"notes"`
}

type flowEdge struct {
	From string `json:"from"`
	To   string `json:"to"`
}

type flowDocument struct {
	Nodes []flowNode `json:"nodes"`
	Edges []flowEdge `json:"edges"`
}

// playbookNodes lays a playbook out and returns its nodes and edges.
//
// Node ids are DETERMINISTIC (`pb-<key>-<n>`), which makes inserting the same playbook
// twice idempotent rather than producing a second copy the operator has to delete. The
// trade is that an edited node keeps its id and will be overwritten by a re-insert — said
// out loud in the API response rather than discovered.
func playbookNodes(p flowPlaybook, baseY float64) ([]flowNode, []flowEdge) {
	const perRow, dx, dy = 4, 250.0, 150.0
	var nodes []flowNode
	var edges []flowEdge
	for i, n := range p.Nodes {
		row, col := i/perRow, i%perRow
		// Serpentine, so the arrow from the end of one row to the start of the next does
		// not cross the whole board.
		if row%2 == 1 {
			col = perRow - 1 - col
		}
		notes := n.Why
		if n.Cmd != "" {
			notes = n.Cmd + "\n\n" + n.Why
		}
		id := fmt.Sprintf("pb-%s-%d", p.Key, i+1)
		nodes = append(nodes, flowNode{
			ID: id, Label: n.Label, X: 40 + float64(col)*dx, Y: baseY + float64(row)*dy,
			Status: "planned", Technique: n.Technique, Notes: notes,
		})
		if i > 0 {
			edges = append(edges, flowEdge{From: fmt.Sprintf("pb-%s-%d", p.Key, i), To: id})
		}
	}
	return nodes, edges
}

func registerFlowPlaybookAPI(mux *http.ServeMux) {
	mux.HandleFunc("/api/attack-flow/playbooks", handleFlowPlaybooks)
	mux.HandleFunc("/api/attack-flow/playbook", handleFlowPlaybookInsert)
}

func handleFlowPlaybooks(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"playbooks": flowPlaybooks()})
}

// handleFlowPlaybookInsert merges a playbook into the stored flow.
//
// APPEND IS THE ONLY MODE. Replacing the operator's flow because they clicked a library
// entry would destroy the record an engagement report is built from, and "are you sure"
// dialogs are answered reflexively. Existing nodes with the same ids are updated in place
// (so a re-insert is idempotent); everything else is left alone.
func handleFlowPlaybookInsert(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"POST only"}`, http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Key string `json:"key"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		json.NewEncoder(w).Encode(map[string]string{"error": "bad request"})
		return
	}
	p, ok := flowPlaybookFor(strings.TrimSpace(req.Key))
	if !ok {
		json.NewEncoder(w).Encode(map[string]string{"error": "unknown playbook " + req.Key})
		return
	}
	s, ok2 := storeOr409(w)
	if !ok2 {
		return
	}
	raw, err := s.GetAttackFlow()
	if err != nil {
		json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	var doc flowDocument
	if strings.TrimSpace(raw) != "" {
		if err := json.Unmarshal([]byte(raw), &doc); err != nil {
			// A flow we cannot parse is a flow we must not overwrite.
			json.NewEncoder(w).Encode(map[string]string{
				"error": "the stored attack-flow could not be parsed, so it was left untouched: " + err.Error()})
			return
		}
	}

	baseY := 40.0
	for _, n := range doc.Nodes {
		if n.Y+150 > baseY {
			baseY = n.Y + 150
		}
	}
	nodes, edges := playbookNodes(p, baseY)

	have := map[string]int{}
	for i, n := range doc.Nodes {
		have[n.ID] = i
	}
	added, updated := 0, 0
	for _, n := range nodes {
		if i, ok := have[n.ID]; ok {
			// Keep the operator's status and actor: those are THEIR record of what happened.
			n.Status, n.Actor = doc.Nodes[i].Status, doc.Nodes[i].Actor
			doc.Nodes[i] = n
			updated++
			continue
		}
		doc.Nodes = append(doc.Nodes, n)
		added++
	}
	edgeSeen := map[string]bool{}
	for _, e := range doc.Edges {
		edgeSeen[e.From+"->"+e.To] = true
	}
	for _, e := range edges {
		if !edgeSeen[e.From+"->"+e.To] {
			doc.Edges = append(doc.Edges, e)
		}
	}

	out, err := json.Marshal(doc)
	if err != nil {
		json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	if err := s.SetAttackFlow(string(out)); err != nil {
		json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	note := fmt.Sprintf("inserted %d node(s)", added)
	if updated > 0 {
		note += fmt.Sprintf(", refreshed %d already present (status kept)", updated)
	}
	json.NewEncoder(w).Encode(map[string]any{
		"doc": string(out), "added": added, "updated": updated, "note": note,
	})
}

// playbookTechniques is the set every playbook references, used by the test that keeps them
// from inventing one.
func playbookTechniques() []string {
	var out []string
	for _, p := range flowPlaybooks() {
		for _, n := range p.Nodes {
			if n.Technique != "" {
				out = append(out, n.Technique)
			}
		}
	}
	return out
}

// playbookCommandTokens is the first word of every prefilled command.
func playbookCommandTokens() []string {
	var out []string
	for _, p := range flowPlaybooks() {
		for _, n := range p.Nodes {
			if n.Cmd == "" {
				continue
			}
			out = append(out, strings.Fields(n.Cmd)[0])
		}
	}
	return out
}

// attackIDsFor is the second half of the "do not invent a command" check: a token the
// technique catalogue maps is a token this toolkit dispatches.
func attackIDsFor(token string) []string { return attack.IDs(token) }

// knownTechnique is a thin wrapper so the test reads as the claim it is making.
func knownTechnique(id string) bool {
	_, ok := attack.Lookup(id)
	return ok
}
