package main

// A playbook puts text straight into the document an engagement REPORT is built from, and
// prefilled commands into an operator's hands. Both make a wrong entry worse than no entry,
// so the two things that could be fabricated are checked against the real catalogues.

import (
	"encoding/json"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/browserhook"
	"internal/sync-mesh/static"
)

func TestPlaybooksNeverInventATechnique(t *testing.T) {
	for _, id := range playbookTechniques() {
		if !knownTechnique(id) {
			t.Errorf("playbook technique %q is not in pkg/attack's catalogue — a fabricated "+
				"technique id would go straight into a customer report", id)
		}
	}
	if len(playbookTechniques()) == 0 {
		t.Error("no playbook references any technique, so the check above passes vacuously")
	}
}

func TestPlaybooksNeverInventACommand(t *testing.T) {
	registry := string(static.GraphHTML)
	for _, tok := range playbookCommandTokens() {
		_, help := cmdHelpRegistry[tok]
		registered := strings.Contains(registry, "name: '"+tok+"'")
		if !help && !registered && len(attackIDsFor(tok)) == 0 {
			t.Errorf("playbook command %q is not a command this toolkit has. A prefilled "+
				"command that does not exist is worse than an empty canvas, because it is "+
				"believed", tok)
		}
	}
	if len(playbookCommandTokens()) == 0 {
		t.Error("no playbook prefills a command, which is the whole point of the library")
	}
}

func TestEveryPlaybookStepExplainsItsPositionAndEveryPlaybookStatesItsLimits(t *testing.T) {
	for _, p := range flowPlaybooks() {
		if len(p.Nodes) < 3 {
			t.Errorf("playbook %q has %d nodes; a sequence shorter than three steps is a "+
				"command, not a plan", p.Key, len(p.Nodes))
		}
		if len(p.Limits) == 0 {
			t.Errorf("playbook %q lists no limits — a prepared sequence reads as complete", p.Key)
		}
		if strings.TrimSpace(p.Purpose) == "" {
			t.Errorf("playbook %q has no purpose line", p.Key)
		}
		for i, n := range p.Nodes {
			if strings.TrimSpace(n.Why) == "" {
				t.Errorf("playbook %q node %d (%s) does not say why it sits there", p.Key, i+1, n.Label)
			}
			if strings.TrimSpace(n.Label) == "" {
				t.Errorf("playbook %q node %d has no label", p.Key, i+1)
			}
		}
	}
}

// The layout has to produce a document the DESIGNER can read — not a second schema for the
// same thing. This checks the shape the report parser also consumes.
func TestPlaybookLayoutProducesADesignerDocument(t *testing.T) {
	p, ok := flowPlaybookFor("browser-session")
	if !ok {
		t.Fatal("the browser-session playbook is gone")
	}
	nodes, edges := playbookNodes(p, 0)
	if len(nodes) != len(p.Nodes) {
		t.Fatalf("laid out %d nodes for %d steps", len(nodes), len(p.Nodes))
	}
	if len(edges) != len(p.Nodes)-1 {
		t.Errorf("%d edges for %d nodes — the chain is not connected end to end", len(edges), len(nodes))
	}
	for i, n := range nodes {
		if n.Status != "planned" {
			t.Errorf("node %d lands with status %q; a playbook executes nothing, so every node "+
				"must start planned", i+1, n.Status)
		}
		if n.ID == "" || n.Label == "" {
			t.Errorf("node %d is missing an id or a label", i+1)
		}
		if p.Nodes[i].Cmd != "" && !strings.HasPrefix(n.Notes, p.Nodes[i].Cmd) {
			t.Errorf("node %d does not carry its command at the top of the notes, where the "+
				"inspector shows it", i+1)
		}
	}
	// And it must survive a round trip through the report parser, which is the consumer
	// that turns this into customer-facing text.
	doc, err := json.Marshal(flowDocument{Nodes: nodes, Edges: edges})
	if err != nil {
		t.Fatal(err)
	}
	af := parseAttackFlow(string(doc), map[string]string{})
	if af == nil {
		t.Fatal("the report parser rejected a playbook document")
	}
	if len(af.Nodes) != len(nodes) || len(af.Edges) != len(edges) {
		t.Errorf("round trip lost content: %d/%d nodes, %d/%d edges",
			len(af.Nodes), len(nodes), len(af.Edges), len(edges))
	}
}

func TestPlaybookIdsAreDeterministicSoReinsertingDoesNotDuplicate(t *testing.T) {
	p, _ := flowPlaybookFor("ad-foothold")
	a, _ := playbookNodes(p, 0)
	b, _ := playbookNodes(p, 900) // different position, same identity
	for i := range a {
		if a[i].ID != b[i].ID {
			t.Errorf("node %d has an unstable id (%s vs %s): inserting the library entry twice "+
				"would leave the operator two copies to delete", i+1, a[i].ID, b[i].ID)
		}
	}
	if a[0].Y == b[0].Y {
		t.Error("the layout ignores its base offset, so a second playbook would land on top of " +
			"the first")
	}
}

func TestPlaybookKeysAreUnique(t *testing.T) {
	seen := map[string]bool{}
	for _, p := range flowPlaybooks() {
		if seen[p.Key] {
			t.Errorf("duplicate playbook key %q", p.Key)
		}
		seen[p.Key] = true
	}
	if _, ok := flowPlaybookFor("nope"); ok {
		t.Error("flowPlaybookFor resolved a key that does not exist")
	}
}

// TestHookChainTechniquesAreRealToo closes the gap pkg/browserhook cannot close itself: its
// chain test can only assert the id LOOKS like a technique, because importing the catalogue
// there would pull it into a package that must stay out of the implant's graph. Here both
// are available.
func TestHookChainTechniquesAreRealToo(t *testing.T) {
	n := 0
	for _, c := range browserhook.Chains() {
		for _, id := range c.Attack {
			n++
			if !knownTechnique(id) {
				t.Errorf("hook chain %q references %q, which is not in pkg/attack's catalogue",
					c.Key, id)
			}
		}
	}
	if n == 0 {
		t.Error("no chain references a technique, so this check passes vacuously")
	}
}
