package main

// The planner hardcodes which commands accept --via, because it has to refuse the others.
// That list is a copy of a fact that lives in cmdhelp.go, and a copy that drifts produces
// command lines which fail while the operator blames the pivot. This test is the only thing
// standing between those two files.

import (
	"io"
	"net"
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/raccroute"
	"path/filepath"
)

func TestViaCapableListMatchesTheRealHelp(t *testing.T) {
	src, err := os.ReadFile("cmdhelp.go")
	if err != nil {
		t.Fatal(err)
	}
	// Walk every command block in cmdhelp.go and collect the ones whose help mentions --via
	// as a flag the command takes.
	blocks := regexp.MustCompile(`(?s)"([a-z0-9-]+)":\s*\{(.*?)\n\t\},`).FindAllStringSubmatch(string(src), -1)
	if len(blocks) < 20 {
		t.Fatalf("only parsed %d command help blocks; the regex no longer matches cmdhelp.go", len(blocks))
	}
	var fromHelp []string
	for _, b := range blocks {
		if regexp.MustCompile(`\{"--via `).MatchString(b[2]) {
			fromHelp = append(fromHelp, b[1])
		}
	}
	sort.Strings(fromHelp)

	fromPlanner := raccroute.ViaCapableCommands()
	if strings.Join(fromHelp, ",") != strings.Join(fromPlanner, ",") {
		t.Errorf("the planner's --via list has drifted from cmdhelp.go:\n  help:    %v\n  planner: %v\n"+
			"A command in the planner's list that does not take --via produces a command line that "+
			"FAILS; one missing from it gets refused when it would have worked.", fromHelp, fromPlanner)
	}

	// And the behaviour, not just the list.
	for _, c := range fromHelp {
		if !raccroute.ViaCapable(c) {
			t.Errorf("%s takes --via per its help, but the planner says it does not", c)
		}
	}
	for _, c := range []string{"ps", "info", "hook", "harvest"} {
		if raccroute.ViaCapable(c) {
			t.Errorf("%s does not take --via, but the planner thinks it does", c)
		}
	}
}

// Every command the planner emits must be a command this toolkit has — the same guard the
// Attack Flow playbooks get, for the same reason: a prefilled command that does not exist is
// worse than no suggestion, because it is believed.
func TestPlannerOnlyEmitsRealCommands(t *testing.T) {
	peers := []raccroute.Peer{
		{ID: "12D3KooWAAAAAAAAAAAAAAAAA", Label: "a", Alive: true, Nets: []string{"10.20.0.0/16"}},
	}
	seen := map[string]bool{}
	for _, mode := range []raccroute.Mode{
		raccroute.ModeTunnel, raccroute.ModeOnPeer, raccroute.ModeForward, raccroute.ModeRelay,
	} {
		cmd := ""
		if mode == raccroute.ModeForward {
			cmd = "recon"
		}
		r, err := raccroute.Plan("10.20.0.5:445", peers, mode, nil, cmd)
		if err != nil {
			t.Fatalf("%s: %v", mode, err)
		}
		for _, s := range r.Steps {
			if s.External {
				continue // named on purpose as NOT ours
			}
			tok := strings.Fields(s.Cmd)[0]
			if seen[tok] {
				continue
			}
			seen[tok] = true
			_, help := cmdHelpRegistry[tok]
			if !help && len(attackIDsFor(tok)) == 0 && tok != "use" {
				t.Errorf("the planner emits %q, which is not a command this toolkit has", tok)
			}
		}
	}
	if len(seen) == 0 {
		t.Fatal("no non-external command was checked, so this passes vacuously")
	}
}

func TestRelayMatrixAlwaysExplainsItself(t *testing.T) {
	m := raccroute.RelayMatrix()
	if len(m) < 20 {
		t.Fatalf("the relay matrix has only %d rows", len(m))
	}
	for _, p := range m {
		if strings.TrimSpace(p.Condition) == "" {
			t.Errorf("%s→%s carries no condition. A tick without its mechanism is a lookup table "+
				"that gets misread as a capability list", p.From, p.To)
		}
	}
	// The row that matters most: SMB-sourced auth cannot be relayed to LDAP on a patched
	// estate, and the REASON (signing flags in the NEGOTIATE) is what tells an operator to
	// coerce WebDAV instead.
	var found bool
	for _, p := range m {
		if p.From == "SMB" && p.To == "LDAP" {
			found = true
			if p.OK {
				t.Error("the matrix claims SMB→LDAP works on a patched estate")
			}
			if !strings.Contains(strings.ToLower(p.Condition), "signing flags") {
				t.Errorf("SMB→LDAP does not explain itself with the signing-flag mechanism: %q", p.Condition)
			}
		}
	}
	if !found {
		t.Error("the SMB→LDAP row is missing — it is the one an operator most needs")
	}

	// Kerberos relay is gated by the TARGET, and every row must say by what.
	for _, k := range raccroute.KerberosMatrix() {
		if strings.TrimSpace(k.RelayableUnti) == "" {
			t.Errorf("Kerberos target %s does not say what stops it", k.Target)
		}
	}

	// Coercion is external, every single entry, and the notes must say so once.
	cs := raccroute.Coercions()
	if len(cs) < 4 {
		t.Errorf("only %d coercion techniques listed", len(cs))
	}
	for _, c := range cs {
		if strings.TrimSpace(c.Tool) == "" {
			t.Errorf("coercion %s names no tool", c.Name)
		}
	}
	notes := strings.ToLower(strings.Join(raccroute.RelayNotes(), " "))
	for _, want := range []string{"coercion is explicitly out of scope", "receiving half"} {
		if !strings.Contains(notes, want) {
			t.Errorf("the relay notes never say %q", want)
		}
	}
}

func TestPlannerRestGapsNameTheTwoKindsOfPivot(t *testing.T) {
	g := strings.ToLower(strings.Join(raccroute.RestGaps(), " "))
	for _, want := range []string{"layer 3", "forward peer", "only nine commands", "coercion"} {
		if !strings.Contains(g, want) {
			t.Errorf("the planner's rest-gaps never mention %q", want)
		}
	}
	// And the deliberate absence, which would otherwise look like a missing feature.
	if !strings.Contains(g, "no firewall mode") {
		t.Error("the rest-gaps do not explain why there is no firewall mode — in this mesh the " +
			"implant dials out, so the hole a classic ssh pivot punches does not exist")
	}
}

// socksProbe turns a SOCKS5 reply code into the sentence an operator reads as a FINDING, so
// a wrong mapping is a wrong finding — "closed" when the truth was "no route" sends somebody
// looking for a firewall rule that does not exist.
//
// Driven against a fake SOCKS5 server rather than the mesh: the live demo's local rascal
// never brought the listener up (recorded in the E2E log), and the mapping is exactly the
// part that does not need a mesh to be verified.
func TestSocksProbeMapsEveryReplyCodeToTheRightFinding(t *testing.T) {
	cases := []struct {
		code      byte
		wantState string
		wantWords []string
	}{
		{0x00, "open", []string{"handshake"}},
		{0x01, "failed", []string{"exit peer", "not the target"}},
		{0x02, "refused by policy", []string{"never contacted"}},
		{0x03, "network unreachable", []string{"NO ROUTE", "reported route was wrong"}},
		{0x04, "host unreachable", []string{"not answering", "powered off"}},
		{0x05, "closed", []string{"actively REFUSED", "nothing is listening"}},
		{0x06, "timeout", []string{"Not the same as closed"}},
		{0x09, "unknown", []string{"does not map"}},
	}
	for _, c := range cases {
		code := c.code
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			conn, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			defer conn.Close()
			// greeting
			hdr := make([]byte, 3)
			io.ReadFull(conn, hdr)
			conn.Write([]byte{0x05, 0x00})
			// request: read enough of it to be a real server
			req := make([]byte, 4)
			io.ReadFull(conn, req)
			switch req[3] {
			case 0x01:
				io.ReadFull(conn, make([]byte, 4+2))
			case 0x03:
				l := make([]byte, 1)
				io.ReadFull(conn, l)
				io.ReadFull(conn, make([]byte, int(l[0])+2))
			case 0x04:
				io.ReadFull(conn, make([]byte, 16+2))
			}
			conn.Write([]byte{0x05, code, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		}()
		state, detail := socksProbe(ln.Addr().String(), "10.20.0.5:445")
		ln.Close()

		if state != c.wantState {
			t.Errorf("reply 0x%02x → state %q, want %q", c.code, state, c.wantState)
		}
		for _, w := range c.wantWords {
			if !strings.Contains(detail, w) {
				t.Errorf("reply 0x%02x detail does not explain itself with %q: %s", c.code, w, detail)
			}
		}
	}
}

func TestSocksProbeSeparatesACircuitFailureFromAVerdict(t *testing.T) {
	// Nothing listening at all: the probe must say the CIRCUIT failed, never report a
	// verdict about the target. This is the distinction the live demo turned out to need.
	state, detail := socksProbe("127.0.0.1:1", "10.20.0.5:445")
	if state != "no circuit" {
		t.Errorf("state %q for an absent listener; want \"no circuit\"", state)
	}
	if !strings.Contains(detail, "says nothing about the target") {
		t.Errorf("a circuit failure does not disclaim a verdict about the target: %s", detail)
	}

	// A listener that is not SOCKS at all must also not produce a verdict.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		c, _ := ln.Accept()
		if c != nil {
			c.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
			c.Close()
		}
	}()
	state, _ = socksProbe(ln.Addr().String(), "10.20.0.5:445")
	ln.Close()
	if state != "no circuit" {
		t.Errorf("a non-SOCKS listener produced state %q; want \"no circuit\"", state)
	}
}

// `route design` is the REPL half of the hop designer. These are the paths that must fail
// BEFORE any peer lookup, so an operator with a broken file gets told about the file rather
// than about the mesh.
func TestRouteDesignRefusesBadInputBeforeItTouchesTheMesh(t *testing.T) {
	if _, err := runRouteOp([]string{"design"}); err == nil {
		t.Error("`route design` with no file was accepted")
	} else if !strings.Contains(err.Error(), "rd_peer") {
		t.Errorf("the usage text does not mention how to bind a hop to a rascal, which is the "+
			"one field that decides whether the plan needs a tunnelling tool: %v", err)
	}

	if _, err := runRouteOp([]string{"design", filepath.Join(t.TempDir(), "nope.json")}); err == nil ||
		!strings.Contains(err.Error(), "cannot read the design") {
		t.Errorf("a missing file did not produce a file error: %v", err)
	}

	junk := filepath.Join(t.TempDir(), "junk.json")
	if err := os.WriteFile(junk, []byte("not json at all"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := runRouteOp([]string{"design", junk}); err == nil ||
		!strings.Contains(err.Error(), "not a hop-designer export") {
		t.Errorf("an unparseable file did not say so: %v", err)
	}

	good := filepath.Join(t.TempDir(), "d.json")
	if err := os.WriteFile(good, []byte(`{"version":1,"nodes":[
		{"id":"s","type":"starting","label":"ORIGIN"},
		{"id":"e","type":"ending","label":"TARGET","ip":"10.0.0.1","ports":"445"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := runRouteOp([]string{"design", good, "--bogus"}); err == nil ||
		!strings.Contains(err.Error(), "unknown flag") {
		t.Errorf("an unknown flag was not rejected: %v", err)
	}

	// And the subcommand has to be discoverable, or it exists only for whoever wrote it.
	if _, err := runRouteOp([]string{"nonsense"}); err == nil ||
		!strings.Contains(err.Error(), "design") {
		t.Errorf("`route design` is missing from the subcommand list: %v", err)
	}
}

// ── the manifest ───────────────────────────────────────────────────────────
//
// A manifest that offers a click for a command the REPL does not have is worse than a plain
// text plan: the operator finds out by pressing it, mid-engagement. So every verb the planner
// can emit, in every mode, is checked against the REPL's real command surface.

func manifestFixturePeers() []raccroute.Peer {
	return []raccroute.Peer{
		{ID: "12D3KooWAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", Label: "edge", Alive: true,
			Nets: []string{"172.16.0.0/16"}},
		{ID: "12D3KooWBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB", Label: "core", Alive: true,
			Nets: []string{"10.20.0.0/16"}},
	}
}

func TestEveryRunnableManifestStepIsACommandTheReplHas(t *testing.T) {
	peers := manifestFixturePeers()
	type plan struct {
		name  string
		route raccroute.Route
	}
	var plans []plan
	for _, tc := range []struct {
		mode raccroute.Mode
		cmd  string
	}{
		{raccroute.ModeTunnel, ""},
		{raccroute.ModeOnPeer, "recon"},
		{raccroute.ModeForward, "smb"},
		{raccroute.ModeRelay, ""},
	} {
		r, err := raccroute.Plan("10.20.0.5:445", peers, tc.mode, nil, tc.cmd)
		if err != nil {
			t.Fatalf("%s: %v", tc.mode, err)
		}
		plans = append(plans, plan{string(tc.mode), r})
	}
	// and a drawn one, with both kinds of hop
	d := raccroute.Design{Version: 1, Nodes: []raccroute.DesignNode{
		{ID: "s", Type: "starting", Label: "ORIGIN"},
		{ID: "p1", Type: "pivot", Label: "EDGE", Peer: peers[0].ID},
		{ID: "p2", Type: "pivot", Label: "JUMP", IP: "172.16.9.9", Protocol: raccroute.ProtoChisel},
		{ID: "e", Type: "ending", Label: "TARGET", IP: "10.20.0.5", Ports: "445"},
	}}
	dr, err := raccroute.PlanDesign(d, peers, raccroute.ModeTunnel, "")
	if err != nil {
		t.Fatal(err)
	}
	plans = append(plans, plan{"design", dr})

	for _, p := range plans {
		m := buildManifest(p.route)
		if len(m) != len(p.route.Steps) {
			t.Errorf("%s: manifest has %d steps for %d plan steps — a checklist that drops a "+
				"step is a plan that silently changed", p.name, len(m), len(p.route.Steps))
		}
		for _, s := range m {
			if s.Runnable == (s.Blocked != "") {
				t.Errorf("%s step %d (%q): runnable=%v with blocked=%q — a missing button "+
					"without a reason reads as a broken card, and a reason with a button is a "+
					"contradiction", p.name, s.N, s.Cmd, s.Runnable, s.Blocked)
			}
			if s.External && s.Runnable {
				t.Errorf("%s step %d offers to run an EXTERNAL tool: %q", p.name, s.N, s.Cmd)
			}
			if s.Runnable && strings.Contains(s.Cmd, "<") {
				t.Errorf("%s step %d is clickable with a placeholder in it (%q) — filling in a "+
					"victim address is a decision, not a blank", p.name, s.N, s.Cmd)
			}
			if !s.Runnable {
				continue
			}
			_, builtin := replBuiltins[s.Verb]
			_, documented := cmdHelpRegistry[s.Verb]
			if !builtin && !documented {
				t.Errorf("%s step %d offers a click for %q, which the REPL does not have "+
					"(not a builtin, no cmdHelp entry). The plan and the console have drifted",
					p.name, s.N, s.Verb)
			}
		}
	}
}

func TestManifestSettingsComeFromTheReplsOwnHelp(t *testing.T) {
	peers := manifestFixturePeers()
	r, err := raccroute.Plan("10.20.0.5:445", peers, raccroute.ModeTunnel, []string{peers[0].ID, peers[1].ID}, "")
	if err != nil {
		t.Fatal(err)
	}
	m := buildManifest(r)
	// The `socks start` step specifically: `socks stop` correctly offers nothing, because
	// the flags belong to the start subcommand (see the narrowing test below).
	var socks *manifestStep
	for i := range m {
		if strings.HasPrefix(m[i].Cmd, "socks start") {
			socks = &m[i]
		}
	}
	if socks == nil {
		t.Fatal("no `socks start` step in a tunnel plan")
	}
	// The settings must BE the derived list, not a curated subset typed here: that is the
	// whole reason the manifest asks cmdhelp.go instead of carrying its own table.
	want := flagsForCommand("socks")
	if len(want) == 0 {
		t.Fatal("socks has no documented flags, so this test proves nothing")
	}
	got := map[string]bool{}
	for _, s := range socks.Settings {
		got[s.Flag] = true
	}
	for _, f := range want {
		// Flags the planner already put on the line are correctly left out.
		if strings.Contains(socks.Cmd, f) {
			continue
		}
		if !got[f] {
			t.Errorf("socks step does not offer %q, which the REPL documents — the manifest "+
				"is not deriving its settings from cmdhelp.go", f)
		}
	}
	if subs := socks.Subcommands; len(subs) == 0 {
		t.Error("the socks step does not carry its subcommand set (start|stop|status)")
	}
	// Descriptions come along, or a chip cannot explain itself.
	for _, s := range socks.Settings {
		if strings.TrimSpace(s.Desc) == "" {
			t.Errorf("setting %q has no description from the help table", s.Flag)
		}
	}
}

// If the planner ever emits a command this REPL does not have, the manifest must say so in
// the operator's face rather than offer a click that fails.
func TestAManifestBlocksAVerbTheReplDoesNotHave(t *testing.T) {
	r := raccroute.Route{Target: "10.0.0.1:445", Mode: raccroute.ModeTunnel,
		Steps: []raccroute.Step{{Where: "operator", Cmd: "teleport 10.0.0.1", Why: "invented"}}}
	m := buildManifest(r)
	if m[0].Runnable {
		t.Fatal("a nonexistent command was offered as clickable")
	}
	if !strings.Contains(m[0].Blocked, "planner bug") {
		t.Errorf("the block reason does not tell the operator it is a planner bug rather than "+
			"their mistake: %q", m[0].Blocked)
	}
}

func TestManifestTextIsRebuildableAndSaysItHasNotBeenRun(t *testing.T) {
	peers := manifestFixturePeers()
	r, _ := raccroute.Plan("10.20.0.5:445", peers, raccroute.ModeRelay, nil, "")
	txt := manifestText(r, buildManifest(r))
	for _, want := range []string{"A PLAN, not a transcript", "layer-3 belief", "EXTERNAL TOOL",
		"what this plan does not establish"} {
		if !strings.Contains(txt, want) {
			t.Errorf("the copyable manifest does not state %q — it will be pasted into a chat "+
				"and read a week later without the card around it", want)
		}
	}
	// The hops and their evidence have to travel with it, or the text reads as certainty.
	for _, h := range r.Hops {
		if !strings.Contains(txt, string(h.Evidence)) {
			t.Errorf("the text drops the %q evidence level", h.Evidence)
		}
	}
}

// Flags are documented per command, but they belong to subcommands: `socks stop` takes none
// of `socks start`'s six. A chip that appends --chain to `socks stop` hands over a command
// that fails, which is the opposite of what a manifest is for.
func TestManifestSettingsAreNarrowedToTheSubcommandOnTheLine(t *testing.T) {
	start := manifestSettings("socks", "socks start 12D3KooWAAAA", false)
	stop := manifestSettings("socks", "socks stop", false)
	if len(start) == 0 {
		t.Fatal("`socks start` offers no settings, so this test proves nothing")
	}
	for _, s := range stop {
		t.Errorf("`socks stop` offers %q, which belongs to `socks start` — appending it "+
			"produces a command that fails", s.Flag)
	}
	// And the narrowing must not swallow the flags that DO apply.
	var haveChain bool
	for _, s := range start {
		if s.Flag == "--chain" {
			haveChain = true
		}
	}
	if !haveChain {
		t.Error("`socks start` lost --chain to the subcommand filter")
	}
}

// on-peer mode means the command runs ON the rascal. Offering it --via would quietly turn
// the quietest option into the one where a second host's EDR sees traffic it never started.
func TestAnOnPeerStepIsNotOfferedTheForwardingFlag(t *testing.T) {
	peers := manifestFixturePeers()
	r, err := raccroute.Plan("10.20.0.5:445", peers, raccroute.ModeOnPeer, nil, "recon")
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range buildManifest(r) {
		if s.Peer == "" {
			continue
		}
		for _, f := range s.Settings {
			if f.Flag == "--via" {
				t.Errorf("step %d runs on %s and is offered --via, which contradicts the mode",
					s.N, s.Peer)
			}
		}
	}
	// It must still be offered where it belongs: the operator-side forward plan.
	fr, err := raccroute.Plan("10.20.0.5:445", peers, raccroute.ModeForward, nil, "recon")
	if err != nil {
		t.Fatal(err)
	}
	var sawVia bool
	for _, s := range buildManifest(fr) {
		if strings.Contains(s.Cmd, "--via") {
			sawVia = true
		}
	}
	if !sawVia {
		t.Error("forward mode no longer produces a --via command at all")
	}
}

// The two transcribed catalogues have to be reachable from the REPL, and their refusals have
// to name the keys — a catalogue nobody can list is a catalogue nobody uses.
func TestToolAndChainSubcommandsAreDiscoverableAndNameTheirKeys(t *testing.T) {
	out, err := runRouteOp([]string{"tool"})
	if err != nil {
		t.Fatalf("route tool: %v", err)
	}
	for _, k := range raccroute.ToolKeys() {
		if !strings.Contains(out, k) {
			t.Errorf("`route tool` does not list %q", k)
		}
	}
	// The contrast with a rascal hop is the reason the catalogue exists, so the listing says it.
	if !strings.Contains(out, "already dialled out") {
		t.Error("`route tool` does not say that a rascal hop needs none of these")
	}
	if _, err := runRouteOp([]string{"tool", "nmap"}); err == nil ||
		!strings.Contains(err.Error(), "have:") {
		t.Errorf("an unknown tool did not list the known ones: %v", err)
	}

	// A rendered tool must fill in what was given and leave the rest a placeholder, because
	// the manifest's placeholder rule is what keeps those steps from being one-click.
	one, err := runRouteOp([]string{"tool", "ssh", "--pivot", "172.16.0.9", "--user", "svc",
		"--target", "10.20.0.5:445"})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"svc@172.16.0.9", "<LPORT>", "SETUP", "VERIFY", "NEXTHOP",
		"leaves on the hop", "NOT run or"} {
		if !strings.Contains(one, want) {
			t.Errorf("`route tool ssh` output is missing %q", want)
		}
	}

	chains, err := runRouteOp([]string{"chains"})
	if err != nil {
		t.Fatalf("route chains: %v", err)
	}
	for _, k := range raccroute.RelayChainKeys() {
		if !strings.Contains(chains, k) {
			t.Errorf("`route chains` does not list %q", k)
		}
	}
	if !strings.Contains(chains, "EXTERNAL tool") {
		t.Error("`route chains` does not state that every coercion step is external")
	}
	detail, err := runRouteOp([]string{"chains", "coerce-adcs-dcsync"})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"NEEDS", "STEPS", "WHAT THE DEFENDER SEES", "loudest step",
		"breaks on", "4886"} {
		if !strings.Contains(detail, want) {
			t.Errorf("the chain detail is missing %q — without it the chain reads as a "+
				"capability rather than a trade", want)
		}
	}
	if _, err := runRouteOp([]string{"chains", "nope"}); err == nil {
		t.Error("an unknown chain key was accepted")
	}

	// And both must be in the subcommand list, or they exist only for whoever wrote them.
	_, err = runRouteOp([]string{"nonsense"})
	for _, want := range []string{"tool", "chains"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("the subcommand list does not mention %q: %v", want, err)
		}
	}
}

// The doctrine's value is the ORDER and the cost of skipping each step; the egress table's
// value is its last column. Both are easy to water down into a tips list, so both are pinned.
func TestDoctrineKeepsItsOrderAndItsCosts(t *testing.T) {
	out, err := runRouteOp([]string{"doctrine"})
	if err != nil {
		t.Fatal(err)
	}
	phases := raccroute.Doctrine()
	if len(phases) < 5 {
		t.Fatalf("only %d phases", len(phases))
	}
	// The order has to be the order it prints, and each phase must name a skip cost.
	last := -1
	for _, p := range phases {
		if p.N <= last {
			t.Errorf("phase numbering is not monotonic at %q", p.Name)
		}
		last = p.N
		if len(p.SkipCost) < 60 {
			t.Errorf("%q has no real skip cost: %q. \"Best practice\" convinces nobody; a named "+
				"consequence does", p.Name, p.SkipCost)
		}
		if len(p.Defender) < 20 {
			t.Errorf("%q does not say what it looks like from the other side", p.Name)
		}
		if !strings.Contains(out, p.Name) {
			t.Errorf("`route doctrine` does not print %q", p.Name)
		}
	}
	// The sequence is load-bearing: quietest option before the louder ones, verification
	// before planning past a hop, teardown last.
	idx := func(sub string) int { return strings.Index(out, sub) }
	if idx("Choose the KIND of pivot") > idx("Verify ONE hop") {
		t.Error("the doctrine verifies a hop before deciding what kind of pivot to build")
	}
	if idx("Verify ONE hop") > idx("Work from the quietest") {
		t.Error("the doctrine works before it verifies")
	}
	if idx("Tear down in reverse") != strings.LastIndex(out, "Tear down in reverse") ||
		idx("Tear down in reverse") < idx("Work from the quietest") {
		t.Error("teardown is not last")
	}
	// Every OpSec rule needs its cost, or it is a slogan.
	for _, r := range raccroute.OpsecRules() {
		if len(r.Cost) < 25 {
			t.Errorf("rule %q has no cost attached: %q", r.Rule, r.Cost)
		}
		if !strings.Contains(out, r.Rule) {
			t.Errorf("`route doctrine` does not print the rule %q", r.Rule)
		}
	}
}

func TestEgressTableAlwaysSaysWhatItDoesNotBypass(t *testing.T) {
	out := routeEgressTable()
	for _, e := range raccroute.EgressShapes() {
		if len(e.NotBypassed) < 40 {
			t.Errorf("%q has no real limit attached: %q — a mechanism without its limit is a "+
				"promise that the next segment will fall too", e.Symptom, e.NotBypassed)
		}
		if !strings.Contains(out, e.Symptom) {
			t.Errorf("the printed table drops %q", e.Symptom)
		}
	}
	// NAC has to be in there as a flat no. Leaving it out is how an operator spends an hour
	// trying tunnels against an admission-control problem.
	var sawNAC bool
	for _, e := range raccroute.EgressShapes() {
		if strings.Contains(e.Implies, "802.1X") || strings.Contains(e.Implies, "NAC") {
			sawNAC = true
			if !strings.Contains(strings.ToLower(e.Mechanism), "none of the mechanisms") {
				t.Errorf("the NAC row offers a mechanism: %q", e.Mechanism)
			}
		}
	}
	if !sawNAC {
		t.Error("the egress table has no NAC row, so nothing tells an operator that no tunnel " +
			"in the catalogue addresses admission control")
	}
	// And the probe must be pointed at from here, since it replaces guesswork with a reading.
	if !strings.Contains(out, "route probe") {
		t.Error("the symptom table does not point at `route probe`, which narrows it with " +
			"measured facts from the host itself")
	}
}

func TestTransferOptionsPutOursFirstAndNameTheArtefact(t *testing.T) {
	opts := raccroute.TransferOptions()
	if len(opts) < 5 {
		t.Fatalf("only %d transfer options", len(opts))
	}
	// Ours first: they add the least, and the list is read top-down under pressure.
	var seenExternal bool
	for _, o := range opts {
		if !o.InRepo {
			seenExternal = true
			continue
		}
		if seenExternal {
			t.Errorf("%q is one of ours but comes after an external option", o.Name)
		}
	}
	for _, o := range opts {
		if len(o.Artefact) < 25 || len(o.Defender) < 25 {
			t.Errorf("%q does not say what it leaves and what the defender sees", o.Name)
		}
		if o.InRepo {
			verb := strings.Fields(o.Cmd)[0]
			switch verb {
			case "download", "upload", "smb", "exfil":
			default:
				t.Errorf("%q claims to be ours but %q is not one of this repo's commands",
					o.Name, verb)
			}
		}
	}
	out := routeTransfer()
	for _, o := range opts {
		if !strings.Contains(out, o.Name) {
			t.Errorf("the printed catalogue drops %q", o.Name)
		}
	}
}

// `route script` writes nothing unless asked, and a rascal hop gets no script at all.
func TestRouteScriptPrintsByDefaultAndSkipsRascalHops(t *testing.T) {
	dir := t.TempDir()
	design := filepath.Join(dir, "d.json")
	if err := os.WriteFile(design, []byte(`{"version":1,"nodes":[
		{"id":"s","type":"starting","label":"ORIGIN"},
		{"id":"p2","type":"pivot","label":"JUMP","ip":"172.16.9.9","user":"svc","rd_protocol":"chisel"},
		{"id":"e","type":"ending","label":"TARGET","ip":"10.0.0.1","ports":"445"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	// No binding in this design, so no mesh is needed: scripts are generatable offline,
	// before there is anything to connect to.
	out, err := runRouteOp([]string{"script", design})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"GET IT IN PLACE", "TEARDOWN", "chisel", "NOT A RASCAL"} {
		if !strings.Contains(out, want) {
			t.Errorf("the printed script is missing %q", want)
		}
	}
	// Nothing may appear on disk without --out.
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Errorf("`route script` wrote %d files without --out; a planner that drops files in "+
			"the working directory by default surprises somebody", len(entries)-1)
	}
	if _, err := runRouteOp([]string{"script", design, "--hop", "nope"}); err == nil {
		t.Error("an unknown --hop label was accepted")
	}
}
