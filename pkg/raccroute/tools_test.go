package raccroute

import (
	"regexp"
	"strings"
	"testing"
)

// The catalogue is TRANSCRIBED from an external page, which makes two failure modes likely:
// a half-copied entry (a tool with no command that actually makes the hop), and a real
// address or credential carried over from somebody's notes. Both are checked here.

func TestEveryToolCanMakeAHopAndSayHowToCheckIt(t *testing.T) {
	if len(PivotTools()) < 5 {
		t.Fatalf("only %d tools in the catalogue", len(PivotTools()))
	}
	for _, tool := range PivotTools() {
		if strings.TrimSpace(tool.Name) == "" || strings.TrimSpace(tool.Key) == "" {
			t.Errorf("a tool has no key/name: %+v", tool)
		}
		if len(tool.OS) == 0 {
			t.Errorf("%s: no OS applicability, so the designer cannot filter it", tool.Key)
		}
		// Why and Artefact are what make the catalogue a decision aid rather than a cheat
		// sheet: which one to pick, and what it leaves behind.
		if len(tool.Why) < 40 {
			t.Errorf("%s: Why is too thin to choose on: %q", tool.Key, tool.Why)
		}
		if len(tool.Artefact) < 40 {
			t.Errorf("%s: no honest statement of what it leaves on the hop", tool.Key)
		}
		var hopCmds, verifyCmds int
		for _, l := range tool.Phases[PhaseNextHop] {
			if !l.Comment {
				hopCmds++
			}
		}
		for _, l := range tool.Phases[PhaseVerify] {
			if !l.Comment {
				verifyCmds++
			}
		}
		if hopCmds == 0 {
			t.Errorf("%s: the nexthop phase has no command — a tool entry that cannot make "+
				"the hop is a half-finished transcription", tool.Key)
		}
		if verifyCmds == 0 {
			t.Errorf("%s: no verify command. The verify half is the part an invented one-liner "+
				"always forgot, and the reason this catalogue exists", tool.Key)
		}
	}
}

func TestTheCatalogueCarriesNoRealAddressesOrSecrets(t *testing.T) {
	// A transcription inherits whatever was in the source's examples. Anything that looks
	// like a concrete address or credential has to be a placeholder here, or a plan will
	// quietly tell an operator to connect somewhere real.
	ip := regexp.MustCompile(`\b(\d{1,3}\.){3}\d{1,3}\b`)
	allowed := map[string]bool{
		"127.0.0.1": true, // loopback is the operator's own side, and is meant literally
		"0.0.0.0":   true, // "bind everywhere" is an instruction, not an address
	}
	for _, tool := range PivotTools() {
		for phase, lines := range tool.Phases {
			for _, l := range lines {
				for _, m := range ip.FindAllString(l.Text, -1) {
					if !allowed[m] {
						t.Errorf("%s/%s carries the literal address %q: %q", tool.Key, phase, m, l.Text)
					}
				}
				for _, bad := range []string{"mypassword", "password123", "Passw0rd"} {
					if strings.Contains(l.Text, bad) {
						t.Errorf("%s/%s carries a credential from the source's example: %q",
							tool.Key, phase, l.Text)
					}
				}
			}
		}
	}
}

// What the drawing knows gets filled in; what it cannot know stays VISIBLY unknown, because
// the manifest refuses to make a <placeholder> step clickable. Guessing the operator's own
// address would hand over a command that connects somewhere else.
func TestRenderFillsWhatTheDrawingKnowsAndNotMore(t *testing.T) {
	tool, ok := ToolByKey(ProtoSSH)
	if !ok {
		t.Fatal("ssh is not in the catalogue")
	}
	sub := ToolSubst{PivotIP: "172.16.0.9", PivotUser: "svc", TargetIP: "10.20.0.5", TargetPort: "445"}
	hop := ToolPhaseText(tool, PhaseNextHop, sub)
	for _, want := range []string{"svc@172.16.0.9", "10.20.0.5", "-p 445"} {
		if !strings.Contains(hop, want) {
			t.Errorf("the render does not use what the drawing knows (%q):\n%s", want, hop)
		}
	}
	// The listening port and the operator's own address are NOT derivable.
	for _, want := range []string{"<LPORT>", "<NEXT_HOP_IP>"} {
		if !strings.Contains(hop, want) {
			t.Errorf("the render invented %s instead of leaving it a placeholder:\n%s", want, hop)
		}
	}
	ch, _ := ToolByKey(ProtoChisel)
	if !strings.Contains(ToolPhaseText(ch, PhaseNextHop, sub), "<ATTACKER_IP>") {
		t.Error("chisel's reverse listener had the operator's own address filled in — the " +
			"planner does not know it, and a wrong one connects somewhere else")
	}
	// An empty user must not silently become root or the operator's own name.
	bare := ToolPhaseText(tool, PhaseNextHop, ToolSubst{PivotIP: "172.16.0.9"})
	if !strings.Contains(bare, "<USER>@") {
		t.Errorf("a node with no user did not render a <USER> placeholder:\n%s", bare)
	}
}

func TestToolsAreFilteredByHopOsButNeverToNothing(t *testing.T) {
	win := ToolsForOS("windows")
	var sawNetsh, sawSSHuttle bool
	for _, t2 := range win {
		if t2.Key == "netsh" {
			sawNetsh = true
		}
		if t2.Key == ProtoSSHuttle {
			sawSSHuttle = true
		}
	}
	if !sawNetsh {
		t.Error("a Windows hop is not offered netsh portproxy, the one option that needs no upload")
	}
	if sawSSHuttle {
		t.Error("a Windows hop is offered sshuttle, which needs python and ssh on the far side")
	}
	// A blank or unknown os must show everything: hiding the only applicable tool because a
	// field was left empty is worse than showing one that does not apply.
	if len(ToolsForOS("")) != len(PivotTools()) || len(ToolsForOS("plan9")) != len(PivotTools()) {
		t.Error("an unknown OS filtered the catalogue down instead of showing all of it")
	}
}
