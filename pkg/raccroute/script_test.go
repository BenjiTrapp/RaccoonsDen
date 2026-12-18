package raccroute

import (
	"strings"
	"testing"
)

// A generated script that runs half-filled is worse than a pasted snippet: sometimes it
// works, against the wrong host. These tests pin the three properties that justify
// generating one at all — it refuses to run incomplete, it carries its teardown, and it says
// what it leaves.

func scriptFor(t *testing.T, node DesignNode, target string) string {
	t.Helper()
	s, err := HopScript(node, target)
	if err != nil {
		t.Fatalf("%s: %v", node.Protocol, err)
	}
	return s
}

func TestEveryToolScriptRefusesToRunHalfFilled(t *testing.T) {
	for _, proto := range ToolKeys() {
		node := DesignNode{ID: "p", Type: "pivot", Label: "JUMP", IP: "172.16.0.9",
			User: "svc", Iface: "eth0", Protocol: proto}
		s := scriptFor(t, node, "10.20.0.5:445")

		// No raw <TOKEN> may survive: it must have become a shell variable with a guard.
		if m := scriptPlaceholder.FindString(s); m != "" {
			t.Errorf("%s: the script still contains the literal placeholder %s instead of a "+
				"guarded variable", proto, m)
		}
		// Every variable it uses must be required at the top.
		for _, v := range []string{"LPORT", "ATTACKER_IP", "PASSWORD", "RULE", "TUNNEL_PATH"} {
			if !strings.Contains(s, "${"+v+"}") && !strings.Contains(s, "$env:"+v) {
				continue // this tool does not use it
			}
			guarded := strings.Contains(s, ": \"${"+v+":?") || strings.Contains(s, "if (-not $env:"+v+")")
			if !guarded {
				t.Errorf("%s: uses %s without requiring it first — an unset one would run the "+
					"command with an empty value instead of aborting", proto, v)
			}
		}
		if strings.HasPrefix(s, "#!") && !strings.Contains(s, "set -euo pipefail") {
			t.Errorf("%s: a bash script without `set -euo pipefail` continues after a failed "+
				"step, which is how half a tunnel gets reported as success", proto)
		}
	}
}

func TestEveryToolScriptCarriesItsTeardownCommentedOut(t *testing.T) {
	for _, proto := range ToolKeys() {
		node := DesignNode{ID: "p", Type: "pivot", Label: "JUMP", IP: "172.16.0.9",
			User: "svc", Protocol: proto}
		s := scriptFor(t, node, "10.20.0.5:445")
		if !strings.Contains(s, "TEARDOWN") {
			t.Errorf("%s: no teardown section. The artefact list and the teardown list are the "+
				"same list, and it is only correct while you are building", proto)
		}
		// It must be commented out: a script that cleans up in the same pass as it builds
		// would undo the tunnel it just made.
		// Slice from the START of the section header line: cutting at the word itself leaves
		// the rest of that header line looking like a live command.
		td := s[strings.Index(s, "# ── TEARDOWN"):]
		if end := strings.Index(td, "# ── WHAT THIS DOES NOT DO"); end > 0 {
			td = td[:end]
		}
		for _, line := range strings.Split(td, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			t.Errorf("%s: the teardown line %q is live — it would undo the hop in the same run",
				proto, line)
		}
		// And it must state what it leaves, before the first command.
		tool, _ := ToolByKey(proto)
		head := s[:strings.Index(s, "GET IT IN PLACE")]
		if !strings.Contains(head, "WHAT THIS LEAVES ON THE HOST") {
			t.Errorf("%s: the header does not say what the script leaves behind", proto)
		}
		words := strings.Fields(tool.Artefact)
		if len(words) > 2 && !strings.Contains(head, words[0]+" "+words[1]) {
			t.Errorf("%s: the header's artefact text does not come from the catalogue", proto)
		}
		if !strings.Contains(head, "NOT A RASCAL") {
			t.Errorf("%s: the script does not point out that a rascal hop needs none of it", proto)
		}
	}
}

func TestWindowsHopsGetPowerShellWithItsOwnGuard(t *testing.T) {
	node := DesignNode{ID: "p", Type: "pivot", Label: "WIN-JUMP", IP: "172.16.0.9",
		OS: "windows", Protocol: "netsh"}
	s := scriptFor(t, node, "10.20.0.5:445")
	if strings.HasPrefix(s, "#!") {
		t.Error("a Windows hop got a bash shebang")
	}
	for _, want := range []string{"Set-StrictMode", "$ErrorActionPreference = 'Stop'", "$env:LPORT"} {
		if !strings.Contains(s, want) {
			t.Errorf("the PowerShell script is missing %q", want)
		}
	}
	if !strings.Contains(s, "if (-not $env:LPORT)") {
		t.Error("PowerShell has no equivalent of bash's ${VAR:?}, so the guard must be " +
			"explicit — without it the command runs with an empty port")
	}
	// netsh is the one whose artefact outlives everything, so its teardown must say so.
	if !strings.Contains(s, "SURVIVES A REBOOT") {
		t.Error("the netsh script does not warn that the portproxy entry persists")
	}
}

func TestADesignGivesNoScriptToARascalHopAndSaysWhy(t *testing.T) {
	peers := []Peer{{ID: "12D3KooWAAAAAAAAAAAAAAAAA", Label: "edge", Alive: true,
		Nets: []string{"10.20.0.0/16"}}}
	d := designWith(
		DesignNode{ID: "p1", Type: "pivot", Label: "RASCAL", Peer: peers[0].ID},
		DesignNode{ID: "p2", Type: "pivot", Label: "JUMP", IP: "172.16.9.9", Protocol: ProtoChisel},
	)
	outs, err := DesignScripts(d, peers, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(outs) != 2 {
		t.Fatalf("got %d script entries for two hops", len(outs))
	}
	var rascal, host *HopScriptOut
	for i := range outs {
		if outs[i].Label == "RASCAL" {
			rascal = &outs[i]
		} else {
			host = &outs[i]
		}
	}
	if rascal == nil || rascal.Script != "" {
		t.Fatal("a rascal hop got a script — there is nothing to set up on it")
	}
	if !strings.Contains(rascal.Skipped, "already dialled out") {
		t.Errorf("the skip reason does not explain itself: %q", rascal.Skipped)
	}
	if host == nil || !strings.Contains(host.Script, "chisel") {
		t.Fatal("the non-rascal hop did not get its tool's script")
	}
}
