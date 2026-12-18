package raccroute

// Generated per-hop SCRIPTS — the thing an operator actually runs on the machine.
//
// THREE PROPERTIES MAKE THIS SAFER THAN A COPIED SNIPPET, and they are the only reason it is
// worth generating at all:
//
//  1. IT REFUSES TO RUN HALF-FILLED. Every <PLACEHOLDER> becomes a required variable, so bash
//     exits with "ATTACKER_IP: set this" instead of connecting somewhere unintended. A pasted
//     snippet with an unreplaced token fails in a much worse way: sometimes it works, against
//     the wrong host.
//  2. IT CARRIES ITS OWN TEARDOWN. The artefact list and the teardown list are the same list,
//     and it is only correct while the thing is being built. Two tools in the catalogue leave
//     CONFIGURATION rather than a process — netsh portproxy survives a reboot, iptables nat
//     rules survive until flushed — so a script without a cleanup section is how a persistent
//     port forward ends up on somebody's jump host with the target's address in it.
//  3. IT SAYS WHAT IT LEAVES, in the header, before the first command.
//
// WHAT IT IS NOT. Not validated: the commands are transcribed from the upstream designer page
// and nothing here runs or version-checks them. Not idempotent. Not a reason to skip reading
// it — a generated script that an operator has not read is strictly worse than a command they
// typed, because the mistake it makes is silent.

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// ScriptKind is the shell the script is written for.
type ScriptKind string

const (
	ScriptBash ScriptKind = "bash"
	ScriptPwsh ScriptKind = "powershell"
)

var scriptPlaceholder = regexp.MustCompile(`<([A-Z][A-Z0-9_]*)>`)

// ScriptKindFor picks the shell from the hop's OS. Unknown means bash: it is the one that
// fails loudly on an unset variable, which is the behaviour to default to.
func ScriptKindFor(os string) ScriptKind {
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(os)), "win") {
		return ScriptPwsh
	}
	return ScriptBash
}

// HopScript generates the script for one drawn hop: setup, verify, make the hop, and a
// teardown section that is commented out so it cannot run by accident in the same pass.
func HopScript(node DesignNode, target string) (string, error) {
	proto := node.Protocol
	if proto == "" {
		proto = ProtoSSH
	}
	tool, ok := ToolByKey(proto)
	if !ok {
		return "", fmt.Errorf("raccroute: no playbook for tool %q — have: %s", proto,
			strings.Join(ToolKeys(), ", "))
	}
	sub := ToolSubst{
		PivotIP:      strings.TrimSpace(node.IP),
		PivotUser:    strings.TrimSpace(node.User),
		PivotIface:   strings.TrimSpace(node.Iface),
		TargetIP:     firstHostOf(target),
		TargetPort:   portOf(target),
		TargetSubnet: cidrOf(node),
	}
	kind := ScriptKindFor(node.OS)

	// Collect the placeholders that survived substitution: those become required variables.
	var body []struct {
		phase ToolPhase
		lines []ToolLine
	}
	for _, ph := range []ToolPhase{PhaseSetup, PhaseVerify, PhaseNextHop, PhaseTeardown} {
		body = append(body, struct {
			phase ToolPhase
			lines []ToolLine
		}{ph, tool.Render(ph, sub)})
	}
	need := map[string]bool{}
	for _, sec := range body {
		for _, l := range sec.lines {
			for _, m := range scriptPlaceholder.FindAllStringSubmatch(l.Text, -1) {
				need[m[1]] = true
			}
		}
	}
	vars := make([]string, 0, len(need))
	for v := range need {
		vars = append(vars, v)
	}
	sort.Strings(vars)

	var b strings.Builder
	writeScriptHeader(&b, kind, tool, node, target, vars)
	for _, sec := range body {
		if len(sec.lines) == 0 {
			continue
		}
		commentOut := sec.phase == PhaseTeardown
		writeScriptSection(&b, kind, sec.phase, sec.lines, commentOut)
	}
	writeScriptFooter(&b, kind, tool)
	return b.String(), nil
}

func writeScriptHeader(b *strings.Builder, kind ScriptKind, tool PivotTool, node DesignNode,
	target string, vars []string) {
	const hash = "#"
	if kind == ScriptBash {
		b.WriteString("#!/usr/bin/env bash\n")
	}
	fmt.Fprintf(b, "%s 🦝 RaccoonRoute — hop script for %s (%s)\n", hash, node.Label, tool.Name)
	fmt.Fprintf(b, "%s target of the overall plan: %s\n", hash, target)
	fmt.Fprintf(b, "%s\n", hash)
	fmt.Fprintf(b, "%s THIS HOP IS NOT A RASCAL. A hop with an implant on it needs NONE of this:\n", hash)
	fmt.Fprintf(b, "%s the implant already dialled out, and the mesh forwards through it.\n", hash)
	fmt.Fprintf(b, "%s\n", hash)
	fmt.Fprintf(b, "%s WHAT THIS LEAVES ON THE HOST:\n", hash)
	for _, line := range wrapAt(tool.Artefact, 72) {
		fmt.Fprintf(b, "%s   %s\n", hash, line)
	}
	fmt.Fprintf(b, "%s\n", hash)
	fmt.Fprintf(b, "%s Commands transcribed from benjitrapp.github.io/raccoon-route. NOT run, NOT\n", hash)
	fmt.Fprintf(b, "%s version-checked, and the release tags in download URLs go stale. READ THIS\n", hash)
	fmt.Fprintf(b, "%s BEFORE RUNNING IT — a generated script you have not read is worse than a\n", hash)
	fmt.Fprintf(b, "%s command you typed, because its mistake is silent.\n", hash)
	fmt.Fprintf(b, "%s The teardown section at the end is COMMENTED OUT on purpose.\n\n", hash)

	switch kind {
	case ScriptPwsh:
		b.WriteString("Set-StrictMode -Version Latest\n$ErrorActionPreference = 'Stop'\n\n")
		if len(vars) > 0 {
			b.WriteString("# Required — the planner does not know these and will not guess them.\n")
			for _, v := range vars {
				fmt.Fprintf(b, "if (-not $env:%s) { throw '%s: set this before running (e.g. $env:%s=\"…\")' }\n",
					v, v, v)
			}
			b.WriteString("\n")
		}
	default:
		b.WriteString("set -euo pipefail\n\n")
		if len(vars) > 0 {
			b.WriteString("# Required — the planner does not know these and will not guess them.\n")
			b.WriteString("# An unset one aborts the script instead of connecting somewhere unintended.\n")
			for _, v := range vars {
				fmt.Fprintf(b, ": \"${%s:?set this before running}\"\n", v)
			}
			b.WriteString("\n")
		}
	}
}

func writeScriptSection(b *strings.Builder, kind ScriptKind, phase ToolPhase, lines []ToolLine,
	commentOut bool) {
	title := strings.ToUpper(string(phase))
	switch phase {
	case PhaseSetup:
		title = "GET IT IN PLACE"
	case PhaseVerify:
		title = "CHECK IT WORKED — do not plan past an unverified hop"
	case PhaseNextHop:
		title = "MAKE THE HOP"
	case PhaseTeardown:
		title = "TEARDOWN — run these when you are done (commented out on purpose)"
	}
	fmt.Fprintf(b, "# ── %s %s\n", title, strings.Repeat("─", max(0, 60-len(title))))
	for _, l := range lines {
		text := toShellVars(l.Text, kind)
		switch {
		case l.Comment:
			fmt.Fprintf(b, "%s\n", text)
		case commentOut:
			fmt.Fprintf(b, "# %s\n", text)
		default:
			fmt.Fprintf(b, "%s\n", text)
		}
	}
	b.WriteString("\n")
}

func writeScriptFooter(b *strings.Builder, kind ScriptKind, tool PivotTool) {
	fmt.Fprintf(b, "# ── WHAT THIS DOES NOT DO %s\n", strings.Repeat("─", 42))
	b.WriteString("#  · it does not verify reachability past this hop: that is `route test --confirm`,\n")
	b.WriteString("#    one TCP connect, attributable to whoever made it;\n")
	b.WriteString("#  · it is not idempotent — running it twice may leave two of everything;\n")
	b.WriteString("#  · it cannot clean up what it did not create, and the teardown above is the\n")
	b.WriteString("#    catalogue's best effort, not a guarantee that nothing is left.\n")
}

// toShellVars turns <TOKEN> into the shell's own variable reference, so the guard at the top
// of the script is what actually stops a half-filled run.
func toShellVars(text string, kind ScriptKind) string {
	return scriptPlaceholder.ReplaceAllStringFunc(text, func(m string) string {
		name := strings.Trim(m, "<>")
		if kind == ScriptPwsh {
			return "$env:" + name
		}
		return "${" + name + "}"
	})
}

func wrapAt(s string, n int) []string {
	words := strings.Fields(s)
	var out []string
	cur := ""
	for _, w := range words {
		if cur != "" && len(cur)+1+len(w) > n {
			out = append(out, cur)
			cur = ""
		}
		if cur == "" {
			cur = w
		} else {
			cur += " " + w
		}
	}
	if cur != "" {
		out = append(out, cur)
	}
	return out
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}

// DesignScripts generates one script per non-rascal hop of a design. Rascal hops get no
// script, with the reason attached — that absence is the designer's whole argument.
type HopScriptOut struct {
	Label  string     `json:"label"`
	Tool   string     `json:"tool"`
	Kind   ScriptKind `json:"kind"`
	Script string     `json:"script,omitempty"`
	// Skipped says why a hop has no script.
	Skipped string `json:"skipped,omitempty"`
}

func DesignScripts(d Design, peers []Peer, target string) ([]HopScriptOut, error) {
	hops, tnode, err := DesignHops(d)
	if err != nil {
		return nil, err
	}
	if target == "" {
		target = DesignTarget(tnode)
	}
	var out []HopScriptOut
	for _, n := range hops {
		if n.Peer != "" {
			bound := false
			for _, p := range peers {
				if p.ID == n.Peer || strings.HasPrefix(p.ID, n.Peer) {
					bound = true
					break
				}
			}
			if bound {
				out = append(out, HopScriptOut{Label: n.Label, Tool: "—",
					Skipped: "bound to a live rascal: no script, because there is nothing to " +
						"set up. The implant already dialled out and the mesh forwards through " +
						"it — this is the difference the designer exists to show."})
				continue
			}
		}
		s, err := HopScript(n, target)
		if err != nil {
			out = append(out, HopScriptOut{Label: n.Label, Skipped: err.Error()})
			continue
		}
		proto := n.Protocol
		if proto == "" {
			proto = ProtoSSH
		}
		out = append(out, HopScriptOut{Label: n.Label, Tool: proto,
			Kind: ScriptKindFor(n.OS), Script: s})
	}
	return out, nil
}
