package main

// The pivot MANIFEST: a plan turned into a clickable, rebuildable checklist.
//
// WHY THIS LIVES IN THE CONTROLLER AND NOT IN pkg/raccroute. A manifest step has to know
// whether the REPL can actually run its command, and which settings that command accepts.
// Both facts live here, in cmdhelp.go — the same table the terminal's TAB completion derives
// its flags from (complete_flags.go). Teaching pkg/raccroute about them would create a second
// copy of the REPL's command surface, which is the drift this repo keeps paying for elsewhere.
//
// WHAT A MANIFEST IS NOT. It is not a runner. One click runs ONE step, through the same
// execCommand the typed REPL uses — including its loud-action confirmation. Nothing advances
// on its own, nothing marks itself done, and a step whose command still contains a <placeholder>
// is deliberately NOT clickable: a plan that fills in a victim address for you is a plan that
// chose a target for you.
//
// THE RUNNABLE FLAG IS A CLAIM, SO IT IS TESTED. A manifest that offers a click for a command
// the REPL does not have is worse than a plain text plan, because the operator finds out by
// pressing it. TestEveryRunnableManifestStepIsACommandTheReplHas compares every verb the
// planner can emit against cmdHelp and the builtin list below.

import (
	"regexp"
	"sort"
	"strconv"
	"strings"

	"internal/sync-mesh/pkg/raccroute"
)

// replBuiltins are commands the REPL handles itself, so they have no cmdHelp entry. `use` is
// the one that matters here: every on-peer step is preceded by it.
var replBuiltins = map[string]string{
	"use":   "selects the peer every following on-peer step runs on",
	"clear": "clears the console",
	"help":  "command help",
}

// manifestSetting is one flag the REPL accepts for a step's command, with the description
// from the command's own help so the chip can explain itself.
type manifestSetting struct {
	Flag string `json:"flag"`
	Desc string `json:"desc"`
}

// manifestStep is one line of the checklist.
type manifestStep struct {
	N        int    `json:"n"`
	Where    string `json:"where"`          // "operator" or a full peer id
	Peer     string `json:"peer,omitempty"` // set when Where is a peer
	Cmd      string `json:"cmd"`
	Verb     string `json:"verb"`
	Why      string `json:"why"`
	External bool   `json:"external"`

	// Runnable means the console may offer a click. False is always accompanied by Blocked,
	// because "no button" without a reason reads as a broken card.
	Runnable bool   `json:"runnable"`
	Blocked  string `json:"blocked,omitempty"`

	// Settings are the flags this command accepts, derived from cmdhelp.go — the REPL's own
	// documented surface, not a list maintained here.
	Settings []manifestSetting `json:"settings,omitempty"`
	// Subcommands is the fixed subcommand set, where the command has one.
	Subcommands []string `json:"subcommands,omitempty"`
}

// routeWithManifest is what the plan endpoints return: the Route inline, plus the manifest
// built from THAT route. Same response, so the checklist can never describe a different plan
// than the one on screen.
type routeWithManifest struct {
	raccroute.Route
	Manifest []manifestStep `json:"manifest"`
}

var manifestPlaceholder = regexp.MustCompile(`<[^>]+>`)

func withManifest(r raccroute.Route) routeWithManifest {
	return routeWithManifest{Route: r, Manifest: buildManifest(r)}
}

func buildManifest(r raccroute.Route) []manifestStep {
	out := make([]manifestStep, 0, len(r.Steps))
	for i, s := range r.Steps {
		// A step may be two commands on two hosts (chisel's halves). The verb of the first
		// line is what identifies it; the rest is carried verbatim.
		first := strings.TrimSpace(strings.SplitN(s.Cmd, "\n", 2)[0])
		verb := ""
		if f := strings.Fields(first); len(f) > 0 {
			verb = strings.ToLower(f[0])
		}
		ms := manifestStep{
			N:        i + 1,
			Where:    s.Where,
			Cmd:      s.Cmd,
			Verb:     verb,
			Why:      s.Why,
			External: s.External,
		}
		if s.Where != "operator" {
			ms.Peer = s.Where
		}
		ms.Runnable, ms.Blocked = manifestRunnable(s, verb)
		if ms.Runnable || !s.External {
			ms.Settings = manifestSettings(verb, s.Cmd, ms.Peer != "")
			if subs, ok := subcommandTable[verb]; ok {
				ms.Subcommands = subs
			}
		}
		out = append(out, ms)
	}
	return out
}

// manifestRunnable decides whether the console may offer a click, and says why not when it
// may not. Every "no" here is a statement an operator would otherwise discover by pressing
// a button that fails.
func manifestRunnable(s raccroute.Step, verb string) (bool, string) {
	if s.External {
		return false, "external tool — not in this repo, so the console cannot run it. Copy it " +
			"and run it yourself; nothing here validates its flags or its version."
	}
	if verb == "" {
		return false, "no command"
	}
	if manifestPlaceholder.MatchString(s.Cmd) {
		// A placeholder is the operator's decision, not a gap to be auto-filled. The most
		// common one is the relay target — a plan that fills that in has chosen a victim.
		ph := manifestPlaceholder.FindAllString(s.Cmd, -1)
		sort.Strings(ph)
		return false, "fill in " + strings.Join(uniqueStrings(ph), ", ") + " first. The console " +
			"will not guess it: those placeholders are decisions, not blanks."
	}
	if _, ok := replBuiltins[verb]; ok {
		return true, ""
	}
	if _, ok := cmdHelpRegistry[verb]; ok {
		return true, ""
	}
	// Planner drift: the plan emits something the REPL does not have. Say so instead of
	// offering a click that fails.
	return false, "the REPL has no command \"" + verb + "\" — this is a planner bug, not an " +
		"operator mistake. Report it; do not retype it."
}

// manifestSettings are the flags the step's command accepts, minus the ones the planner
// already put on the line. Source: cmdhelp.go, via the same derivation the terminal's flag
// completion uses — so a flag documented today is offered here today, and there is no second
// list to drift.
func manifestSettings(verb, cmd string, onPeer bool) []manifestSetting {
	flags := flagsForCommand(verb)
	if len(flags) == 0 {
		return nil
	}
	e := cmdHelpRegistry[verb]
	// Flags are documented per COMMAND, but they usually belong to one subcommand: `socks
	// stop` takes none of `socks start`'s six. Offering them there is not a cosmetic problem —
	// a chip that appends `--chain` to `socks stop` produces a command that fails. So when
	// the help's synopsis lines distinguish the subcommands, the flag set is narrowed to the
	// lines that mention this one. When they do not, the full set is offered: a visible,
	// fixable limit (write the synopsis line) rather than a guess.
	if subs, ok := subcommandTable[verb]; ok {
		if sub := commandSubword(cmd, subs); sub != "" {
			var lines []string
			for _, syn := range e.synopsis {
				if strings.Contains(strings.ToLower(syn), verb+" "+sub) {
					lines = append(lines, syn)
				}
			}
			if len(lines) > 0 {
				joined := strings.Join(lines, " ")
				kept := flags[:0:0]
				for _, f := range flags {
					if strings.Contains(joined, f) {
						kept = append(kept, f)
					}
				}
				flags = kept
			}
		}
	}
	if len(flags) == 0 {
		return nil
	}
	desc := map[string]string{}
	for _, list := range [][]helpArg{e.required, e.optional} {
		for _, a := range list {
			for _, f := range flagTokens(a.name) {
				if _, seen := desc[f]; !seen {
					desc[f] = a.desc
				}
			}
		}
	}
	out := make([]manifestSetting, 0, len(flags))
	for _, f := range flags {
		if strings.Contains(cmd, f+" ") || strings.HasSuffix(cmd, f) {
			continue // already on the line the planner produced
		}
		// A step that runs ON a peer must not be offered --via: forwarding is the opposite of
		// what on-peer mode is for, and the chip would quietly turn the quietest option into
		// the one where another host's EDR sees the traffic.
		if onPeer && f == "--via" {
			continue
		}
		out = append(out, manifestSetting{Flag: f, Desc: desc[f]})
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func uniqueStrings(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

// manifestText renders the manifest as plain text, for the console's "copy the whole thing"
// button and for `route plan`'s own output. Rebuilding a pivot a week later from a chat log
// is a real workflow, and a numbered list with the reasons intact is what makes it possible.
func manifestText(r raccroute.Route, m []manifestStep) string {
	var b strings.Builder
	b.WriteString("# 🦝 RaccoonRoute manifest — " + r.Target + "  (mode: " + string(r.Mode) + ")\n")
	b.WriteString("# A PLAN, not a transcript: nothing below has been run, and reachability is\n")
	b.WriteString("# layer-3 belief until something is attempted.\n")
	for _, h := range r.Hops {
		b.WriteString("# hop " + h.Label + " [" + string(h.Evidence) + "] " + h.Note + "\n")
	}
	for _, s := range m {
		where := "operator"
		if s.Peer != "" {
			where = "on peer " + s.Peer
		}
		b.WriteString("\n" + strconv.Itoa(s.N) + ". (" + where + ")")
		if s.External {
			b.WriteString("  [EXTERNAL TOOL — not in this repo]")
		} else if !s.Runnable {
			b.WriteString("  [not runnable: " + s.Blocked + "]")
		}
		b.WriteString("\n   " + strings.ReplaceAll(s.Cmd, "\n", "\n   ") + "\n")
		b.WriteString("   # " + s.Why + "\n")
	}
	if len(r.Gaps) > 0 {
		b.WriteString("\n# what this plan does not establish\n")
		for _, g := range r.Gaps {
			b.WriteString("#  - " + g + "\n")
		}
	}
	return b.String()
}

// commandSubword returns the subcommand on a command line, if it is one of the known set.
func commandSubword(cmd string, subs []string) string {
	f := strings.Fields(strings.ToLower(strings.SplitN(cmd, "\n", 2)[0]))
	if len(f) < 2 {
		return ""
	}
	for _, s := range subs {
		if f[1] == s {
			return s
		}
	}
	return ""
}
