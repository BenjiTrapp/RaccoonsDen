package main

// `rly step`: the guided relay surface's engine — the controller-side state that
// walks an operator through RlySteps() and prints the posture their answers
// amount to.
//
// WHAT IT IS NOT, because the name invites the wrong reading: it is not a
// runner. There is no `rly step run`, no "apply", and no step that performs the
// next one. The sequence records four decisions and renders them as the launch
// flags and preset they map onto; the operator applies that themselves, with
// the command they already know. This project's active techniques require an
// explicit operator-supplied allowlist and are never autonomous, and a wizard
// that ended by building and delivering a kit would be exactly the autonomy
// that rule forbids — so the wizard ends where the decision ends.
//
// THE ONE DISPATCH IT MAKES, and why it is not an exception to the above. Step 1
// asks the chosen peer what transport it came up on, by sending `info` — a
// read-only command with no arguments. It has to: the capability is fixed at
// process start, so a sequence offered on a plain-tcp kit could never be
// applied there, and refusing at step 1 costs one invocation where discovering
// it at step 4 costs the sequence. TestOneStepPerInvocation pins that ONE read
// as the whole dispatch budget, as an exact set rather than a count, so a later
// step growing a build or an `rly deliver` of its own fails it.

import (
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"internal/sync-mesh/pkg/audit"
	"internal/sync-mesh/pkg/evasion"
	"internal/sync-mesh/pkg/tui"
)

// rlyPeerRead reads one fact from a peer. It is injected rather than called
// directly so the engine is testable with no mesh behind it — and so the test
// can RECORD what was dispatched, which is how "nothing runs on its own"
// becomes an assertion instead of a claim.
type rlyPeerRead func(peer, cmd string) (string, error)

// replRlyPeerRead is the production rlyPeerRead: one read-only command to a
// peer over the mesh, with a bounded wait.
//
// IT AUDITS THE READ ITSELF rather than letting it ride the operator's `rly
// step` line. The audit log's job is to record what was dispatched to a host,
// and a reader who sees only `rly step 1 .` cannot tell that an `info` went out
// on its behalf. The wait is short because the answer is one formatted report
// and an unreachable peer should refuse the step quickly rather than stall the
// sequence.
func replRlyPeerRead(peer, cmd string) (string, error) {
	if client == nil {
		return "", fmt.Errorf("no controller client")
	}
	if auditLog != nil {
		auditLog.Log(audit.EventCommandSent, peer, cmd, "read-only, dispatched by `rly step`")
	}
	id, err := client.Send("send", peer, cmd)
	if err != nil {
		return "", err
	}
	if id == "" {
		return "", fmt.Errorf("not signed in or the peer rejected the command")
	}
	return client.WaitAsync(id, 20*time.Second)
}

// rlyRelayCap is the three-valued answer to "can this kit carry the relay
// transport". Three values and not two, because pkg/command/linkfacts.go is
// explicit that an ABSENT Transport line means "could not tell" and never a
// default — a build with no node behind it omits the line entirely — and
// collapsing that into "no" would refuse a capable peer with a sentence that
// reads like a fact.
type rlyRelayCap int

const (
	rlyRelayUnknown rlyRelayCap = iota
	rlyRelayPresent
	rlyRelayAbsent
)

func (c rlyRelayCap) String() string {
	switch c {
	case rlyRelayPresent:
		return "present"
	case rlyRelayAbsent:
		return "absent"
	default:
		return "unknown"
	}
}

// rlyRelayCapOf classifies a transport name the way the rascal's own predicate
// does: the two relay modes carry the capability and every other mode cannot
// gain it, because the transport set is built once at startup.
func rlyRelayCapOf(transport string) rlyRelayCap {
	switch strings.ToLower(strings.TrimSpace(transport)) {
	case "":
		return rlyRelayUnknown
	case "rly", "rly+tcp":
		return rlyRelayPresent
	default:
		return rlyRelayAbsent
	}
}

// rlyPeerTransport pulls the transport out of an `info` reply.
//
// The key is load-bearing and matched exactly ("Transport:", as
// pkg/command/linkfacts.go writes it), and an absent key yields "" — which
// rlyRelayCapOf reads as UNKNOWN. Parsing loosely here would turn a report that
// happened to contain the word somewhere into a confident verdict.
func rlyPeerTransport(info string) string {
	for _, line := range strings.Split(info, "\n") {
		rest, ok := strings.CutPrefix(strings.TrimSpace(line), "Transport:")
		if !ok {
			continue
		}
		return strings.ToLower(strings.TrimSpace(rest))
	}
	return ""
}

// rlyDeliverInstead is the refusal a non-relay-capable peer gets, and the
// operator's NEXT MOVE is in it on purpose.
//
// A bare "not supported" would be true and useless: the capability genuinely
// cannot be added to a running kit, so the answer is not "try a flag" but "the
// capability is delivered as a second process, here is the command". The text
// agrees with `help rly`'s own note deliberately — the two describe one
// mechanism, and an operator who reads the refusal and then the help must not
// find two stories.
func rlyDeliverInstead(peer, transport string) string {
	short := peer
	if len(short) > 12 {
		short = short[:12] + "…"
	}
	return fmt.Sprintf("peer %s came up on transport %q, so its kit cannot carry the relay transport and "+
		"no answer in this sequence could give it one: the transport set is fixed at process start, and "+
		"pkg/node builds the listen addresses from it once. The capability is DELIVERED instead, as a "+
		"SIBLING PROCESS — `rly deliver --from <operator-kit> --scope <this-host>` streams a second rascal "+
		"(built `kitgen generate --transport rly+tcp --capset sleeper`, i.e. the relay compiled in and every "+
		"gateable capability compiled out) onto this host and starts it in bridge mode, where it meets this "+
		"agent on the local mesh over 127.0.0.1. Read `help rly` before you do: a child of the implant "+
		"holding a sustained TLS session to a conferencing relay is the loudest artefact this feature "+
		"produces, its paired detection rule ships with it, and that rule's false-positive rate has "+
		"never been measured. Then run this sequence against the sibling.", short, transport)
}

// rlyStepPlan is the operator's in-flight answers. Operator-local, in memory,
// and shared between the terminal REPL and the browser console because there is
// one operator and one controller — a per-surface copy would mean `rly step 2`
// in the browser not seeing `rly step 1` from the terminal.
type rlyStepPlan struct {
	mu      sync.Mutex
	answers map[string]string
	// cap and transport are what step 1 learned, kept so later steps and the
	// summary can repeat it without asking the peer again.
	cap       rlyRelayCap
	transport string
}

func newRlyStepPlan() *rlyStepPlan {
	return &rlyStepPlan{answers: map[string]string{}}
}

// rlyGuide is the process-wide plan both surfaces act on.
var rlyGuide = newRlyStepPlan()

// answered is how many leading steps have an answer. The sequence has a
// FRONTIER rather than a set of filled slots: step 3's meaning depends on step
// 2 being settled, so "answered" counts from the front and stops at the first
// gap.
func (p *rlyStepPlan) answered() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.answeredLocked()
}

func (p *rlyStepPlan) answeredLocked() int {
	n := 0
	for _, s := range rlySteps {
		if _, ok := p.answers[s.ID]; !ok {
			break
		}
		n++
	}
	return n
}

// run handles `rly step …`. args is the whole `rly` argument tail, so args[0]
// is "step".
//
// It returns the text to print and an error for a refusal. The split matters:
// a refusal must not look like progress, and the REPL and the console both
// render an error differently from output.
func (p *rlyStepPlan) run(selected string, args []string, read rlyPeerRead) (string, error) {
	rest := args[1:]
	if len(rest) == 0 {
		return p.overview(), nil
	}
	if rest[0] == "reset" {
		p.mu.Lock()
		p.answers = map[string]string{}
		p.cap, p.transport = rlyRelayUnknown, ""
		p.mu.Unlock()
		return "  sequence cleared — nothing was applied, so there is nothing to undo on any host.\n" +
			p.overview(), nil
	}

	n, err := strconv.Atoi(strings.TrimSpace(rest[0]))
	if err != nil || n < 1 || n > len(rlySteps) {
		return "", fmt.Errorf("rly step takes a step number 1..%d (bare `rly step` shows the sequence, "+
			"`rly step reset` clears it)", len(rlySteps))
	}
	step := rlySteps[n-1]
	value := strings.TrimSpace(strings.Join(rest[1:], " "))
	if value == "" {
		return "", fmt.Errorf("step %d (%s) needs a value: rly step %d %s", n, step.Label, n, rlyStepValueHint(step.ID))
	}

	p.mu.Lock()
	frontier := p.answeredLocked()
	p.mu.Unlock()

	// ONE STEP PER INVOCATION, enforced from the front. Re-answering a settled
	// step is allowed — an operator who wants to change the channel two steps
	// back should not have to walk the sequence again — but a step BEYOND the
	// frontier is refused, because accepting it would silently leave a decision
	// unmade while the sequence looked further along than it is.
	if n > frontier+1 {
		next := rlySteps[frontier]
		return "", fmt.Errorf("step %d (%s) is not next: answer step %d (%s) first — `rly step %d %s`. "+
			"One invocation settles one decision, because step %d's value only means something once "+
			"step %d's does", n, step.Label, frontier+1, next.Label, frontier+1,
			rlyStepValueHint(next.ID), n, frontier+1)
	}

	switch step.ID {
	case "peer":
		return p.answerPeer(selected, value, read)
	case "signal", "lifetime":
		return p.answerEnum(n, step, value)
	case "preset":
		return p.answerPreset(n, step, value)
	default:
		return "", fmt.Errorf("step %d (%s) has no handler — the step table and this engine have drifted", n, step.ID)
	}
}

// answerPeer binds the sequence to a peer and asks that peer, once, whether its
// kit can carry this transport at all.
func (p *rlyStepPlan) answerPeer(selected, value string, read rlyPeerRead) (string, error) {
	peer := value
	if peer == "." {
		peer = selected
	}
	if peer == "" {
		return "", fmt.Errorf("step 1 (%s) needs a peer: `rly step 1 <peerID>`, or `rly step 1 .` for the "+
			"selected one once `use <peerID>` has chosen it", rlySteps[0].Label)
	}
	if read == nil {
		return "", fmt.Errorf("cannot reach a peer to ask what transport it came up on")
	}
	info, err := read(peer, "info")
	if err != nil {
		return "", fmt.Errorf("asking %s what transport it came up on: %w", peer, err)
	}
	transport := rlyPeerTransport(info)
	capability := rlyRelayCapOf(transport)
	if capability == rlyRelayAbsent {
		return "", fmt.Errorf("%s", rlyDeliverInstead(peer, transport))
	}

	p.mu.Lock()
	p.answers["peer"] = peer
	p.cap, p.transport = capability, transport
	p.mu.Unlock()

	var b strings.Builder
	switch capability {
	case rlyRelayPresent:
		fmt.Fprintf(&b, "  %s✓%s step 1/%d %s: %s %s(transport %s — relay-capable)%s\n",
			tui.Green, tui.Reset, len(rlySteps), rlySteps[0].Label, tui.Peer(peer), tui.Gray, transport, tui.Reset)
	default:
		// UNKNOWN, NOT REFUSED. The peer reported no Transport line, which
		// pkg/command/linkfacts.go defines as "could not tell" — a build with
		// no node behind it omits it. Treating that as "not capable" would
		// refuse a capable peer; treating it as capable without saying so
		// would let the operator discover it at launch. So it proceeds and
		// says which of the two it is, and names the fallback either way.
		fmt.Fprintf(&b, "  %s?%s step 1/%d %s: %s\n", tui.Yellow, tui.Reset, len(rlySteps), rlySteps[0].Label, tui.Peer(peer))
		b.WriteString(wrapTo("This peer reported no transport, so this surface could not tell whether its "+
			"kit carries the relay transport — an absent line means \"could not tell\" and never \"no\". "+
			"The sequence continues, and if the posture turns out not to be startable there the capability "+
			"is delivered as a sibling process with `rly deliver` (see `help rly`).", 92, "  ") + "\n")
	}
	b.WriteString(p.whyAndNext(1))
	return b.String(), nil
}

// rlyEnumRefusal returns the rascal's OWN refusal for a step's value, or "" if
// it is acceptable.
//
// VALIDATION IS pkg/evasion's Lint AND NOT A LIST HERE. The valid sets live
// there, the rascal refuses anything outside them at startup, and Lint's own
// message already carries the REASON the value is refused — "rather than
// silently signal over a channel nobody chose", which is text worth repeating
// to an operator. Re-deriving that here would be a second copy of both the set
// and the sentence.
//
// It is shared by the terminal's `rly step` and by POST /api/rly/plan, so the
// browser gets the same refusal word for word. Two validators for one
// vocabulary is how one surface comes to accept what the other rejects.
func rlyEnumRefusal(stepID, value string) string {
	probe := evasion.NetworkConfig{Transport: "rly"}
	var field string
	switch stepID {
	case "signal":
		probe.RlySignal, field = value, "rly_signal"
	case "lifetime":
		probe.RlyLifetime, field = value, "rly_lifetime"
	default:
		return ""
	}
	for _, f := range probe.Lint() {
		if f.Field == field && f.Severity == evasion.LintError {
			return f.Message
		}
	}
	return ""
}

// rlyPresetRefusal returns the refusal for a preset that cannot carry this
// transport, or "" — and the reason is in it, because the absence is a
// REQUIREMENT and not a gap.
func rlyPresetRefusal(name string) string {
	prof, err := evasion.Get(strings.ToLower(name))
	if err == nil && rlyRelayCapOf(prof.Network.Transport) == rlyRelayPresent {
		return ""
	}
	return fmt.Sprintf("%q is not a preset that carries this transport. The ones that do are %s, and that is "+
		"deliberate rather than a gap — a preset named for stealth that silently enabled a published, "+
		"signatured technique would make the whole ladder dishonest, so enabling it is always something an "+
		"operator did by name", name, strings.Join(rlyStepChoices("preset"), ", "))
}

// rlyKitRecipe is the kitgen command the answers amount to. One renderer for
// the terminal summary and the browser's posture pane: an operator who reads
// the posture in one and runs it from the other must not find two recipes.
func rlyKitRecipe(transport, preset string) string {
	return fmt.Sprintf("kitgen generate --transport %s --profile %s --capset sleeper",
		strings.ToLower(transport), preset)
}

// answerEnum settles the signaling channel or the lifetime posture.
func (p *rlyStepPlan) answerEnum(n int, step RlyStep, value string) (string, error) {
	if msg := rlyEnumRefusal(step.ID, value); msg != "" {
		return "", fmt.Errorf("step %d (%s): %s", n, step.Label, msg)
	}

	p.mu.Lock()
	p.answers[step.ID] = strings.ToLower(value)
	p.mu.Unlock()

	var b strings.Builder
	fmt.Fprintf(&b, "  %s✓%s step %d/%d %s: %s%s%s\n",
		tui.Green, tui.Reset, n, len(rlySteps), step.Label, tui.Cyan, strings.ToLower(value), tui.Reset)
	b.WriteString(p.whyAndNext(n))
	return b.String(), nil
}

// answerPreset settles the last step and prints the posture.
func (p *rlyStepPlan) answerPreset(n int, step RlyStep, value string) (string, error) {
	name := strings.ToLower(value)
	if msg := rlyPresetRefusal(value); msg != "" {
		return "", fmt.Errorf("step %d (%s): %s", n, step.Label, msg)
	}

	p.mu.Lock()
	p.answers[step.ID] = name
	p.mu.Unlock()

	var b strings.Builder
	fmt.Fprintf(&b, "  %s✓%s step %d/%d %s: %s%s%s\n",
		tui.Green, tui.Reset, n, len(rlySteps), step.Label, tui.Cyan, name, tui.Reset)
	b.WriteString(p.whyAndNext(n))
	b.WriteString(p.posture())
	return b.String(), nil
}

// whyAndNext prints the reason the decision just made mattered, then points at
// the next one. The reason comes AFTER the answer on purpose: an operator who
// has just chosen reads it as confirmation of what they chose, which is when it
// is most likely to catch a wrong choice.
func (p *rlyStepPlan) whyAndNext(n int) string {
	var b strings.Builder
	b.WriteString("    " + tui.Gray + wrapTo(rlySteps[n-1].Why, 88, "    ") + tui.Reset + "\n")
	p.mu.Lock()
	frontier := p.answeredLocked()
	p.mu.Unlock()
	if frontier >= len(rlySteps) {
		return b.String()
	}
	next := rlySteps[frontier]
	fmt.Fprintf(&b, "  %sNext:%s rly step %d %s  %s(%s)%s\n",
		tui.Bold, tui.Reset, frontier+1, rlyStepValueHint(next.ID), tui.Gray, next.Label, tui.Reset)
	return b.String()
}

// network builds the NetworkConfig the four answers amount to, and names every
// field where an answered step OVERRIDES the preset's own value.
//
// The overrides are returned rather than resolved silently because the preset is
// the LAST step: an operator who answered burst and then chose the hub preset
// (which is persistent, for reasons its own comment gives) has made two
// statements that disagree, and which one wins is exactly what they must not
// have to guess.
func (p *rlyStepPlan) network() (evasion.NetworkConfig, []string, error) {
	p.mu.Lock()
	answers := make(map[string]string, len(p.answers))
	for k, v := range p.answers {
		answers[k] = v
	}
	p.mu.Unlock()

	prof, err := evasion.Get(answers["preset"])
	if err != nil {
		return evasion.NetworkConfig{}, nil, err
	}
	n := prof.Network
	var overrides []string
	if v := answers["signal"]; v != "" && v != strings.ToLower(n.RlySignal) {
		if n.RlySignal != "" {
			overrides = append(overrides, fmt.Sprintf("rly_signal: your step-2 answer %q overrides the preset's %q", v, n.RlySignal))
		} else {
			overrides = append(overrides, fmt.Sprintf("rly_signal: %q (the preset leaves it to the rascal's default)", v))
		}
		n.RlySignal = v
	}
	if v := answers["lifetime"]; v != "" && v != strings.ToLower(n.RlyLifetime) {
		overrides = append(overrides, fmt.Sprintf("rly_lifetime: your step-3 answer %q overrides the preset's %q", v, n.RlyLifetime))
		n.RlyLifetime = v
	}
	return n, overrides, nil
}

// posture is the sequence's product: the concrete launch flags, the overrides,
// and the lint the combination earns — followed by the statement that nothing
// was applied, which is the most important line in it.
//
// IT ALSO CARRIES THE PRESET LINK, because this is the moment the posture
// exists and the colleague who needs it is not at this console. The link is
// built by the same encoder the /rly page's posture pane uses, and
// PresetLinkNote() beside it is the one account of what the link carries —
// owned in Go so neither surface writes its own.
//
// THAT STATEMENT NAMES THE ONE DISPATCH. It said "dispatched nothing to a host"
// until a review read it against step 1, which sends an `info` (T1082/T1033 in
// pkg/attack) and audits it for exactly the reason replRlyPeerRead's comment
// gives. `help rly` and the command-reference row both state the one read
// honestly, so the summary was the odd one out — and a summary an operator
// quotes in a report is the last place an understatement belongs.
func (p *rlyStepPlan) posture() string {
	n, overrides, err := p.network()
	if err != nil {
		return "  " + tui.Err("cannot render the posture: "+err.Error()) + "\n"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "\n  %sThe posture these four answers amount to%s\n", tui.Bold+tui.BrightWhite, tui.Reset)
	fmt.Fprintf(&b, "    rascal flags: %s%s%s\n", tui.Cyan, strings.Join(n.RascalFlags(), " "), tui.Reset)
	fmt.Fprintf(&b, "    kit recipe:   %s%s%s\n",
		tui.Cyan, rlyKitRecipe(n.Transport, p.answerOf("preset")), tui.Reset)
	// THE PRESET LINK, from the same encoder the browser's posture pane offers,
	// so the two surfaces hand over one posture. A refusal is printed in the
	// link's place rather than omitted: a missing line and a refused one look
	// identical and mean opposite things.
	if link, lerr := rlyPostureLink(n, p.answerOf("preset")); lerr != nil {
		fmt.Fprintf(&b, "    preset link:  %s\n", tui.Err(lerr.Error()))
	} else {
		fmt.Fprintf(&b, "    preset link:  %s%s%s %s(open it under this console's own origin)%s\n",
			tui.Cyan, link, tui.Reset, tui.Gray, tui.Reset)
		b.WriteString("      " + tui.Gray + wrapTo(PresetLinkNote(), 86, "      ") + tui.Reset + "\n")
	}
	if len(overrides) > 0 {
		fmt.Fprintf(&b, "\n  %sOverrides%s — the preset and your answers disagree, and your answers win:\n", tui.Bold, tui.Reset)
		for _, o := range overrides {
			fmt.Fprintf(&b, "    %s• %s%s\n", tui.Yellow, o, tui.Reset)
		}
	}
	findings := n.Lint()
	if len(findings) > 0 {
		fmt.Fprintf(&b, "\n  %sWhat this combination earns from the lint%s\n", tui.Bold, tui.Reset)
		for _, f := range findings {
			fmt.Fprintf(&b, "    %s[%s] %s%s\n", tui.Gray, f.Severity, f.Field, tui.Reset)
			fmt.Fprintf(&b, "      %s%s%s\n", tui.Gray, wrapTo(f.Message, 86, "      "), tui.Reset)
		}
	}
	b.WriteString("\n  " + tui.Warn(wrapTo("NOTHING HAS BEEN APPLIED. This sequence recorded four decisions and "+
		"rendered them; it built no kit, changed no running agent, and dispatched nothing to a host beyond "+
		"the one read-only `info` step 1 sent to ask what transport that peer came up on. Build the "+
		"kit with the recipe above, or launch with the flags above — the act stays yours.", 90, "  ")))
	b.WriteString("\n")
	return b.String()
}

func (p *rlyStepPlan) answerOf(id string) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.answers[id]
}

// overview is the terminal and web-REPL rendering of the whole sequence: every
// step, its answer or its absence, and its reason. It is one of the two
// surfaces TestREPLAndPageRenderTheSameSteps holds equal to RlySteps(); the
// other is the /api/rly/steps feed the browser page renders.
//
// ITS HEADER DISCLOSES THE ONE DISPATCH, for the same reason posture's closing
// line does: this is the text an operator reads BEFORE typing `rly step 1 .`,
// so it is where "does this touch the host?" is answered. It said "Nothing here
// runs", which step 1 contradicts.
func (p *rlyStepPlan) overview() string {
	p.mu.Lock()
	answers := make(map[string]string, len(p.answers))
	for k, v := range p.answers {
		answers[k] = v
	}
	frontier := p.answeredLocked()
	p.mu.Unlock()

	var b strings.Builder
	fmt.Fprintf(&b, "\n  %sGuided relay posture%s — %d decisions, in order. %sNothing here is applied: each "+
		"`rly step <n> <value>` records ONE answer. Step 1 sends that peer one read-only `info` to ask what "+
		"transport it came up on; nothing else is dispatched to a host.%s\n\n",
		tui.Bold+tui.BrightWhite, tui.Reset, len(rlySteps), tui.Gray, tui.Reset)
	for i, s := range rlySteps {
		mark, state := tui.Gray+"·"+tui.Reset, ""
		if v, ok := answers[s.ID]; ok {
			mark = tui.Green + "✓" + tui.Reset
			state = "  " + tui.Cyan + v + tui.Reset
		} else if i == frontier {
			mark = tui.Yellow + "→" + tui.Reset
			state = "  " + tui.Gray + "next: rly step " + strconv.Itoa(i+1) + " " + rlyStepValueHint(s.ID) + tui.Reset
		}
		fmt.Fprintf(&b, "  %s %d. %s%s\n", mark, i+1, s.Label, state)
		b.WriteString("       " + tui.Gray + wrapTo(s.Why, 86, "       ") + tui.Reset + "\n\n")
	}
	if frontier >= len(rlySteps) {
		b.WriteString(p.posture())
	}
	return b.String()
}
