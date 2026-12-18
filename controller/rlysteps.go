package main

// THE GUIDED RELAY SURFACE'S STEP TABLE: four decisions, in order, each carrying
// the reason it matters at the moment it is made.
//
// WHY THIS EXISTS WHEN THE FLAG REFERENCE ALREADY DOES. Configuring this
// transport means assembling five settings (-transport, -rly-signal,
// -rly-lifetime, -rly-idle, -rly-anytime) whose interactions are not visible
// from any one of them: burst refuses an idle override's opposite, persistent
// refuses an idle window outright and wants a work-hours one, and the signaling
// channel decides whether the posture can bootstrap a pairing at all. An
// operator reading `help rly` gets every fact and no order. This surface gives
// the order, and — the part a reference cannot do — tells them WHY the decision
// in front of them matters while they are making it.
//
// WHY THE TABLE IS DATA IN GO. Two surfaces render it: the terminal REPL
// (`rly step`) and the browser's /rly page, which reads it over
// /api/rly/steps. The shape is lifted from static/evasion.gohtml's STEPS —
// {id, label, why} — but the authority moved into Go, because that page's
// version IS the page's own copy and nothing holds it equal to anything. Here
// the browser gets the bytes from this table, so there is no copy to drift.
// TestREPLAndPageRenderTheSameSteps additionally fails if the prose shows up in
// a second file anywhere in the tree, which is the way a page would diverge.
//
// GUIDES, NOT GATES, in exactly the sense evasion.gohtml's STEPS comment means
// it: the sequence records decisions and prints the posture they amount to.
// Nothing here applies anything or builds anything, and the ONE thing it
// dispatches is a read-only `info` — asking a peer what transport it came up
// on, before offering a sequence that could not be applied there. That read is
// the whole dispatch budget of the feature, and every text on this surface
// names it rather than rounding it down to "nothing".
//
// NO TECHNIQUE IS CLAIMED FOR IT. `rly step` is absent from
// pkg/attack.dispatcherSubs on purpose: four recorded decisions transfer
// nothing and tunnel nothing, and the one `info` is discovery performed by
// `info`, which is where it is mapped. A tag here would be the misreading
// dispatcherSubs was added to fix. T1572 belongs to `rly deliver`, which is the
// subcommand that brings the channel into existence.

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"

	"internal/sync-mesh/pkg/evasion"
	"internal/sync-mesh/static"
)

// RlyStep is one decision in the sequence.
//
// The JSON names match static/evasion.gohtml's STEPS entries (id/label/why) so
// the /rly page can reuse that page's rendering without a translation layer in
// between — a translation layer being somewhere a field can quietly go missing.
type RlyStep struct {
	ID    string `json:"id"`
	Label string `json:"label"`
	Why   string `json:"why"`
}

// rlySteps is the sequence. ORDER IS THE PRODUCT: the peer decides whether
// there is anything to configure, the signaling channel and the lifetime are
// the two real trades, and the preset is last because it is what carries the
// first three into an artefact.
var rlySteps = []RlyStep{
	{
		ID:    "peer",
		Label: "The peer",
		Why: "The transport set is fixed at process start — the rascal parses -transport once and pkg/node " +
			"builds its listen addresses from it once — so a peer that came up on tcp can never open a relay " +
			"tunnel later, however it is tasked. This step therefore decides whether there is a posture to " +
			"configure on this host at all, or whether the sequence begins one hop earlier with `rly deliver` " +
			"putting a relay-capable sibling process on it. It is first because a refusal here costs one " +
			"invocation, and finding out after four answered steps costs the whole sequence.",
	},
	{
		ID:    "signal",
		Label: "Signaling channel",
		Why: "How two peers exchange the sealed rendezvous for a relay allocation, which is really the question " +
			"of WHAT THE AGENT TOUCHES to get one. mesh pushes it over a stream the two peers already share: it " +
			"puts nothing of this deployment into anyone else's storage, and it needs a path to the partner " +
			"already — so it moves a WORKING pairing onto the relay rather than bootstrapping one. site and poll " +
			"ride the trusted-site and HTTPS-polling channels the kit already has, which are the two that can " +
			"bootstrap, and they lean on infrastructure the target already talks to; site costs a token " +
			"provisioned out of band on the agent, where agents today only beacon. log is inbound only and has " +
			"to be paired with another channel for the answer leg.",
	},
	{
		ID:    "lifetime",
		Label: "Lifetime posture",
		Why: "burst is the QUIET one, which is the opposite of the intuition the word carries: the allocation " +
			"exists only around the pairing it was taken for and is released when the traffic stops, so there is " +
			"no flat always-on flow to a conferencing relay for anyone to notice. persistent is the loud one — " +
			"it registers and listens, which is what makes the relayed address dialable and what an " +
			"operator-side endpoint needs — and it pays by holding an allocation around the clock, the single " +
			"anomaly this transport is most likely to be caught by, because real traffic of this kind is bursty " +
			"and correlated with a calendar. So persistent is gated by a work-hours window, enforced " +
			"continuously and not as an entry test, or by -rly-anytime to say out loud that you accepted it.",
	},
	{
		ID:    "preset",
		Label: "Preset",
		Why: "The preset is what carries the three answers above into a built artefact, and only the gjallarhorn " +
			"presets carry this transport at all. That is a requirement rather than a gap: the technique is " +
			"published and signatured, so a preset named for stealth that silently enabled it would make the " +
			"whole ladder dishonest — enabling it is always something an operator did BY NAME. What the preset " +
			"deliberately does NOT decide is the relay host: a profile is baked into the artefact, so a hostname " +
			"written into one would arrive in the string table of an untagged build, which is the single string " +
			"the relayalt build tag exists to keep out of artefacts that never use it.",
	},
}

// RlySteps returns the sequence. A clone, because the two surfaces render it
// concurrently and neither owns it.
func RlySteps() []RlyStep { return slices.Clone(rlySteps) }

// RlyHonesty is the dispatch disclosure the browser surface carries.
//
// WHY IT IS DATA AND NOT PROSE IN THE PAGE. This plan has had an honesty
// surface drift optimistic three times while the code underneath stayed honest
// — the previous task's own posture summary said the sequence "dispatched
// nothing to a host" when step 1 sends a read-only `info` — and until this
// existed the step feed carried no disclosure at all. A /rly page would
// therefore have had to write its own, which is the worst place for it: a
// prose-heavy HTML document that no test could hold to anything. So the
// sentences live here, travel in /api/rly/steps and in every plan response,
// and the page renders them. TestTheSurfaceDoesNotUnderstateWhatItDispatches
// requires the Dispatch field to NAME the one read, and the single-source probe
// fails if either sentence is pasted into a second file.
type RlyHonesty struct {
	// Applied is what this surface does NOT do to a host or an artefact.
	Applied string `json:"applied"`
	// Dispatch is the feature's whole dispatch budget, named rather than
	// rounded down to "nothing" — including the part that is this page's cost
	// rather than its virtue: not asking the peer means not knowing.
	Dispatch string `json:"dispatch"`
}

var rlyHonesty = RlyHonesty{
	Applied: "Nothing on this page is applied. The four answers are recorded here and rendered as the " +
		"launch flags and kit recipe they amount to: no kit is built, no profile is written, and no " +
		"running agent is changed — applying any of it stays an act of yours, with the commands you " +
		"already use.",
	Dispatch: "The whole dispatch budget of this feature is one read-only `info`, and this page does not " +
		"spend it: in the console, `rly step 1 <peerID>` sends that peer an `info` to ask what transport " +
		"it came up on — pkg/attack maps an `info` to T1082/T1033, and the audit log records it as " +
		"dispatched on `rly step`'s behalf — because a posture that could never start on that kit has to " +
		"be refused before three more decisions are made. This form asks no host anything and no `info` " +
		"goes out when you press Render, which is also what it costs: this page cannot tell you whether " +
		"the peer you typed can carry the relay transport, so run `rly step 1 <peerID>` in the console if " +
		"you need that answer before you trust the posture below.",
}

// RlyHonestyText returns the disclosure. By value, so no surface can edit the
// sentence it is about to render.
func RlyHonestyText() RlyHonesty { return rlyHonesty }

// rlyStepWarning is the OpSec cost of a step's choice, TAKEN FROM pkg/evasion's
// OWN LINT rather than written for the page.
//
// This is the text the /rly page shows inside the section holding the control it
// is about, and the derivation is the point. The relay path is a published,
// signatured technique and a persistent allocation is the single anomaly it is
// most likely to be caught by; those two sentences already exist, in the package
// that the rascal itself lints a loaded profile with. A version written for the
// page would be a second copy of a warning — and the one direction a hand-copied
// warning drifts is softer, which on this surface is the whole hazard. Asking
// Lint() means the page cannot soften it: changing the words means changing
// what the rascal tells every operator.
//
// The probe configs are the minimum that earns each finding: a persistent
// lifetime with no work-hours window for the lifetime warning, and any relay
// transport at all for the exposure note.
//
// WHAT HOLDS THAT DERIVATION IN PLACE, and what does not.
// TestTheFeedServesPkgEvasionsOwnOpSecWarnings (controller/rly_test.go) serves
// /api/rly/steps through this package's mux and compares BOTH warnings byte for
// byte against a text it computes from NetworkConfig.Lint() at assert time, so
// replacing either call below with a literal fails under `go test -short`, which
// is what CI runs. It had to be written: until it existed the only value
// comparison against Lint() was the Chrome-gated browser test, which CI skips
// and which reads the lifetime warning only — so the preset sentence, the one
// that refuses to sell this transport as a stealth win, was softenable with
// every test green.
//
// ITS SCOPE IS THE FEED'S BYTES. That each warning is rendered inside the
// section holding its control is static/rly_page_test.go's structural claim,
// and that the words arrive ON SCREEN is the browser test's — which does not
// run in CI, so that last step is upheld by construction rather than by
// assertion.
func rlyStepWarning(id string) string {
	switch id {
	case "lifetime":
		n := evasion.NetworkConfig{Transport: "rly", RlyLifetime: "persistent"}
		return rlyLintText(n.Lint(), "rly_lifetime", evasion.LintWarn)
	case "preset":
		// The preset is the control that turns this transport on BY NAME, so
		// the exposure note belongs beside it: it is the finding pkg/evasion
		// attaches to every relay profile, and it refuses to sell the transport
		// as a stealth win.
		n := evasion.NetworkConfig{Transport: "rly"}
		return rlyLintText(n.Lint(), "transport", evasion.LintInfo)
	default:
		return ""
	}
}

// rlyLintText finds one finding's message, or "" — which the surfaces render as
// "pkg/evasion no longer warns about this" rather than as silence.
func rlyLintText(findings []evasion.LintFinding, field string, sev evasion.LintSeverity) string {
	for _, f := range findings {
		if f.Field == field && f.Severity == sev {
			return f.Message
		}
	}
	return ""
}

// rlyStepChoices returns the vocabulary a step accepts, or nil when it has none.
//
// EVERY LIST HERE IS DERIVED. The signal and lifetime enums come from
// pkg/evasion, which is where the rascal's own sets are mirrored for the build
// surface; the presets are COMPUTED by asking every builtin profile whether it
// carries a relay transport, so a third relay preset is offered the day it
// lands and a preset that loses the transport stops being offered. A hand-kept
// list here would be a fourth copy of the enums and a second copy of the preset
// table, and both would go stale in the direction that silently narrows what
// the operator is shown.
func rlyStepChoices(id string) []string {
	switch id {
	case "signal":
		return evasion.KnownRlySignals()
	case "lifetime":
		return evasion.KnownRlyLifetimes()
	case "preset":
		var out []string
		for _, name := range evasion.Names() {
			p, err := evasion.Get(name)
			if err != nil {
				continue
			}
			if rlyRelayCapOf(p.Network.Transport) == rlyRelayPresent {
				out = append(out, name)
			}
		}
		return out
	default:
		// "peer": a peer ID has no vocabulary, and offering one would be a lie.
		return nil
	}
}

// rlyStepValueHint is the placeholder the surfaces print for a step's argument.
func rlyStepValueHint(id string) string {
	if c := rlyStepChoices(id); len(c) > 0 {
		return "<" + strings.Join(c, "|") + ">"
	}
	return "<peerID|.>"
}

// registerRlyHandlers wires the WHOLE /rly surface: the page, the step feed and
// the plan endpoint.
//
// ONE REGISTRATION FUNCTION, ONE CALL SITE (graph.go). The page route would
// conventionally sit inline in graphOn beside /evasion, and that convention
// costs two things here. It puts the page on a different wiring path from the
// two endpoints it cannot work without, so a reviewer has two places to check
// that they agree; and it makes the page route UNTESTABLE — graphOn binds a
// listener and starts a server, so nothing in this package can ask it for
// /evasion's bytes today, and that is why no test does. Registering here means
// TestPageIsServedAndEmbeddable can serve the page into a recorder.
// TestTheRlySurfaceHasOneWiringPath fails if a second registration of any of
// these three routes appears anywhere in this package's non-test source — it
// walks the directory, so a new file counts too; its blind spots (a path built
// by concatenation, a registration in another package) are stated on
// rlyRegistrationsOf. graph.go keeps a pointer beside /evasion so the page is
// still findable from where a reader expects it.
//
// WHY THE FEED EXISTS AT ALL. The /rly page renders four steps, three
// vocabularies and two warnings, and holds none of them: the steps come from
// rlySteps above, the vocabularies from pkg/evasion, the warnings from
// pkg/evasion's lint and the disclosure from rlyHonesty. The project already
// has the other shape in static/evasion.gohtml's STEPS, where nothing holds the
// page's version equal to anything, because there is nothing to hold it equal
// to. TestREPLAndPageRenderTheSameSteps compares these bytes to the table field
// by field and fails if any of this prose is pasted into a second file.
func registerRlyHandlers(mux *http.ServeMux) {
	// The page, as RAW BYTES and not html/template — the convention /evasion,
	// /files and /smb already follow. There is nothing to interpolate, and a
	// template would add a rendering step in which an entity can be
	// double-escaped and a step silently dropped.
	mux.HandleFunc("/rly", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		// Re-baked on every controller rebuild, and loopback-only, so
		// no-store costs nothing and a soft reload cannot serve yesterday's
		// page. ?embedded=1 is the PAGE's business, as it is on /evasion: one
		// document, one mechanism.
		w.Header().Set("Cache-Control", "no-store, must-revalidate")
		w.Write(static.RlyHTML)
	})

	mux.HandleFunc("/api/rly/steps", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"steps": RlySteps(),
			// The vocabularies alongside the steps, for the same reason the
			// steps themselves are here: the page must not keep its own copy of
			// the rascal's enums either.
			"choices": map[string][]string{
				"signal":   rlyStepChoices("signal"),
				"lifetime": rlyStepChoices("lifetime"),
				"preset":   rlyStepChoices("preset"),
			},
			// The OpSec cost of two of the choices, in pkg/evasion's own words.
			// The page places each one inside the section holding the control
			// it is about — static/rly_page_test.go asserts that placement
			// structurally, because a warning in a footer is one an operator
			// scrolled past. That these two VALUES are still pkg/evasion's own
			// sentences is TestTheFeedServesPkgEvasionsOwnOpSecWarnings, which
			// also fails if a third warning is added here with nothing holding
			// it equal to a finding.
			"warnings": map[string]string{
				"lifetime": rlyStepWarning("lifetime"),
				"preset":   rlyStepWarning("preset"),
			},
			// What this surface does and does not do. Carried in the feed so
			// the page has no reason to write its own.
			"honesty": RlyHonestyText(),
		})
	})

	mux.HandleFunc("/api/rly/plan", rlyPlanHandler)
}
