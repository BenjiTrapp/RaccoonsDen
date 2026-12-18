package main

// POST /api/rly/plan: four answers in, the posture they amount to out.
//
// IT IS THE BROWSER'S HALF OF `rly step`'s PAYOFF, and nothing more than that.
// The terminal sequence ends by printing the launch flags, the kit recipe, the
// overrides and the lint the combination earns; this endpoint returns the same
// four things as JSON, built by the same code — rlyStepPlan.network(),
// pkg/evasion's RascalFlags and Lint, and rlyKitRecipe. A second renderer here
// would be a posture that looks right and disagrees with the one the console
// prints, which is the failure mode an operator has no way to notice.
//
// WHAT IT DOES NOT DO:
//
//   - IT DISPATCHES NOTHING. There is no rlyPeerRead on this path at all, so a
//     relay-incapable peer cannot be refused here the way `rly step 1` refuses
//     one. That is a real cost rather than a saving, and rlyHonesty.Dispatch
//     says so to the operator's face: this page cannot tell them whether the
//     peer they typed can carry the transport, and the console can.
//   - IT APPLIES NOTHING. No kit is built, no profile is written and no running
//     agent is touched; the response carries the disclosure so the pane that
//     renders the flags renders that beside them.
//   - IT COERCES NOTHING. An unknown lifetime or signal is a 400 carrying
//     pkg/evasion's own refusal. Answering with a posture built from a value
//     the rascal would refuse at startup would be worse than an error: the
//     operator would copy flags that cannot launch.
//   - IT KEEPS NOTHING. The answers are read, rendered and dropped. The
//     terminal's shared rlyGuide is deliberately NOT touched: a page request is
//     not an operator advancing the sequence they are mid-way through in the
//     REPL, and silently rewriting their frontier from a browser tab would be a
//     surprise with no undo.
//
// NO CREDENTIAL CAN REACH A LOG OR AN ARTEFACT FROM HERE, because none is
// accepted: the request carries a peer id and three enum values, the response
// renders flags from pkg/evasion (which never emits a PSK), and the handler
// writes no log line and no file.

import (
	"encoding/json"
	"net/http"
	"strings"
)

// rlyPlanRequest is the four answers. `peer` is carried for the operator's own
// reference and is not resolved against the mesh — see the note above about
// what this endpoint cannot tell them.
type rlyPlanRequest struct {
	Peer     string `json:"peer"`
	Signal   string `json:"signal"`
	Lifetime string `json:"lifetime"`
	Preset   string `json:"preset"`
}

// rlyPlanLint is one lint finding, flattened for the page. The severity travels
// as a string because the page styles on it (lint-error / lint-warn /
// lint-info, as the evasion builder's pane does).
type rlyPlanLint struct {
	Severity string `json:"severity"`
	Field    string `json:"field"`
	Message  string `json:"message"`
}

type rlyPlanResponse struct {
	Peer      string        `json:"peer"`
	Flags     []string      `json:"flags"`
	FlagLine  string        `json:"flag_line"`
	Recipe    string        `json:"recipe"`
	Overrides []string      `json:"overrides"`
	Lint      []rlyPlanLint `json:"lint"`
	Honesty   RlyHonesty    `json:"honesty"`
	// The preset link, and the account of what it carries. Both come from
	// controller/presetlink.go, which is also what `rly step`'s posture summary
	// prints — one encoder, so an operator who reads the posture in the console
	// and sends the link from the browser is sending the same posture.
	//
	// LinkError is set INSTEAD of Link when the posture cannot be carried in a
	// link, and the page renders it as a refusal rather than as an empty box: a
	// missing link and a refused one look identical and mean opposite things.
	Link      string `json:"link,omitempty"`
	LinkNote  string `json:"link_note,omitempty"`
	LinkError string `json:"link_error,omitempty"`
}

// rlyPlanHandler serves the endpoint. Registered by registerRlyHandlers, which
// owns the whole /rly surface.
func rlyPlanHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		json.NewEncoder(w).Encode(map[string]string{"error": "POST"})
		return
	}
	var req rlyPlanRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]string{"error": "malformed request: " + err.Error()})
		return
	}

	// REFUSALS FIRST, AND THEY ARE THE RASCAL'S. rlyEnumRefusal and
	// rlyPresetRefusal are the same functions `rly step` answers with, so the
	// browser reads the sentence the terminal reads — including the reason,
	// which is the part a hand-written "invalid lifetime" loses.
	for _, c := range []struct{ step, value string }{
		{"signal", req.Signal},
		{"lifetime", req.Lifetime},
	} {
		if strings.TrimSpace(c.value) == "" {
			rlyPlanRefuse(w, "rly_"+c.step, "step "+c.step+" is unanswered: a posture rendered from three "+
				"of the four decisions would be a posture nobody made")
			return
		}
		if msg := rlyEnumRefusal(c.step, c.value); msg != "" {
			rlyPlanRefuse(w, "rly_"+c.step, msg)
			return
		}
	}
	if msg := rlyPresetRefusal(req.Preset); msg != "" {
		rlyPlanRefuse(w, "preset", msg)
		return
	}

	// The posture itself, through the engine the terminal uses. A transient
	// plan, never the shared rlyGuide.
	p := newRlyStepPlan()
	p.answers = map[string]string{
		"peer":     strings.TrimSpace(req.Peer),
		"signal":   strings.ToLower(strings.TrimSpace(req.Signal)),
		"lifetime": strings.ToLower(strings.TrimSpace(req.Lifetime)),
		"preset":   strings.ToLower(strings.TrimSpace(req.Preset)),
	}
	n, overrides, err := p.network()
	if err != nil {
		rlyPlanRefuse(w, "preset", err.Error())
		return
	}

	flags := n.RascalFlags()
	out := rlyPlanResponse{
		Peer:      p.answerOf("peer"),
		Flags:     flags,
		FlagLine:  strings.Join(flags, " "),
		Recipe:    rlyKitRecipe(n.Transport, p.answerOf("preset")),
		Overrides: overrides,
		Honesty:   RlyHonestyText(),
	}
	// The preset link, from the same encoder `rly step` prints. The PEER IS NOT
	// IN IT and that is deliberate: this response echoes the peer back for the
	// operator's own reference, and a link is a posture an operator hands to a
	// colleague — a peer id in it would be a target handed over with it.
	if link, lerr := rlyPostureLink(n, p.answerOf("preset")); lerr != nil {
		out.LinkError = lerr.Error()
	} else {
		out.Link, out.LinkNote = link, PresetLinkNote()
	}
	// EVERY finding, at every severity. The one that matters most is an INFO —
	// pkg/evasion attaches the published-and-signatured exposure to every relay
	// profile precisely so it cannot be opted out of — so a pane that showed
	// only errors and warnings would drop the sentence this surface exists to
	// carry.
	for _, f := range n.Lint() {
		out.Lint = append(out.Lint, rlyPlanLint{
			Severity: string(f.Severity),
			Field:    f.Field,
			Message:  f.Message,
		})
	}
	json.NewEncoder(w).Encode(out)
}

// rlyPlanRefuse answers a 400 with the field the page should mark and the
// reason, and NO posture: a refusal that also carried flags would be read as
// "it worked, with a note".
func rlyPlanRefuse(w http.ResponseWriter, field, msg string) {
	w.WriteHeader(http.StatusBadRequest)
	json.NewEncoder(w).Encode(map[string]string{"error": msg, "field": field})
}
