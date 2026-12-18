package raccroute

import (
	"strings"
	"testing"
)

// A planner's output looks authoritative — it is a command line, and an operator will paste
// it. So the tests are about the two ways that is dangerous: emitting a command that cannot
// work, and presenting a guess as a fact.

func peers() []Peer {
	return []Peer{
		{ID: "12D3KooWAAAAAAAAAAAAAAAAA", Label: "op-alice", OS: "linux", Alive: true,
			Nets: []string{"172.23.0.0/16"}},
		{ID: "12D3KooWBBBBBBBBBBBBBBBBB", Label: "rascal-dmz", OS: "linux", Alive: true,
			Nets: []string{"10.10.5.0/24", "172.23.0.0/16"}},
		{ID: "12D3KooWCCCCCCCCCCCCCCCCC", Label: "rascal-core", OS: "windows", Alive: true,
			Nets: []string{"10.20.0.0/16"}},
		{ID: "12D3KooWDDDDDDDDDDDDDDDDD", Label: "dead", OS: "linux", Alive: false,
			Nets: []string{"10.20.0.0/16"}},
	}
}

func TestPlanPicksThePeerThatReportsTheRouteAndSaysSo(t *testing.T) {
	r, err := Plan("10.20.0.5:445", peers(), ModeTunnel, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Hops) != 1 {
		t.Fatalf("got %d hops, want 1", len(r.Hops))
	}
	h := r.Hops[0]
	if h.Label != "rascal-core" {
		t.Errorf("exit is %q, want rascal-core — the only live peer reporting 10.20/16", h.Label)
	}
	if h.Evidence != Reported {
		t.Errorf("evidence is %q, want %q", h.Evidence, Reported)
	}
	// A dead peer must never be chosen, however good its route looks.
	for _, hop := range r.Hops {
		if hop.Label == "dead" {
			t.Error("a peer that is not alive was planned through")
		}
	}
	if !strings.Contains(r.Steps[0].Cmd, "socks start 12D3KooWCCCCCCCCCCCCCCCCC") {
		t.Errorf("the tunnel step is not the real socks syntax: %q", r.Steps[0].Cmd)
	}
}

func TestPlanLabelsAGuessAsAGuess(t *testing.T) {
	r, err := Plan("192.0.2.9:3389", peers(), ModeTunnel, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if r.Hops[0].Evidence != Assumed {
		t.Errorf("evidence is %q for a target no peer reports; want %q", r.Hops[0].Evidence, Assumed)
	}
	joined := strings.ToLower(strings.Join(r.Gaps, " "))
	if !strings.Contains(joined, "guess") {
		t.Errorf("a planned route with no reported path does not call itself a guess: %v", r.Gaps)
	}
}

func TestPlanWarnsWhenSeveralPeersCouldBeTheExit(t *testing.T) {
	ps := peers()
	ps = append(ps, Peer{ID: "12D3KooWEEEEEEEEEEEEEEEEE", Label: "rascal-core-2", Alive: true,
		Nets: []string{"10.20.0.0/16"}})
	r, err := Plan("10.20.0.5:445", ps, ModeOnPeer, nil, "recon")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(r.Gaps, " "), "More than one peer") {
		t.Errorf("the planner silently picked one of two candidates: %v", r.Gaps)
	}
}

// The single most important refusal: --via on a command that does not take it produces a
// command line that fails, and the operator blames the pivot rather than the flag.
func TestForwardModeRefusesCommandsThatCannotTakeVia(t *testing.T) {
	for _, cmd := range []string{"ps", "info", "harvest", "hook list", "dpapi", "relay capture start"} {
		if _, err := Plan("10.20.0.5:445", peers(), ModeForward, nil, cmd); err == nil {
			t.Errorf("forward mode accepted %q, which does not support --via", cmd)
		} else if !strings.Contains(err.Error(), "on-peer") {
			t.Errorf("the refusal for %q does not point at the mode that WOULD work: %v", cmd, err)
		}
	}
	for _, cmd := range []string{"recon", "ldap 10.20.0.1", "smb 10.20.0.5 u p", "winrm host"} {
		r, err := Plan("10.20.0.5:445", peers(), ModeForward, nil, cmd)
		if err != nil {
			t.Fatalf("forward mode refused %q, which does accept --via: %v", cmd, err)
		}
		if !strings.Contains(r.Steps[0].Cmd, "--via ") {
			t.Errorf("the forwarded command carries no --via: %q", r.Steps[0].Cmd)
		}
	}
	if _, err := Plan("10.20.0.5:445", peers(), ModeForward, nil, ""); err == nil {
		t.Error("forward mode with no command was accepted")
	}
}

func TestForcedChainIsHonouredAndValidated(t *testing.T) {
	ps := peers()
	r, err := Plan("10.20.0.5:445", ps, ModeTunnel,
		[]string{ps[1].ID, ps[2].ID}, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Hops) != 2 {
		t.Fatalf("got %d hops, want the 2 that were forced", len(r.Hops))
	}
	if r.Hops[0].Evidence != Assumed || r.Hops[1].Evidence != Reported {
		t.Errorf("evidence per hop is wrong: %q then %q", r.Hops[0].Evidence, r.Hops[1].Evidence)
	}
	if !strings.Contains(r.Steps[0].Cmd, "--chain ") {
		t.Errorf("a multi-hop tunnel did not produce --chain: %q", r.Steps[0].Cmd)
	}
	if _, err := Plan("10.20.0.5:445", ps, ModeTunnel, []string{"nope"}, ""); err == nil {
		t.Error("an unknown peer id was accepted as a hop")
	}
}

func TestEveryPlanCarriesItsGapsAndEveryStepItsReason(t *testing.T) {
	for _, mode := range []Mode{ModeTunnel, ModeOnPeer, ModeForward, ModeRelay} {
		cmd := ""
		if mode == ModeForward {
			cmd = "recon"
		}
		r, err := Plan("10.20.0.5:445", peers(), mode, nil, cmd)
		if err != nil {
			t.Fatalf("%s: %v", mode, err)
		}
		if len(r.Gaps) == 0 {
			t.Errorf("%s: no gaps — a plan that looks authoritative must say what it cannot know", mode)
		}
		if len(r.Steps) == 0 {
			t.Errorf("%s: no steps", mode)
		}
		for i, s := range r.Steps {
			if strings.TrimSpace(s.Why) == "" {
				t.Errorf("%s step %d (%s) has no reason", mode, i+1, s.Cmd)
			}
			if strings.TrimSpace(s.Where) == "" {
				t.Errorf("%s step %d does not say WHERE it is typed", mode, i+1)
			}
		}
	}
	if _, err := Plan("10.20.0.5:445", peers(), Mode("nonsense"), nil, ""); err == nil {
		t.Error("an unknown mode was accepted")
	}
	if _, err := Plan("", peers(), ModeTunnel, nil, ""); err == nil {
		t.Error("an empty target was accepted")
	}
	if _, err := Plan("10.0.0.1", []Peer{{ID: "x", Alive: false}}, ModeTunnel, nil, ""); err == nil {
		t.Error("a plan was produced with no live peer")
	}
}

func TestRelayModeNamesCoercionAsExternal(t *testing.T) {
	r, err := Plan("10.20.0.1:445", peers(), ModeRelay, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	var ext bool
	for _, s := range r.Steps {
		if s.External && strings.Contains(strings.ToLower(s.Why), "coercion is not in this repo") {
			ext = true
		}
	}
	if !ext {
		t.Error("relay mode does not state that coercion is not implemented here — the planner " +
			"would be implying a built-in that pkg/command/relay.go explicitly disclaims")
	}
	var scanAt, captureAt = -1, -1
	for i, s := range r.Steps {
		if strings.HasPrefix(s.Cmd, "relayscan ") {
			scanAt = i
		}
		if strings.HasPrefix(s.Cmd, "relay capture start") && captureAt < 0 {
			captureAt = i
		}
	}
	if scanAt < 0 || captureAt < 0 {
		t.Fatalf("relay mode is missing the scan or the capture step: %+v", r.Steps)
	}
	if scanAt > captureAt {
		t.Error("relay mode positions the capture before finding out what is relayable — that " +
			"spends the one coercion you get on a target that may require signing")
	}
	// The capture has to run ON THE PEER, because the victim must be able to reach it.
	if r.Steps[captureAt].Where == "operator" {
		t.Error("the capture front-end is placed operator-side; the victim could not reach it, " +
			"and --via does not fix that (it forwards outbound connections, not inbound auth)")
	}
}
