package browserhook

import (
	"strings"
	"testing"
)

// A prepared chain is a promise about ORDER. These tests check the two ways that promise
// breaks: a step that names a module which does not exist (the chain dead-ends at run
// time), and a chain that reads as complete when it is not.

func TestEveryChainStepNamesARealModule(t *testing.T) {
	known := map[string]bool{}
	for _, m := range Modules() {
		known[m.Name] = true
	}
	// `keys` is streamed by the beacon loop rather than dispatched as a task, so it is a
	// legitimate step that is not in the module table. Enumerated here so a TYPO still
	// fails instead of being waved through by a loose check.
	known["keys"] = true

	for _, c := range Chains() {
		if len(c.Steps) == 0 {
			t.Errorf("chain %q has no steps", c.Key)
		}
		for i, s := range c.Steps {
			if !known[s.Module] {
				t.Errorf("chain %q step %d names module %q, which does not exist — the chain "+
					"would dead-end when the operator reaches that step", c.Key, i+1, s.Module)
			}
			if strings.TrimSpace(s.Why) == "" {
				t.Errorf("chain %q step %d (%s) has no reasoning. A step without a WHY makes the "+
					"chain a macro, and a macro is what an operator can already write", c.Key, i+1, s.Module)
			}
			if s.NeedsArg && strings.TrimSpace(s.ArgHint) == "" {
				t.Errorf("chain %q step %d needs an argument but does not say what it has to be",
					c.Key, i+1)
			}
		}
	}
}

func TestEveryChainStatesWhatItDoesNotAchieve(t *testing.T) {
	for _, c := range Chains() {
		if len(c.Limits) == 0 {
			t.Errorf("chain %q lists no limits. A PREPARED sequence invites the belief that it "+
				"is complete, so the limits belong in the chain, not in a footnote", c.Key)
		}
		if strings.TrimSpace(c.Purpose) == "" {
			t.Errorf("chain %q has no purpose line", c.Key)
		}
		if len(c.Attack) == 0 {
			t.Errorf("chain %q carries no ATT&CK mapping", c.Key)
		}
		for _, id := range c.Attack {
			if !strings.HasPrefix(id, "T") {
				t.Errorf("chain %q has a malformed technique id %q", c.Key, id)
			}
		}
	}
}

// The credential chain is the one most likely to be mistaken for an MFA bypass, so the
// claim is pinned here rather than left to prose review.
func TestCredentialChainRefusesToOverclaim(t *testing.T) {
	c, ok := ChainFor("creds")
	if !ok {
		t.Fatal("the credential chain is gone")
	}
	all := strings.ToLower(strings.Join(c.Limits, " ") + " " + c.Purpose)
	for _, want := range []string{"mfa", "passkey"} {
		if !strings.Contains(all, want) {
			t.Errorf("the credential chain never mentions %q — a typed secret does not survive "+
				"origin-bound authentication, and that is the first thing an operator should read", want)
		}
	}
	// And the session chain must be the one that claims it, since it is the one that does.
	s, _ := ChainFor("session")
	if !strings.Contains(strings.ToLower(s.Purpose), "mfa") {
		t.Error("the session-riding chain does not say that it is the one that beats MFA")
	}
}

func TestChainKeysAreStableAndUnique(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range Chains() {
		if seen[c.Key] {
			t.Errorf("duplicate chain key %q", c.Key)
		}
		seen[c.Key] = true
		if _, ok := ChainFor(c.Key); !ok {
			t.Errorf("ChainFor cannot resolve %q", c.Key)
		}
	}
	if _, ok := ChainFor("nope"); ok {
		t.Error("ChainFor resolved a key that does not exist")
	}
}
