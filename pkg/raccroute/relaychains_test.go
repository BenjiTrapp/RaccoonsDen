package raccroute

import (
	"regexp"
	"strings"
	"testing"
)

// A chain without its detections reads as a capability list, and a chain without its
// prerequisites reads as a promise. Both are the failure mode of transcribing somebody's
// attack notes into a tool, so both are checked.

func TestEveryRelayChainCarriesItsPriceAndItsCounter(t *testing.T) {
	if len(RelayChains()) < 3 {
		t.Fatalf("only %d chains", len(RelayChains()))
	}
	for _, c := range RelayChains() {
		if c.Key == "" || c.Name == "" || c.Objective == "" {
			t.Errorf("chain %q is missing its identity", c.Key)
		}
		if len(c.Needs) < 2 {
			t.Errorf("%s: fewer than two prerequisites. A chain without conditions reads as a "+
				"promise, and the conditions are what decide whether it works here at all", c.Key)
		}
		if len(c.Steps) < 3 {
			t.Errorf("%s: %d steps — a chain is a sequence", c.Key, len(c.Steps))
		}
		// The defender column is the honesty contract applied to transcribed offence.
		if len(c.Detects) < 2 {
			t.Errorf("%s: fewer than two detection artefacts. The operator should know which "+
				"log line gets them noticed BEFORE they start", c.Key)
		}
		hasEventID := regexp.MustCompile(`\b\d{4}\b`)
		var withID int
		for _, d := range c.Detects {
			if hasEventID.MatchString(d) {
				withID++
			}
		}
		if withID == 0 {
			t.Errorf("%s: no concrete event ID in the detections — \"it is noisy\" is not a "+
				"detection", c.Key)
		}
		if len(c.Breaks) < 40 {
			t.Errorf("%s: no statement of the control that ends the chain: %q", c.Key, c.Breaks)
		}
		if len(c.Loudest) < 30 {
			t.Errorf("%s: does not name its noisiest step, so the risk reads as evenly spread "+
				"across the chain", c.Key)
		}
		for _, s := range c.Steps {
			if s.Cmd == "" || s.Why == "" {
				t.Errorf("%s: a step has no command or no reason: %+v", c.Key, s)
			}
			if s.InRepo && !strings.Contains(strings.ToLower(s.Tool), "repo") {
				t.Errorf("%s: step %q claims InRepo but does not say so in its tool name",
					c.Key, s.Cmd)
			}
		}
	}
}

// Coercion is external, everywhere, always: pkg/command/relay.go disclaims it, and a chain
// that implied otherwise would contradict the command that refuses to do it.
func TestNoChainClaimsThisRepoCoerces(t *testing.T) {
	coercers := []string{"petitpotam", "printerbug", "dfscoerce", "shadowcoerce", "coercer",
		"mitm6", "responder", "certipy", "hashcat"}
	for _, c := range RelayChains() {
		for _, s := range c.Steps {
			low := strings.ToLower(s.Cmd + " " + s.Tool)
			for _, k := range coercers {
				if strings.Contains(low, k) && s.InRepo {
					t.Errorf("%s: step %q is marked as this repo's, but %s is an external tool "+
						"and pkg/command/relay.go disclaims coercion", c.Key, s.Cmd, k)
				}
			}
		}
	}
	// And the in-repo steps must only ever be commands this repo really has.
	for _, c := range RelayChains() {
		for _, s := range c.Steps {
			if !s.InRepo {
				continue
			}
			verb := strings.Fields(s.Cmd)[0]
			switch verb {
			case "relay", "relayscan", "socks", "recon":
			default:
				t.Errorf("%s: step %q is marked InRepo but %q is not one of this repo's "+
					"commands", c.Key, s.Cmd, verb)
			}
		}
	}
}

// Transcribed notes carry their author's lab in them. A real domain, CA or DC address in a
// chain would send an operator somewhere real.
func TestChainsCarryNoConcreteTargets(t *testing.T) {
	ip := regexp.MustCompile(`\b(\d{1,3}\.){3}\d{1,3}\b`)
	for _, c := range RelayChains() {
		for _, s := range c.Steps {
			if m := ip.FindString(s.Cmd); m != "" {
				t.Errorf("%s: step carries the literal address %q: %q", c.Key, m, s.Cmd)
			}
			for _, bad := range []string{"domain.local", "Password123", "example.com"} {
				if strings.Contains(s.Cmd, bad) {
					t.Errorf("%s: step carries %q from the source's example: %q", c.Key, bad, s.Cmd)
				}
			}
		}
	}
}

// The chains must agree with the matrix about what gates a relay — two surfaces describing
// the same mechanism is exactly how the two start to drift.
func TestChainsAgreeWithTheMatrixOnWhatBreaksThem(t *testing.T) {
	smb, ok := RelayChainByKey("poison-smb-socks")
	if !ok {
		t.Fatal("the SMB chain is gone")
	}
	if !strings.Contains(strings.ToLower(smb.Breaks), "signing") {
		t.Error("the SMB relay chain does not name signing as the control that ends it, which " +
			"is what the matrix says about every ✗ in its SMB rows")
	}
	krb, ok := RelayChainByKey("kerberos-cname")
	if !ok {
		t.Fatal("the Kerberos chain is gone")
	}
	// The matrix's Kerberos table is gated by the TARGET; the chain must not contradict it.
	if !strings.Contains(krb.Breaks, "TARGET") && !strings.Contains(strings.Join(krb.Needs, " "), "TARGET") {
		t.Error("the Kerberos chain does not say the gate is the TARGET, while the matrix does")
	}
	if !strings.Contains(krb.Breaks, "Disabling NTLM does NOT break this") {
		t.Error("the Kerberos chain does not state the one thing that makes it worth knowing: " +
			"turning NTLM off does not stop it")
	}
}
