//go:build !nocap_cloud

package command

//
// This file exists because of one that did not. `cloud k8s --deep --json`
// answered "unknown cloud argument \"--json\"" while three places told the
// operator to run exactly that:
//
//   - static/graph.gohtml, the console's own Kubernetes card;
//   - docs/wiki/Kubernetes-Attack-Paths.md;
//   - controller/k8sapi.go's error when no report was supplied.
//
// The parser accepted the bare word `json` only. Every other flag in that switch
// is written with both forms, so this was a copy-paste omission — and the cost
// was that the documented route into the attack-path engine did not work at all.
// Found by using the tool against a real cluster, not by reading the switch.
//
// So the test reads the INVOCATIONS OUT OF THE DOCUMENTATION and runs each one
// through the real parser. A flag that is advertised and not accepted fails
// here; a flag that is accepted and never advertised is not this test's business.

import (
	"context"
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// cloudInvocationRe finds a documented `cloud k8s …` or `cloud aws …` command
// line and captures its arguments.
var cloudInvocationRe = regexp.MustCompile(`cloud (k8s|kubernetes|aws|azure|account)([a-z0-9 .=/:-]*)`)

// documentedCloudFlags collects every --flag that any of the operator-facing
// sources tells the operator to pass to `cloud`.
func documentedCloudFlags(t *testing.T) []string {
	t.Helper()
	sources := []string{
		"../../static/graph.gohtml",
		"../../docs/wiki/Kubernetes-Attack-Paths.md",
		"../../controller/k8sapi.go",
		"cloud.go", // the command's own package comment is documentation too
	}
	seen := map[string]bool{}
	for _, src := range sources {
		b, err := os.ReadFile(src)
		if err != nil {
			// A moved file must not silently shrink the test's reach.
			t.Fatalf("documentation source %s is unreadable: %v", src, err)
		}
		for _, m := range cloudInvocationRe.FindAllStringSubmatch(string(b), -1) {
			for _, tok := range strings.Fields(m[2]) {
				if !strings.HasPrefix(tok, "--") {
					continue
				}
				// Trim trailing prose punctuation that lives in the docs.
				tok = strings.TrimRight(tok, ".,;:)")
				if tok == "--" {
					continue
				}
				seen[tok] = true
			}
		}
	}
	if len(seen) == 0 {
		t.Fatal("no documented cloud flags found; the regex no longer matches the " +
			"documentation it is supposed to police, so this test proves nothing")
	}
	out := make([]string, 0, len(seen))
	for f := range seen {
		out = append(out, f)
	}
	sort.Strings(out)
	return out
}

// Each documented flag must get PAST argument parsing. Outside a cluster the
// run then fails on the in-cluster check or on a missing credential — a
// different error, and that is the signal: "unknown cloud argument" means the
// flag itself was rejected.
func TestEveryDocumentedCloudFlagParses(t *testing.T) {
	flags := documentedCloudFlags(t)
	t.Logf("flags found in the documentation: %s", strings.Join(flags, " "))

	// Flags that take a value need one, or the refusal is about the value and
	// not about the flag.
	values := map[string]string{
		"--keyvault":  "https://example.vault.azure.net/",
		"--namespace": "payments",
		"--ns":        "payments",
		"--region":    "eu-central-1",
	}

	c := NewCloudCommand()
	for _, f := range flags {
		args := "k8s --deep " + f
		if v, ok := values[f]; ok {
			args += " " + v
		}
		_, err := c.Execute(context.Background(), args)
		if err == nil {
			continue // parsed and ran; nothing to complain about here
		}
		if strings.Contains(err.Error(), "unknown cloud argument") {
			t.Errorf("`cloud %s` is documented but the parser rejects it: %v\n"+
				"the operator is being told to type something that does not work",
				args, err)
		}
	}
}

// The specific line the console prints, end to end through the parser. Kept as
// its own test so the failure names the thing an operator would have done.
func TestTheLineTheConsoleTellsTheOperatorToTypeIsAccepted(t *testing.T) {
	c := NewCloudCommand()
	_, err := c.Execute(context.Background(), "k8s --deep --json")
	if err != nil && strings.Contains(err.Error(), "unknown cloud argument") {
		t.Fatalf("`cloud k8s --deep --json` — printed verbatim by the Kubernetes "+
			"card, the wiki and k8sapi.go — is rejected: %v", err)
	}
	// Outside a pod the expected outcome is the in-cluster refusal, which is
	// honest and names what is missing.
	if err != nil && !strings.Contains(err.Error(), "not running inside a Kubernetes pod") {
		t.Logf("note: the run failed for another reason, which is fine here: %v", err)
	}
}
