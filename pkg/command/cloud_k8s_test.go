//go:build !nocap_cloud

package command

// The `cloud k8s --deep` wrapper.
//
// WHAT IS VERIFIED WHERE, stated because the two halves have different
// evidence. pkg/k8srecon — the engine this calls — is verified END-TO-END from
// a real pod against a real k3s cluster (see docs/E2E_TESTLOG.md). This file
// covers the WRAPPER: that the flags map to the options they claim to, and that
// running it outside a pod fails with a useful sentence instead of a timeout
// against an API server that is not there. The wrapper has NOT been exercised
// over the mesh, because the rascal takes commands from the mesh and has no
// single-shot flag.

import (
	"context"
	"strings"
	"testing"
	"time"
)

// Outside a pod the deep path must refuse immediately and say why. The check is
// a local file stat, no packets — so the answer is instant and specific rather
// than a connection error from an address that does not resolve.
func TestDeepK8sRefusesOutsideAPodWithAUsefulReason(t *testing.T) {
	c := NewCloudCommand()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	start := time.Now()
	_, err := c.Execute(ctx, "k8s --deep")
	took := time.Since(start)

	if err == nil {
		t.Skip("this host appears to have a ServiceAccount token mounted; the refusal path " +
			"cannot be exercised here")
	}
	for _, want := range []string{"not running inside a Kubernetes pod", "serviceaccount"} {
		if !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(want)) {
			t.Errorf("the refusal does not mention %q: %v", want, err)
		}
	}
	// A filesystem check should be immediate. A slow failure here would mean it
	// tried the network first, which is both louder and less informative.
	if took > 2*time.Second {
		t.Errorf("the refusal took %v; it is meant to be a local stat with no network at all", took)
	}
}

// Every documented flag must be accepted. A flag that is in the help text and
// rejected by the parser is a lie the operator finds at the worst moment.
func TestEveryDocumentedDeepFlagParses(t *testing.T) {
	c := NewCloudCommand()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	for _, args := range []string{
		"k8s --deep",
		"k8s --deep --recon",
		"k8s --deep --reviewer",
		"k8s --deep --brute-ns",
		"k8s --deep --bruteforce-ns",
		"k8s --deep --stealth",
		"k8s --deep --skip-ssar",
		"k8s --deep --namespace kube-system",
		"k8s --deep --ns prod,staging",
		"k8s --deep --dump-secrets",
		"k8s --deep --recon --brute-ns json",
		// The short forms the repo's flagIs() helper also accepts.
		"k8s deep recon",
	} {
		_, err := c.Execute(ctx, args)
		if err == nil {
			continue // ran (we are in a pod) — parsing clearly succeeded
		}
		if strings.Contains(err.Error(), "unknown cloud argument") {
			t.Errorf("%q: the parser rejected a documented flag: %v", args, err)
		}
	}
}

// A genuinely unknown flag must still be refused, naming itself — otherwise a
// typo silently runs something else.
func TestAnUnknownFlagIsStillRejected(t *testing.T) {
	c := NewCloudCommand()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := c.Execute(ctx, "k8s --deep --not-a-real-flag")
	if err == nil {
		t.Fatal("an unknown flag was accepted")
	}
	if !strings.Contains(err.Error(), "not-a-real-flag") {
		t.Errorf("the error does not name the offending argument: %v", err)
	}
}

// The deep path is opt-in, and the description has to say the command exists at
// all — it is how an operator finds it.
func TestTheCommandAdvertisesTheDeepPath(t *testing.T) {
	d := strings.ToLower(NewCloudCommand().Description())
	for _, want := range []string{"k8s", "deep"} {
		if !strings.Contains(d, want) {
			t.Errorf("the command description does not mention %q, so the deep path is "+
				"undiscoverable: %q", want, d)
		}
	}
}
