//go:build !nocap_recon

package command

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/node"
	"internal/sync-mesh/pkg/reconcmd"
	"internal/sync-mesh/pkg/via"
)

func TestReconVia_NoNodeMeansNoMesh(t *testing.T) {
	if v := reconVia(nil); v != nil {
		t.Error("reconVia(nil) returned a Via: --via would claim a mesh the agent does not have, and the commands would dial into a nil node instead of refusing")
	}
}

// The agent validates peer ids before any dial, as the commands did when they
// called via.ParseHops themselves; the module cannot, so only the agent can
// give this error.
func TestReconVia_RejectsAnInvalidPeerIDBeforeDialling(t *testing.T) {
	v := reconVia(&node.Node{}) // never used: both calls fail before touching the node
	if err := v.Validate([]string{"not-a-peer-id"}); err == nil {
		t.Error("Validate accepted a hop that is not a peer id: a typo in --via would reach the dial and fail late, after the target set was already built")
	}
	if _, err := v.Dial(context.Background(), []string{"not-a-peer-id"}, "h:445"); err == nil ||
		!strings.Contains(err.Error(), "invalid peer id") {
		t.Errorf("Dial with a bad hop: err = %v, want an invalid-peer-id error", err)
	}
}

// reconcmd.SplitArgs is a copy of splitArgs, because the module cannot import
// this package. ldap tokenizes its filter with the copy; if the two drifted, the
// same --filter would parse one way in the agent and another in the module.
func TestSplitArgsAgreesWithReconcmd(t *testing.T) {
	for _, in := range []string{
		"", "   ", "a b", `a "b c" d`, `--filter '(cn=a b)' x`, `a"b c"d`, "a\tb\nc",
		`unclosed "quote`, `unclosed 'quote`, `""`, `a '' b`, "  lead and trail  ",
	} {
		got, gerr := reconcmd.SplitArgs(in)
		want, werr := splitArgs(in)
		if !reflect.DeepEqual(got, want) || (gerr == nil) != (werr == nil) {
			t.Errorf("SplitArgs(%q) = %q, %v but splitArgs = %q, %v: the same ldap arguments would mean different things in the agent and in the module", in, got, gerr, want, werr)
		}
	}
}

// reconcmd.SplitHops is how the module reads --via without libp2p. It must pick
// out the same hops, in the same order, as pkg/via.ParseHops does in the agent,
// or the module would dial a different chain than the operator typed.
func TestSplitHopsAgreesWithViaParseHops(t *testing.T) {
	const a = "12D3KooWDpJ7As7BWAwRMfu1VU2WCqNjvq387JEYKDBj4kx6nXTN"
	const b = "12D3KooWRBhwfeP2Y4TCx1SM6s9rUoHhR3STiGSs2ZEXwzPqLmHc"
	for _, csv := range []string{a, a + "," + b, " " + a + " , " + b + " ", a + ",," + b, "," + a + ","} {
		ids, err := via.ParseHops(csv)
		if err != nil {
			t.Fatalf("test input %q is not a valid chain: %v", csv, err)
		}
		hops, err := reconcmd.SplitHops(csv)
		if err != nil || len(hops) != len(ids) {
			t.Fatalf("SplitHops(%q) = %v, %v; ParseHops found %d hops", csv, hops, err, len(ids))
		}
		for i := range ids {
			if hops[i] != ids[i].String() {
				t.Errorf("SplitHops(%q)[%d] = %q, ParseHops %q: the chain would be dialled in a different order", csv, i, hops[i], ids[i])
			}
		}
	}
	for _, csv := range []string{"", " ", ",", " , "} {
		_, e1 := via.ParseHops(csv)
		_, e2 := reconcmd.SplitHops(csv)
		if (e1 == nil) != (e2 == nil) {
			t.Errorf("empty chain %q: ParseHops err=%v, SplitHops err=%v: one side would dial directly where the other refuses", csv, e1, e2)
		}
	}
}
