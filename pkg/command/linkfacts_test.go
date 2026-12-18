package command

// THE TRANSPORT LINES IN `info`, AND THE ONE THING THEY MUST NOT DO.
//
// `info` is a report an operator acts on. Its Domain line already follows the
// rule that an ABSENT line means "could not tell" and never a default, because
// a consumer that reads a guess as a fact dispatches into the wrong place. The
// transport lines follow the same rule: no node reported in, no lines.
//
// The trap is the other direction. A node that CAN tell and currently has zero
// sessions must say so — "none" — because omitting the line there would be
// indistinguishable from "this build has no node", and those are opposite
// facts: one is a healthy implant between reconnects, the other is a binary
// that never had a mesh.

import (
	"strings"
	"testing"
)

func withLinkFacts(t *testing.T, f func() LinkInfo) {
	t.Helper()
	prev := LinkFacts
	LinkFacts = f
	t.Cleanup(func() { LinkFacts = prev })
}

func TestNoNodeMeansNoTransportLinesAtAll(t *testing.T) {
	withLinkFacts(t, nil)
	if got := linkLines(); got != "" {
		t.Errorf("with no node reporting in, info printed %q; an absent line is the "+
			"honest answer and a guess is not", got)
	}
	// A node that reported an EMPTY transport is the same case: it told us
	// nothing, so there is nothing to print.
	withLinkFacts(t, func() LinkInfo { return LinkInfo{Overlay: 2, IP: 1} })
	if got := linkLines(); got != "" {
		t.Errorf("a report with no transport printed %q", got)
	}
}

// THE TRAP. Zero sessions is a fact, not a silence.
func TestANodeWithNoSessionsSaysNoneRatherThanNothing(t *testing.T) {
	withLinkFacts(t, func() LinkInfo { return LinkInfo{Transport: "tcp"} })
	got := linkLines()
	if !strings.Contains(got, "Transport: tcp") {
		t.Errorf("the transport is missing from %q", got)
	}
	if !strings.Contains(got, "Links:     none") {
		t.Errorf("a node with no sessions printed %q; omitting the line would be "+
			"indistinguishable from a build that has no node at all", got)
	}
}

func TestTheLinesNameTheRouteTheSessionsActuallyTake(t *testing.T) {
	cases := []struct {
		name string
		li   LinkInfo
		want []string
		deny []string
	}{
		{
			name: "IP only",
			li:   LinkInfo{Transport: "tcp", IP: 3},
			want: []string{"Transport: tcp", "Links:     3 sessions over IP"},
			deny: []string{"overlay"},
		},
		{
			name: "overlay only",
			li:   LinkInfo{Transport: "ovl", Overlay: 1},
			want: []string{"Transport: ovl", "Links:     1 session over the overlay"},
			deny: []string{"over IP"},
		},
		{
			// A BRIDGE. Both numbers, because which half an operator is
			// reaching this node through is exactly what they cannot see from
			// the outside.
			name: "bridge",
			li:   LinkInfo{Transport: "ovl+tcp", IP: 2, Overlay: 1},
			want: []string{
				"Transport: ovl+tcp",
				"Links:     2 sessions over IP, 1 session over the overlay",
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			withLinkFacts(t, func() LinkInfo { return tc.li })
			got := linkLines()
			for _, w := range tc.want {
				if !strings.Contains(got, w) {
					t.Errorf("missing %q in:\n%s", w, got)
				}
			}
			for _, d := range tc.deny {
				if strings.Contains(got, d) {
					t.Errorf("%q should not appear in:\n%s", d, got)
				}
			}
		})
	}
}

// Singular and plural, because "1 sessions" in a report an operator reads is
// the kind of sloppiness that makes them distrust the rest of it.
func TestTheCountReadsAsEnglish(t *testing.T) {
	for n, want := range map[int]string{0: "0 sessions", 1: "1 session", 2: "2 sessions"} {
		if got := plural(n, "session"); got != want {
			t.Errorf("plural(%d) = %q, want %q", n, got, want)
		}
	}
}

// `info` must actually carry the lines — the hook could be wired and the call
// site forgotten, and nothing else would notice.
func TestInfoItselfCarriesTheTransportLines(t *testing.T) {
	withLinkFacts(t, func() LinkInfo { return LinkInfo{Transport: "ovl+tcp", Overlay: 1} })
	out, err := NewInfoCommand().Execute(nil, "")
	if err != nil {
		t.Fatalf("info: %v", err)
	}
	for _, want := range []string{"Transport: ovl+tcp", "over the overlay"} {
		if !strings.Contains(out, want) {
			t.Errorf("info does not carry %q:\n%s", want, out)
		}
	}
	// Between the host facts and the build facts, which is where it belongs:
	// it is neither.
	ci, ti, pi := strings.Index(out, "CWD:"), strings.Index(out, "Transport:"), strings.Index(out, "Profile:")
	if !(ci < ti && ti < pi) {
		t.Errorf("the transport lines are out of place (CWD %d, Transport %d, Profile %d)", ci, ti, pi)
	}

	// And with no node they must leave no trace at all, not an empty key.
	withLinkFacts(t, nil)
	out, err = NewInfoCommand().Execute(nil, "")
	if err != nil {
		t.Fatalf("info: %v", err)
	}
	if strings.Contains(out, "Transport:") || strings.Contains(out, "Links:") {
		t.Errorf("info printed an empty transport key with no node:\n%s", out)
	}
}
