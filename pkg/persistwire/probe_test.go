package persistwire

import (
	"reflect"
	"strings"
	"testing"
)

func TestProbeReplyRoundTrips(t *testing.T) {
	in := []ProbeLine{
		{Name: "systemd-user", Feasible: true, Risk: "low", Reason: "~/.config/systemd/user creatable, no root needed"},
		{Name: "systemd-system", Feasible: false, Risk: "medium", Reason: "/etc/systemd/system not writable"},
	}
	platform, got, ok := ParseProbeReply(EncodeProbeReply("linux", in))
	if !ok {
		t.Fatalf("ParseProbeReply(EncodeProbeReply(in)) = false, want true")
	}
	if platform != "linux" {
		t.Errorf("platform = %q, want %q", platform, "linux")
	}
	if !reflect.DeepEqual(got, in) {
		t.Errorf("round trip = %#v, want %#v", got, in)
	}
}

func TestProbeReplyRendersTheExpectedWireShape(t *testing.T) {
	// Pins the field order on the wire (platform first, then name, feasible,
	// risk, reason — reason last because it is the only field that can hold
	// spaces) independently of ProbeLine's own struct field order.
	got := EncodeProbeReply("linux", []ProbeLine{
		{Name: "systemd-user", Feasible: true, Risk: "low", Reason: "fine"},
	})
	want := "platform=linux\nprobe=systemd-user\ttrue\tlow\tfine"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

// TestEncodeProbeReplyOmitsThePlatformLineWhenPlatformIsEmpty pins
// EncodeProbeReply's own doc: an empty platform is "nobody asked for this
// line", not "I have one but will not say" — there is no caller and no
// wire shape for the second meaning.
func TestEncodeProbeReplyOmitsThePlatformLineWhenPlatformIsEmpty(t *testing.T) {
	got := EncodeProbeReply("", []ProbeLine{{Name: "x", Feasible: true, Risk: "low", Reason: "r"}})
	if strings.HasPrefix(got, probePlatformPrefix) {
		t.Fatalf("empty platform still produced a platform= line: %q", got)
	}
	platform, lines, ok := ParseProbeReply(got)
	if !ok || platform != "" || len(lines) != 1 {
		t.Fatalf("ParseProbeReply(%q) = platform %q, lines %#v, ok %v; want \"\", one line, true", got, platform, lines, ok)
	}
}

// TestParseProbeReplyAcceptsAnOlderImplantsReplyWithNoPlatformLine pins the
// compatibility direction that actually matters (fix-shared.md's own
// framing): an implant BUILT BEFORE this change never emits a platform=
// line at all. Its reply is otherwise byte-identical to what ParseProbeReply
// already accepted, so it must still parse — with platform == "" (the
// third state, "the implant did not say"), never refused and never
// defaulted to a guess.
func TestParseProbeReplyAcceptsAnOlderImplantsReplyWithNoPlatformLine(t *testing.T) {
	oldReply := "probe=zshrc\ttrue\tmedium\t~/.zshrc writable/creatable"
	platform, lines, ok := ParseProbeReply(oldReply)
	if !ok {
		t.Fatalf("ParseProbeReply(%q) = ok false, want true — an older implant's reply has no excuse to be refused", oldReply)
	}
	if platform != "" {
		t.Errorf("platform = %q, want \"\" — this reply never stated one", platform)
	}
	if len(lines) != 1 || lines[0].Name != "zshrc" {
		t.Errorf("lines = %#v, want the one zshrc line", lines)
	}
}

// TestParseProbeReplyRefusesTwoPlatformLines: two platform= lines is not a
// shape EncodeProbeReply's own encoder can produce (it writes at most one),
// so a reply carrying two is refused outright rather than this parser
// picking one of two conflicting answers.
func TestParseProbeReplyRefusesTwoPlatformLines(t *testing.T) {
	bad := "platform=linux\nplatform=darwin\nprobe=x\ttrue\tlow\tr"
	if _, _, ok := ParseProbeReply(bad); ok {
		t.Errorf("ParseProbeReply(%q) = ok, want refused", bad)
	}
}

// TestParseProbeReplyRefusesWhatItCannotRead is Review Focus 3: each of
// these must return ok=false, never a partial slice a caller could mistake
// for a complete verdict set. Each case is built so ONLY one guard inside
// ParseProbeReply explains its refusal, so that weakening any single guard
// flips exactly the one case that depends on it and no other — a table
// where weakening one guard still leaves every case refused would be
// proving one thing, not three (confirmed by hand: each guard was commented
// out in turn while writing this test, and in each case exactly one row
// below flipped — see the falsification record in task-3-report.md for the
// fourth row, whose flip is a panic rather than a clean refusal, and why
// that is itself the point):
//
//   - "" has no lines at all — only the "at least one verdict" guard can
//     explain this; nothing here could fail a prefix or field check.
//   - "name\ttrue\tlow\tfine" is otherwise a perfectly well-shaped line
//     (four tab-separated fields, a valid bool) with ONLY the probe=
//     prefix missing, so only the prefix guard explains its refusal.
//   - "probe=name\tnotabool\tlow\twhy" carries the probe= prefix and the
//     right field count (unlike the previous case, deliberately), so only
//     the strconv.ParseBool failure on its second field explains it.
//   - "probe=name\ttrue" is Review Focus 3's own named condition, a
//     TRUNCATED line: the prefix is present and the bool is valid, but the
//     line ends after two fields instead of four. Only the field-count
//     guard explains its refusal — and that guard is load-bearing in a
//     way the prefix, bool and verdict guards are not: without it, building
//     the ProbeLine
//     below indexes fields[2] and fields[3] on a two-element slice, which
//     panics rather than refuses. A truncated transport is a realistic
//     failure (R101) this codec must survive, not crash on.
func TestParseProbeReplyRefusesWhatItCannotRead(t *testing.T) {
	for _, s := range []string{"", "name\ttrue\tlow\tfine", "probe=name\tnotabool\tlow\twhy", "probe=name\ttrue"} {
		if _, _, ok := ParseProbeReply(s); ok {
			t.Errorf("ParseProbeReply(%q) = ok, want refused", s)
		}
	}
}

// TestParseProbeReplyRefusesHumanProseFromAnOldRascal pins the scenario the
// dispatch's own ruling names: an old rascal that predates persist probe
// --wire answers the flag with its ordinary human RenderProbes prose. That
// reply fails several of ParseProbeReply's guards AT ONCE — no probe=
// prefix, no tab-separated fields — which is realistic (nothing in prose
// output happens to look like one failure in isolation) rather than a gap
// in the guard table above, whose three cases are deliberately built to
// each fail for exactly one reason instead.
func TestParseProbeReplyRefusesHumanProseFromAnOldRascal(t *testing.T) {
	prose := "persist probe (linux)\n  ✓ systemd-user — fine [risk: low]\n  Recommended: systemd-user"
	if _, _, ok := ParseProbeReply(prose); ok {
		t.Errorf("ParseProbeReply(%q) = ok, want refused", prose)
	}
}
