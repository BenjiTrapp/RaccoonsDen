package persistwire

import "testing"

func TestVerdictReplyRoundTripsThroughEncodeAndParse(t *testing.T) {
	for _, v := range []Verdict{VerdictPresent, VerdictAbsent, VerdictUnknown} {
		line := EncodeVerdictReply(v)
		got, ok := ParseVerdictReply(line)
		if !ok {
			t.Fatalf("ParseVerdictReply(%q) = false, want true", line)
		}
		if got != v {
			t.Errorf("round trip = %q, want %q", got, v)
		}
	}
}

func TestVerdictReplyRendersTheExpectedWireShape(t *testing.T) {
	if got := EncodeVerdictReply(VerdictPresent); got != "verdict=present" {
		t.Fatalf("got %q", got)
	}
}

func TestParseVerdictReplyRejectsAnythingThatIsNotOneOfTheThreeStates(t *testing.T) {
	cases := []string{
		"",
		"verdict=",
		"verdict=maybe",
		"present",
		"verdict= present",
		"persist verify systemd-unit: no such executor",
	}
	for _, s := range cases {
		if got, ok := ParseVerdictReply(s); ok {
			t.Errorf("ParseVerdictReply(%q) = %q, true; want false", s, got)
		}
	}
}

func TestLocateReplyRoundTripsThroughEncodeAndParse(t *testing.T) {
	cases := []struct {
		feasible, occupied bool
		reason             string
	}{
		{true, false, "systemd-unit location creatable"},
		{false, true, "already occupied by /etc/systemd/system/other-unit.service"},
		{true, true, "systemd-unit location creatable; occupied by /etc/systemd/system/taken.service"},
		{false, false, "systemctl not found in PATH"},
	}
	for _, c := range cases {
		line := EncodeLocateReply(c.feasible, c.occupied, c.reason)
		gotFeasible, gotOccupied, gotReason, ok := ParseLocateReply(line)
		if !ok {
			t.Fatalf("ParseLocateReply(%q) = false, want true", line)
		}
		if gotFeasible != c.feasible || gotOccupied != c.occupied || gotReason != c.reason {
			t.Errorf("round trip of %q = (%t, %t, %q), want (%t, %t, %q)",
				line, gotFeasible, gotOccupied, gotReason, c.feasible, c.occupied, c.reason)
		}
	}
}

func TestLocateReplyRendersTheExpectedWireShape(t *testing.T) {
	if got := EncodeLocateReply(true, false, "writable"); got != "feasible=true occupied=false reason=writable" {
		t.Fatalf("got %q", got)
	}
}

func TestParseLocateReplyRejectsMalformedInput(t *testing.T) {
	cases := []string{
		"",
		"feasible=true",
		"feasible=true occupied=false",
		"feasible=notabool occupied=false reason=x",
		"feasible=true occupied=notabool reason=x",
		"occupied=false feasible=true reason=x", // wrong field order
		"persist probe-locator systemd-unit: no such executor",
	}
	for _, s := range cases {
		if _, _, _, ok := ParseLocateReply(s); ok {
			t.Errorf("ParseLocateReply(%q) = true, want false", s)
		}
	}
}

func TestLocateReplyReasonCanContainSpaces(t *testing.T) {
	// reason is free text and runs to the end of the line — the one field
	// here that is not a single token — so a reason with its own spaces
	// must still come back whole, not truncated at the first one.
	line := EncodeLocateReply(true, true, "occupied by a unit with spaces in its path /etc/systemd/system/my unit.service")
	_, _, reason, ok := ParseLocateReply(line)
	if !ok {
		t.Fatalf("ParseLocateReply(%q) = false, want true", line)
	}
	if reason != "occupied by a unit with spaces in its path /etc/systemd/system/my unit.service" {
		t.Errorf("reason = %q", reason)
	}
}

func TestRevertedReplyRoundTripsThroughEncodeAndParse(t *testing.T) {
	line := EncodeRevertedReply("systemd-unit")
	key, ok := ParseRevertedReply(line)
	if !ok {
		t.Fatalf("ParseRevertedReply(%q) = false, want true", line)
	}
	if key != "systemd-unit" {
		t.Errorf("key = %q, want %q", key, "systemd-unit")
	}
}

func TestRevertedReplyRendersTheExpectedWireShape(t *testing.T) {
	if got := EncodeRevertedReply("shell-profile"); got != "reverted shell-profile" {
		t.Fatalf("got %q", got)
	}
}

func TestParseRevertedReplyRejectsAnythingThatIsNotThatExactShape(t *testing.T) {
	cases := []string{
		"",
		"reverted",
		"reverted ",
		"Reverted systemd-unit",
		"persist revert systemd-unit: no such executor",
	}
	for _, s := range cases {
		if got, ok := ParseRevertedReply(s); ok {
			t.Errorf("ParseRevertedReply(%q) = %q, true; want false", s, got)
		}
	}
}

func TestFactsReplyRoundTripsThroughEncodeAndParse(t *testing.T) {
	cases := []struct {
		machineID, hostname, bootPlatform, primaryMAC string
	}{
		{"4f1c0b7a2d9e4c3f8a6b5d7e9c1a2b3c", "web-01", "linux/amd64", "02:42:ac:11:00:02"},
		// Every field may be empty — persist.HostFacts' own doc says so
		// (a container has no machine-id; a host with no non-loopback
		// interface has no primary MAC) — and this is a first-class
		// answer, not an error to round-trip around.
		{"", "container-7", "linux/arm64", ""},
		{"", "", "", ""},
	}
	for _, c := range cases {
		line := EncodeFactsReply(c.machineID, c.hostname, c.bootPlatform, c.primaryMAC)
		gotID, gotHost, gotBoot, gotMAC, ok := ParseFactsReply(line)
		if !ok {
			t.Fatalf("ParseFactsReply(%q) = false, want true", line)
		}
		if gotID != c.machineID || gotHost != c.hostname || gotBoot != c.bootPlatform || gotMAC != c.primaryMAC {
			t.Errorf("round trip of %q = (%q,%q,%q,%q), want (%q,%q,%q,%q)",
				line, gotID, gotHost, gotBoot, gotMAC, c.machineID, c.hostname, c.bootPlatform, c.primaryMAC)
		}
	}
}

func TestFactsReplyRendersTheExpectedWireShapeInFingerprintsOwnFactOrder(t *testing.T) {
	// The field order matches persist.Fingerprint's own factOrder
	// (fingerprint.go) — not load-bearing for correctness (ParseFactsReply
	// reads named fields, not positions), but a reader comparing the two
	// files should see the same order in both without wondering why they
	// differ.
	got := EncodeFactsReply("deadbeef", "web-01", "linux/amd64", "02:42:ac:11:00:02")
	want := "machine-id=deadbeef hostname=web-01 boot-platform=linux/amd64 primary-mac=02:42:ac:11:00:02"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestParseFactsReplyRejectsMalformedInput(t *testing.T) {
	cases := []string{
		"",
		"machine-id=x",
		"machine-id=x hostname=y",
		"machine-id=x hostname=y boot-platform=z",
		"hostname=y machine-id=x boot-platform=z primary-mac=m", // wrong field order
		"persist facts: no such thing",
	}
	for _, s := range cases {
		if _, _, _, _, ok := ParseFactsReply(s); ok {
			t.Errorf("ParseFactsReply(%q) = true, want false", s)
		}
	}
}
