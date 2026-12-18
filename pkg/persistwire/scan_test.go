package persistwire

import (
	"reflect"
	"testing"
)

func scanSample() []ScanHit {
	return []ScanHit{
		{Locator: "/etc/systemd/system/ours.service", Marker: "deadbeefcafef00d"},
		{Locator: "/etc/systemd/system/theirs.service", Marker: ""},
	}
}

func TestScanLinesRoundTripThroughEncodeAndParse(t *testing.T) {
	in := scanSample()
	out := EncodeScanLines(in)
	got, ok := ParseScanLines(out)
	if !ok {
		t.Fatalf("ParseScanLines(%q) = false, want true", out)
	}
	if !reflect.DeepEqual(got, in) {
		t.Fatalf("round trip changed the hits:\n got %#v\nwant %#v", got, in)
	}
}

func TestEncodeScanLinesUsesADashForAnAbsentMarker(t *testing.T) {
	out := EncodeScanLines([]ScanHit{{Locator: "/x", Marker: ""}})
	if out != "locator=/x marker=-" {
		t.Fatalf("got %q", out)
	}
}

// TestParseScanLinesFindsLinesWhereverTheySitInLargerText pins the R48
// reading: once scan lines are folded into error text they are not
// necessarily the only line in the string, and the console-side reader
// must still find them.
func TestParseScanLinesFindsLinesWhereverTheySitInLargerText(t *testing.T) {
	in := scanSample()
	text := "persist scan systemd-unit: /home/other/.config/systemd/user: permission denied\n" + EncodeScanLines(in) + "\n"
	got, ok := ParseScanLines(text)
	if !ok {
		t.Fatalf("ParseScanLines did not find the lines inside %q", text)
	}
	if !reflect.DeepEqual(got, in) {
		t.Fatalf("round trip changed the hits:\n got %#v\nwant %#v", got, in)
	}
}

func TestParseScanLinesReportsFalseWhenThereIsNoLineToFind(t *testing.T) {
	cases := []string{
		"",
		"no systemd-unit locators found",
		"persist scan systemd-unit: no such executor",
	}
	for _, s := range cases {
		if got, ok := ParseScanLines(s); ok {
			t.Errorf("ParseScanLines(%q) = %#v, true; want false", s, got)
		}
	}
}

func TestNoLocatorsFoundReplyNamesTheFamily(t *testing.T) {
	if got := NoLocatorsFoundReply("shell-profile"); got != "no shell-profile locators found" {
		t.Fatalf("got %q", got)
	}
}

// TestNoLocatorsFoundReplyIsNeverReadAsAScanLine is why this sentinel
// lives beside the codec rather than as a bare string on either side of
// the wire: it must never accidentally parse as a hit, or a clean sweep
// would be reported as finding something at a locator literally named
// "no X locators found".
func TestNoLocatorsFoundReplyIsNeverReadAsAScanLine(t *testing.T) {
	if _, ok := ParseScanLines(NoLocatorsFoundReply("systemd-unit")); ok {
		t.Fatal("the sentinel parsed as a scan line")
	}
}
