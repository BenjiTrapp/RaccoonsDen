package canary

import (
	"os"
	"testing"
	"time"

	"internal/sync-mesh/pkg/evasion"
)

func TestConfigRoundTrip(t *testing.T) {
	in := Config{
		BuildID: "deadbeefcafe0001",
		Tokens: []Token{
			{ID: "d1", Kind: KindDNS, Value: "a1b2.tok.canary.example.com", Label: "dns-1"},
			{ID: "u1", Kind: KindHTTP, Value: "https://sink.example.com/c/a1b2"},
			{ID: "h1", Kind: KindHoneyfile, Value: "$HOME/.aws/credentials.bak"},
		},
		SelfCheck: SelfCheck{Enabled: true, IntervalSec: 120, Sandbox: true, OutOfScope: true, Honeyfiles: true},
		Reaction:  Reaction{Notify: true, Morph: true},
		Keying:    &evasion.KeyingConfig{RequireHostname: "corp-01"},
	}
	b64, err := in.EncodeB64()
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	if b64 == "" {
		t.Fatal("enabled config encoded to empty string")
	}
	out, err := DecodeB64(b64)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if out.BuildID != in.BuildID || len(out.Tokens) != 3 {
		t.Fatalf("round-trip mismatch: %+v", out)
	}
	if out.Keying == nil || out.Keying.RequireHostname != "corp-01" {
		t.Fatalf("keying not preserved: %+v", out.Keying)
	}
	if out.SelfCheck.Interval() != 120 {
		t.Fatalf("interval not preserved: %d", out.SelfCheck.Interval())
	}
}

func TestDisabledEncodesEmpty(t *testing.T) {
	// No build id / no tokens / self-check off → nothing baked, no error.
	if s, err := (Config{}).EncodeB64(); err != nil || s != "" {
		t.Fatalf("empty config: got (%q,%v)", s, err)
	}
	c, err := DecodeB64("")
	if err != nil || c.Enabled() {
		t.Fatalf("decode empty: got (%+v,%v)", c, err)
	}
	// A build id alone (no tokens, self-check off) is still disabled.
	if (Config{BuildID: "x"}).Enabled() {
		t.Fatal("build id alone should not enable canaries")
	}
}

func TestDecodeGarbage(t *testing.T) {
	if _, err := DecodeB64("!!!not-base64!!!"); err == nil {
		t.Fatal("expected decode error on garbage")
	}
}

func TestReactionNormalize(t *testing.T) {
	cases := []struct {
		in   Reaction
		want string
	}{
		{Reaction{}, "notify"},                                     // all-false folds to notify
		{Reaction{Notify: true}, "notify"},                         //
		{Reaction{Morph: true}, "notify+morph"},                    // morph implies notify
		{Reaction{Scrub: true}, "notify+scrub"},                    // scrub implies notify
		{Reaction{Morph: true, Scrub: true}, "notify+morph+scrub"}, // everything
	}
	for _, c := range cases {
		if got := c.in.String(); got != c.want {
			t.Errorf("Reaction(%+v).String() = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestEvaluateKeyingInScope(t *testing.T) {
	host, _ := os.Hostname()
	c := Config{
		BuildID:   "b1b2b3b4",
		SelfCheck: SelfCheck{Enabled: true, OutOfScope: true},
		Keying:    &evasion.KeyingConfig{RequireHostname: host},
		Tokens:    []Token{{ID: "d1", Kind: KindDNS, Value: "x.example.com"}},
	}
	if trip := c.EvaluateKeying(time.Unix(1000, 0)); trip != nil {
		t.Fatalf("expected no trip when host matches, got %+v", trip)
	}
}

func TestEvaluateKeyingOutOfScope(t *testing.T) {
	c := Config{
		BuildID:   "b1b2b3b4",
		SelfCheck: SelfCheck{Enabled: true, OutOfScope: true},
		Keying:    &evasion.KeyingConfig{RequireHostname: "definitely-not-this-host-zzzz"},
		Tokens:    []Token{{ID: "d1", Kind: KindDNS, Value: "x.example.com"}},
	}
	trip := c.EvaluateKeying(time.Unix(1000, 0))
	if trip == nil {
		t.Fatal("expected an out-of-scope trip")
	}
	if trip.Reason != ReasonOutOfScope || trip.Source != SourceSelf || trip.BuildID != "b1b2b3b4" {
		t.Fatalf("unexpected trip: %+v", trip)
	}
	if trip.TS != 1000 {
		t.Fatalf("clock not honored: %d", trip.TS)
	}
}

func TestEvaluateKeyingDisabled(t *testing.T) {
	// OutOfScope off → never trips even with a mismatching keying.
	c := Config{
		BuildID:   "b1",
		SelfCheck: SelfCheck{Enabled: true, OutOfScope: false},
		Keying:    &evasion.KeyingConfig{RequireHostname: "nope"},
	}
	if trip := c.EvaluateKeying(time.Unix(1, 0)); trip != nil {
		t.Fatalf("disabled out-of-scope should not trip: %+v", trip)
	}
}

func TestValidate(t *testing.T) {
	good := Config{
		BuildID:   "abc",
		Tokens:    []Token{{ID: "d1", Kind: KindDNS, Value: "x"}},
		SelfCheck: SelfCheck{Enabled: true},
	}
	if err := good.Validate(); err != nil {
		t.Fatalf("good config rejected: %v", err)
	}
	bad := []Config{
		{BuildID: "abc", Tokens: []Token{{ID: "", Kind: KindDNS, Value: "x"}}},
		{BuildID: "abc", Tokens: []Token{{ID: "d", Kind: "bogus", Value: "x"}}},
		{BuildID: "abc", Tokens: []Token{{ID: "d", Kind: KindDNS, Value: ""}}},
		{BuildID: "abc", Tokens: []Token{{ID: "d", Kind: KindDNS, Value: "x"}, {ID: "d", Kind: KindHTTP, Value: "y"}}},
		{BuildID: "abc", SelfCheck: SelfCheck{Enabled: true, OutOfScope: true}}, // out-of-scope but no keying
	}
	for i, c := range bad {
		if err := c.Validate(); err == nil {
			t.Errorf("bad config %d accepted", i)
		}
	}
	// Disabled config always validates.
	if err := (Config{}).Validate(); err != nil {
		t.Errorf("disabled config rejected: %v", err)
	}
}

func TestTripSummaryNoSecrets(t *testing.T) {
	tr := NewTrip("deadbeefcafebabe0000", SourceSelf, ReasonHoneyfile, "h1", "read by uid=1000", time.Unix(5, 0))
	s := tr.Summary()
	if s == "" {
		t.Fatal("empty summary")
	}
	// Build id is trimmed for display.
	if len(tr.BuildID) > 12 && !containsShort(s, tr.BuildID[:12]) {
		t.Fatalf("summary missing short build id: %q", s)
	}
}

func containsShort(hay, needle string) bool {
	return len(needle) > 0 && (len(hay) >= len(needle)) && (indexOf(hay, needle) >= 0)
}

func indexOf(hay, needle string) int {
	for i := 0; i+len(needle) <= len(hay); i++ {
		if hay[i:i+len(needle)] == needle {
			return i
		}
	}
	return -1
}
