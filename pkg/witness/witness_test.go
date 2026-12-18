package witness

import (
	"encoding/base64"
	"strconv"
	"strings"
	"testing"
)

// a tiny valid PNG (1x1) base64 — matches what --write-screenshots emits.
const onePxPNG = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg=="

func TestParseJSONL(t *testing.T) {
	// Two good rows (one ok, one failed) + one blank line + one garbage line.
	line1 := `{"url":"https://a.example","final_url":"https://a.example/","response_code":200,"title":"Alpha","screenshot":"` + onePxPNG + `","failed":false,"failed_reason":"","technologies":[{"value":"nginx"},{"value":"React"}],"headers":[{"key":"Server","value":"nginx/1.25"},{"key":"X-Foo","value":"bar"}]}`
	line2 := `{"url":"https://b.example","final_url":"","response_code":0,"title":"","screenshot":"","failed":true,"failed_reason":"net::ERR_NAME_NOT_RESOLVED"}`
	data := []byte(line1 + "\n\n" + "not json at all\n" + line2 + "\n")

	shots := parseJSONL(data)
	if len(shots) != 2 {
		t.Fatalf("want 2 shots, got %d", len(shots))
	}

	a := shots[0]
	if a.URL != "https://a.example" || a.FinalURL != "https://a.example/" {
		t.Errorf("url/finalUrl wrong: %+v", a)
	}
	if a.Status != 200 || a.Title != "Alpha" {
		t.Errorf("status/title wrong: %+v", a)
	}
	if a.Server != "nginx/1.25" {
		t.Errorf("server header not picked (case-insensitive): %q", a.Server)
	}
	if len(a.Tech) != 2 || a.Tech[0] != "nginx" || a.Tech[1] != "React" {
		t.Errorf("tech wrong: %v", a.Tech)
	}
	if a.Failed {
		t.Errorf("row a should not be failed")
	}
	// screenshot must survive as valid base64 PNG bytes.
	raw, err := base64.StdEncoding.DecodeString(a.PNGB64)
	if err != nil || len(raw) < 8 || string(raw[1:4]) != "PNG" {
		t.Errorf("png did not round-trip to a PNG: err=%v len=%d", err, len(raw))
	}

	b := shots[1]
	if !b.Failed || !strings.Contains(b.FailReason, "ERR_NAME_NOT_RESOLVED") {
		t.Errorf("row b should be failed with reason: %+v", b)
	}
	if b.PNGB64 != "" {
		t.Errorf("failed row should have no screenshot")
	}
}

func TestNormalizeTargets(t *testing.T) {
	in := []string{
		"  example.com ", // scheme prefixed
		"https://x.io",   // kept as-is
		"example.com",    // dup of the first after prefixing
		"",               // dropped
		"# a comment",    // dropped
		"http://y.io",
	}
	kept, dropped := normalizeTargets(in)
	if len(dropped) != 0 {
		t.Fatalf("did not expect drops under the cap: %v", dropped)
	}
	want := []string{"https://example.com", "https://x.io", "http://y.io"}
	if len(kept) != len(want) {
		t.Fatalf("want %v, got %v", want, kept)
	}
	for i := range want {
		if kept[i] != want[i] {
			t.Errorf("target[%d] = %q, want %q", i, kept[i], want[i])
		}
	}
}

func TestNormalizeTargetsCap(t *testing.T) {
	in := make([]string, MaxTargets+5)
	for i := range in {
		in[i] = "h" + strconv.Itoa(i) + ".example"
	}
	kept, dropped := normalizeTargets(in)
	if len(kept) != MaxTargets {
		t.Errorf("kept %d, want cap %d", len(kept), MaxTargets)
	}
	if len(dropped) != 5 {
		t.Errorf("dropped %d, want 5", len(dropped))
	}
}

func TestLastLines(t *testing.T) {
	got := lastLines("one\n\ntwo\nthree\n", 2)
	if got != "two | three" {
		t.Errorf("lastLines = %q", got)
	}
}

func TestRestGapsNonEmpty(t *testing.T) {
	if len(RestGaps()) == 0 {
		t.Error("RestGaps must not be empty (honesty contract)")
	}
}
