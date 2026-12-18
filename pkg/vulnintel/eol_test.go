package vulnintel

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestVersionLess(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"1.24", "1.24.1", true},
		{"1.24.0", "1.24.1", true},
		{"1.25", "1.24.9", false},
		{"1.24.1", "1.24.1", false},
		{"v1.2", "1.10", true}, // numeric compare, not lexical; v-prefix stripped
		{"2", "1.99", false},
		{"1.2.3", "1.2", false},
	}
	for _, c := range cases {
		if got := versionLess(c.a, c.b); got != c.want {
			t.Errorf("versionLess(%q,%q)=%v want %v", c.a, c.b, got, c.want)
		}
	}
}

func TestMatchRelease(t *testing.T) {
	rels := []EOLRelease{{Name: "1"}, {Name: "1.24"}, {Name: "1.2"}}
	if m := matchRelease("1.24.3", rels); m == nil || m.Name != "1.24" {
		t.Fatalf("longest-prefix match failed: %+v", m)
	}
	if m := matchRelease("1.5.0", rels); m == nil || m.Name != "1" {
		t.Fatalf("fallback to shorter prefix failed: %+v", m)
	}
	if m := matchRelease("9.9", rels); m != nil {
		t.Fatalf("expected no match, got %+v", m)
	}
	// "1.2" must not be matched by "1.24" (dot-boundary guard).
	if m := matchRelease("1.2", rels); m == nil || m.Name != "1.2" {
		t.Fatalf("dot-boundary match failed: %+v", m)
	}
}

func TestEOLCheckVerdict(t *testing.T) {
	const body = `{"result":{"name":"nginx","label":"nginx","category":"server-app",
	  "links":{"html":"https://endoflife.date/nginx"},
	  "releases":[
	    {"name":"1.24","label":"1.24","isMaintained":true,"isEol":false,
	     "latest":{"name":"1.24.4","date":"2024-01-01"}},
	    {"name":"1.20","label":"1.20","isEol":true,"eolFrom":"2022-05-01",
	     "latest":{"name":"1.20.2"}},
	    {"name":"1.26","label":"1.26","isEol":false,"eolFrom":"2027-05-01",
	     "latest":{"name":"1.26.0"}}
	  ]}}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(body))
	}))
	defer srv.Close()
	old := eolAPIBase
	eolAPIBase = srv.URL
	defer func() { eolAPIBase = old }()

	ctx := context.Background()
	c := srv.Client()

	// Maintained + outdated (found 1.24.1, latest 1.24.4).
	r := EOLCheck(ctx, c, "nginx", "1.24.1")
	if r.Verdict != "maintained" {
		t.Errorf("verdict=%q want maintained", r.Verdict)
	}
	if !r.Outdated || r.LatestPatch != "1.24.4" {
		t.Errorf("outdated=%v latest=%q want true/1.24.4", r.Outdated, r.LatestPatch)
	}
	if r.ExploitHint != "nginx 1.24.1" {
		t.Errorf("exploitHint=%q", r.ExploitHint)
	}

	// EOL cycle.
	if r := EOLCheck(ctx, c, "nginx", "1.20.1"); r.Verdict != "eol" {
		t.Errorf("verdict=%q want eol", r.Verdict)
	}
	// Scheduled (future EOL date).
	if r := EOLCheck(ctx, c, "nginx", "1.26.0"); r.Verdict != "scheduled" {
		t.Errorf("verdict=%q want scheduled", r.Verdict)
	}
	// Unknown version → no verdict, honest error.
	if r := EOLCheck(ctx, c, "nginx", "3.0"); r.Verdict != "unknown" || len(r.Errors) == 0 {
		t.Errorf("unmatched version should be unknown+error: %+v", r)
	}
	// No version → catalogue view, no verdict, all cycles present.
	if r := EOLCheck(ctx, c, "nginx", ""); r.Verdict != "unknown" || len(r.Releases) != 3 {
		t.Errorf("catalogue view wrong: verdict=%q releases=%d", r.Verdict, len(r.Releases))
	}
}

func TestEOLCheck404(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()
	old := eolAPIBase
	eolAPIBase = srv.URL
	defer func() { eolAPIBase = old }()

	r := EOLCheck(context.Background(), srv.Client(), "nope", "1.0")
	if len(r.Errors) == 0 {
		t.Fatal("expected an honest not-found error")
	}
}
