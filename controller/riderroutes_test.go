package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// THE ROUTE GUARD: every /api/rider/... URL the console page calls must be a URL
// registerRiderHandlers serves.
//
// Without it a card can call a route nobody registered and the suite stays
// green, because the console's mux has a "/" catch-all that answers ANY unknown
// path with the HTML page and a 200. The card then fails on r.json() with a
// parse error rather than a 404, and the feature is simply dead. Three routes
// shipped that way.
//
// http.ServeMux cannot be listed, so the guard goes the other way: it pulls the
// URL literals out of the page and asks the mux, one by one, which pattern would
// serve each (ServeMux.Handler). A mux built by registerRiderHandlers alone has
// no catch-all, so an unknown path comes back with no pattern. The match must be
// the path itself: every rider route is an exact pattern, and a subtree pattern
// such as "/api/rider/" registered later would otherwise "serve" every URL and
// make this guard pass on anything.
//
// WHAT THE EXTRACTOR SEES: a quoted literal ('…', "…" or `…`) that begins with
// /api/rider, anywhere in the page. The path is cut at ? or #, so
// '/api/rider/cookies?session=' + id is checked as /api/rider/cookies, and a
// literal is found wherever it sits in a concatenation, so
// proto + location.host + '/api/rider/stream?session=' is seen too.
//
// WHAT IT REFUSES, loudly: a literal it can see but cannot resolve to one path —
// a bare '/api/rider' or '/api/rider/' prefix (the rest is concatenated at run
// time) and a template literal with ${…} in the path. Those fail the guard as
// unverifiable instead of being skipped.
//
// WHAT IT CANNOT SEE: a URL whose /api/rider is itself assembled
// ('/api/' + 'rider/x', or a base held in a variable and joined later); a
// literal split after the prefix ('/api/rider/cook' + 'ies' is checked as
// /api/rider/cook, which fails, so that one errs loud); URLs in any file other
// than static/graph.gohtml; and the HTTP method. Patterns carry no method, and a
// rider handler answers a wrong method with a JSON error and a 200, so a card
// that GETs a POST-only route passes this guard.

var riderURLLiteral = regexp.MustCompile("['\"`](/api/rider[^'\"`\\s]*)")

// riderPageURLs returns the distinct paths the page calls, and the literals that
// could not be reduced to a single path.
func riderPageURLs(page string) (paths, unverifiable []string) {
	seen := map[string]bool{}
	for _, m := range riderURLLiteral.FindAllStringSubmatch(page, -1) {
		lit := m[1]
		path := lit
		if i := strings.IndexAny(path, "?#"); i >= 0 {
			path = path[:i]
		}
		if strings.Contains(path, "${") || path == "/api/rider" || path == "/api/rider/" {
			unverifiable = append(unverifiable, lit)
			continue
		}
		if !seen[path] {
			seen[path] = true
			paths = append(paths, path)
		}
	}
	sort.Strings(paths)
	return paths, unverifiable
}

// riderUnserved returns the paths the mux does not serve with an exact pattern.
func riderUnserved(mux *http.ServeMux, paths []string) []string {
	var out []string
	for _, p := range paths {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			if _, pattern := mux.Handler(httptest.NewRequest(method, p, nil)); pattern != p {
				out = append(out, p)
				break
			}
		}
	}
	return out
}

func TestEveryRiderURLTheConsoleCallsIsARouteTheServerServes(t *testing.T) {
	// Read by relative path, as cmdhelp_test.go and localcmd_test.go read it:
	// the shipped page, not a fixture that could diverge from it.
	page, err := os.ReadFile("../static/graph.gohtml")
	if err != nil {
		t.Fatal(err)
	}
	paths, unverifiable := riderPageURLs(string(page))
	if len(paths) == 0 {
		t.Fatal("no /api/rider/ URL was extracted from static/graph.gohtml. Either the rider card is gone " +
			"or the extractor no longer matches how the page writes its URLs; this guard is checking " +
			"nothing, which is how dead routes ship with a green suite")
	}
	for _, lit := range unverifiable {
		t.Errorf("static/graph.gohtml calls %q, which the guard cannot reduce to one path (the rest is "+
			"built at run time). Write the route out as a literal so it can be checked: an unchecked URL "+
			"that is not served falls through to the HTML page with a 200", lit)
	}
	mux := http.NewServeMux()
	registerRiderHandlers(mux)
	for _, p := range riderUnserved(mux, paths) {
		t.Errorf("static/graph.gohtml calls %s, but registerRiderHandlers does not serve it. In the console "+
			"it currently falls through to the \"/\" handler, which answers with the HTML page and a 200, "+
			"so the card gets a JSON parse error instead of a 404 and the feature is dead. Register the "+
			"route, or stop calling it", p)
	}
	t.Logf("checked %d rider URL(s): %s", len(paths), strings.Join(paths, ", "))
}

// The extractor is tested on the shapes it claims to see and to refuse, so a
// change to the pattern that quietly stops matching one is caught here and not
// by a dead route in production.
func TestTheRiderURLExtractorSeesTheShapesItClaims(t *testing.T) {
	js := `fetch('/api/rider/start', {});
	new WebSocket(proto + location.host + '/api/rider/stream?session=' + id);
	fetch("/api/rider/finder?session=" + encodeURIComponent(s));
	fetch(` + "`/api/rider/end`" + `);
	fetch('/api/rider/start');
	fetch('/api/rider/' + action);
	fetch(` + "`/api/rider/${what}`" + `);
	// prose mentioning /api/rider/nothing outside quotes is not a call`
	paths, unverifiable := riderPageURLs(js)
	want := []string{"/api/rider/end", "/api/rider/finder", "/api/rider/start", "/api/rider/stream"}
	if strings.Join(paths, " ") != strings.Join(want, " ") {
		t.Errorf("extracted %v; want %v", paths, want)
	}
	if len(unverifiable) != 2 {
		t.Errorf("unverifiable = %v; want the bare prefix and the template literal", unverifiable)
	}
}

func TestTheRouteGuardReportsAPathTheMuxDoesNotServe(t *testing.T) {
	mux := http.NewServeMux()
	registerRiderHandlers(mux)
	got := riderUnserved(mux, []string{"/api/rider/apply", "/api/rider/nosuch"})
	if len(got) != 1 || got[0] != "/api/rider/nosuch" {
		t.Errorf("unserved = %v; want only /api/rider/nosuch", got)
	}
	// A subtree pattern would match everything beneath it; the guard must not
	// count that as serving a specific route.
	sub := http.NewServeMux()
	sub.HandleFunc("/api/rider/", func(http.ResponseWriter, *http.Request) {})
	if got := riderUnserved(sub, []string{"/api/rider/cookies"}); len(got) != 1 {
		t.Error("a catch-all subtree pattern was accepted as serving /api/rider/cookies")
	}
}
