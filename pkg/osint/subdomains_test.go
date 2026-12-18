package osint

// Native passive subdomain discovery, tested against a local server so nothing
// egresses. The response shapes are the REAL ones, captured from each endpoint
// while the sources were being implemented — a test built on invented JSON
// proves the parser matches the test, not the service.

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// fakeSources stands in for all eight endpoints. Each handler returns the shape
// the real service returned for example.com.
func fakeSources(t *testing.T, fail map[string]bool) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()

	bad := func(name string, w http.ResponseWriter) bool {
		if fail[name] {
			w.WriteHeader(http.StatusForbidden) // what Cloudflare actually sends
			return true
		}
		return false
	}

	// anubis: flat JSON array.
	mux.HandleFunc("/anubis/", func(w http.ResponseWriter, r *http.Request) {
		if bad("anubis", w) {
			return
		}
		fmt.Fprint(w, `["0.example.com","001.example.com","www.example.com","*.wild.example.com"]`)
	})
	// crtname serves EITHER newline text or JSON depending on the Accept header
	// it is given — which is how the first implementation reported this source as
	// empty while 102 KB of names sat in the body. The fake mirrors that: it
	// answers JSON to a client asking for JSON, text otherwise, and both are
	// asserted below.
	mux.HandleFunc("/crtname", func(w http.ResponseWriter, r *http.Request) {
		if bad("crtname", w) {
			return
		}
		if strings.Contains(r.Header.Get("Accept"), "json") {
			fmt.Fprint(w, `[{"sub":"example.com"},{"sub":"dummy-host.example.com"},{"sub":"xri.example.com"}]`)
			return
		}
		fmt.Fprint(w, "example.com\ndummy-host.example.com\nxri.example.com\n")
	})
	// subdomaincenter: flat JSON array with spaces, as the real one formats it.
	mux.HandleFunc("/subcenter", func(w http.ResponseWriter, r *http.Request) {
		if bad("subdomaincenter", w) {
			return
		}
		fmt.Fprint(w, `["ping115115i.example.com", "cpamisc.example.com", "www.example.com"]`)
	})
	// shodanct: flat JSON array, usually tiny.
	mux.HandleFunc("/shodanct", func(w http.ResponseWriter, r *http.Request) {
		if bad("shodanct", w) {
			return
		}
		fmt.Fprint(w, `["example.com","www.example.com"]`)
	})
	// scanmalware: records nested under dns_records.
	mux.HandleFunc("/scanmalware", func(w http.ResponseWriter, r *http.Request) {
		if bad("scanmalware", w) {
			return
		}
		fmt.Fprint(w, `{"domain":"example.com","dns_records":[
			{"domain":"www.example.com","ip":["104.20.23.154"],"record_type":"A"},
			{"domain":"mail.example.com","ip":["1.2.3.4"],"record_type":"A"}]}`)
	})
	// rapiddns: an HTML table whose cells are host / type / date triples. The
	// type and date cells are the trap — a naive scrape returns "A" and
	// "2026-09-14" as subdomains.
	mux.HandleFunc("/rapiddns", func(w http.ResponseWriter, r *http.Request) {
		if bad("rapiddns", w) {
			return
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<table><tbody>
			<tr><td>example.com</td><td>A</td><td>2026-09-14</td></tr>
			<tr><td>vpn.example.com</td><td>CNAME</td><td>2026-09-14</td></tr>
			<tr><td>other.invalid</td><td>A</td><td>2026-09-14</td></tr>
			</tbody></table>`)
	})
	// hudsonrock: infostealer URLs, grouped.
	mux.HandleFunc("/hudsonrock", func(w http.ResponseWriter, r *http.Request) {
		if bad("hudsonrock", w) {
			return
		}
		fmt.Fprint(w, `{"message":"blah","data":{"employees_urls":[
			{"occurrence":44,"type":"employee","url":"http://gitlab.example.com/users/sign_in"},
			{"occurrence":40,"type":"employee","url":"https://vpn.example.com:8443/login"}],
			"clients_urls":[{"occurrence":1,"type":"client","url":"http://shop.example.com/"}]}}`)
	})
	// crt.sh, which this package already had.
	mux.HandleFunc("/crtsh", func(w http.ResponseWriter, r *http.Request) {
		if bad("crtsh", w) {
			return
		}
		fmt.Fprint(w, `[{"name_value":"www.example.com\nmail.example.com"},{"common_name":"ct.example.com"}]`)
	})

	srv := httptest.NewServer(mux)

	// Point every source at the fake. Restored by the caller's cleanup.
	oldA, oldC, oldS, oldSC, oldSM, oldR, oldH, oldCrt :=
		anubisURL, crtNameURL, subdomainCenterURL, shodanCTURL, scanMalwareURL,
		rapidDNSURL, hudsonRockSubURL, crtshBaseURL
	anubisURL = srv.URL + "/anubis/%s"
	crtNameURL = srv.URL + "/crtname?apex=%s"
	subdomainCenterURL = srv.URL + "/subcenter?domain=%s"
	shodanCTURL = srv.URL + "/shodanct?d=%s"
	scanMalwareURL = srv.URL + "/scanmalware?d=%s"
	rapidDNSURL = srv.URL + "/rapiddns?d=%s"
	hudsonRockSubURL = srv.URL + "/hudsonrock?domain=%s"
	crtshBaseURL = srv.URL + "/crtsh"
	t.Cleanup(func() {
		anubisURL, crtNameURL, subdomainCenterURL, shodanCTURL, scanMalwareURL,
			rapidDNSURL, hudsonRockSubURL, crtshBaseURL =
			oldA, oldC, oldS, oldSC, oldSM, oldR, oldH, oldCrt
		srv.Close()
	})
	return srv
}

func TestSubdomainsMergesEverySourceAndRecordsWhoFoundWhat(t *testing.T) {
	fakeSources(t, nil)

	res, err := Subdomains(context.Background(), "example.com", SubOptions{Timeout: 10 * time.Second})
	if err != nil {
		t.Fatalf("Subdomains: %v", err)
	}
	if len(res.Statuses) != len(subSources()) {
		t.Fatalf("got %d source statuses, want %d", len(res.Statuses), len(subSources()))
	}
	for _, st := range res.Statuses {
		if st.State != "ok" {
			t.Errorf("source %s: state=%s error=%s", st.Name, st.State, st.Error)
		}
	}

	byHost := map[string][]string{}
	for _, h := range res.Hosts {
		byHost[h.Host] = h.Sources
	}
	// Agreement between sources is the only confidence signal a passive sweep
	// has, so a name found twice must carry BOTH sources.
	www := byHost["www.example.com"]
	if len(www) < 3 {
		t.Errorf("www.example.com credited to %v; anubis, subdomaincenter, shodanct, "+
			"scanmalware and crtsh all returned it", www)
	}
	// A name only one source knows must still be there, credited to it alone.
	if got := byHost["gitlab.example.com"]; len(got) != 1 || got[0] != "hudsonrock" {
		t.Errorf("gitlab.example.com sources = %v, want [hudsonrock]", got)
	}
	// A URL with a port must yield the bare hostname.
	if _, ok := byHost["vpn.example.com"]; !ok {
		t.Error("vpn.example.com missing — a URL carrying :8443 must still yield its host")
	}
}

// The scrape traps. rapiddns's table interleaves host / record-type / date
// cells, and a naive extraction returns "A" and "2026-09-14" as subdomains.
func TestScrapedCellsThatAreNotHostnamesAreDropped(t *testing.T) {
	fakeSources(t, nil)

	res, err := Subdomains(context.Background(), "example.com", SubOptions{Only: []string{"rapiddns"}})
	if err != nil {
		t.Fatalf("Subdomains: %v", err)
	}
	var got []string
	for _, h := range res.Hosts {
		got = append(got, h.Host)
	}
	for _, bad := range []string{"a", "cname", "2026-09-14", "other.invalid"} {
		for _, g := range got {
			if g == bad {
				t.Errorf("%q came back as a subdomain; it is a table cell or another domain", bad)
			}
		}
	}
	if len(got) != 2 {
		t.Errorf("rapiddns yielded %v; want example.com + vpn.example.com only", got)
	}
}

// A name outside the queried domain is never returned, whichever source offered
// it: it is either confusion or an answer to a question nobody asked.
func TestNamesOutsideTheQueriedDomainAreRefused(t *testing.T) {
	fakeSources(t, nil)
	res, err := Subdomains(context.Background(), "example.com", SubOptions{})
	if err != nil {
		t.Fatalf("Subdomains: %v", err)
	}
	for _, h := range res.Hosts {
		if h.Host != "example.com" && !strings.HasSuffix(h.Host, ".example.com") {
			t.Errorf("%s is outside example.com but was returned (sources %v)", h.Host, h.Sources)
		}
	}
	// And a wildcard entry becomes the bare name.
	for _, h := range res.Hosts {
		if strings.HasPrefix(h.Host, "*") {
			t.Errorf("a wildcard name survived: %s", h.Host)
		}
	}
}

// THE distinction this whole design exists for: a source that answered with
// nothing and a source that did not answer are different facts. Conflating them
// makes a sweep where half the endpoints were blocked look like a small attack
// surface.
func TestAFailedSourceIsNotAnEmptyOne(t *testing.T) {
	fakeSources(t, map[string]bool{"anubis": true, "rapiddns": true})

	res, err := Subdomains(context.Background(), "example.com", SubOptions{})
	if err != nil {
		t.Fatalf("Subdomains: %v", err)
	}
	state := map[string]SubSourceStatus{}
	for _, st := range res.Statuses {
		state[st.Name] = st
	}
	for _, name := range []string{"anubis", "rapiddns"} {
		st := state[name]
		if st.State != "failed" {
			t.Errorf("%s was refused with HTTP 403 but reports state=%q", name, st.State)
		}
		if st.Error == "" {
			t.Errorf("%s failed without saying why", name)
		}
	}
	// The others must be unaffected — one blocked source is not a failed sweep.
	if state["crtname"].State != "ok" {
		t.Errorf("crtname = %q after two OTHER sources were blocked", state["crtname"].State)
	}

	// An empty answer is its own state, distinct from both.
	fakeSources(t, nil)
	res, err = Subdomains(context.Background(), "nothing-known.example.com", SubOptions{Only: []string{"anubis"}})
	if err != nil {
		t.Fatalf("Subdomains: %v", err)
	}
	if len(res.Statuses) != 1 {
		t.Fatalf("expected one status, got %d", len(res.Statuses))
	}
	if res.Statuses[0].State != "empty" {
		t.Errorf("a source answering with nothing for this domain reports state=%q, want empty",
			res.Statuses[0].State)
	}
}

func TestResultCarriesTheGapAndTheSourcesItDoesNotHave(t *testing.T) {
	fakeSources(t, nil)
	res, err := Subdomains(context.Background(), "example.com", SubOptions{})
	if err != nil {
		t.Fatalf("Subdomains: %v", err)
	}
	if len(res.RestGaps) == 0 {
		t.Error("the result ships no rest-gaps")
	}
	gaps := strings.Join(res.RestGaps, " ")
	for _, want := range []string{"NOT passive with respect to YOU", "NOT resolved", "KEYLESS"} {
		if !strings.Contains(gaps, want) {
			t.Errorf("the rest-gaps omit %q", want)
		}
	}
	// The keyed sources we do NOT implement must be named, not omitted — a
	// console that silently covers less than the tool it replaced is worse than
	// one that says so.
	if len(res.NotCovered) < 20 {
		t.Errorf("notCovered lists only %d keyed sources; subfinder ships ~30 and the "+
			"gap has to be visible in the result", len(res.NotCovered))
	}
	for _, covered := range []string{"securitytrails", "shodan", "censys", "virustotal"} {
		for _, nc := range res.NotCovered {
			if nc == covered {
				t.Errorf("%q is listed as not covered, but this package implements it "+
					"with its own key handling", covered)
			}
		}
	}
}

func TestBadInputIsRefusedBeforeAnythingIsFetched(t *testing.T) {
	for _, bad := range []string{"", "   ", "example com", "a/b", "localhost", "1.2.3.4/24"} {
		if _, err := Subdomains(context.Background(), bad, SubOptions{}); err == nil {
			t.Errorf("accepted %q as a domain", bad)
		}
	}
}

func TestSourceSelectionIsHonoured(t *testing.T) {
	fakeSources(t, nil)

	res, err := Subdomains(context.Background(), "example.com",
		SubOptions{Only: []string{"crtname", "shodanct"}})
	if err != nil {
		t.Fatalf("Subdomains: %v", err)
	}
	if len(res.Statuses) != 2 {
		t.Errorf("Only=[crtname shodanct] ran %d sources", len(res.Statuses))
	}

	res, err = Subdomains(context.Background(), "example.com", SubOptions{Skip: []string{"anubis"}})
	if err != nil {
		t.Fatalf("Subdomains: %v", err)
	}
	for _, st := range res.Statuses {
		if st.Name == "anubis" {
			t.Error("a skipped source ran anyway")
		}
	}
}

// crtname's response shape follows the Accept header. The first implementation
// parsed only the text form and therefore reported this source as EMPTY against
// a live endpoint that had answered with 102 KB of JSON — a silent under-report
// that looked exactly like a domain with no subdomains.
func TestCrtNameParsesBothOfItsResponseShapes(t *testing.T) {
	srv := fakeSources(t, nil)
	_ = srv

	// As the package actually asks (Accept includes json) → JSON form.
	res, err := Subdomains(context.Background(), "example.com", SubOptions{Only: []string{"crtname"}})
	if err != nil {
		t.Fatalf("Subdomains: %v", err)
	}
	if len(res.Hosts) != 3 {
		t.Fatalf("JSON form yielded %d names, want 3 (statuses: %+v)", len(res.Hosts), res.Statuses)
	}

	// And the text form, which the same endpoint serves to a client that does not
	// ask for JSON. Exercised directly because the package always asks for JSON.
	c := &http.Client{Timeout: 5 * time.Second}
	body, err := func() ([]byte, error) {
		req, _ := http.NewRequest(http.MethodGet, fmt.Sprintf(crtNameURL, "example.com"), nil)
		req.Header.Set("Accept", "text/plain")
		resp, err := c.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		return io.ReadAll(resp.Body)
	}()
	if err != nil {
		t.Fatalf("fetching the text form: %v", err)
	}
	if strings.HasPrefix(strings.TrimSpace(string(body)), "[") {
		t.Fatal("the fake did not serve the text form; this test would not cover it")
	}
	if got := cleanHosts("example.com", strings.Split(string(body), "\n")); len(got) != 3 {
		t.Errorf("text form yielded %v, want 3 names", got)
	}
}
