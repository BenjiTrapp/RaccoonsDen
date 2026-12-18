package osint

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"
)

// bddRec is a canned DoH answer set plus its rcode (Status). Status 3 = NXDOMAIN.
type bddRec struct {
	answers []dohAnswer
	status  int
}

// bddServer serves canned DoH-JSON keyed by "name/type"; a missing key is an
// empty NOERROR response (record simply absent, not NXDOMAIN).
func bddServer(recs map[string]bddRec) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("name")
		qt := r.URL.Query().Get("type")
		rec := recs[name+"/"+qt]
		ti, _ := strconv.Atoi(qt)
		ans := rec.answers
		for i := range ans {
			ans[i].Type = ti
		}
		w.Header().Set("Content-Type", "application/dns-json")
		json.NewEncoder(w).Encode(dohResp{Status: rec.status, Answer: ans})
	}))
}

func findBy(r *BadDNSResult, sub, module string) *BadDNSFinding {
	for i := range r.Findings {
		if r.Findings[i].Subdomain == sub && r.Findings[i].Module == module {
			return &r.Findings[i]
		}
	}
	return nil
}

func TestBadDNSModules(t *testing.T) {
	const nx = 3
	recs := map[string]bddRec{
		// app → Elastic Beanstalk (NXDOMAIN-signalled service) whose target is gone.
		"app.corp.example/5":          {answers: []dohAnswer{{Data: "foo.elasticbeanstalk.com."}}}, // CNAME
		"foo.elasticbeanstalk.com/1":  {status: nx},                                                // A → NXDOMAIN
		"foo.elasticbeanstalk.com/28": {status: nx},                                                // AAAA → NXDOMAIN
		// bar → generic dangling CNAME to a non-service host that no longer exists.
		"bar.corp.example/5": {answers: []dohAnswer{{Data: "gone.vendor.tld."}}},
		"gone.vendor.tld/1":  {status: nx},
		"gone.vendor.tld/28": {status: nx},
		// apex NS delegated to a nameserver that no longer exists → lame delegation.
		"corp.example/2":      {answers: []dohAnswer{{Data: "ns1.deadzone.tld."}}}, // NS
		"ns1.deadzone.tld/1":  {status: nx},
		"ns1.deadzone.tld/28": {status: nx},
		// apex SPF authorizing an unregistered include.
		"corp.example/16":       {answers: []dohAnswer{{Data: "v=spf1 include:_spf.unclaimed.tld -all"}}}, // TXT
		"_spf.unclaimed.tld/1":  {status: nx},
		"_spf.unclaimed.tld/28": {status: nx},
	}
	srv := bddServer(recs)
	defer srv.Close()

	opts := Options{HTTPClient: &http.Client{Timeout: 5 * time.Second}, Resolver: srv.URL}
	// Explicit names ⇒ no crt.sh network call.
	r := BadDNS(context.Background(), "corp.example", []string{"app.corp.example", "bar.corp.example"}, opts)

	if r.Checked != 3 { // apex + 2 supplied
		t.Errorf("checked = %d, want 3", r.Checked)
	}

	if f := findBy(r, "app.corp.example", "cname"); f == nil {
		t.Error("missing CNAME finding for app.corp.example")
	} else if f.Confidence != "CONFIRMED" || f.Service != "AWS Elastic Beanstalk" {
		t.Errorf("EB dangle: got confidence=%q service=%q, want CONFIRMED / AWS Elastic Beanstalk", f.Confidence, f.Service)
	}

	if f := findBy(r, "bar.corp.example", "cname"); f == nil {
		t.Error("missing generic dangling CNAME for bar.corp.example")
	} else if f.Confidence != "POSSIBLE" || f.Service != "" {
		t.Errorf("generic dangle: got confidence=%q service=%q, want POSSIBLE / (none)", f.Confidence, f.Service)
	}

	if f := findBy(r, "corp.example", "ns"); f == nil {
		t.Error("missing dangling NS finding")
	} else if f.Confidence != "CONFIRMED" || f.Target != "ns1.deadzone.tld" {
		t.Errorf("NS dangle: got %+v", f)
	}

	if f := findBy(r, "corp.example", "txt"); f == nil {
		t.Error("missing SPF include finding")
	} else if f.Confidence != "POSSIBLE" || f.Target != "_spf.unclaimed.tld" {
		t.Errorf("SPF dangle: got %+v", f)
	}

	// CONFIRMED findings must sort ahead of POSSIBLE ones.
	if len(r.Findings) >= 2 && r.Findings[0].Confidence != "CONFIRMED" {
		t.Errorf("findings not confidence-sorted: %+v", r.Findings)
	}
}

func TestBadDNSClean(t *testing.T) {
	// A subdomain whose CNAME target resolves fine ⇒ no finding.
	recs := map[string]bddRec{
		"ok.corp.example/5": {answers: []dohAnswer{{Data: "live.github.io."}}},
		"live.github.io/1":  {answers: []dohAnswer{{Data: "185.199.108.153"}}},
	}
	srv := bddServer(recs)
	defer srv.Close()
	opts := Options{HTTPClient: &http.Client{Timeout: 5 * time.Second}, Resolver: srv.URL}
	r := BadDNS(context.Background(), "corp.example", []string{"ok.corp.example"}, opts)
	for _, f := range r.Findings {
		if f.Subdomain == "ok.corp.example" {
			t.Errorf("live GitHub Pages CNAME must not be flagged: %+v", f)
		}
	}
	if len(r.RestGaps) == 0 {
		t.Error("RestGaps must be populated (honesty contract)")
	}
}

func TestSpfRefs(t *testing.T) {
	got := spfRefs("v=spf1 include:_spf.google.com include:mail.zendesk.com redirect=_spf.example.org ~all")
	want := map[string]bool{"_spf.google.com": true, "mail.zendesk.com": true, "_spf.example.org": true}
	if len(got) != len(want) {
		t.Fatalf("spfRefs = %v, want 3 refs", got)
	}
	for _, g := range got {
		if !want[g] {
			t.Errorf("unexpected SPF ref %q", g)
		}
	}
}

func TestMatchSig(t *testing.T) {
	if s := matchSig("foo.herokuapp.com"); s == nil || s.Service != "Heroku" {
		t.Errorf("herokuapp not matched: %+v", s)
	}
	if s := matchSig("bucket.s3.amazonaws.com"); s == nil || s.Service != "AWS/S3" {
		t.Errorf("s3 not matched: %+v", s)
	}
	if s := matchSig("legit.example.com"); s != nil {
		t.Errorf("non-service host should not match: %+v", s)
	}
}
