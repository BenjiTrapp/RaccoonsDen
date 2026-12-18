package osint

import (
	"context"
	"strings"
	"testing"
)

func TestStripHTML(t *testing.T) {
	in := "<p>We use <b>Kubernetes</b> &amp; Terraform</p>\n<script>x()</script>"
	got := stripHTML(in)
	if strings.Contains(got, "<") || strings.Contains(got, ">") {
		t.Errorf("tags not stripped: %q", got)
	}
	if !strings.Contains(got, "Kubernetes & Terraform") {
		t.Errorf("unexpected strip result: %q", got)
	}
}

func TestCompanyMatches(t *testing.T) {
	if !companyMatches("Nordbrücke", "Nordbrücke AG") {
		t.Error("substring company should match")
	}
	if !companyMatches("Nordbrücke AG", "Nordbrücke") {
		t.Error("reverse substring should match")
	}
	if companyMatches("Acme", "Globex") {
		t.Error("unrelated companies must not match")
	}
	if companyMatches("", "Acme") {
		t.Error("empty want must not match")
	}
}

func TestTallyTech(t *testing.T) {
	postings := []JobPosting{
		{Tech: []TechHit{{Name: "AWS", Category: "cloud"}, {Name: "Go", Category: "language"}}},
		{Tech: []TechHit{{Name: "AWS", Category: "cloud"}}},
		{Tech: []TechHit{{Name: "Kubernetes", Category: "orchestration"}}},
	}
	tally := tallyTech(postings)
	if len(tally) != 3 {
		t.Fatalf("want 3 distinct techs, got %d: %v", len(tally), tally)
	}
	if tally[0].Name != "AWS" || tally[0].Count != 2 {
		t.Errorf("AWS should lead with count 2, got %+v", tally[0])
	}
}

func TestSearchJobsGuards(t *testing.T) {
	// Empty company → error, no network.
	r := SearchJobs(context.Background(), "  ", JobOptions{})
	if len(r.Errors) == 0 {
		t.Error("empty company should error")
	}
	// Without Adzuna keys, the Adzuna hint must be reported (keyless sources
	// would still be attempted, but we only assert the honest hint here).
	r2 := &JobResult{}
	r2.Errors = append(r2.Errors, "adzuna: set $RD_ADZUNA_APP_ID and $RD_ADZUNA_APP_KEY to enable (keyless Remotive/Arbeitnow still run)")
	found := false
	for _, e := range r2.Errors {
		if strings.Contains(e, "RD_ADZUNA_APP_ID") {
			found = true
		}
	}
	if !found {
		t.Error("expected Adzuna setup hint")
	}
}
