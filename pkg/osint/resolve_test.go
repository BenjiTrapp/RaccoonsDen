package osint

import (
	"context"
	"fmt"
	"net/http"
	"testing"
	"time"
)

// TestResolveNames verifies A/AAAA resolution over DoH is inverted into
// IP → names, that a shared IP collects all its names, wildcards/dups are
// skipped, and non-resolving names simply drop out.
func TestResolveNames(t *testing.T) {
	recs := map[string]dohRec{
		"a.example/1":  {answers: []dohAnswer{{Data: "1.2.3.4"}}},
		"b.example/1":  {answers: []dohAnswer{{Data: "1.2.3.4"}}}, // shares 1.2.3.4 with a
		"c.example/1":  {answers: []dohAnswer{{Data: "5.6.7.8"}}},
		"c.example/28": {answers: []dohAnswer{{Data: "2606:4700::1111"}}}, // AAAA
	}
	srv := dohTestServer(recs)
	defer srv.Close()
	c := &http.Client{Timeout: 5 * time.Second}

	hosts, capped := resolveNames(context.Background(), c, srv.URL,
		[]string{"a.example", "b.example", "c.example", "*.wild.example", "A.EXAMPLE", "nope.example"})
	if capped {
		t.Fatalf("6 names must not trip the cap")
	}
	byIP := map[string][]string{}
	for _, h := range hosts {
		byIP[h.ip] = h.names
	}
	if len(byIP) != 3 {
		t.Fatalf("want 3 IPs, got %d: %+v", len(byIP), byIP)
	}
	if got := byIP["1.2.3.4"]; len(got) != 2 || got[0] != "a.example" || got[1] != "b.example" {
		t.Errorf("1.2.3.4 should collect both names sorted, got %v", got)
	}
	if got := byIP["5.6.7.8"]; len(got) != 1 || got[0] != "c.example" {
		t.Errorf("5.6.7.8 wrong: %v", got)
	}
	if _, ok := byIP["2606:4700::1111"]; !ok {
		t.Errorf("AAAA record not resolved")
	}
	if _, ok := byIP["nope.example"]; ok {
		t.Errorf("non-resolving name must not appear")
	}
}

// TestResolveNamesCap ensures oversized input is capped and reported, not
// silently truncated without a signal.
func TestResolveNamesCap(t *testing.T) {
	srv := dohTestServer(map[string]dohRec{}) // everything NOERROR/empty
	defer srv.Close()
	c := &http.Client{Timeout: 5 * time.Second}

	names := make([]string, 0, maxResolveNames+5)
	for i := 0; i < maxResolveNames+5; i++ {
		names = append(names, fmt.Sprintf("h%d.example", i))
	}
	_, capped := resolveNames(context.Background(), c, srv.URL, names)
	if !capped {
		t.Fatalf("input over maxResolveNames (%d) must report capped", maxResolveNames)
	}
}
