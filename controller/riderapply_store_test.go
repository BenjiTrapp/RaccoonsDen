//go:build !nosqlite

package main

import (
	"strings"
	"testing"

	"internal/sync-mesh/pkg/loot"
	"internal/sync-mesh/pkg/store"
)

// riderLootFixture puts three cookies and a password into a real store and
// returns the loot-list index of each, found by name, because the handler's
// indices are positions in lootItemsFromStore and a hard-coded 0,1,2 would
// test whatever order the store happens to return.
func riderLootFixture(t *testing.T) (idx map[string]int) {
	t.Helper()
	st := withStore(t)
	st.SetPersistFull(true)
	// Filed as the filer files a cookie whose attributes were recorded.
	attrs := loot.WithCookieAttrs("", loot.Item{Kind: loot.KindCookie, Path: "/", Secure: true, HTTPOnly: true})
	for _, f := range []store.Finding{
		{Collector: "browser", Peer: "peer-a", Type: "cookie", Preview: "SID", Value: "SECRETONE", Source: ".x.test", Detail: attrs},
		{Collector: "browser", Peer: "peer-b", Type: "cookie", Preview: "OTHER", Value: "SECRETTWO", Source: ".other.test", Detail: attrs},
		{Collector: "browser", Peer: "peer-c", Type: "cookie", Preview: "AUTH", Value: "SECRETTHREE", Source: ".x.test", Detail: attrs},
		{Collector: "browser", Peer: "peer-d", Type: "password", Preview: "bob", Value: "hunter2hunter2", Source: "x.test"},
	} {
		if err := st.AddFinding(f); err != nil {
			t.Fatal(err)
		}
	}
	items, _, err := lootItemsFromStore(st)
	if err != nil {
		t.Fatal(err)
	}
	idx = map[string]int{}
	for i, it := range items {
		idx[it.User] = i
	}
	for _, n := range []string{"SID", "OTHER", "AUTH", "bob"} {
		if _, ok := idx[n]; !ok {
			t.Fatalf("fixture item %q is not in the loot list: %v", n, idx)
		}
	}
	if items[idx["bob"]].Kind == loot.KindCookie {
		t.Fatal("the non-cookie fixture was classified as a cookie")
	}
	return idx
}

func verifiedRideSession(t *testing.T, id string, f *setCookieCDP) {
	t.Helper()
	registerForTest(t, &riderSession{ID: id, Client: f.client(t),
		Egress: newRiderEgressReport(Egress{Mode: "direct"}, "203.0.113.9", nil, "", nil)})
}

func TestApplyingLootThroughTheHandlerAnswersPerCookieAndAuditsEachOne(t *testing.T) {
	idx := riderLootFixture(t)
	path := withAuditFile(t)
	f := newSetCookieCDP(t, `{"success":true}`)
	verifiedRideSession(t, "h1", f)

	body := `{"session":"h1","url":"https://x.test/","indices":[` +
		itoa(idx["SID"]) + `,` + itoa(idx["OTHER"]) + `,` + itoa(idx["AUTH"]) + `]}`
	out := postApply(t, body)
	if e, has := out["error"]; has {
		t.Fatalf("a valid apply was refused: %v", e)
	}
	rows, _ := out["results"].([]any)
	if len(rows) != 3 {
		t.Fatalf("%d result rows for three selected cookies: %v", len(rows), out["results"])
	}
	want := []struct {
		name    string
		applied bool
	}{{"SID", true}, {"OTHER", false}, {"AUTH", true}}
	for i, w := range want {
		row, _ := rows[i].(map[string]any)
		if row["name"] != w.name || row["applied"] != w.applied {
			t.Errorf("row %d = %v; want name %s applied %v", i, row, w.name, w.applied)
		}
		if !w.applied && strings.TrimSpace(row["why"].(string)) == "" {
			t.Errorf("row %d was refused with no reason: %v", i, row)
		}
	}
	if n, _ := out["applied"].(float64); n != 2 {
		t.Errorf("the response says %v applied; two of three were", out["applied"])
	}
	if got := f.names(); len(got) != 2 || got[0] != "SID" || got[1] != "AUTH" {
		t.Errorf("Chrome was sent %v; want the two cookies that cover the ride host, in order", got)
	}

	lines := applyAuditLines(t, path)
	if len(lines) != 3 {
		t.Fatalf("%d audit entries from one apply; want two cookies plus the ride:\n%s", len(lines), strings.Join(lines, "\n"))
	}
	joined := strings.Join(lines, "\n")
	for _, w := range []string{"cookie SID for .x.test set", "cookie AUTH for .x.test set", "peer-a", "peer-c", "2 of 3 cookies set", "h1"} {
		if !strings.Contains(joined, w) {
			t.Errorf("the audit trail does not contain %q:\n%s", w, joined)
		}
	}
	if strings.Contains(joined, "OTHER") || strings.Contains(joined, "SECRET") {
		t.Errorf("the trail names a cookie that was never sent, or holds a value:\n%s", joined)
	}
}

func TestTheHandlerRefusesBadSelectionsBeforeAnyCookieIsSent(t *testing.T) {
	idx := riderLootFixture(t)
	path := withAuditFile(t)
	f := newSetCookieCDP(t, `{"success":true}`)
	verifiedRideSession(t, "h2", f)
	cases := map[string]struct{ body, wantInError string }{
		"no indices": {`{"session":"h2","url":"https://x.test/","indices":[]}`, "indices"},
		"out of range": {`{"session":"h2","url":"https://x.test/","indices":[` +
			itoa(idx["SID"]) + `,99]}`, "99"},
		"a password among the cookies": {`{"session":"h2","url":"https://x.test/","indices":[` +
			itoa(idx["SID"]) + `,` + itoa(idx["bob"]) + `]}`, "not a cookie"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			out := postApply(t, tc.body)
			msg, _ := out["error"].(string)
			if !strings.Contains(msg, tc.wantInError) {
				t.Errorf("refusal %q does not carry %q", msg, tc.wantInError)
			}
			if _, has := out["results"]; has {
				t.Error("a refused selection still returned results")
			}
			if f.count() != 0 {
				t.Errorf("%d cookies were sent although the request was refused as a whole", f.count())
			}
		})
	}
	if lines := applyAuditLines(t, path); len(lines) != 0 {
		t.Errorf("a refused request left %d apply audit entries", len(lines))
	}
}

func TestTheHandlerRefusesASessionThatHasEnded(t *testing.T) {
	idx := riderLootFixture(t)
	registerForTest(t, &riderSession{ID: "h3",
		Egress: newRiderEgressReport(Egress{Mode: "direct"}, "203.0.113.9", nil, "", nil)})
	out := postApply(t, `{"session":"h3","url":"https://x.test/","indices":[`+itoa(idx["SID"])+`]}`)
	msg, _ := out["error"].(string)
	if !strings.Contains(msg, "ended") || !strings.Contains(msg, "h3") {
		t.Errorf("a session with no browser was not refused as ended: %v", out)
	}
	if _, has := out["results"]; has {
		t.Error("an ended session returned results")
	}
}
