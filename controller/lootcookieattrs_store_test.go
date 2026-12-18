//go:build !nosqlite

package main

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"internal/sync-mesh/pkg/loot"
	"internal/sync-mesh/pkg/store"
)

// Finding 4 of the final review: Path, Expires, Secure and HttpOnly were parsed
// at collection and thrown away at filing, so every stored cookie came back as
// a non-HttpOnly session cookie at "/". These go through the real filer
// (autoFileLoot), the real store and the real read path.

func lootCookieByName(t *testing.T, st *store.Store, name string) loot.Item {
	t.Helper()
	items, _, err := lootItemsFromStore(st)
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range items {
		if it.Kind == loot.KindCookie && it.User == name {
			return it
		}
	}
	t.Fatalf("no cookie %q in the loot list: %+v", name, items)
	return loot.Item{}
}

func TestACookiesFourAttributesSurviveFilingAndReading(t *testing.T) {
	st := withStore(t)
	st.SetPersistFull(true)
	expires := time.Date(2037, 10, 21, 7, 28, 0, 0, time.UTC)
	autoFileLoot("weblogs", "peer-attrs-1", strings.Join([]string{
		"Set-Cookie: SID=aaaaaaaa; Domain=.x.test; Path=/app; Expires=" + expires.Format(http.TimeFormat) + "; Secure; HttpOnly",
		"Set-Cookie: sessionid=bbbbbbbb; Domain=.x.test; Path=/",
	}, "\n"))

	it := lootCookieByName(t, st, "SID")
	if it.Path != "/app" {
		t.Errorf("Path came back %q, want /app", it.Path)
	}
	if !it.Secure {
		t.Error("Secure was lost")
	}
	if !it.HTTPOnly {
		t.Error("HttpOnly was lost")
	}
	if it.Expires != expires.Unix() {
		t.Errorf("Expires came back %d, want %d", it.Expires, expires.Unix())
	}
	if len(it.Unrecorded) != 0 {
		t.Errorf("recorded attributes are reported unrecorded: %v", it.Unrecorded)
	}
	if strings.Contains(it.Note, loot.CookieAttrMarker) {
		t.Errorf("the encoded segment leaked into the note: %q", it.Note)
	}
	if !strings.Contains(it.Note, loot.PatternNote) {
		t.Errorf("the collector's note was lost: %q", it.Note)
	}

	// A cookie that said nothing of Secure, HttpOnly or an expiry recorded
	// that: false, false, session. That is not the same as unrecorded.
	plain := lootCookieByName(t, st, "sessionid")
	if plain.Secure || plain.HTTPOnly || plain.Expires != 0 || plain.Path != "/" || len(plain.Unrecorded) != 0 {
		t.Errorf("a plain session cookie came back %+v", plain)
	}
}

func TestACookieFiledBeforeAttributesWereKeptIsRefusedAtApplyAndSaysWhy(t *testing.T) {
	st := withStore(t)
	st.SetPersistFull(true)
	if err := st.AddFinding(store.Finding{Collector: "browser", Peer: "peer-old", Type: "cookie",
		Preview: "SID", Value: "OLDSECRET", Source: ".x.test", Detail: "captured last week"}); err != nil {
		t.Fatal(err)
	}
	old := lootCookieByName(t, st, "SID")
	if strings.Join(old.Unrecorded, ",") != strings.Join(loot.CookieAttrNames, ",") {
		t.Errorf("an old record reports unrecorded %v; want all four", old.Unrecorded)
	}
	if old.Note != "captured last week" {
		t.Errorf("the collector's note changed: %q", old.Note)
	}

	items, _, _ := lootItemsFromStore(st)
	idx := -1
	for i, it := range items {
		if it.User == "SID" {
			idx = i
		}
	}
	f := newSetCookieCDP(t, `{"success":true}`)
	verifiedRideSession(t, "old1", f)
	out := postApply(t, `{"session":"old1","url":"https://x.test/","indices":[`+itoa(idx)+`]}`)
	rows, _ := out["results"].([]any)
	if len(rows) != 1 {
		t.Fatalf("want one row: %v", out)
	}
	row := rows[0].(map[string]any)
	why, _ := row["why"].(string)
	if row["applied"] != false || !strings.Contains(why, "path, secure, http_only, expires") ||
		!strings.Contains(why, "written out") {
		t.Errorf("an old record was not refused naming what is missing and what to do: %v", row)
	}
	if f.count() != 0 {
		t.Errorf("%d cookie(s) with invented attributes reached Chrome", f.count())
	}
}

func TestAHandAddedCookieIsFiledWithItsAttributesMarkedUnrecorded(t *testing.T) {
	d := lootAddDetail(loot.Item{Kind: loot.KindCookie}, "a realm")
	var it loot.Item
	loot.ApplyCookieAttrs(&it, d)
	if len(it.Unrecorded) != 4 || it.Note != "a realm" {
		t.Errorf("a hand-added cookie reads back as %+v", it)
	}
	if lootAddDetail(loot.Item{Kind: loot.KindPassword}, "r") != "r" {
		t.Error("a non-cookie's Detail was changed")
	}
}
