//go:build !nosqlite

package intelfeed

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func openTest(t *testing.T) *DB {
	t.Helper()
	// A real key, because the encryption is part of what is being promised: the
	// watch list is the sensitive half of this corpus.
	key := bytes.Repeat([]byte{0x5a}, 32)
	db, err := Open(filepath.Join(t.TempDir(), "intel.db"), key)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func TestCorpusIsEncryptedOnDiskAndNeedsItsKey(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "intel.db")
	key := bytes.Repeat([]byte{0x11}, 32)
	db, err := Open(path, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.UpsertKeyword(Keyword{Term: "AcmeCorp-Internal", Crit: CritCritical, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	db.Close()

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// The watch list is intelligence about what the operation cares about. It
	// must not be readable in the file, and the file must not even announce
	// itself as SQLite.
	if bytes.Contains(raw, []byte("AcmeCorp-Internal")) {
		t.Error("a keyword is stored in cleartext — the watch list is the one part of this " +
			"corpus that is not public")
	}
	if bytes.Contains(raw, []byte("SQLite format 3")) {
		t.Error("the file carries the SQLite magic header, so it is not encrypted")
	}
	if _, err := Open(path, bytes.Repeat([]byte{0x22}, 32)); err == nil {
		t.Error("the corpus opened with the WRONG key")
	}
}

func TestOnlyNewItemsComeBackForMatching(t *testing.T) {
	db := openTest(t)
	now := time.Now()
	items := []Item{
		{ID: ItemID("f", "https://x.test/1", "One"), FeedID: "f", Title: "One"},
		{ID: ItemID("f", "https://x.test/2", "Two"), FeedID: "f", Title: "Two"},
	}
	fresh, err := db.PutItems(items, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(fresh) != 2 {
		t.Fatalf("first insert returned %d new items", len(fresh))
	}
	// Re-matching the whole corpus on every refresh would re-raise every alert
	// the operator already acknowledged, which is how an alert view dies.
	fresh, err = db.PutItems(items, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if len(fresh) != 0 {
		t.Errorf("a re-fetch reported %d items as new", len(fresh))
	}
	// An item with no title is not an item.
	if f, _ := db.PutItems([]Item{{ID: "x", FeedID: "f", Title: "   "}}, now); len(f) != 0 {
		t.Error("an untitled item was stored")
	}
}

func TestFirstSeenIsOursAndPublishedIsTheirs(t *testing.T) {
	db := openTest(t)
	claimed := time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC)
	seen := time.Date(2026, 10, 9, 12, 0, 0, 0, time.UTC)
	_, err := db.PutItems([]Item{{
		ID: "i1", FeedID: "f", Title: "Backdated", Published: claimed,
	}}, seen)
	if err != nil {
		t.Fatal(err)
	}
	got, err := db.Items("", 10)
	if err != nil || len(got) != 1 {
		t.Fatalf("items=%d err=%v", len(got), err)
	}
	// Both are kept on purpose: feeds backdate and republish, and an operator
	// wants to see the difference rather than have it smoothed over.
	if !got[0].Published.Equal(claimed) {
		t.Errorf("published = %v, want the feed's own claim", got[0].Published)
	}
	if !got[0].FirstSeen.Equal(seen) {
		t.Errorf("first_seen = %v, want when WE saw it", got[0].FirstSeen)
	}
}

func TestAlertsSurviveARefetchWithTheirAcknowledgement(t *testing.T) {
	db := openTest(t)
	now := time.Now().UTC().Truncate(time.Second)
	if _, err := db.PutItems([]Item{{ID: "i1", FeedID: "f", Title: "Acme RCE"}}, now); err != nil {
		t.Fatal(err)
	}
	a := Alert{ID: alertID("i1", "k1"), ItemID: "i1", KeywordID: "k1", Term: "Acme",
		Crit: CritHigh, Where: "title", Snippet: "Acme RCE", Created: now}
	if n, err := db.PutAlerts([]Alert{a}); err != nil || n != 1 {
		t.Fatalf("insert: n=%d err=%v", n, err)
	}
	if err := db.AckAlert(a.ID, true); err != nil {
		t.Fatal(err)
	}
	// The same alert arriving again must not reopen it: an acknowledgement is
	// the operator's statement and a re-fetch is not new information.
	if n, err := db.PutAlerts([]Alert{a}); err != nil || n != 0 {
		t.Fatalf("re-insert: n=%d err=%v", n, err)
	}
	open, err := db.Alerts(true, 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(open) != 0 {
		t.Errorf("the acknowledged alert came back as open")
	}
	all, _ := db.Alerts(false, 50)
	if len(all) != 1 || !all[0].Acked {
		t.Errorf("alert history lost the acknowledgement: %+v", all)
	}
	// The join must carry enough to judge the alert without opening a link.
	if all[0].ItemTitle != "Acme RCE" {
		t.Errorf("alert does not carry its item's title: %+v", all[0])
	}
}

func TestDeletingAFeedKeepsTheHistoryItProduced(t *testing.T) {
	db := openTest(t)
	f := Feed{Name: "Src", URL: "https://src.test/rss", Enabled: true, Category: "news"}
	if err := db.UpsertFeed(f); err != nil {
		t.Fatal(err)
	}
	feeds, _ := db.Feeds()
	if len(feeds) != 1 {
		t.Fatalf("feeds=%d", len(feeds))
	}
	id := feeds[0].ID
	if _, err := db.PutItems([]Item{{ID: "i1", FeedID: id, Title: "Something seen"}}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := db.DeleteFeed(id); err != nil {
		t.Fatal(err)
	}
	// Removing a source is not a statement that its history was wrong — the
	// items remain, because what was seen and when is evidence.
	items, _ := db.Items("", 10)
	if len(items) != 1 {
		t.Errorf("deleting the feed deleted %d items of history", 1-len(items))
	}
}

func TestUpsertFeedIsKeyedOnTheURLAndRefreshDoesNotClobberEdits(t *testing.T) {
	db := openTest(t)
	url := "https://src.test/rss"
	if err := db.UpsertFeed(Feed{Name: "First name", URL: url, Enabled: true, Category: "news"}); err != nil {
		t.Fatal(err)
	}
	if err := db.UpsertFeed(Feed{Name: "Renamed", URL: url, Enabled: false, Category: "advisory"}); err != nil {
		t.Fatal(err)
	}
	feeds, _ := db.Feeds()
	if len(feeds) != 1 {
		t.Fatalf("the same URL produced %d feeds", len(feeds))
	}
	if feeds[0].Name != "Renamed" || feeds[0].Enabled {
		t.Errorf("upsert did not update the row: %+v", feeds[0])
	}

	// A fetch writes validators only. If it wrote the whole row it would undo
	// the operator's rename and re-enable a feed they switched off.
	st := feeds[0]
	st.ETag, st.LastStatus, st.LastFetch = `"v1"`, "ok", time.Now()
	st.Name, st.Enabled = "SHOULD NOT APPEAR", true
	if err := db.SaveFetchState(st); err != nil {
		t.Fatal(err)
	}
	feeds, _ = db.Feeds()
	if feeds[0].Name == "SHOULD NOT APPEAR" || feeds[0].Enabled {
		t.Errorf("SaveFetchState overwrote operator-owned fields: %+v", feeds[0])
	}
	if feeds[0].ETag != `"v1"` || feeds[0].LastStatus != "ok" {
		t.Errorf("SaveFetchState did not record the fetch: %+v", feeds[0])
	}
}

func TestInvalidRegexIsRefusedAtWriteTime(t *testing.T) {
	db := openTest(t)
	err := db.UpsertKeyword(Keyword{Term: "([unclosed", Crit: CritHigh, Regex: true, Enabled: true})
	if err == nil {
		t.Fatal("an uncompilable regex was stored — the term would silently never match")
	}
	if !strings.Contains(err.Error(), "not a valid regex") {
		t.Errorf("the refusal does not explain itself: %v", err)
	}
	if err := db.UpsertKeyword(Keyword{Term: "", Crit: CritHigh}); err == nil {
		t.Error("an empty term was stored")
	}
}

func TestDefaultsSeedOnlyAnEmptyCorpus(t *testing.T) {
	db := openTest(t)
	f, k, err := EnsureDefaults(db)
	if err != nil {
		t.Fatal(err)
	}
	if f == 0 || k == 0 {
		t.Fatalf("seeded %d feeds / %d keywords", f, k)
	}
	// The operator turns a noisy source off; a later refresh must not resurrect it.
	feeds, _ := db.Feeds()
	if err := db.SetFeedEnabled(feeds[0].ID, false); err != nil {
		t.Fatal(err)
	}
	if err := db.DeleteFeed(feeds[1].ID); err != nil {
		t.Fatal(err)
	}
	f2, k2, err := EnsureDefaults(db)
	if err != nil {
		t.Fatal(err)
	}
	if f2 != 0 || k2 != 0 {
		t.Errorf("a second EnsureDefaults re-seeded %d feeds / %d keywords", f2, k2)
	}
	after, _ := db.Feeds()
	if len(after) != len(feeds)-1 {
		t.Errorf("the deleted feed came back: %d -> %d", len(feeds), len(after))
	}
	for _, x := range after {
		if x.ID == feeds[0].ID && x.Enabled {
			t.Error("the disabled feed was re-enabled")
		}
	}
}

func TestPruneKeepsUnacknowledgedWork(t *testing.T) {
	db := openTest(t)
	old := time.Now().Add(-90 * 24 * time.Hour)
	if _, err := db.PutItems([]Item{
		{ID: "keep", FeedID: "f", Title: "old but alerted"},
		{ID: "drop", FeedID: "f", Title: "old and quiet"},
	}, old); err != nil {
		t.Fatal(err)
	}
	if _, err := db.PutAlerts([]Alert{{
		ID: alertID("keep", "k"), ItemID: "keep", KeywordID: "k", Term: "t",
		Crit: CritHigh, Created: old,
	}}); err != nil {
		t.Fatal(err)
	}
	items, alerts, err := db.Prune(30*24*time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if items != 1 || alerts != 0 {
		t.Errorf("pruned %d items / %d alerts; want the quiet item only", items, alerts)
	}
	// An alert nobody has looked at is the one thing in this corpus with work
	// still attached to it.
	open, _ := db.Alerts(true, 10)
	if len(open) != 1 {
		t.Error("prune removed an unacknowledged alert")
	}
	left, _ := db.Items("", 10)
	if len(left) != 1 || left[0].ID != "keep" {
		t.Errorf("prune kept the wrong items: %+v", left)
	}
}

func TestStatsReportTheCorpus(t *testing.T) {
	db := openTest(t)
	if _, _, err := EnsureDefaults(db); err != nil {
		t.Fatal(err)
	}
	if _, err := db.PutItems([]Item{{ID: "i", FeedID: "f", Title: "x"}}, time.Now()); err != nil {
		t.Fatal(err)
	}
	s, err := db.Stats()
	if err != nil {
		t.Fatal(err)
	}
	if s.Feeds == 0 || s.Keywords == 0 || s.Items != 1 || s.Path == "" {
		t.Errorf("stats look wrong: %+v", s)
	}
	if s.NewestItem.IsZero() {
		t.Error("stats do not report when the corpus last gained something")
	}
}

func TestRefreshStoresThenMatchesOnlyNewItems(t *testing.T) {
	db := openTest(t)
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.Header().Set("Content-Type", "application/rss+xml")
		w.Write([]byte(rssBody))
	}))
	defer srv.Close()

	if err := db.UpsertFeed(Feed{Name: "T", URL: srv.URL, Enabled: true, Category: "test"}); err != nil {
		t.Fatal(err)
	}
	if err := db.UpsertKeyword(Keyword{Term: "actively exploited", Crit: CritCritical, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	c, _ := NewClient("", 10*time.Second)

	first, err := Refresh(context.Background(), db, c, RefreshOpts{})
	if err != nil {
		t.Fatal(err)
	}
	if first.NewItems != 1 || first.NewAlerts != 1 || first.Fetched != 1 {
		t.Fatalf("first refresh: %+v", first)
	}

	// Second refresh, same content: nothing new, and crucially NO second alert —
	// re-raising acknowledged alerts on every poll is how an alert view dies.
	second, err := Refresh(context.Background(), db, c, RefreshOpts{})
	if err != nil {
		t.Fatal(err)
	}
	if second.NewItems != 0 || second.NewAlerts != 0 {
		t.Errorf("second refresh re-reported: %d items / %d alerts", second.NewItems, second.NewAlerts)
	}
	if hits != 2 {
		t.Errorf("the feed was fetched %d times for two refreshes", hits)
	}
	open, _ := db.Alerts(true, 10)
	if len(open) != 1 {
		t.Errorf("open alerts = %d, want 1", len(open))
	}
	if !strings.Contains(open[0].Snippet, "exploited") {
		t.Errorf("alert snippet does not show the match: %q", open[0].Snippet)
	}
}

func TestRefreshReportsPerFeedFailuresWithoutAbandoningTheRest(t *testing.T) {
	db := openTest(t)
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(rssBody))
	}))
	defer good.Close()
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer bad.Close()

	for name, u := range map[string]string{"good": good.URL, "bad": bad.URL} {
		if err := db.UpsertFeed(Feed{Name: name, URL: u, Enabled: true, Category: "t"}); err != nil {
			t.Fatal(err)
		}
	}
	c, _ := NewClient("", 10*time.Second)
	sum, err := Refresh(context.Background(), db, c, RefreshOpts{})
	if err != nil {
		t.Fatalf("one failing source aborted the refresh: %v", err)
	}
	if sum.Fetched != 1 || sum.Failed != 1 {
		t.Errorf("summary = %d fetched / %d failed", sum.Fetched, sum.Failed)
	}
	// Failures sort first: the list is read to find out what is broken.
	if len(sum.Results) != 2 || sum.Results[0].Status == "ok" {
		t.Errorf("failures are not listed first: %+v", []string{sum.Results[0].Status, sum.Results[1].Status})
	}
	// And the failure is recorded ON the feed, so it does not look untried.
	feeds, _ := db.Feeds()
	var sawFail bool
	for _, f := range feeds {
		if f.Name == "bad" && strings.Contains(f.LastStatus, "500") {
			sawFail = true
		}
	}
	if !sawFail {
		t.Error("the failing feed's own row does not carry the reason")
	}
}

func TestRefreshOnlyTouchesEnabledFeedsUnlessAskedForOne(t *testing.T) {
	db := openTest(t)
	var offHits, onHits int
	off := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		offHits++
		w.Write([]byte(rssBody))
	}))
	defer off.Close()
	on := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		onHits++
		w.Write([]byte(rssBody))
	}))
	defer on.Close()
	db.UpsertFeed(Feed{Name: "off", URL: off.URL, Enabled: false, Category: "t"})
	db.UpsertFeed(Feed{Name: "on", URL: on.URL, Enabled: true, Category: "t"})
	c, _ := NewClient("", 10*time.Second)

	if _, err := Refresh(context.Background(), db, c, RefreshOpts{}); err != nil {
		t.Fatal(err)
	}
	if offHits != 0 {
		t.Error("a disabled feed was fetched — switching one off must actually stop the egress")
	}
	if onHits != 1 {
		t.Errorf("the enabled feed was fetched %d times", onHits)
	}

	// Asking for one feed by id overrides `enabled`, so an operator can test a
	// source they have switched off without re-enabling it first.
	feeds, _ := db.Feeds()
	var offID string
	for _, f := range feeds {
		if f.Name == "off" {
			offID = f.ID
		}
	}
	if _, err := Refresh(context.Background(), db, c, RefreshOpts{Only: offID}); err != nil {
		t.Fatal(err)
	}
	if offHits != 1 {
		t.Errorf("an explicit single-feed refresh did not fetch it (hits=%d)", offHits)
	}
}
