package xfer

import (
	"strings"
	"testing"
	"time"
)

// fixedClock returns a ledger clock pinned to a known instant for deterministic
// timestamp rendering in Format tests.
func fixedClock() func() time.Time {
	t := time.Date(2026, 9, 8, 12, 3, 11, 0, time.UTC)
	return func() time.Time { return t }
}

func TestLedger_RecordCachedAndResent(t *testing.T) {
	l := NewLedger()
	l.Record(Event{Peer: "peerA", Name: "cookie-monster", CacheID: "abc123", Source: "sliver", Size: 4096, Signed: true, Kind: Cached})
	l.Record(Event{Peer: "peerA", Name: "payload.o", CacheID: "def456", Size: 8192, Kind: Resent})

	recs := l.ByPeer("peerA")
	if len(recs) != 2 {
		t.Fatalf("want 2 records, got %d", len(recs))
	}
	// sorted: cached < resent (Kind), so cookie-monster first.
	if recs[0].Kind != Cached || recs[0].Name != "cookie-monster" {
		t.Errorf("record[0] = %+v, want cached cookie-monster", recs[0])
	}
	if !recs[0].Signed {
		t.Error("cookie-monster should be signed")
	}
	if recs[0].Count != 1 || recs[0].Bytes != 4096 {
		t.Errorf("cookie-monster count/bytes = %d/%d, want 1/4096", recs[0].Count, recs[0].Bytes)
	}
	if recs[1].Kind != Resent || recs[1].Signed {
		t.Errorf("record[1] = %+v, want resent unsigned", recs[1])
	}
}

func TestLedger_ResentAggregatesBytes(t *testing.T) {
	l := NewLedger()
	for i := 0; i < 3; i++ {
		l.Record(Event{Peer: "p", Name: "x.o", CacheID: "id1", Size: 1000, Kind: Resent})
	}
	recs := l.ByPeer("p")
	if len(recs) != 1 {
		t.Fatalf("re-sends of the same object must aggregate to 1 record, got %d", len(recs))
	}
	if recs[0].Count != 3 {
		t.Errorf("Count = %d, want 3", recs[0].Count)
	}
	if recs[0].Bytes != 3000 {
		t.Errorf("Bytes = %d, want 3000 (size counted per send)", recs[0].Bytes)
	}
}

func TestLedger_SignedUpgradeNeverDowngrades(t *testing.T) {
	l := NewLedger()
	l.Record(Event{Peer: "p", Name: "b", CacheID: "id", Size: 10, Signed: false, Kind: Cached})
	l.Record(Event{Peer: "p", Name: "b", CacheID: "id", Size: 10, Signed: true, Kind: Cached})
	if !l.ByPeer("p")[0].Signed {
		t.Error("a later signed send must upgrade the entry to signed")
	}
	// A subsequent unsigned send must not downgrade it.
	l.Record(Event{Peer: "p", Name: "b", CacheID: "id", Size: 10, Signed: false, Kind: Cached})
	if !l.ByPeer("p")[0].Signed {
		t.Error("signed entry must not be downgraded by a later unsigned send")
	}
}

func TestLedger_IgnoresEmptyPeer(t *testing.T) {
	l := NewLedger()
	l.Record(Event{Peer: "", Name: "x", Size: 1, Kind: Cached})
	if len(l.Peers()) != 0 {
		t.Error("events with empty peer must be ignored")
	}
}

func TestLedger_KeyByNameWhenNoCacheID(t *testing.T) {
	l := NewLedger()
	l.Record(Event{Peer: "p", Name: "no-id.o", Size: 5, Kind: Resent})
	l.Record(Event{Peer: "p", Name: "no-id.o", Size: 5, Kind: Resent})
	recs := l.ByPeer("p")
	if len(recs) != 1 || recs[0].Count != 2 {
		t.Errorf("id-less sends of same name should aggregate; got %d records, count %d", len(recs), recs[0].Count)
	}
}

func TestLedger_Totals(t *testing.T) {
	l := NewLedger()
	l.Record(Event{Peer: "peerA", Name: "a", CacheID: "1", Size: 100, Kind: Cached})
	l.Record(Event{Peer: "peerA", Name: "b", CacheID: "2", Size: 200, Kind: Resent})
	l.Record(Event{Peer: "peerA", Name: "b", CacheID: "2", Size: 200, Kind: Resent}) // re-send
	l.Record(Event{Peer: "peerB", Name: "c", CacheID: "3", Size: 50, Kind: Cached})

	all := l.Totals("")
	if all.Peers != 2 || all.Objects != 3 {
		t.Errorf("Totals peers/objects = %d/%d, want 2/3", all.Peers, all.Objects)
	}
	if all.Cached != 2 || all.Resent != 1 {
		t.Errorf("Totals cached/resent = %d/%d, want 2/1", all.Cached, all.Resent)
	}
	if all.Sends != 4 {
		t.Errorf("Totals sends = %d, want 4", all.Sends)
	}
	if all.Bytes != 100+200+200+50 {
		t.Errorf("Totals bytes = %d, want 550", all.Bytes)
	}

	only := l.Totals("peerB")
	if only.Peers != 1 || only.Objects != 1 || only.Bytes != 50 {
		t.Errorf("filtered totals = %+v, want 1 peer/1 obj/50 B", only)
	}
}

func TestLedger_PeerFilterPrefix(t *testing.T) {
	l := NewLedger()
	l.Record(Event{Peer: "12D3KooWabc", Name: "a", CacheID: "1", Size: 1, Kind: Cached})
	l.Record(Event{Peer: "12D3KooWxyz", Name: "b", CacheID: "2", Size: 1, Kind: Cached})

	out := l.Format("12D3KooWab")
	if !strings.Contains(out, "12D3KooWabc") {
		t.Error("prefix filter should match 12D3KooWabc")
	}
	if strings.Contains(out, "12D3KooWxyz") {
		t.Error("prefix filter must exclude non-matching peer")
	}
}

func TestLedger_FormatContent(t *testing.T) {
	l := NewLedger()
	l.SetClock(fixedClock())
	l.Record(Event{Peer: "peerA", Name: "cookie-monster", CacheID: "aaaaaaaaaaaaaaaa1111", Source: "sliver", Size: 4096, Signed: true, Kind: Cached})
	l.Record(Event{Peer: "peerA", Name: "payload.o", CacheID: "bbbbbbbbbbbbbbbb2222", Size: 8192, Kind: Resent})
	l.Record(Event{Peer: "peerA", Name: "payload.o", CacheID: "bbbbbbbbbbbbbbbb2222", Size: 8192, Kind: Resent})

	out := l.Format("")
	for _, want := range []string{
		"transfer ledger", "peer peerA", "cached", "resent",
		"cookie-monster", "payload.o", "signed", "unsigned",
		"aaaaaaaaaaaa…",          // truncated cache id (12 chars + ellipsis)
		"2026-09-08 12:03:11",    // deterministic timestamp from the fixed clock
		"on wire",                // resent (count 2) shows cumulative wire bytes
		"1 peer(s), 2 object(s)", // summary
		"1 cached, 1 re-sent",    // summary
		"not cached or relayed",  // rascal-binary honesty note
	} {
		if !strings.Contains(out, want) {
			t.Errorf("Format output missing %q; got:\n%s", want, out)
		}
	}
}

func TestLedger_FormatEmpty(t *testing.T) {
	l := NewLedger()
	out := l.Format("")
	if !strings.Contains(out, "no BOF transfers recorded yet") {
		t.Errorf("empty ledger should say so; got:\n%s", out)
	}
	filtered := l.Format("peerX")
	if !strings.Contains(filtered, "no transfers recorded for peer peerX") {
		t.Errorf("empty filtered ledger should name the peer; got:\n%s", filtered)
	}
}

func TestHumanBytes(t *testing.T) {
	cases := map[int64]string{0: "0 B", 512: "512 B", 1024: "1.0 KB", 1536: "1.5 KB", 1048576: "1.0 MB"}
	for in, want := range cases {
		if got := humanBytes(in); got != want {
			t.Errorf("humanBytes(%d) = %q, want %q", in, got, want)
		}
	}
}
