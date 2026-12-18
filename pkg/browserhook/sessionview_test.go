package browserhook

// A regression test for a race that lived in this package for as long as
// Sessions() returned live *Session pointers.
//
// WHAT WENT WRONG. The session fields a beacon rewrites (Origin, URL, Title,
// LastSeen, …) are guarded by Session.mu, and touch() took it correctly. But
// Sessions() handed out the POINTERS, so every reader — `hook list` in the
// controller, and the JSON the console polls — read those fields with no lock
// at all. It could not have done otherwise: Session.mu is unexported, so a
// caller outside this package had no way to hold it. `go test -race` reported
// it as a write in Listener.touch against a read in controller.hookList.
//
// WHY A TEST AND NOT JUST THE FIX. Without -race the old code passed every
// test in the tree, so the defect was invisible to CI for as long as it existed.
// This test fails loudly under -race if anyone hands out live sessions again.

import (
	"fmt"
	"sync"
	"testing"
	"time"
)

func TestSessionsAreSnapshotsAndSurviveConcurrentBeacons(t *testing.T) {
	l := &Listener{sessions: map[string]*Session{}, seenSeq: map[string]int{}}

	const sessions = 3
	stop := make(chan struct{})
	var wg sync.WaitGroup

	// Beacons, rewriting the very fields a reader wants.
	for s := 0; s < sessions; s++ {
		wg.Add(1)
		go func(s int) {
			defer wg.Done()
			id := fmt.Sprintf("session-%d", s)
			for i := 0; ; i++ {
				select {
				case <-stop:
					return
				default:
				}
				l.touch(id, beaconEnvelope{
					Origin:   fmt.Sprintf("https://victim-%d.test", i%7),
					URL:      fmt.Sprintf("https://victim-%d.test/page/%d", i%7, i),
					Referrer: "https://referrer.test/",
					UA: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) " +
						"AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
					Title:    fmt.Sprintf("page %d", i),
					Lang:     "de-DE",
					Platform: "MacIntel",
					Screen:   "1512x982",
					Cookies:  i % 11,
				}, fmt.Sprintf("10.0.0.%d", s), SuiteAESGCM)
			}
		}(s)
	}

	// Readers, doing exactly what the controller does with the result.
	for r := 0; r < 4; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 400; i++ {
				for _, v := range l.Sessions() {
					_ = v.ID + v.Origin + v.URL + v.Referrer + v.UserAgent + v.RemoteIP
					_ = v.Title + v.Lang + v.Platform + v.Screen
					_ = v.CookieCount + v.Pending + len(v.Results) + len(v.Creds)
					_ = v.Alive(time.Minute)
					_ = v.Describe()
					_ = v.Suite.String()
					if v.LastSeen.Before(v.FirstSeen) {
						t.Errorf("snapshot %s is internally inconsistent: last seen %v "+
							"before first seen %v", v.ID, v.LastSeen, v.FirstSeen)
						return
					}
				}
			}
		}()
	}

	time.Sleep(150 * time.Millisecond)
	close(stop)
	wg.Wait()

	// And the snapshot really is one: it must not change underneath its holder.
	views := l.Sessions()
	if len(views) != sessions {
		t.Fatalf("got %d sessions, want %d", len(views), sessions)
	}
	before := views[0]
	l.touch(before.ID, beaconEnvelope{
		Origin: "https://moved.test", URL: "https://moved.test/elsewhere",
		UA: "curl/8", Title: "moved",
	}, "203.0.113.9", SuiteAESGCM)
	if before.Origin == "https://moved.test" || before.RemoteIP == "203.0.113.9" {
		t.Error("a held SessionView changed when the session did — it is a live view, " +
			"not a snapshot, and every reader of it is racing the listener")
	}
	if after := l.Sessions(); after[0].Origin != "https://moved.test" {
		t.Errorf("a fresh snapshot did not see the new beacon: origin = %q", after[0].Origin)
	}
}

// TestDescribeUAIsAPureFunction pins the split that let a snapshot describe
// itself without reaching for the session's lock.
func TestDescribeUAIsAPureFunction(t *testing.T) {
	cases := []struct{ ua, want string }{
		{"Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/124.0.0.0 Safari/537.36",
			"Chrome / Windows 10/11"},
		{"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Safari/605.1.15", "Safari / macOS"},
		{"Mozilla/5.0 (X11; Linux x86_64) Firefox/126.0", "Firefox / Linux"},
		{"", "unknown / unknown"},
	}
	for _, c := range cases {
		if got := describeUA(c.ua); got != c.want {
			t.Errorf("describeUA(%q) = %q, want %q", c.ua, got, c.want)
		}
		// The method on a snapshot must agree with the function.
		if got := (SessionView{UserAgent: c.ua}).Describe(); got != c.want {
			t.Errorf("SessionView.Describe() = %q, want %q", got, c.want)
		}
	}
}
