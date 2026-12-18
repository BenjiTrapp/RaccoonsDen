package spider

// Progress tests. A progress callback is a concurrency surface, so the
// guarantees in Options.Progress are asserted rather than documented: calls are
// serialised, the last one says it is the last, and counters never go backwards.

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestProgressReportsAndFinishes(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<html><title>p</title><body>")
		for i := 0; i < 6; i++ {
			fmt.Fprintf(w, `<a href="/p%d">p</a>`, i)
		}
		fmt.Fprint(w, "</body></html>")
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	var (
		mu    sync.Mutex
		snaps []Snapshot
		// inFlight catches a callback invoked concurrently, which the contract
		// says cannot happen — and which would be invisible without checking.
		inFlight int32
		overlap  int32
	)
	res, err := Crawl(context.Background(), Options{
		Seeds:       []string{srv.URL + "/"},
		MaxDepth:    1,
		MaxPages:    7,
		MaxDuration: 20 * time.Second,
		// Slow enough that the one-second throttle lets several calls through.
		RateLimit: 4,
		Progress: func(s Snapshot) {
			if atomic.AddInt32(&inFlight, 1) > 1 {
				atomic.StoreInt32(&overlap, 1)
			}
			time.Sleep(time.Millisecond)
			atomic.AddInt32(&inFlight, -1)
			mu.Lock()
			snaps = append(snaps, s)
			mu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("Crawl: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()

	if len(snaps) < 2 {
		t.Fatalf("got %d progress calls, want several during a ~1.5s crawl: %+v",
			len(snaps), snaps)
	}
	if overlap != 0 {
		t.Error("progress callbacks overlapped — Options.Progress promises they are serialised")
	}
	last := snaps[len(snaps)-1]
	if !last.Done {
		t.Errorf("last snapshot Done = false: a follower cannot tell the crawl ended; %+v", last)
	}
	for i, s := range snaps[:len(snaps)-1] {
		if s.Done {
			t.Errorf("snapshot %d claims Done before the end", i)
		}
	}
	// Counters are cumulative; going backwards would make a UI flicker and lie.
	for i := 1; i < len(snaps); i++ {
		if snaps[i].Fetched < snaps[i-1].Fetched {
			t.Errorf("fetched went backwards: %d then %d", snaps[i-1].Fetched, snaps[i].Fetched)
		}
		if snaps[i].Requests < snaps[i-1].Requests {
			t.Errorf("requests went backwards: %d then %d",
				snaps[i-1].Requests, snaps[i].Requests)
		}
	}
	if last.Fetched != res.Stats.Fetched {
		t.Errorf("final snapshot says %d pages, result says %d", last.Fetched, res.Stats.Fetched)
	}
	if last.PacedRate != res.Stats.PacedRate {
		t.Errorf("final snapshot rate %v, result %v", last.PacedRate, res.Stats.PacedRate)
	}
	if last.LastURL == "" {
		t.Error("no LastURL: a UI has nothing to show while counters sit still")
	}
}

// TestProgressIsOptional — the zero value must stay a working crawl, because
// every existing caller passes no callback at all.
func TestProgressIsOptional(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<html><title>x</title><body>ok</body></html>")
	}))
	defer srv.Close()

	res, err := Crawl(context.Background(), Options{
		Seeds:       []string{srv.URL + "/"},
		MaxPages:    1,
		MaxDuration: 10 * time.Second,
	})
	if err != nil {
		t.Fatalf("Crawl: %v", err)
	}
	if res.Stats.Fetched != 1 {
		t.Errorf("fetched = %d, want 1", res.Stats.Fetched)
	}
}
