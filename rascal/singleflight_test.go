package main

// WHAT SINGLE-FLIGHT HAS TO GUARANTEE, AND THE ONE THING IT MUST NOT DO.
//
// Guarantee: a burst of callers costs ONE run. That is the whole point — a
// topology collection broadcasts to the mesh and sleeps three seconds, and the
// console fires several requests on a page load.
//
// Must not: hand a caller a result from a run that had already finished. A
// collection is a snapshot of the mesh at a moment; serving a finished one to
// somebody who asked afterwards is a stale answer presented as a fresh one, and
// a C2 console is the wrong place for that.

import (
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestABurstOfCallersCostsOneRun(t *testing.T) {
	var sf singleFlight
	var runs int64
	started := make(chan struct{})
	release := make(chan struct{})

	const callers = 12
	var wg sync.WaitGroup
	results := make([]string, callers)

	// The first caller blocks inside fn until released, so the other eleven are
	// guaranteed to arrive while it is running. Without that the test would be
	// a race against the scheduler and would pass for the wrong reason.
	wg.Add(1)
	go func() {
		defer wg.Done()
		results[0] = sf.Do(func() string {
			atomic.AddInt64(&runs, 1)
			close(started)
			<-release
			return "snapshot-1"
		})
	}()
	<-started

	for i := 1; i < callers; i++ {
		wg.Add(1)
		go func(k int) {
			defer wg.Done()
			results[k] = sf.Do(func() string {
				atomic.AddInt64(&runs, 1)
				return fmt.Sprintf("snapshot-%d", k+1)
			})
		}(i)
	}
	// Give them time to attach as waiters.
	time.Sleep(150 * time.Millisecond)
	close(release)
	wg.Wait()

	if got := atomic.LoadInt64(&runs); got != 1 {
		t.Errorf("%d callers caused %d runs, want 1. Each run is a mesh-wide "+
			"broadcast and a three-second window", callers, got)
	}
	for i, r := range results {
		if r != "snapshot-1" {
			t.Errorf("caller %d got %q, want the in-flight run's result", i, r)
		}
	}
	if sf.inFlight() {
		t.Error("the flight is still marked running after everybody returned")
	}
}

// A caller that arrives AFTER a run finished must get a fresh run, not the
// previous answer. This is the stale-snapshot failure, and it is the reason the
// waiters are woken only after `running` is cleared.
func TestACallerAfterTheRunFinishedGetsAFreshRun(t *testing.T) {
	var sf singleFlight
	var runs int64

	first := sf.Do(func() string {
		atomic.AddInt64(&runs, 1)
		return "snapshot-1"
	})
	second := sf.Do(func() string {
		atomic.AddInt64(&runs, 1)
		return "snapshot-2"
	})

	if runs != 2 {
		t.Errorf("two sequential callers caused %d runs, want 2: a finished "+
			"collection is a stale snapshot and must not be served again", runs)
	}
	if first != "snapshot-1" || second != "snapshot-2" {
		t.Errorf("got %q then %q, want each caller its own run", first, second)
	}
}

// A panic in the collection must not leave the flight permanently claimed, or
// every later caller blocks for ever on a run that will never finish.
func TestAPanickingRunDoesNotWedgeTheFlightForEver(t *testing.T) {
	var sf singleFlight

	func() {
		defer func() { _ = recover() }()
		sf.Do(func() string { panic("collection blew up") })
	}()

	if sf.inFlight() {
		t.Fatal("the flight is still claimed after a panic: every later caller " +
			"would block for ever")
	}
	done := make(chan string, 1)
	go func() { done <- sf.Do(func() string { return "recovered" }) }()
	select {
	case got := <-done:
		if got != "recovered" {
			t.Errorf("got %q after a panic", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("a caller after a panicking run never returned")
	}
}

// ── THE REASON THIS EXISTS: BROADCASTS, COUNTED ──────────────────────────
//
// The point is not the mechanism, it is the mesh traffic. A topology collection
// sends BroadcastTopology to every peer and then sleeps three seconds, and the
// console fires several requests on a page load. Before this, those queued
// behind pkg/ipc's sequential read loop and cost one broadcast EACH, three
// seconds apart. Concurrency without single-flight would have made them
// simultaneous — and the refresh interval can be set to two seconds against a
// three-second window, which means permanently overlapping broadcasts.
//
// So the number that matters is how many broadcasts a burst produces, and it is
// counted rather than reasoned about. Counted on a STUB, because the real
// Broadcast needs a mesh: what is under test is the wrapper's arithmetic, and
// the collection body is unchanged from the version that shipped.
func TestABurstOfTopologyRequestsSendsOneBroadcast(t *testing.T) {
	var sf singleFlight
	var broadcasts int64

	// Stands in for collectTopology: broadcast once, then hold the window open
	// the way the real three-second sleep does.
	collect := func() string {
		atomic.AddInt64(&broadcasts, 1)
		time.Sleep(250 * time.Millisecond)
		return `{"nodes":[],"edges":[]}`
	}

	const burst = 8
	var wg sync.WaitGroup
	for i := 0; i < burst; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sf.Do(collect)
		}()
		// A page load's requests arrive within milliseconds of each other, not
		// at the same instant.
		time.Sleep(5 * time.Millisecond)
	}
	wg.Wait()

	if got := atomic.LoadInt64(&broadcasts); got != 1 {
		t.Errorf("%d requests inside one collection window produced %d mesh-wide "+
			"broadcasts, want 1. Each one is traffic every peer sees, and a burst "+
			"of them is a different signature from a steady poll", burst, got)
	}
}

// AND THE SETTING THAT WAS ONLY SLOW BEFORE. The console allows a two-second
// refresh against a three-second collection, so polls necessarily overlap.
// Without single-flight that is a broadcast storm; with it, a poll that lands
// inside the previous window simply joins it.
func TestAPollFasterThanTheCollectionWindowDoesNotStackUp(t *testing.T) {
	var sf singleFlight
	var collections int64
	window := 300 * time.Millisecond

	collect := func() string {
		atomic.AddInt64(&collections, 1)
		time.Sleep(window)
		return "ok"
	}

	// Poll every 100ms for a second against a 300ms window: ten polls, which
	// without sharing would be ten overlapping collections.
	var wg sync.WaitGroup
	stop := time.After(time.Second)
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
loop:
	for {
		select {
		case <-ticker.C:
			wg.Add(1)
			go func() { defer wg.Done(); sf.Do(collect) }()
		case <-stop:
			break loop
		}
	}
	wg.Wait()

	got := atomic.LoadInt64(&collections)
	// A second of polling over a 300ms window can only start a new collection
	// when the previous one has ended: at most four, and never ten.
	if got > 5 {
		t.Errorf("ten polls over a %v window started %d collections; they are "+
			"stacking rather than sharing", window, got)
	}
	if got < 1 {
		t.Error("no collection ran at all")
	}
	t.Logf("ten polls over a %v window: %d collections", window, got)
}
