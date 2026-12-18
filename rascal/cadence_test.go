package main

// DID THE IMPLANT GET LOUDER? — the question the concurrency change has to
// answer, because it is the one that matters on a victim.
//
// Making the IPC handler concurrent speeds up the CONSOLE, which by itself is
// an operator convenience. But topology and radar reach the console by
// BROADCASTING to the mesh, so anything that lets more of them run at once
// changes what a defender sees. "The console feels faster" is not worth a
// broadcast storm.
//
// TWO NUMBERS, because the first one alone is misleading. Writing this test I
// expected concurrency to raise the broadcast COUNT and it does not: every
// request transmits exactly once whether it ran in its turn or alongside
// others, so serial and concurrent send the same total. What concurrency
// changes is WHEN — five panels that used to transmit one after another now
// transmit together. Equal volume, different shape, and burstiness is a
// signature in its own right. So the model reports:
//
//   total       how many broadcasts in the run;
//   peak        the most that overlapped at any moment.
//
// Three states, measured side by side:
//
//   SEQUENTIAL        what shipped before: one command at a time.
//   CONCURRENT        the dispatch change alone.
//   CONCURRENT+SHARED what actually ships: dispatch plus single-flight.
//
// WHAT THIS IS AND IS NOT. It is a model at 1/10 scale — a 300ms collection
// window standing in for the real three seconds, a 1s poll for the console's
// 10s, three seconds of traffic for thirty of it. The ratios are the real ones
// and the arithmetic is the real arithmetic; the wall-clock figures are not.
// The collection is a counter rather than a mesh broadcast, because what is
// counted is how often the code DECIDES to transmit, which belongs to the
// dispatch and not to libp2p. The live demo is where the real cadence gets
// confirmed; this is what makes the claim repeatable.

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Scaled from the shipped defaults: a 3s collection window, a 10s console
// refresh, and the five panels a page load fires at once.
const (
	modelWindow = 300 * time.Millisecond
	modelPoll   = 1 * time.Second
	modelRun    = 3 * time.Second
	pageLoadFan = 5
)

type cadenceResult struct {
	total int64
	peak  int64
}

// cadence drives one traffic model: a page load's fan-out followed by the
// steady background poll, for modelRun.
//
// serial models the old server — the handler ran inline in a single
// connection's read loop, so one command at a time. share turns on the
// single-flight that ships.
func cadence(serial, share bool) cadenceResult {
	var total, live, peak int64

	// window stands in for one collection: a broadcast, then the three-second
	// listening window during which the result is gathered.
	window := func() {
		atomic.AddInt64(&total, 1)
		n := atomic.AddInt64(&live, 1)
		for {
			p := atomic.LoadInt64(&peak)
			if n <= p || atomic.CompareAndSwapInt64(&peak, p, n) {
				break
			}
		}
		time.Sleep(modelWindow)
		atomic.AddInt64(&live, -1)
	}

	var sf singleFlight
	request := func() {
		if share {
			sf.Do(func() string { window(); return "ok" })
			return
		}
		window()
	}

	var serialMu sync.Mutex
	dispatch := func() {
		if serial {
			serialMu.Lock()
			defer serialMu.Unlock()
		}
		request()
	}

	var wg sync.WaitGroup
	fire := func() {
		wg.Add(1)
		go func() { defer wg.Done(); dispatch() }()
	}

	stop := time.After(modelRun)
	ticker := time.NewTicker(modelPoll)
	defer ticker.Stop()

	// The page load first — several panels asking at once — then the steady
	// poll. That is the shape of what the console actually does.
	for i := 0; i < pageLoadFan; i++ {
		fire()
		time.Sleep(10 * time.Millisecond)
	}
loop:
	for {
		select {
		case <-ticker.C:
			fire()
		case <-stop:
			break loop
		}
	}
	wg.Wait()

	return cadenceResult{total: atomic.LoadInt64(&total), peak: atomic.LoadInt64(&peak)}
}

func TestConcurrentDispatchDoesNotRaiseTheOutwardCadence(t *testing.T) {
	seq := cadence(true, false)
	con := cadence(false, false)
	sha := cadence(false, true)

	t.Logf("over %v (window %v, poll %v, page-load fan %d):",
		modelRun, modelWindow, modelPoll, pageLoadFan)
	t.Logf("  sequential         total %2d   peak %d", seq.total, seq.peak)
	t.Logf("  concurrent         total %2d   peak %d", con.total, con.peak)
	t.Logf("  concurrent+shared  total %2d   peak %d   <- ships", sha.total, sha.peak)

	// THE CLAIM, in volume: what ships does not transmit more often than what
	// shipped before.
	if sha.total > seq.total {
		t.Errorf("the shipped combination broadcast %d times where the old "+
			"sequential server broadcast %d: the console got faster by making "+
			"the implant louder, which is the wrong trade on a victim",
			sha.total, seq.total)
	}

	// THE CLAIM, in shape: and it does not bunch them either. This is the one
	// concurrency genuinely threatens — the volume was never the problem.
	if sha.peak > seq.peak {
		t.Errorf("%d broadcasts overlapped under the shipped combination against "+
			"%d before: same volume, burstier shape, and a burst is a signature "+
			"of its own", sha.peak, seq.peak)
	}

	// AND THE MODEL HAS TO BE ALIVE. Concurrency without sharing must show the
	// bunching this is meant to measure; if it stops doing so the model has
	// drifted and the two claims above are not evidence of anything.
	if con.peak <= seq.peak {
		t.Errorf("concurrent-unshared peaked at %d against sequential's %d: the "+
			"model is no longer producing the overlap it exists to measure, so "+
			"the comparisons above prove nothing", con.peak, seq.peak)
	}
	if sha.total >= con.total {
		t.Errorf("sharing saved nothing (%d against %d): either the page-load "+
			"fan no longer lands inside one window, or single-flight is not in "+
			"the path", sha.total, con.total)
	}
}
