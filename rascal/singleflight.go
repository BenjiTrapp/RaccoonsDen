package main

// ONE COLLECTION AT A TIME, SHARED BY EVERYONE WHO ASKS FOR IT.
//
// `topology` and `radar` both work the same way: reset a single global slot,
// broadcast to the mesh, sleep three seconds, read the slot. The slot is
// guarded by a mutex, but a mutex protects ACCESS, not OCCUPANCY — there is
// exactly one, and nothing stops two callers claiming it at once. Today the
// only thing that stops them is that pkg/ipc runs its handler inline in the
// connection's read loop, so requests queue. That is an accident of the
// transport, not a property of the command.
//
// Two concurrent collections would: wipe each other's partial results, send two
// mesh-wide broadcasts, and — worst — the first to finish sets the active flag
// false, closing the other's collection window early so the notifier stops
// recording. Both then return whatever is in the shared map, which is partly
// the other's data. That is the same class of bug the CmdID correlation in
// pkg/ipc was added to fix ("the web UI's radar/topology panels render each
// other's output"); CmdID fixed response ROUTING and left the collection alone.
//
// So a collection is single-flight: a caller that arrives while one is running
// WAITS FOR IT AND GETS ITS RESULT, instead of starting a second. That is
// strictly better than the queueing it replaces — the console polls every ten
// seconds and a page load fires several requests, so today a burst costs one
// broadcast per three-second window in series, and this costs ONE broadcast
// for the whole burst.
//
// It also disarms a setting that is currently only slow: the refresh interval
// can be set to two seconds against a three-second collection window, which
// without this would mean permanently overlapping broadcasts.

import "sync"

// singleFlight runs one call at a time and hands the same answer to everybody
// who asked while it was running.
type singleFlight struct {
	mu      sync.Mutex
	running bool
	waiters []chan string
}

// Do runs fn, or — if fn is already running — waits for that run and returns
// its result.
//
// The waiters are woken AFTER running is cleared, so a caller that arrives in
// the same instant starts a fresh collection rather than attaching to one that
// has already finished and getting a stale answer.
func (s *singleFlight) Do(fn func() string) string {
	s.mu.Lock()
	if s.running {
		ch := make(chan string, 1)
		s.waiters = append(s.waiters, ch)
		s.mu.Unlock()
		return <-ch
	}
	s.running = true
	s.mu.Unlock()

	// THE FLIGHT IS RELEASED EVEN IF fn PANICS, and a test is why this is here:
	// without it a panic left `running` set for ever and every later caller
	// blocked on a run that would never finish. The deferred release runs while
	// the panic unwinds, so the flight is freed and the panic still reaches
	// whatever handles it rather than being swallowed.
	//
	// The waiters are told it FAILED rather than handed an empty result. An
	// empty topology renders as "no peers", which is a different claim from
	// "the collection broke" and the wrong one to make on a C2 console.
	finished := false
	defer func() {
		if finished {
			return
		}
		for _, ch := range s.release() {
			ch <- singleFlightFailed
		}
	}()

	// fn is deliberately NOT called under the lock: it sleeps for seconds, and
	// holding the lock across it would block the arrival of the very waiters
	// this exists to serve.
	result := fn()
	finished = true

	for _, ch := range s.release() {
		ch <- result
	}
	return result
}

// singleFlightFailed is what a waiter receives when the collection it attached
// to panicked. It is JSON so the console's parser reports it rather than
// throwing on it.
const singleFlightFailed = `{"error":"collection failed"}`

// release clears the flight and takes the waiting channels.
func (s *singleFlight) release() []chan string {
	s.mu.Lock()
	waiters := s.waiters
	s.waiters = nil
	s.running = false
	s.mu.Unlock()
	return waiters
}

// inFlight reports whether a collection is running. For tests; production code
// has no reason to ask.
func (s *singleFlight) inFlight() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.running
}

var (
	topoFlight  singleFlight
	radarFlight singleFlight
)
