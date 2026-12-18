package bof

// Serialization of in-memory BOF execution, and the reason it has to exist.
//
// The Beacon API a BOF calls back into is PROCESS-GLOBAL: one output buffer,
// one data parser, one format buffer. Two BOFs running at once would interleave
// their output and hand each other's arguments around, so only one may run at a
// time. That part was already true.
//
// What was NOT handled is a BOF that runs for a long time ON PURPOSE. The
// in-memory VNC server is exactly that: it serves a screen until the viewer
// disconnects, and in bind mode it sits in accept() waiting for one. While it
// does, it held the loader's mutex — so every later BOF blocked forever with no
// output, no error and no way to tell why. Measured on the demo rascal: one
// `vncbof … bind 0.0.0.0 5900` left `busybof bf-cat /etc/hostname` hanging for
// twenty minutes; the rascal logged "Executing: …" and never answered. From the
// operator's seat that is indistinguishable from a dead implant.
//
// So the slot is now a channel with a deadline, and it remembers WHO holds it.
// A blocked caller gets a sentence it can act on instead of silence.

import (
	"fmt"
	"sync"
	"time"
)

// SlotWait is how long a BOF waits for the execution slot before reporting that
// something else holds it. Short on purpose: a queue of BOFs behind a VNC
// session that may last an hour is not useful, an honest refusal is.
const SlotWait = 5 * time.Second

var (
	slotCh = make(chan struct{}, 1)

	slotMu    sync.Mutex
	slotName  string
	slotSince time.Time
)

// acquireSlot takes the single execution slot for name, waiting at most wait.
// The returned release must be called exactly once.
func acquireSlot(name string, wait time.Duration) (release func(), err error) {
	if name == "" {
		name = "bof"
	}
	select {
	case slotCh <- struct{}{}:
	case <-time.After(wait):
		holder, since, ok := InFlight()
		if !ok {
			// Lost a race with a release; the next attempt is a plain retry.
			return nil, fmt.Errorf("another BOF holds the execution slot")
		}
		return nil, fmt.Errorf("another BOF is still running: %s, started %s ago. "+
			"In-memory BOFs run one at a time because the Beacon output buffer is "+
			"process-global. A long-lived BOF (the VNC server serves until the "+
			"viewer disconnects) keeps the slot until it ends",
			holder, since.Round(time.Second))
	}
	slotMu.Lock()
	slotName, slotSince = name, time.Now()
	slotMu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			slotMu.Lock()
			slotName, slotSince = "", time.Time{}
			slotMu.Unlock()
			<-slotCh
		})
	}, nil
}

// InFlight reports the BOF currently occupying the execution slot and how long
// it has been there. Operators and the VNC session handler use it to say what is
// blocking instead of waiting mutely.
func InFlight() (name string, elapsed time.Duration, ok bool) {
	slotMu.Lock()
	defer slotMu.Unlock()
	if slotName == "" {
		return "", 0, false
	}
	return slotName, time.Since(slotSince), true
}
