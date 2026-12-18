// Package safego provides panic-safe goroutine helpers.
// All long-lived goroutines MUST use safego.Go() so that a panic
// is logged and the goroutine restarts instead of crashing the process.
package safego

import (
	"runtime/debug"
	"time"

	"internal/sync-mesh/pkg/logger"
)

// Go runs fn in a new goroutine.  If fn panics, the panic is logged
// and fn is restarted after a short delay.  The goroutine stops when
// the returned cancel function is called.
func Go(name string, fn func()) (cancel func()) {
	stop := make(chan struct{})
	go func() {
		for {
			func() {
				defer func() {
					if r := recover(); r != nil {
						logger.Error("panic in goroutine %q: %v\n%s", name, r, debug.Stack())
					}
				}()
				fn()
			}()
			// fn returned normally or panicked — check if we should restart
			select {
			case <-stop:
				return
			default:
				time.Sleep(2 * time.Second)
			}
		}
	}()
	return func() { close(stop) }
}

// GoOnce runs fn in a new goroutine with panic recovery but does NOT
// restart.  Suitable for one-shot goroutines (e.g. handling a single
// connection).
func GoOnce(name string, fn func()) {
	go func() {
		defer func() {
			if r := recover(); r != nil {
				logger.Error("panic in goroutine %q: %v\n%s", name, r, debug.Stack())
			}
		}()
		fn()
	}()
}
