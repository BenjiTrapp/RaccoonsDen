//go:build !windows

package main

import "fmt"

// startPipe refuses rather than silently ignoring -pipe: a handler that
// pretends to serve a plane nobody is listening on is how an operator spends an
// afternoon on a beacon that was never going to arrive.
func startPipe(_ *handler, name string) error {
	return fmt.Errorf("-pipe %q needs a windows host; use -unix on this platform", name)
}
