//go:build !windows

package main

import (
	"os"
	"syscall"
)

// reloadSignals returns the signals that trigger a malleable-C2 profile
// hot-reload. On Unix this is SIGHUP — the conventional "re-read your config"
// signal — so an operator can `kill -HUP <pid>` to rotate the beacon's HTTP
// identity without dropping the implant.
func reloadSignals() []os.Signal {
	return []os.Signal{syscall.SIGHUP}
}
