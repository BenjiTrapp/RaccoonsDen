//go:build !unix

package command

import "syscall"

// reusePortControl is a no-op on platforms without SO_REUSEADDR via syscall
// (e.g. Windows/js). Source-port randomisation still works; concurrent binds
// to the same port may occasionally fail and be skipped.
func reusePortControl(network, address string, c syscall.RawConn) error { return nil }
