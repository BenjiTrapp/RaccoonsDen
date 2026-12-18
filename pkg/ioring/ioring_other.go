//go:build !linux

// Package ioring stub for non-Linux platforms. io_uring is a Linux-only kernel
// interface; on every other OS the engine reports unsupported and callers fall
// back to classic syscalls. Kept API-compatible enough to compile.
package ioring

import "errors"

// Available reports whether the io_uring engine is usable on this platform.
const Available = false

// ErrUnsupported is returned by every constructor/op off Linux.
var ErrUnsupported = errors.New("io_uring: unsupported on this platform")

// Ring is a no-op placeholder off Linux.
type Ring struct{}

// New always fails off Linux.
func New(entries uint32) (*Ring, error) { return nil, ErrUnsupported }

// Close is a no-op off Linux.
func (r *Ring) Close() error { return nil }
