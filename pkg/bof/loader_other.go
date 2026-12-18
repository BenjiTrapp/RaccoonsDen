//go:build (!windows && !darwin && !linux) || (linux && !cgo) || (darwin && !cgo)

package bof

import "fmt"

// LoaderActive reports whether an in-memory BOF object loader is compiled into
// this build. It is false here: this file is the fallback for builds without a
// loader — the ELF loader (loader_linux.go) is `linux && cgo`, the Mach-O loader
// (loader_darwin.go, mac-9) is `darwin && cgo`, and the COFF loader is Windows.
// So this stub covers CGO_ENABLED=0 Linux, CGO_ENABLED=0 macOS, and any other
// OS. Callers use it to degrade gracefully (e.g. runbof falls back to a native
// direct-exec) instead of surfacing the loader-unavailable error to the operator.
const LoaderActive = false

func Run(coffData []byte, entryPoint string, args []byte) Result {
	return RunNamed("bof", coffData, entryPoint, args)
}

// RunNamed mirrors the real loaders' signature so callers need no build tags.
func RunNamed(name string, coffData []byte, entryPoint string, args []byte) Result {
	return Result{Err: fmt.Errorf("in-memory BOF loader not compiled into this build (needs Windows, linux+cgo, or darwin+cgo)")}
}

func PackBeaconArgs(rawArgs []byte) []byte {
	return nil
}

// beaconCallbackByHash has no table to consult: this file is the fallback for
// builds with no object loader, so nothing can resolve and nothing may pretend
// otherwise.
func beaconCallbackByHash(uint32) (uintptr, bool) { return 0, false }

// beaconCallbackHashes returns nothing, for the same reason.
func beaconCallbackHashes() []uint32 { return nil }
