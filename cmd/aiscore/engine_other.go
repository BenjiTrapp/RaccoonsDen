//go:build !windows

package main

import "fmt"

// The engines this harness binds to are Windows DLLs. Refusing on other hosts
// with the reason beats building a binary that cannot possibly work: the point
// of this tool is a measurement, and a measurement that silently cannot run is
// worse than one that says so.
func measure(enginePath string, files []string) (*run, error) {
	return nil, fmt.Errorf("aiscore binds a Windows DLL and only runs on Windows; " +
		"cross-compile it (GOOS=windows GOARCH=amd64) and run it on the host that " +
		"has the engine")
}
