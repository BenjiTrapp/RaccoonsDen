//go:build windows && !nocap_bof

package command

import (
	"context"
	"fmt"

	"internal/sync-mesh/pkg/bof"
)

// reflectiveExec runs a COMPLETE Windows PE image straight from memory — the
// Windows counterpart to the Linux memfd path (reflect_linux.go). It closes the
// platform-parity gap: Linux has memfd_create + exec, Windows has an in-process
// reflective PE loader (MITRE ATT&CK T1620).
//
// The heavy lifting (map → relocate → resolve imports → protect → exception
// table → TLS → entry-on-thread, plus argv/self-base/thread-exit IAT hooks and
// stdout capture) lives in pkg/bof/peloader_windows.go alongside the sibling
// COFF object loader: both do the same foreign-memory (VirtualAlloc/unsafe)
// work, and pkg/bof is the package CI's `go vet` excludes for exactly that. This
// wrapper stays thin and vet-clean and just applies the command package's
// standard 30s / 1 MiB exec caps. See that file for the full mechanism and the
// honest rest-gaps (unbacked RX memory, no .NET/CLR, dynamic-CRT exit caveat).
func reflectiveExec(ctx context.Context, image []byte, argv []string, _, _ string) (string, error) {
	if len(image) < 2 || image[0] != 'M' || image[1] != 'Z' {
		return "", fmt.Errorf("reflect: payload is not a PE image (bad MZ magic)")
	}
	return bof.RunPE(ctx, image, argv, ExecTimeout, MaxOutputSize)
}
