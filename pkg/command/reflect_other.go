//go:build (!linux && !windows) || (windows && nocap_bof)

package command

import (
	"context"
	"fmt"
)

// reflectiveExec has a real implementation on Linux (memfd_create + fileless
// ELF exec, reflect_linux.go) and Windows (in-process reflective PE loader,
// reflect_windows.go). On every other platform there is no fileless full-image
// facility — the operator should use `run --bof` (in-process object loader /
// native direct-exec) instead.
func reflectiveExec(_ context.Context, _ []byte, _ []string, _, _ string) (string, error) {
	return "", fmt.Errorf("reflect: fileless full-image exec is Linux-only (memfd) / Windows-only (reflective PE); this agent is neither — use `run --bof`")
}
