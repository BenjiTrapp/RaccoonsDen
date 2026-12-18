//go:build !nocap_bof

package command

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"strings"

	"internal/sync-mesh/pkg/bof"
	"internal/sync-mesh/pkg/bof/execbof"
)

// RunBofCommand is the in-process, direct-exec counterpart to RunCommand: it
// runs a target binary via the execbof BOF (fork()+execvp(), no /bin/sh), so
// the process tree carries no shell node and no `sh -c "<cmdline>"` artifact.
//
// The operator sends argv as a base64-encoded JSON string array (lossless — no
// shell re-tokenization, args with spaces survive). The rascal self-selects the
// embedded object for its own runtime.GOOS/GOARCH, so the controller never needs
// to know the target platform (mirrors busybof, not vncbof).
//
// HONEST LIMIT: this still spawns a child process — process-creation telemetry
// is unchanged (see pkg/bof/execbof). It is a quieter *tree shape*, not evasion.
//
// GRACEFUL DEGRADATION: the true in-memory BOF path needs the ELF object loader
// (pkg/bof/loader_linux.go, `linux && cgo`). Execute falls back to DirectExec —
// a pure-Go native direct-exec that yields the IDENTICAL shell-less process tree
// without the loader — whenever the in-memory path can't run the object here:
//   - the loader wasn't compiled in (the common CGO_ENABLED=0 rascal), or
//   - there's no BOF object for this OS/arch (Windows COFF is a rest-gap), or
//   - the loader is present but cannot LOAD this object in this environment
//     (e.g. the x86_64 object's absolute-32 relocations can't be placed because
//     the loader maps sections above the low 4GB — a documented rest-gap).
//
// Every error execbof.Run returns for a validated argv is a load/setup-phase
// failure (parse/arch/mapping/symbol/relocation), never a "the target ran and
// failed" condition — the child's exit status is reported in the output trailer,
// not as an error (see pkg/bof/loader_*.go). So a load failure always warrants
// the fallback; a genuine target failure never reaches it. The fallback is
// honestly labeled (with the underlying loader error) in the returned output so
// the operator knows the object did not run in-memory. Result: `run --bof`
// produces the shell-less tree on every build; only the *delivery* (in-memory
// object vs. native exec) differs.
type RunBofCommand struct{}

func NewRunBofCommand() *RunBofCommand { return &RunBofCommand{} }

func (c *RunBofCommand) Name() string { return "runbof" }

func (c *RunBofCommand) Description() string {
	return "Direct-exec a binary via BOF (fork+execvp, no shell parent) — the quieter `run`"
}

// Execute expects rawArgs = base64(json([]string argv)).
func (c *RunBofCommand) Execute(ctx context.Context, rawArgs string) (string, error) {
	rawArgs = strings.TrimSpace(rawArgs)
	if rawArgs == "" {
		return "", fmt.Errorf("usage: runbof <base64-json-argv>")
	}
	blob, err := base64.StdEncoding.DecodeString(rawArgs)
	if err != nil {
		return "", fmt.Errorf("runbof: decode argv: %w", err)
	}
	var argv []string
	if err := json.Unmarshal(blob, &argv); err != nil {
		return "", fmt.Errorf("runbof: parse argv: %w", err)
	}
	if len(argv) == 0 || argv[0] == "" {
		return "", fmt.Errorf("runbof: empty argv")
	}

	out, err := execbof.Run(runtime.GOOS, runtime.GOARCH, argv)
	if err == nil {
		return out, nil
	}
	// The in-memory object loader could not run this object here. For a validated
	// argv this is always a load/setup-phase failure (see the type doc), so fall
	// back to a pure-Go native direct-exec: SAME resulting process tree
	// (rascal ── target, no shell parent, no `sh -c` artifact), just driven by
	// Go's exec rather than the object loader. Honestly labeled — including the
	// underlying loader error — so the operator knows the BOF did not run
	// in-memory here and exactly why.
	fbOut, fbErr := DirectExec(ctx, argv)
	note := "[runbof] " + loaderFallbackReason(err) + " — used native direct-exec " +
		"fallback: no shell parent, identical process tree.\n"
	if strings.TrimSpace(fbOut) == "" {
		return strings.TrimSpace(note), fbErr
	}
	return note + fbOut, fbErr
}

// loaderFallbackReason returns a human-readable reason why the in-memory BOF
// object loader could not run the object on this build/environment, used to
// label the native direct-exec fallback honestly. err is a non-nil error from
// execbof.Run for an already-validated argv, which is always a load/setup-phase
// failure — never a genuine target-execution failure (the child's exit status
// is reported in the output trailer, not as an error). The categories, most- to
// least-specific: loader not compiled in, no object for this OS/arch, loader
// present but unable to load THIS object here.
func loaderFallbackReason(err error) string {
	if !bof.LoaderActive {
		return "in-memory BOF object loader not compiled into this build " +
			"(CGO_ENABLED=0 rascal)"
	}
	if errors.Is(err, execbof.ErrUnsupportedPlatform) ||
		strings.Contains(err.Error(), "only supported on Windows") {
		return "no in-memory BOF object for this platform (Windows COFF is a rest-gap)"
	}
	// Loader is compiled in but could not load THIS object in THIS environment
	// (parse/arch/mapping/symbol/relocation) — e.g. the x86_64 object's
	// absolute-32 relocations can't be placed because the loader maps sections
	// above the low 4GB (documented rest-gap). Surface the real error inline.
	return "in-memory BOF loader could not load this object here (" +
		strings.TrimSpace(err.Error()) + ")"
}
