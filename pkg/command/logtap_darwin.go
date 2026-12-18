//go:build darwin && !nocap_tap

package command

import (
	"context"
	"fmt"
	"os/exec"
)

// macOS Unified Logging collector. Shells out to /usr/bin/log, the supported
// interface to the ULS pipeline, in NDJSON mode so each event is one JSON object
// per line — exactly what bridgeLogSource wants.
//
// Live tail:      log stream --style ndjson --level info [--predicate …]
// Historical:     log show   --style ndjson --last <since> [--predicate …]
//
// HONESTY: the shell-out is itself observable (a `log` exec shows up in process
// telemetry and to any ESF client), and fields the OS marks <private> stay
// redacted in the output unless a logging configuration profile lifts that — we
// do not, so those values arrive as "<private>", which is reported, not worked
// around.

func startLogSource(ctx context.Context, opts logtapOpts) (*logSource, error) {
	if opts.source != "" && opts.source != "uls" {
		return nil, fmt.Errorf("logtap: source %q not available on macOS (use: uls)", opts.source)
	}

	args := []string{"--style", "ndjson"}
	if opts.since != "" {
		args = append([]string{"show"}, append(args, "--last", opts.since)...)
	} else {
		args = append([]string{"stream"}, append(args, "--level", "info")...)
	}
	if opts.predicate != "" {
		args = append(args, "--predicate", opts.predicate)
	}

	cmd := exec.CommandContext(ctx, "/usr/bin/log", args...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("logtap: log stdout: %w", err)
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("logtap: start log: %w", err)
	}

	return &logSource{
		reader: stdout,
		label:  "uls",
		stop:   func() { _ = cmd.Wait() },
	}, nil
}

func logtapPlatformGaps() []string {
	return []string{
		"macOS: the `log` shell-out is observable (exec + ESF); no fileless ULS read",
		"macOS: <private>-marked fields stay redacted without a logging config profile",
		"macOS: no direct .tracev3 parse — a live/historical `log` tail only",
	}
}
