//go:build linux && !nocap_tap

package command

import (
	"context"
	"fmt"
	"os/exec"
)

// Linux journald collector. Shells out to journalctl in JSON mode; each entry is
// one JSON object per line. A live tail by default, or a historical window with
// --since.
//
//	journalctl -o json -f [--since S] [-u unit]...
//
// HONESTY: reading the full journal needs membership in systemd-journal (or root);
// an unprivileged process sees only its own user journal. The journalctl exec is
// observable, and hosts without systemd (or with journald disabled) have no source
// here — reported as an error, not faked.

func startLogSource(ctx context.Context, opts logtapOpts) (*logSource, error) {
	if opts.source != "" && opts.source != "jrn" && opts.source != "journald" {
		return nil, fmt.Errorf("logtap: source %q not available on Linux (use: jrn, or file --path <logfile>)", opts.source)
	}

	// Hosts without systemd (containers, minimal distros) have no journalctl at
	// all. Surface that up the stream as a readable row — with the portable
	// fallback — instead of a hard error the fire-and-forget dispatch would eat.
	if _, err := exec.LookPath("journalctl"); err != nil {
		return noticeSource("jrn", "logtap: journalctl not found — this host has no journald source; "+
			"retry with the 'file' source and --path <logfile> (e.g. /var/log/syslog, /var/log/dpkg.log)"), nil
	}

	args := []string{"-o", "json"}
	if opts.since != "" {
		args = append(args, "--since", opts.since)
	} else {
		args = append(args, "-f") // follow (live tail) when no window is given
	}
	for _, u := range opts.units {
		args = append(args, "-u", u)
	}

	cmd := exec.CommandContext(ctx, "journalctl", args...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("logtap: journalctl stdout: %w", err)
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("logtap: start journalctl (systemd/journald present?): %w", err)
	}

	return &logSource{
		reader: stdout,
		label:  "jrn",
		stop:   func() { _ = cmd.Wait() },
	}, nil
}

func logtapPlatformGaps() []string {
	return []string{
		"linux: full journal needs group systemd-journal or root; else only the user journal",
		"linux: journalctl exec is observable; no direct journal-file (.journal) parse",
		"linux: hosts without systemd/journald have no journald source (reported, not faked) — use source 'file' --path <logfile>",
	}
}
