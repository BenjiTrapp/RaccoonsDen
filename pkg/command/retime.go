package command

import (
	"context"
	"flag"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Runtime beacon re-timing (mesh-push counterpart of the launch-time
// -poll-*/-jitter-* flags and the SIGHUP profile hot-reload).
//
// `retime` reconfigures a running rascal's HTTPS-polling cadence — the [min,max]
// fence, the ±jitter smear, and the log-normal σ / cap / burst / activity
// schedule — WITHOUT a restart and WITHOUT a local profile file (so it reaches a
// no-SIGHUP agent, e.g. Windows). It rides the ordinary signed command path:
// operator Ed25519 command-auth already gates it, so a peer only re-times on an
// authenticated operator's say-so — no new wire type is introduced.
//
// pkg/command must not import pkg/polling (the rascal is what wires the two
// together), so the plumbing goes through the retimeHook the rascal registers at
// startup. When no polling beacon exists (launched without -poll-url / a profile
// poll_url) the hook is nil and the command reports that honestly.

// TimingUpdate is a partial beacon-timing change. A nil field means "leave this
// knob unchanged", so an operator can nudge one dial without resetting the rest;
// the rascal-side hook merges it onto the live config before applying.
type TimingUpdate struct {
	MinInterval  *time.Duration
	MaxInterval  *time.Duration
	JitterPct    *int
	JitterSigma  *float64
	JitterMaxMul *float64
	Burst        *bool
	WorkStart    *int
	WorkEnd      *int
	SleepStart   *int
	SleepEnd     *int
}

// Empty reports whether the update carries no change (a bare `retime` = report
// the current cadence).
func (u TimingUpdate) Empty() bool {
	return u.MinInterval == nil && u.MaxInterval == nil && u.JitterPct == nil &&
		u.JitterSigma == nil && u.JitterMaxMul == nil && u.Burst == nil &&
		u.WorkStart == nil && u.WorkEnd == nil && u.SleepStart == nil && u.SleepEnd == nil
}

var (
	retimeMu   sync.RWMutex
	retimeHook func(TimingUpdate) (string, error)
)

// SetRetimeHook registers the rascal's polling-client reconfigure bridge. The
// hook merges the update onto the live timing, applies it, and returns a
// human-readable summary of the NEW effective cadence (or an error). Passing nil
// (no polling beacon) leaves `retime` reporting that it is unavailable.
func SetRetimeHook(fn func(TimingUpdate) (string, error)) {
	retimeMu.Lock()
	retimeHook = fn
	retimeMu.Unlock()
}

// RetimeCommand is the peer command surface for runtime beacon re-timing.
type RetimeCommand struct{}

func NewRetimeCommand() *RetimeCommand { return &RetimeCommand{} }

func (c *RetimeCommand) Name() string { return "retime" }
func (c *RetimeCommand) Description() string {
	return "Reconfigure the live HTTPS-beacon cadence (poll fence, jitter, schedule) without a restart"
}

const retimeUsage = "usage: retime [--poll-min 30s] [--poll-max 2m] [--poll-jitter 20] " +
	"[--jitter-sigma 0.8] [--jitter-max 12] [--jitter-burst on|off] " +
	"[--work-hours 9-17] [--sleep-hours 23-7]  (bare `retime` reports the current cadence)"

func (c *RetimeCommand) Execute(ctx context.Context, rawArgs string) (string, error) {
	fs := flag.NewFlagSet("retime", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var (
		pollMin = fs.Duration("poll-min", 0, "")
		pollMax = fs.Duration("poll-max", 0, "")
		jitter  = fs.Int("poll-jitter", 0, "")
		sigma   = fs.Float64("jitter-sigma", 0, "")
		maxMul  = fs.Float64("jitter-max", 0, "")
		burst   = fs.String("jitter-burst", "", "")
		work    = fs.String("work-hours", "", "")
		sleep   = fs.String("sleep-hours", "", "")
	)
	if err := fs.Parse(strings.Fields(rawArgs)); err != nil {
		return "", fmt.Errorf("%s", retimeUsage)
	}

	var up TimingUpdate
	var perr error
	// Only flags the operator actually set become part of the update (fs.Visit
	// visits set flags only), preserving the nil = "leave unchanged" contract.
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "poll-min":
			up.MinInterval = pollMin
		case "poll-max":
			up.MaxInterval = pollMax
		case "poll-jitter":
			up.JitterPct = jitter
		case "jitter-sigma":
			up.JitterSigma = sigma
		case "jitter-max":
			up.JitterMaxMul = maxMul
		case "jitter-burst":
			b, err := parseOnOff(*burst)
			if err != nil {
				perr = err
				return
			}
			up.Burst = &b
		case "work-hours":
			s, e, err := parseHourWindow(*work)
			if err != nil {
				perr = fmt.Errorf("--work-hours: %w", err)
				return
			}
			up.WorkStart, up.WorkEnd = &s, &e
		case "sleep-hours":
			s, e, err := parseHourWindow(*sleep)
			if err != nil {
				perr = fmt.Errorf("--sleep-hours: %w", err)
				return
			}
			up.SleepStart, up.SleepEnd = &s, &e
		}
	})
	if perr != nil {
		return "", perr
	}

	retimeMu.RLock()
	hook := retimeHook
	retimeMu.RUnlock()
	if hook == nil {
		return "", fmt.Errorf("retime unavailable: this rascal has no HTTPS-polling beacon (launch with -poll-url or a profile poll_url)")
	}
	return hook(up)
}

// parseOnOff accepts on/off/true/false/1/0 (case-insensitive) for the burst toggle.
func parseOnOff(s string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "on", "true", "1", "yes":
		return true, nil
	case "off", "false", "0", "no":
		return false, nil
	}
	return false, fmt.Errorf("--jitter-burst: want on|off, got %q", s)
}

// parseHourWindow parses "START-END" as two 0..23 hours. start==end is a valid
// "unset/disabled" window; a wrapping window (e.g. 22-6) is fine and handled by
// the scheduler.
func parseHourWindow(s string) (start, end int, err error) {
	parts := strings.SplitN(strings.TrimSpace(s), "-", 2)
	if len(parts) != 2 {
		return 0, 0, fmt.Errorf("want START-END (0..23), got %q", s)
	}
	if start, err = strconv.Atoi(strings.TrimSpace(parts[0])); err != nil {
		return 0, 0, fmt.Errorf("bad start hour %q", parts[0])
	}
	if end, err = strconv.Atoi(strings.TrimSpace(parts[1])); err != nil {
		return 0, 0, fmt.Errorf("bad end hour %q", parts[1])
	}
	if start < 0 || start > 23 || end < 0 || end > 23 {
		return 0, 0, fmt.Errorf("hours must be within 0..23 (got %d-%d)", start, end)
	}
	return start, end, nil
}
