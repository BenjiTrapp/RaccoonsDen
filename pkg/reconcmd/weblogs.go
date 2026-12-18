package reconcmd

// weblogs — locate the host's web-server access logs.
//
// WHY recon AND NOT A NEW CAPSET. It reads configuration files, stats log files
// and samples a few lines from each. No writes, no processes, no network. That
// is recon's risk shape, and a capset per command makes `kitgen --capset`
// unusable.
//
// WHAT HAPPENS TO THE RESULT. The console (pkg/weblog) detects the format,
// builds the traffic panels, and — on a redirector's own log — runs the beacon
// sentry. None of that is here: the format table, the user-agent signatures and
// the detection logic stay off the implant, the same split as the Kubernetes
// engine and the Log Explorer. The implant's job is to say WHERE the logs are
// and what one line of each looks like.
//
// STREAMING A LOG IS A DIFFERENT COMMAND. `logtap start file --path <p>` already
// tails any file over the mesh and is verified; this command exists to find the
// path to give it, which on a Windows host is the part an operator genuinely
// cannot guess.

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"internal/sync-mesh/pkg/weblogfind"
)

// WebLogsCommand finds access logs on the target.
type WebLogsCommand struct{}

func NewWebLogsCommand() *WebLogsCommand { return &WebLogsCommand{} }

func (c *WebLogsCommand) Name() string { return "weblogs" }

func (c *WebLogsCommand) Description() string {
	return "find web-server access logs (reads Apache/nginx/Caddy/IIS configuration, " +
		"then known paths) for the console's traffic analysis — read-only, no network"
}

// Execute accepts:
//
//	weblogs                    → read the server configurations, then the known paths
//	weblogs <path> [<path>…]   → read these configuration files instead
//	weblogs --no-sample        → stat only; read no file content at all
//	weblogs --lines N          → sample N lines from each end (default 3)
//	weblogs --max N            → bound the candidate count (default 200)
//	weblogs json               → machine-readable, for the console
//
// CONFIGURATION FIRST IS THE WHOLE POINT. A known-path list is a guess: it
// misses the vhost whose log was put on another volume, and on Windows it is
// wrong by default — IIS's log directory is a configuration setting, set per
// site as well as globally, and on any carefully built server it has been moved
// off the system volume. So applicationHost.config is read and the directories
// it names are used.
func (c *WebLogsCommand) Execute(ctx context.Context, args string) (string, error) {
	var (
		opts   weblogfind.Options
		asJSON bool
		toks   = strings.Fields(args)
	)
	for i := 0; i < len(toks); i++ {
		t := toks[i]
		switch {
		case t == "--no-sample", flagIs(t, "no-sample"):
			opts.NoSample = true
		case t == "--lines":
			if i+1 >= len(toks) {
				return "", fmt.Errorf("--lines requires a value")
			}
			n, err := strconv.Atoi(toks[i+1])
			if err != nil || n <= 0 || n > 50 {
				return "", fmt.Errorf("--lines wants 1..50, got %q", toks[i+1])
			}
			opts.SampleLines = n
			i++
		case t == "--max":
			if i+1 >= len(toks) {
				return "", fmt.Errorf("--max requires a value")
			}
			n, err := strconv.Atoi(toks[i+1])
			if err != nil || n <= 0 {
				return "", fmt.Errorf("--max wants a positive number, got %q", toks[i+1])
			}
			opts.MaxCandidates = n
			i++
		case flagIs(t, "json"):
			asJSON = true
		case strings.HasPrefix(t, "-"):
			return "", fmt.Errorf("unknown weblogs argument %q", t)
		default:
			opts.Roots = append(opts.Roots, t)
		}
	}

	res := weblogfind.Discover(opts)
	if asJSON {
		b, err := json.Marshal(res)
		if err != nil {
			return "", err
		}
		return string(b), nil
	}
	return renderWebLogs(res), nil
}

func renderWebLogs(res *weblogfind.Result) string {
	var b strings.Builder
	fmt.Fprintf(&b, "web access logs on this %s host\n", res.OS)
	fmt.Fprintf(&b, "  configurations   %d read", len(res.ConfigsRead))
	if len(res.ConfigsDenied) > 0 {
		fmt.Fprintf(&b, ", %d could not be opened", len(res.ConfigsDenied))
	}
	fmt.Fprintf(&b, ", %d of the locations searched do not exist\n", len(res.ConfigsMissing))
	fmt.Fprintf(&b, "  candidates       %d\n\n", len(res.Candidates))

	for _, c := range res.Candidates {
		mark := " "
		if !c.Readable {
			mark = "!"
		}
		if c.Path == "" {
			// A configuration with no filename — piped, syslog, a variable
			// path, or logging turned off. Each is worth a line of its own.
			fmt.Fprintf(&b, "  ?  (no file)  %s\n", c.Server)
			fmt.Fprintf(&b, "        from     %s\n", c.FoundIn)
			fmt.Fprintf(&b, "        note     %s\n", c.Why)
			continue
		}
		fmt.Fprintf(&b, "  %s  %s\n", mark, c.Path)
		fmt.Fprintf(&b, "        found by %s", c.Source)
		if c.FoundIn != "" {
			fmt.Fprintf(&b, " (%s)", c.FoundIn)
		}
		if c.Server != "" {
			fmt.Fprintf(&b, "  server %s", c.Server)
		}
		b.WriteByte('\n')
		if c.Size > 0 {
			fmt.Fprintf(&b, "        %s, modified %s\n",
				humanBytes(c.Size), c.Modified.Format(time.RFC3339))
		}
		if c.FormatName != "" {
			fmt.Fprintf(&b, "        format   %q\n", c.FormatName)
		}
		if c.FormatSpec != "" {
			fmt.Fprintf(&b, "                 %s\n", c.FormatSpec)
		}
		if c.Why != "" {
			fmt.Fprintf(&b, "        note     %s\n", c.Why)
		}
		if len(c.Rotated) > 0 {
			fmt.Fprintf(&b, "        rotated  %d sibling(s): %s\n",
				len(c.Rotated), strings.Join(c.Rotated, " "))
		}
		for _, l := range c.Head {
			fmt.Fprintf(&b, "        first    %s\n", clipLine(l, 150))
		}
		for _, l := range c.Tail {
			fmt.Fprintf(&b, "        last     %s\n", clipLine(l, 150))
		}
	}
	b.WriteByte('\n')
	for _, n := range res.Notes {
		fmt.Fprintf(&b, "  note  %s\n", n)
	}
	b.WriteString("\n  Stream one of these with `logtap start file --path <path>`; the console\n")
	b.WriteString("  detects the format and builds the traffic panels. This command makes no\n")
	b.WriteString("  findings of its own.\n")
	return b.String()
}

func humanBytes(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GiB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KiB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d B", n)
}

func clipLine(s string, n int) string {
	s = strings.TrimRight(s, "\r\n")
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}
