package reconcmd

// PE dependency and attack-surface collection, for the console's graph engine.
//
// WHY THIS LIVES UNDER THE recon CAPSET AND NOT A NEW ONE. It reads files and
// parses headers; it writes nothing, touches no process and makes no network
// request. That is the same risk shape as the rest of recon, and a capset per
// command would make `kitgen --capset` unusable.

import (
	"context"
	"encoding/json"
	"fmt"
	"runtime"
	"strconv"
	"strings"
	"time"

	"internal/sync-mesh/pkg/pegraph"
)

// PEGraphCommand sweeps PE binaries on the target and reports their import and
// export structure, so the operator console can build the dependency graph and
// answer the attack-surface questions.
//
// The analysis itself is NOT here. Graph building, the seven dependency queries
// and the attack-surface rules run in the console (pkg/pegraph, console side),
// which keeps the rule set off the target — the same split as the Kubernetes
// engine.
type PEGraphCommand struct{}

func NewPEGraphCommand() *PEGraphCommand { return &PEGraphCommand{} }

func (c *PEGraphCommand) Name() string { return "pegraph" }

func (c *PEGraphCommand) Description() string {
	return "collect PE import/export structure for the console's dependency + " +
		"sideload-surface graph (Windows; read-only, no network)"
}

// Execute accepts:
//
//	pegraph                        → sweep the default roots at default detail
//	pegraph <dir> [<dir> …]        → sweep those paths instead
//	pegraph --detail minimal|default|full
//	pegraph --recurse              → walk subdirectories too
//	pegraph --max-files N          → bound the sweep (default 6000)
//	pegraph --max-size MB          → skip images larger than this (default 64)
//	pegraph --timeout 90s          → stop after this long
//	pegraph --no-hash              → skip sha256 (loses exact Winbindex matching)
//	pegraph --ext .dll,.exe        → which extensions to open
//	pegraph json                   → machine-readable report for the console
//
// DETAIL IS A SIZE DECISION AND IT IS MEASURED. Per binary: full 6.4 KB,
// default 2.8 KB, minimal 2.1 KB — so a ~5,000-file System32 sweep is roughly
// 32 MB, 14 MB or 10.5 MB. On the same corpus the DEFAULT tier produced the
// same attack-surface findings as full detail, so the saving costs nothing that
// is used. Full exists for one directory, not for System32.
func (c *PEGraphCommand) Execute(ctx context.Context, args string) (string, error) {
	var (
		opts   pegraph.CollectOptions
		asJSON bool
		toks   = strings.Fields(args)
	)

	needVal := func(i int, flag string) (string, error) {
		if i+1 >= len(toks) {
			return "", fmt.Errorf("%s requires a value", flag)
		}
		return toks[i+1], nil
	}

	for i := 0; i < len(toks); i++ {
		t := toks[i]
		switch {
		case t == "--detail":
			v, e := needVal(i, t)
			if e != nil {
				return "", e
			}
			switch pegraph.Detail(strings.ToLower(v)) {
			case pegraph.DetailMinimal, pegraph.DetailDefault, pegraph.DetailFull:
				opts.Detail = pegraph.Detail(strings.ToLower(v))
			default:
				return "", fmt.Errorf("unknown detail %q: use minimal, default or full", v)
			}
			i++
		case t == "--recurse", flagIs(t, "recurse"):
			opts.Recurse = true
		case t == "--max-files":
			v, e := needVal(i, t)
			if e != nil {
				return "", e
			}
			n, err := strconv.Atoi(v)
			if err != nil || n <= 0 {
				return "", fmt.Errorf("--max-files wants a positive number, got %q", v)
			}
			opts.MaxFiles = n
			i++
		case t == "--max-size":
			v, e := needVal(i, t)
			if e != nil {
				return "", e
			}
			mb, err := strconv.Atoi(v)
			if err != nil || mb <= 0 {
				return "", fmt.Errorf("--max-size wants megabytes, got %q", v)
			}
			opts.MaxFileSize = int64(mb) << 20
			i++
		case t == "--timeout":
			v, e := needVal(i, t)
			if e != nil {
				return "", e
			}
			d, err := time.ParseDuration(v)
			if err != nil || d <= 0 {
				return "", fmt.Errorf("--timeout wants a duration like 90s, got %q", v)
			}
			opts.Deadline = time.Now().Add(d)
			i++
		case t == "--no-hash", flagIs(t, "no-hash"):
			opts.SkipHash = true
		case t == "--ext":
			v, e := needVal(i, t)
			if e != nil {
				return "", e
			}
			for _, x := range strings.Split(v, ",") {
				x = strings.TrimSpace(x)
				if x == "" {
					continue
				}
				if !strings.HasPrefix(x, ".") {
					x = "." + x
				}
				opts.Extensions = append(opts.Extensions, x)
			}
			i++
		case flagIs(t, "json"):
			asJSON = true
		case strings.HasPrefix(t, "-"):
			return "", fmt.Errorf("unknown pegraph argument %q", t)
		default:
			// Anything not a flag is a path to sweep.
			opts.Roots = append(opts.Roots, t)
		}
	}

	// A sweep of the default roots on a non-Windows host finds nothing and
	// would report that as an empty result. Saying why is more useful: the
	// parser itself is cross-platform (it reads bytes), so an explicit path is
	// still honoured anywhere — which is how the console's own corpus is
	// parsed on the operator's machine.
	if runtime.GOOS != "windows" && len(opts.Roots) == 0 {
		return "", fmt.Errorf("pegraph: the default roots are Windows system directories and this "+
			"host is %s. The PE parser itself is cross-platform, so pass a path explicitly: "+
			"`pegraph /some/dir`", runtime.GOOS)
	}

	res, err := pegraph.Collect(opts)
	if err != nil && res == nil {
		return "", fmt.Errorf("pegraph collection failed: %w", err)
	}

	if asJSON {
		data, merr := json.Marshal(res)
		if merr != nil {
			return "", merr
		}
		return string(data), nil
	}
	out := res.Summary()
	if err != nil {
		// A sweep that parsed nothing still has per-root counts worth reading,
		// so the error is appended rather than replacing the report.
		out += "\n  note            " + err.Error() + "\n"
	}
	return out, nil
}
