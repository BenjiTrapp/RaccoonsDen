package reconcmd

// The DLL-hijack hunter, on target.
//
// WHY THIS LIVES UNDER THE recon CAPSET. By default it reads files, parses PE
// headers and queries DACLs: it writes nothing, touches no process and makes no
// network request — the same risk shape as the rest of recon, and the
// justification pkg/command/pegraph.go already records for itself.
//
// --verify-load IS THE EXCEPTION AND IT IS OPT-IN. That flag transiently writes
// a probe DLL to a candidate position so the real Windows loader can be asked
// where it resolves the name. It is the only thing here that writes, it honours
// a default-deny --scope, and the command is listed in the console's
// LOUD_COMMANDS because of it. Everything it writes is removed and anything it
// displaced is restored.
//
// IT IS NOT A SECOND pegraph. `pegraph` collects import/export structure for
// the console to reason about, and is careful that nothing it reports is a
// confirmed hijack — because the deciding facts are properties of the host. This
// command answers exactly those host questions, which is the difference between
// a candidate and an attack path. Where they overlap, this one reuses
// pkg/pegraph rather than re-deriving: the KnownDLLs and API-set exclusions in
// particular, except that here the KnownDLLs set is read from the hive instead
// of assumed.

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"internal/sync-mesh/pkg/dllhunt"
)

type DLLHuntCommand struct{}

func NewDLLHuntCommand() *DLLHuntCommand { return &DLLHuntCommand{} }

func (c *DLLHuntCommand) Name() string { return "dllhunt" }

func (c *DLLHuntCommand) Description() string {
	return "hunt DLL hijack positions (phantom / search-order / side-load / .local / " +
		"PATH / AppInit / AppCert) with attacker-relative ACL writability, the real " +
		"KnownDLLs hive and HijackLibs correlation; read-only unless --verify-load"
}

// Execute accepts:
//
//	dllhunt                          → hunt the default trigger sources
//	dllhunt --target <path|name>     → scope to one binary, directory or file name
//	dllhunt --only phantom,sideload  → filter by hijack kind
//	dllhunt --lpe-only               → keep only positions an unprivileged principal can write
//	dllhunt --verify-load            → ask the REAL loader (writes a probe, transiently)
//	dllhunt --scope C:\App,D:\Stage  → directories --verify-load may write into (default-deny)
//	dllhunt --max-findings N         → cap the output (default 400)
//	dllhunt --max-files N            → cap the PE parse (default 4000)
//	dllhunt --timeout 90s            → stop after this long
//	dllhunt json                     → machine-readable report
func (c *DLLHuntCommand) Execute(ctx context.Context, args string) (string, error) {
	var (
		opts   dllhunt.Options
		asJSON bool
		toks   = strings.Fields(args)
	)

	needVal := func(i int, flag string) (string, error) {
		if i+1 >= len(toks) {
			return "", fmt.Errorf("%s requires a value", flag)
		}
		return toks[i+1], nil
	}

	// bareFlag accepts a boolean flag in any of the three forms the help, the
	// cmdhelp registry and the console registry all document: `--lpe-only`,
	// `-lpe-only` and the bare `lpe-only`. flagIs() alone matches only the bare
	// form, so the first version of this parser rejected the very spelling
	// every piece of documentation showed — found by running it.
	bareFlag := func(tok, name string) bool {
		return flagIs(strings.TrimLeft(tok, "-"), name)
	}

	for i := 0; i < len(toks); i++ {
		t := toks[i]
		switch {
		case t == "--target" || t == "-target":
			v, e := needVal(i, t)
			if e != nil {
				return "", e
			}
			opts.Target = v
			i++
		case t == "--only" || t == "-only":
			v, e := needVal(i, t)
			if e != nil {
				return "", e
			}
			opts.Categories = strings.Split(v, ",")
			i++
		case t == "--scope" || t == "-scope":
			v, e := needVal(i, t)
			if e != nil {
				return "", e
			}
			opts.Scope = strings.Split(v, ",")
			i++
		case t == "--max-findings" || t == "-max-findings":
			v, e := needVal(i, t)
			if e != nil {
				return "", e
			}
			n, err := strconv.Atoi(v)
			if err != nil {
				return "", fmt.Errorf("--max-findings: %w", err)
			}
			opts.MaxFindings = n
			i++
		case t == "--max-files" || t == "-max-files":
			v, e := needVal(i, t)
			if e != nil {
				return "", e
			}
			n, err := strconv.Atoi(v)
			if err != nil {
				return "", fmt.Errorf("--max-files: %w", err)
			}
			opts.MaxFiles = n
			i++
		case t == "--timeout" || t == "-timeout":
			v, e := needVal(i, t)
			if e != nil {
				return "", e
			}
			d, err := time.ParseDuration(v)
			if err != nil {
				return "", fmt.Errorf("--timeout: %w", err)
			}
			opts.Timeout = d
			i++
		case bareFlag(t, "lpe-only"):
			opts.LPEOnly = true
		case bareFlag(t, "verify-load"):
			opts.VerifyLoad = true
		case bareFlag(t, "json"):
			asJSON = true
		case strings.HasPrefix(t, "-"):
			return "", fmt.Errorf("unknown dllhunt argument %q", t)
		default:
			// A bare word is the target, so `dllhunt notepad.exe` works.
			if opts.Target == "" {
				opts.Target = t
			}
		}
	}

	rep := dllhunt.Hunt(ctx, opts)

	if asJSON {
		b, err := json.Marshal(rep)
		if err != nil {
			return "", err
		}
		return string(b), nil
	}
	return rep.String(), nil
}
