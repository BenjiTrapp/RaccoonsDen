//go:build !nocap_privesc

package command

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"internal/sync-mesh/pkg/privesc"
)

// PrivescCommand is the local Linux privilege-escalation enumerator (the "Traitor"
// half of the kit). `scan` is read-only and reports every vector it finds;
// `exploit` drives only the vectors this build can run NON-INTERACTIVELY
// (GTFOBins SUID/sudo/capability forms) and returns the command's output.
//
// Everything else — kernel CVEs, a writable /etc/passwd, docker-group membership,
// PwnKit/Baron Samedit/Dirty Pipe — is reported with the method and an explicit
// "no PoC ships here" marker rather than a fake runnable exploit.
type PrivescCommand struct{}

func NewPrivescCommand() *PrivescCommand { return &PrivescCommand{} }

func (c *PrivescCommand) Name() string { return "privesc" }

func (c *PrivescCommand) Description() string {
	return "local privilege-escalation scan (SUID/sudo/caps/kernel/groups) + non-interactive GTFOBins exploits — Linux"
}

const privescUsage = "usage: privesc <scan|exploit> [args]\n" +
	"  scan [--json] [--category <c>] [--max <n>]   enumerate escalation vectors (read-only)\n" +
	"  exploit <id> [--cmd '<command>']             run a runnable vector as root (default cmd: id)\n" +
	"  (categories: suid capabilities sudo pkexec polkit kernel group docker lxd nfs writable path shadow cron container)"

func (c *PrivescCommand) Execute(ctx context.Context, rawArgs string) (string, error) {
	toks := strings.Fields(rawArgs)
	if len(toks) == 0 {
		return "", fmt.Errorf(privescUsage)
	}
	switch strings.ToLower(toks[0]) {
	case "scan":
		return runPrivescScan(ctx, toks[1:])
	case "exploit":
		return runPrivescExploit(ctx, toks[1:])
	case "help", "-h", "--help":
		return privescUsage, nil
	default:
		return "", fmt.Errorf("unknown privesc subcommand %q\n%s", toks[0], privescUsage)
	}
}

func runPrivescScan(ctx context.Context, toks []string) (string, error) {
	var opts privesc.Options
	var asJSON bool
	for i := 0; i < len(toks); i++ {
		t := toks[i]
		switch {
		case t == "--json" || t == "json" || t == "--json=true" || t == "json=true":
			asJSON = true
		case t == "--category" || t == "-category":
			if i+1 >= len(toks) {
				return "", fmt.Errorf("--category requires a value")
			}
			i++
			opts.Categories = append(opts.Categories, strings.ToLower(toks[i]))
		case strings.HasPrefix(t, "--category="):
			opts.Categories = append(opts.Categories, strings.ToLower(strings.TrimPrefix(t, "--category=")))
		case t == "--max":
			if i+1 >= len(toks) {
				return "", fmt.Errorf("--max requires a value")
			}
			i++
			n, err := strconv.Atoi(toks[i])
			if err != nil || n < 0 {
				return "", fmt.Errorf("invalid --max %q", toks[i])
			}
			opts.MaxFindings = n
		case strings.HasPrefix(t, "--max="):
			n, err := strconv.Atoi(strings.TrimPrefix(t, "--max="))
			if err != nil || n < 0 {
				return "", fmt.Errorf("invalid --max value")
			}
			opts.MaxFindings = n
		default:
			// A bare category name is accepted for convenience.
			opts.Categories = append(opts.Categories, strings.ToLower(t))
		}
	}
	rep := privesc.Enumerate(ctx, opts)
	if asJSON {
		data, err := json.Marshal(rep)
		if err != nil {
			return "", err
		}
		return string(data), nil
	}
	return rep.String(), nil
}

func runPrivescExploit(ctx context.Context, toks []string) (string, error) {
	if len(toks) == 0 {
		return "", fmt.Errorf("exploit needs a finding id from `privesc scan`\n%s", privescUsage)
	}
	id := toks[0]
	cmd, err := privescCmdFromTokens(toks)
	if err != nil {
		return "", err
	}
	return privesc.Exploit(ctx, id, cmd)
}

// privescCmdFromTokens pulls the command out of an `exploit` argument list.
//
// SPLIT OUT SO IT CAN BE TESTED WITHOUT RUNNING AN EXPLOIT. Both bugs it now
// guards against — the surviving quote pair and taking only one token after
// --cmd — were found in the console rather than by a test, because the parsing
// was inline in a function whose only exit is privesc.Exploit().
func privescCmdFromTokens(toks []string) (string, error) {
	cmd := privesc.DefaultExploitCmd
	for i := 1; i < len(toks); i++ {
		t := toks[i]
		switch {
		case t == "--cmd" || t == "-cmd":
			if i+1 >= len(toks) {
				return "", fmt.Errorf("--cmd requires a value")
			}
			// --cmd TAKES THE WHOLE REMAINDER, not one token.
			//
			// A shell command contains spaces, and the operator console's
			// tokenizer splits on them — so `--cmd 'id; head -1 /etc/shadow'`
			// arrived as the tokens `'id;` `head` `-1` `/etc/shadow'` and
			// taking toks[i+1] got `'id;` alone. Measured in the console:
			// the engine then ran `head -1 /etc/shadow` and silently dropped
			// the first half of what was asked for.
			//
			// Nothing follows --cmd except the command, so consuming the rest
			// is unambiguous as well as correct.
			cmd = unquote(strings.Join(toks[i+1:], " "))
			i = len(toks)
		case strings.HasPrefix(t, "--cmd="):
			cmd = unquote(strings.TrimPrefix(t, "--cmd="))
		default:
			// A bare tail REPLACES the default rather than being appended to
			// it, so `exploit suid-bash cat /etc/shadow` runs
			// `cat /etc/shadow` — the first version appended, which produced
			// `id cat /etc/shadow` and then "id: extra operand". Seen in the
			// console, where the comment above it claimed the opposite.
			cmd = unquote(strings.Join(toks[i:], " "))
			i = len(toks)
		}
	}
	return cmd, nil
}

// unquote strips ONE matching pair of surrounding quotes.
//
// The usage line documents `--cmd '<command>'`, and the operator console's
// tokenizer is quote-aware enough to keep the pair together but not to remove
// it — so the value arrived as `'id; head -1 /etc/shadow'`, quotes included,
// and the shell then looked for a command literally named "'id;". Seen in the
// console while taking a screenshot of the feature.
//
// ONE pair only, and only a matching one: a command that legitimately begins
// and ends with a quote is rare, but `echo "a" ... "b"` is not — stripping
// greedily would eat the quotes that belong to the command.
func unquote(s string) string {
	s = strings.TrimSpace(s)
	if len(s) < 2 {
		return s
	}
	if (s[0] == '\'' && s[len(s)-1] == '\'') || (s[0] == '"' && s[len(s)-1] == '"') {
		inner := s[1 : len(s)-1]
		// Refuse if the inner text contains the same quote unescaped: then the
		// outer pair is probably not a wrapper at all.
		if !strings.ContainsRune(inner, rune(s[0])) {
			return inner
		}
	}
	return s
}
