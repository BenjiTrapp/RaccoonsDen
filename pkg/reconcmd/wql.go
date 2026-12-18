package reconcmd

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"internal/sync-mesh/pkg/lateral"
	"internal/sync-mesh/pkg/recon"
)

// WQLCommand runs canned (or raw) WMI/WQL recon queries over the WinRM channel.
// It is a thin, query-shaped front-end on top of the same
// pure-Go WinRM backend as the `winrm` command: each query is fired as
// PowerShell `Get-CimInstance -Namespace <ns> -Query "<wql>"`. No WMI/DCOM
// session is opened (that transport stays a documented rest-gap; see
// pkg/recon/wmi.go). Prebuilt queries cover host/domain fingerprint, service &
// driver enum, credential hunting, network looting, AV/EDR discovery, patch
// level, autoruns and read-only WMI-persistence hunting.
//
// ACTIVE remote enumeration — authorized lab/engagement use only.
type WQLCommand struct {
	// Gate, if set, is asked about the target host once the arguments have
	// parsed and before the first connection. See Gate.
	Gate Gate
}

func NewWQLCommand() *WQLCommand { return &WQLCommand{} }

func (c *WQLCommand) Name() string { return "wql" }
func (c *WQLCommand) Description() string {
	return "WMI/WQL looting & recon over WinRM (canned queries + raw WQL; SMB-less)"
}

// Execute parses either:
//
//	wql list | --list                          — print the canned-query catalog
//	wql <host> <user> <secret> [flags] <name>  — run a canned query by short name
//	wql <host> <user> <secret> [flags] --raw "<WQL>"
//
// Flags (must precede the trailing query name / --raw):
//
//	--namespace <ns>  --format json|list|table|csv|count
//	--https  --port N  --insecure  --basic  --domain D  --timeout SEC
func (c *WQLCommand) Execute(ctx context.Context, rawArgs string) (string, error) {
	trimmed := strings.TrimSpace(rawArgs)
	if trimmed == "" || trimmed == "list" || trimmed == "--list" || trimmed == "-l" {
		return recon.WQLCatalogText(), nil
	}

	toks := strings.Fields(rawArgs)
	if len(toks) < 4 {
		return "", fmt.Errorf("usage: wql <host> <user> <pass|-env> [--namespace N] [--format json|list|table|csv|count] " +
			"[--https] [--port N] [--insecure] [--basic] [--domain D] [--timeout SEC] <canned-name | --raw \"WQL\">  " +
			"(run `wql list` for the catalog)")
	}
	host := toks[0]
	user := toks[1]
	pass, hash := lateral.ParseSMBSecret(toks[2])
	if len(hash) > 0 {
		return "", fmt.Errorf("wql: pass-the-hash is not supported (rest-gap) — supply a plaintext password, " +
			"or drive impacket over the operator SOCKS route for PtH")
	}

	var (
		https, insecure, basic bool
		domain, namespace      string
		rawQuery               string
		port                   int
		timeoutSec             = 60
		format                 = recon.WQLJSON
		selectorTokens         []string
	)

	rest := toks[3:]
	for i := 0; i < len(rest); i++ {
		flag := rest[i]
		if !strings.HasPrefix(flag, "--") { // first bare token is the canned name
			selectorTokens = rest[i:]
			break
		}
		next := func() (string, error) {
			if i+1 >= len(rest) {
				return "", fmt.Errorf("%s needs a value", flag)
			}
			i++
			return rest[i], nil
		}
		var err error
		var v string
		switch flag {
		case "--raw":
			// The remainder is the raw WQL (may contain spaces); consume it all.
			rawQuery = strings.TrimSpace(strings.Join(rest[i+1:], " "))
			i = len(rest)
		case "--namespace", "--ns":
			if v, err = next(); err == nil {
				namespace = v
			}
		case "--format", "--fmt":
			if v, err = next(); err == nil {
				format = recon.NormalizeWQLFormat(v)
			}
		case "--https":
			https = true
		case "--insecure":
			insecure = true
		case "--basic":
			basic = true
		case "--domain":
			if v, err = next(); err == nil {
				domain = v
			}
		case "--port":
			if v, err = next(); err == nil {
				if port, err = strconv.Atoi(v); err != nil {
					err = fmt.Errorf("invalid --port %q", v)
				}
			}
		case "--timeout":
			if v, err = next(); err == nil {
				if timeoutSec, err = strconv.Atoi(v); err != nil || timeoutSec <= 0 {
					err = fmt.Errorf("invalid --timeout %q (seconds)", v)
				}
			}
		default:
			return "", fmt.Errorf("unknown flag %q", flag)
		}
		if err != nil {
			return "", err
		}
	}

	// Resolve the query: canned name (from the trailing bare token) or --raw.
	var (
		queryName string
		query     string
	)
	switch {
	case rawQuery != "":
		query = rawQuery
		if namespace == "" {
			namespace = recon.DefaultWQLNamespace
		}
	case len(selectorTokens) > 0:
		queryName = selectorTokens[0]
		canned, ok := recon.LookupWQL(queryName)
		if !ok {
			return "", fmt.Errorf("unknown canned query %q — run `wql list` for the catalog, or use --raw \"SELECT ...\"", queryName)
		}
		query = canned.Query
		if namespace == "" { // an explicit --namespace overrides the canned one
			namespace = canned.Namespace
		}
	default:
		return "", fmt.Errorf("no query given — supply a canned name or --raw \"WQL\" (run `wql list`)")
	}

	if c.Gate != nil {
		if err := c.Gate(host); err != nil {
			return "", err
		}
	}

	timeout := time.Duration(timeoutSec) * time.Second
	ctx, cancel := context.WithTimeout(ctx, timeout+30*time.Second)
	defer cancel()

	exec, err := recon.NewWinRMExecutor(recon.WinRMDialConfig{
		Host:       host,
		Port:       port,
		HTTPS:      https,
		SkipVerify: insecure,
		Domain:     domain,
		User:       user,
		Password:   pass,
		Basic:      basic,
		Timeout:    timeout,
	})
	if err != nil {
		return "", err
	}

	report := recon.RunWQL(ctx, recon.WQLConfig{
		Host:      host,
		Port:      port,
		HTTPS:     https,
		QueryName: queryName,
		Namespace: namespace,
		Query:     query,
		Format:    format,
	}, exec)

	out, _ := json.Marshal(report)
	return string(out), nil
}
