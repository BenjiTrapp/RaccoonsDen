package reconcmd

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"internal/sync-mesh/pkg/relayscan"
)

// RelayScanCommand is a one-shot NTLM-relay reconnaissance scanner. It probes
// targets for relay viability (SMB2 signing not required, NTLM HTTP endpoints,
// coercion candidacy) and returns a prioritized, ntlmrelayx-ready report.
//
// Usage:
//
//	relayscan <target...> [flags]
//	  targets: host | CIDR | a.b.c.d-e range | @file
//	  --http <path>        also probe this HTTP path/URL per host (repeatable)
//	  --https              build per-host HTTP probe URLs as https://
//	  --format <fmt>       md (default) | json | csv | targets
//	  --threads <n>        concurrent host workers (default 10)
//	  --timeout <sec>      per-probe timeout seconds (default 5)
//	  --no-smb             skip the SMB2 signing probe
//	  --no-coercion        skip coercion-surface probing
//
// Active reconnaissance — NOT OPSEC-quiet. Authorized engagements only.
type RelayScanCommand struct {
	// Gate, if set, is asked about every host the scan would contact, after the
	// target specs are expanded and before any probe is sent. See Gate.
	Gate Gate
}

func NewRelayScanCommand() *RelayScanCommand { return &RelayScanCommand{} }

func (c *RelayScanCommand) Name() string        { return "relayscan" }
func (c *RelayScanCommand) Description() string { return "NTLM-relay target reconnaissance" }

func (c *RelayScanCommand) Execute(ctx context.Context, args string) (string, error) {
	parts := strings.Fields(args)
	if len(parts) == 0 {
		return c.usage(), nil
	}

	var targets []string
	var httpPaths []string
	format := "md"
	cfg := relayscan.Config{}

	for i := 0; i < len(parts); i++ {
		p := parts[i]
		next := func() (string, bool) {
			if i+1 < len(parts) {
				i++
				return parts[i], true
			}
			return "", false
		}
		switch p {
		case "--http":
			if v, ok := next(); ok {
				httpPaths = append(httpPaths, v)
			}
		case "--https":
			cfg.HTTPScheme = "https"
		case "--format":
			if v, ok := next(); ok {
				format = strings.ToLower(v)
			}
		case "--threads":
			if v, ok := next(); ok {
				if n, err := strconv.Atoi(v); err == nil && n > 0 {
					cfg.Threads = n
				}
			}
		case "--timeout":
			if v, ok := next(); ok {
				if n, err := strconv.Atoi(v); err == nil && n > 0 {
					cfg.Timeout = time.Duration(n) * time.Second
				}
			}
		case "--no-smb":
			cfg.SkipSMB = true
		case "--no-coercion":
			cfg.SkipCoercion = true
		default:
			if strings.HasPrefix(p, "-") {
				return "", fmt.Errorf("relayscan: unknown flag %q", p)
			}
			targets = append(targets, p)
		}
	}

	if len(targets) == 0 {
		return c.usage(), nil
	}
	cfg.HTTPPaths = httpPaths

	hosts, err := relayscan.ExpandTargets(targets)
	if err != nil {
		return "", err
	}
	if len(hosts) == 0 {
		return "relayscan: no hosts to scan", nil
	}
	if c.Gate != nil {
		if err := c.Gate(hosts...); err != nil {
			return "", err
		}
	}

	findings := relayscan.Scan(hosts, cfg)

	var b strings.Builder
	switch format {
	case "json":
		err = relayscan.WriteJSON(&b, findings)
	case "csv":
		err = relayscan.WriteCSV(&b, findings)
	case "targets":
		err = relayscan.WriteTargetList(&b, findings)
	case "md", "markdown":
		err = relayscan.WriteMarkdown(&b, findings)
	default:
		return "", fmt.Errorf("relayscan: unknown format %q (want md|json|csv|targets)", format)
	}
	if err != nil {
		return "", err
	}
	return b.String(), nil
}

func (c *RelayScanCommand) usage() string {
	return `usage: relayscan <target...> [flags]
  targets: host | CIDR (10.0.0.0/24) | range (10.0.0.10-20) | @file
  --http <path>     also probe HTTP path/URL per host (repeatable)
  --https           build per-host HTTP probe URLs as https://
  --format <fmt>    md (default) | json | csv | targets
  --threads <n>     concurrent workers (default 10)
  --timeout <sec>   per-probe timeout (default 5)
  --no-smb          skip SMB2 signing probe
  --no-coercion     skip coercion-surface probing
  (active recon — NOT opsec-quiet)`
}
