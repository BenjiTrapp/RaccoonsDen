package harvest

import (
	"context"
	"os"
	"strings"
)

// collectEnv scans the process environment for variables whose name looks like
// it holds a secret. This catches credentials injected into the rascal's own
// environment (CI runners, container secrets, sourced .env files).
func collectEnv(ctx context.Context, opt Options) ([]Finding, error) {
	var out []Finding
	for _, kv := range os.Environ() {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || v == "" {
			continue
		}
		if !looksSecretName(k) {
			continue
		}
		// Skip values that are plainly not secrets (paths, booleans).
		if isPathish(v) || isBoolish(v) {
			continue
		}
		f := Finding{
			Collector: CollectorEnv,
			Type:      "env_secret",
			Preview:   mask(v),
			Detail:    k,
		}
		if opt.Full {
			f.Value = v
		}
		out = append(out, f)
	}
	return out, nil
}

func isPathish(v string) bool {
	if strings.ContainsAny(v, string(os.PathListSeparator)) {
		return true
	}
	// A lone absolute/relative path with no spaces and a separator.
	return (strings.HasPrefix(v, "/") || strings.HasPrefix(v, "./") || strings.Contains(v, `:\`)) &&
		!strings.ContainsAny(v, " \t")
}

func isBoolish(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "0", "1", "true", "false", "yes", "no", "on", "off":
		return true
	}
	return false
}
