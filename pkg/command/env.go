package command

import (
	"context"
	"os"
	"sort"
	"strings"
)

// sensitiveEnvPrefixes lists environment variable prefixes that must
// never be returned to the operator (OpSec: prevents PSK, tokens,
// keys from leaking through the env command).
var sensitiveEnvPrefixes = []string{
	"PSK",
	"SECRET",
	"TOKEN",
	"KEY",
	"PASSWORD",
	"CREDENTIAL",
	"AWS_SECRET",
	"PRIVATE",
}

type EnvCommand struct{}

func NewEnvCommand() *EnvCommand {
	return &EnvCommand{}
}

func (c *EnvCommand) Name() string {
	return "env"
}

func (c *EnvCommand) Description() string {
	return "Displays environment variables (sensitive values redacted)"
}

func (c *EnvCommand) Execute(ctx context.Context, _ string) (string, error) {
	_ = ctx
	vars := os.Environ()
	sort.Strings(vars)

	filtered := make([]string, 0, len(vars))
	for _, v := range vars {
		key := v
		if idx := strings.IndexByte(v, '='); idx >= 0 {
			key = v[:idx]
		}
		if isSensitiveKey(key) {
			filtered = append(filtered, key+"=<REDACTED>")
		} else {
			filtered = append(filtered, v)
		}
	}
	return strings.Join(filtered, "\n"), nil
}

func isSensitiveKey(key string) bool {
	upper := strings.ToUpper(key)
	for _, prefix := range sensitiveEnvPrefixes {
		if strings.Contains(upper, prefix) {
			return true
		}
	}
	return false
}
