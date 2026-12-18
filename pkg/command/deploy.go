//go:build !nocap_lateral

package command

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"internal/sync-mesh/pkg/lateral"
)

// DeployCommand copies the running rascal to a single, in-scope host over SSH
// and launches it into the same mesh. Operator-driven, one target per call,
// gated by a mandatory scope allowlist.
type DeployCommand struct{}

func NewDeployCommand() *DeployCommand { return &DeployCommand{} }

func (c *DeployCommand) Name() string { return "deploy" }
func (c *DeployCommand) Description() string {
	return "deploy the rascal to one in-scope host over SSH (requires scope= allowlist)"
}

// Execute expects: "<host> <user> <password|key:/path> scope=<cidr,host,...> [dir=<path>]"
//
//	deploy 10.0.0.5 root hunter2 scope=10.0.0.0/24
//	deploy 10.0.0.5:2222 admin key:/root/.ssh/id_rsa scope=10.0.0.5 dir=/dev/shm
//
// scope= is MANDATORY (default-deny). The target must fall within it.
func (c *DeployCommand) Execute(ctx context.Context, args string) (string, error) {
	parts := strings.Fields(args)
	if len(parts) < 4 {
		return "", fmt.Errorf("usage: deploy <host> <user> <password|key:/path> scope=<cidr,host,...> [dir=<path>]")
	}
	host := parts[0]
	user := parts[1]

	var secretParts []string
	var scopeRaw, dir string
	for _, p := range parts[2:] {
		switch {
		case strings.HasPrefix(p, "scope="):
			scopeRaw = strings.TrimPrefix(p, "scope=")
		case strings.HasPrefix(p, "dir="):
			dir = strings.TrimPrefix(p, "dir=")
		default:
			secretParts = append(secretParts, p)
		}
	}
	if scopeRaw == "" {
		return "", fmt.Errorf("scope= is required (default-deny target allowlist), e.g. scope=10.0.0.0/24")
	}
	if len(secretParts) == 0 {
		return "", fmt.Errorf("missing credential (password or key:/path)")
	}

	res, err := lateral.Deploy(ctx, lateral.DeployOptions{
		Host:      host,
		User:      user,
		Secret:    strings.Join(secretParts, " "),
		Scope:     strings.Split(scopeRaw, ","),
		RemoteDir: dir,
	})
	if err != nil {
		return "", err
	}
	data, _ := json.Marshal(res)
	return string(data), nil
}
