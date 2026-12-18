//go:build !nocap_lateral

package command

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"internal/sync-mesh/pkg/lateral"
)

// ValidateCommand checks a single SSH credential against one or more hosts.
type ValidateCommand struct{}

func NewValidateCommand() *ValidateCommand { return &ValidateCommand{} }

func (c *ValidateCommand) Name() string { return "validate" }
func (c *ValidateCommand) Description() string {
	return "validate an SSH credential against discovered targets"
}

// Execute expects: "<host[,host...]> <user> <password | key:/path/to/key>"
//
//	validate 10.0.0.5,10.0.0.6 root hunter2
//	validate 10.0.0.5:2222 admin key:/home/user/.ssh/id_rsa
func (c *ValidateCommand) Execute(ctx context.Context, args string) (string, error) {
	parts := strings.Fields(args)
	if len(parts) < 3 {
		return "", fmt.Errorf("usage: validate <host[,host...]> <user> <password|key:/path/to/key>")
	}
	hosts := splitHostsArg(parts[0])
	if len(hosts) == 0 {
		return "", fmt.Errorf("no valid hosts")
	}
	user := parts[1]
	secret := strings.Join(parts[2:], " ") // rejoin so passwords may contain spaces

	results, err := lateral.ValidateSSH(ctx, hosts, user, secret)
	if err != nil {
		return "", err
	}
	data, _ := json.Marshal(results)
	return string(data), nil
}

func splitHostsArg(s string) []string {
	var out []string
	for _, h := range strings.Split(s, ",") {
		if h = strings.TrimSpace(h); h != "" {
			out = append(out, h)
		}
	}
	return out
}
