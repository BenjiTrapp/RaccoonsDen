//go:build !nocap_lateral

package command

import (
	"context"
	"encoding/json"

	"internal/sync-mesh/pkg/lateral"
)

// DiscoverCommand passively enumerates lateral-movement targets on the host
// (ARP cache, SSH known_hosts, established connections). It takes no arguments.
type DiscoverCommand struct{}

func NewDiscoverCommand() *DiscoverCommand { return &DiscoverCommand{} }

func (c *DiscoverCommand) Name() string { return "discover" }
func (c *DiscoverCommand) Description() string {
	return "passively enumerate lateral targets (ARP, known_hosts, active connections)"
}

func (c *DiscoverCommand) Execute(ctx context.Context, args string) (string, error) {
	targets := lateral.Discover()
	data, _ := json.Marshal(targets)
	return string(data), nil
}
