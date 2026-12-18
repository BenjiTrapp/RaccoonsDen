//go:build !nocap_media

package command

import (
	"context"
	"fmt"
	"sync"

	"internal/sync-mesh/pkg/node"
	"internal/sync-mesh/pkg/screen"
)

type ScreenCommand struct {
	node     *node.Node
	sessions map[string]context.CancelFunc
	mu       sync.Mutex
}

func NewScreenCommand(n *node.Node) *ScreenCommand {
	return &ScreenCommand{
		node:     n,
		sessions: make(map[string]context.CancelFunc),
	}
}

func (c *ScreenCommand) Name() string        { return "screen" }
func (c *ScreenCommand) Description() string { return "Stream screen to operator" }

func (c *ScreenCommand) Execute(ctx context.Context, rawArgs string) (string, error) {
	sourcePeer, _ := ctx.Value("source_peer").(string)
	if sourcePeer == "" {
		return "", fmt.Errorf("no source peer")
	}

	// Stop any existing session for this operator
	c.mu.Lock()
	if cancel, ok := c.sessions[sourcePeer]; ok {
		cancel()
		delete(c.sessions, sourcePeer)
	}
	c.mu.Unlock()

	// Warn-not-refuse: on macOS a missing Screen-Recording TCC grant makes every
	// frame fail, which would otherwise look like a silent black stream. Preflight
	// surfaces that as operator guidance; no-op on other platforms.
	ok, advisory := screen.Preflight()

	streamCtx, cancel := context.WithCancel(c.node.Context())

	if err := screen.StartCapture(streamCtx, c.node, sourcePeer, 40, 250); err != nil {
		cancel()
		return "", err
	}

	c.mu.Lock()
	c.sessions[sourcePeer] = cancel
	c.mu.Unlock()

	if !ok {
		return "streaming (" + advisory + ")", nil
	}
	return "streaming", nil
}

func (c *ScreenCommand) Stop(peerID string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if cancel, ok := c.sessions[peerID]; ok {
		cancel()
		delete(c.sessions, peerID)
	}
}
