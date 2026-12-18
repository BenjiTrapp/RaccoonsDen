package command

import (
	"context"
	"os"
	"time"

	"internal/sync-mesh/pkg/logger"
)

type KillCommand struct{}

func NewKillCommand() *KillCommand         { return &KillCommand{} }
func (c *KillCommand) Name() string        { return "kill" }
func (c *KillCommand) Description() string { return "Graceful shutdown" }

// Execute answers FIRST and signals after a delay. See shutdownDelayMs: without
// it the process stops being able to send before the reply leaves, and an
// operator cannot tell a shut-down implant from a lost one.
func (c *KillCommand) Execute(_ context.Context, _ string) (string, error) {
	go func() {
		time.Sleep(shutdownDelay())
		logger.Debug("Kill command received, shutting down")
		p, _ := os.FindProcess(os.Getpid())
		p.Signal(os.Interrupt)
	}()
	return killReply, nil
}

type PurgeCommand struct{}

func NewPurgeCommand() *PurgeCommand        { return &PurgeCommand{} }
func (c *PurgeCommand) Name() string        { return "purge" }
func (c *PurgeCommand) Description() string { return "Remove binary and exit" }

// Execute answers first and acts after the same delay as kill. The delete is
// BEST EFFORT — a running executable cannot be removed on Windows and the
// failure is ignored — so the reply does not claim the file is gone.
func (c *PurgeCommand) Execute(_ context.Context, _ string) (string, error) {
	go func() {
		time.Sleep(shutdownDelay())
		exe, err := os.Executable()
		if err == nil {
			os.Remove(exe)
		}
		logger.Debug("Purge command received, binary removed, shutting down")
		p, _ := os.FindProcess(os.Getpid())
		p.Signal(os.Interrupt)
	}()
	return purgeReply, nil
}
