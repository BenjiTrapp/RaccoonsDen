package command

import (
	"context"
	"fmt"
	"os"
	"strings"
)

type MkdirCommand struct{}

func NewMkdirCommand() *MkdirCommand {
	return &MkdirCommand{}
}

func (c *MkdirCommand) Name() string {
	return "mkdir"
}

func (c *MkdirCommand) Description() string {
	return "Creates a new directory"
}

func (c *MkdirCommand) Execute(ctx context.Context, rawArgs string) (string, error) {
	// The usage check reads the RAW argument: ResolvePath turns "" into the
	// session directory, which would silently mean "mkdir ." instead of a usage
	// error.
	if strings.TrimSpace(rawArgs) == "" {
		return "", fmt.Errorf("usage: mkdir <path>")
	}
	path := ResolvePath(ctx, rawArgs)

	if err := os.MkdirAll(path, 0755); err != nil {
		return "", fmt.Errorf("mkdir: %w", err)
	}
	return fmt.Sprintf("Created directory: %s", path), nil
}
