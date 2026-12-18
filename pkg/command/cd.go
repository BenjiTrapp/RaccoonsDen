package command

import (
	"context"
	"fmt"
	"os"
	"strings"
)

type CdCommand struct{}

func NewCdCommand() *CdCommand {
	return &CdCommand{}
}

func (c *CdCommand) Name() string {
	return "cd"
}

func (c *CdCommand) Description() string {
	return "Changes the current working directory"
}

func (c *CdCommand) Execute(ctx context.Context, rawArgs string) (string, error) {
	path := strings.TrimSpace(rawArgs)
	if path == "" {
		// Default to home directory or current directory?
		// Usually cd with no args goes to $HOME on Unix.
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		path = home
	}

	// NOT os.Chdir. That moved the WHOLE IMPLANT, so a second operator's next
	// relative path landed wherever this one had gone — and commands arriving
	// over a libp2p direct stream already run concurrently, so it was a live
	// race rather than a future one. The directory is this operator's now; see
	// sessioncwd.go for who "this operator" is.
	abs := ResolvePath(ctx, path)
	info, err := os.Stat(abs)
	if err != nil {
		return "", err
	}
	if !info.IsDir() {
		return "", fmt.Errorf("not a directory: %s", abs)
	}
	SetSessionCwd(ctx, abs)
	return fmt.Sprintf("Changed directory to: %s", abs), nil
}
