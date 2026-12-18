package command

import (
	"context"
)

type PwdCommand struct{}

func NewPwdCommand() *PwdCommand {
	return &PwdCommand{}
}

func (c *PwdCommand) Name() string {
	return "pwd"
}

func (c *PwdCommand) Description() string {
	return "Prints the current working directory"
}

func (c *PwdCommand) Execute(ctx context.Context, _ string) (string, error) {
	// This operator's directory, which is only the process's until they have run
	// `cd`. Reading os.Getwd() directly would report where somebody ELSE had
	// moved the implant to.
	return SessionCwd(ctx), nil
}
