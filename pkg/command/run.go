package command

import "context"

// RunCommand executes a one-shot OS shell command on the agent and returns the
// captured stdout+stderr. It is the EXPLICIT counterpart to the implicit shell
// fallback (see Executor.fallback): registering `run` lets an operator execute
// a binary whose name collides with a registered mesh command — `run ps`,
// `run scan 10.0.0.0/24`, `run persist` — without the module shadowing it.
//
// Execution is delegated to the platform ShellCommand engine, so it inherits the
// same guardrails: a bounded runtime (ExecTimeout) and a capped output
// (MaxOutputSize), and the whole process group is killed on timeout.
//
// This is ONE-SHOT (request/response) BY DESIGN. There is no interactive PTY /
// streaming channel over the mesh — a bare interpreter (`run bash`,
// `run powershell`) simply blocks on absent stdin and is killed at the timeout.
// The operator REPL surfaces the OpSec rationale for that (see the `run` case in
// controller/main.go); the agent stays quiet (warnings-not-refusals).
type RunCommand struct {
	shell *ShellCommand
}

func NewRunCommand() *RunCommand {
	return &RunCommand{shell: NewShellCommand()}
}

func (c *RunCommand) Name() string { return "run" }

func (c *RunCommand) Description() string {
	return "Execute a one-shot OS shell command (explicit; bypasses module-name shadowing)"
}

// Execute runs rawArgs — the full command line following the `run` verb — via
// the platform shell. The executor has already stripped the leading `run `.
func (c *RunCommand) Execute(ctx context.Context, rawArgs string) (string, error) {
	return c.shell.Execute(ctx, rawArgs)
}
