package command

import (
	"context"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
)

type PsCommand struct{}

func NewPsCommand() *PsCommand {
	return &PsCommand{}
}

func (c *PsCommand) Name() string {
	return "ps"
}

func (c *PsCommand) Description() string {
	return "Lists running processes"
}

func (c *PsCommand) Execute(ctx context.Context, _ string) (string, error) {
	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		cmd = exec.CommandContext(ctx, "tasklist")
	} else {
		cmd = exec.CommandContext(ctx, "ps", "aux")
	}

	output, err := cmd.CombinedOutput()
	if err != nil {
		return string(output), err
	}
	return markSelfProcess(string(output), os.Getpid()), nil
}

// markSelfProcess appends a neutral "  (self)" tag to the process-list row that
// belongs to THIS process (the rascal), so the operator can pick its own implant
// out of the list. The tag is plain ASCII with NO ANSI: the controller REPL
// colorizes the tagged row (gold), while the web UI and audit log keep a
// readable, uncoloured marker.
//
// Row detection is OS-specific and layout-aware. The PID column is NOT at a
// fixed position across `ps` implementations: GNU/procps `ps aux` prints
// "USER PID …" (PID 2nd) while BusyBox `ps aux` (Alpine) prints "PID USER …"
// (PID 1st). So we locate the PID column from the header's literal "PID" token
// and match that field exactly. `tasklist` image names can contain spaces
// ("System Idle Process"), so column-splitting is unreliable there — a bare
// whole-token match against the PID is used instead (memory columns carry a
// comma/"K" suffix and the session id is far smaller than a real PID, so a false
// match is not realistic).
func markSelfProcess(output string, self int) string {
	pid := strconv.Itoa(self)
	lines := strings.Split(output, "\n")
	pidCol := -1
	if runtime.GOOS != "windows" {
		pidCol = findPIDColumn(lines)
	}
	for i, line := range lines {
		if lineIsPID(line, pid, pidCol) {
			lines[i] = strings.TrimRight(line, " ") + "  (self)"
			break
		}
	}
	return strings.Join(lines, "\n")
}

// findPIDColumn returns the whitespace-field index of the "PID" header token
// (case-insensitive), or -1 if no header is found. It only inspects the first
// non-empty line so a later data row can't be mistaken for the header.
func findPIDColumn(lines []string) int {
	for _, line := range lines {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		for idx, f := range fields {
			if strings.EqualFold(f, "PID") {
				return idx
			}
		}
		return -1 // first non-empty line had no PID token
	}
	return -1
}

func lineIsPID(line, pid string, pidCol int) bool {
	fields := strings.Fields(line)
	if runtime.GOOS == "windows" {
		for _, tok := range fields {
			if tok == pid {
				return true
			}
		}
		return false
	}
	if pidCol >= 0 {
		return len(fields) > pidCol && fields[pidCol] == pid
	}
	// No header seen — accept either known layout (PID 1st or 2nd field).
	if len(fields) >= 1 && fields[0] == pid {
		return true
	}
	return len(fields) >= 2 && fields[1] == pid
}
