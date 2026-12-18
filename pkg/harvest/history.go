package harvest

import (
	"bufio"
	"context"
	"os"
	"strings"
)

// historyFiles are the shell/REPL history files scanned, relative to $HOME.
var historyFiles = []string{
	".bash_history",
	".zsh_history",
	".sh_history",
	".ksh_history",
	".history",
	".python_history",
	".psql_history",
	".mysql_history",
	".rediscli_history",
	".node_repl_history",
	".irb_history",
	".lesshst", // occasionally captures pasted secrets
}

// maxHistoryBytes caps how large a history file we scan.
const maxHistoryBytes = 8 * 1024 * 1024

// maxHistoryHitsPerFile bounds findings from a single file so a pathological
// history does not produce an enormous response.
const maxHistoryHitsPerFile = 100

// collectHistory scans shell/REPL history files for lines that carry secrets
// (tokens, key=value assignments, credential flags). Each matching line becomes
// one redacted finding; the full line is attached only when Full is set.
func collectHistory(ctx context.Context, opt Options) ([]Finding, error) {
	home := homeDir()
	if home == "" {
		return nil, nil
	}
	var out []Finding
	for _, name := range historyFiles {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		path := join(home, name)
		if !fileExists(path) {
			continue
		}
		out = append(out, scanHistoryFile(path, opt)...)
	}
	return out, nil
}

func scanHistoryFile(path string, opt Options) []Finding {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()

	var out []Finding
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	var read int64
	hits := 0
	for sc.Scan() {
		line := sc.Text()
		read += int64(len(line)) + 1
		if read > maxHistoryBytes || hits >= maxHistoryHitsPerFile {
			break
		}
		// zsh extended history prefixes lines with ": <ts>:<dur>;cmd".
		cmd := line
		if strings.HasPrefix(cmd, ":") {
			if _, after, ok := strings.Cut(cmd, ";"); ok {
				cmd = after
			}
		}
		ok, reason := lineHasSecret(cmd)
		if !ok {
			continue
		}
		hits++
		fnd := Finding{
			Collector: CollectorHistory,
			Type:      "history_secret",
			Path:      path,
			Preview:   maskLine(cmd),
			Detail:    reason,
		}
		if opt.Full {
			fnd.Value = strings.TrimRight(cmd, "\r\n")
		}
		out = append(out, fnd)
	}
	return out
}
