package main

import (
	"os"
	"regexp"
	"strings"

	"internal/sync-mesh/pkg/recon"
	"internal/sync-mesh/pkg/tui"
)

// colorize.go adds ANSI colour to a few peer-command outputs at the REPL print
// points ONLY. The rascal keeps returning plain, ANSI-free text (so the web UI
// and the audit log stay clean); the operator's terminal is the single place we
// re-parse that text and paint it. Dispatch is on the command verb, so an
// unrecognised command (or a `run`-wrapped one) is passed through untouched.
//
// TWO things disable colouring here:
//
//  1. the standard NO_COLOR env var (https://no-color.org), and
//  2. stdout not being a terminal.
//
// (2) was missing until `info` gained a formatter, and the consequence was concrete:
// the live-demo smoke test drives `controller` with its output captured in a pipe and
// greps the transcript for "Profile: *minimal". Once the key/value formatter started
// painting, that grep saw "Profile:\x1b[0m   minimal" and failed. Escapes in a pipe
// are noise for every consumer — a log file, a grep, another script — so the fix
// belongs here and not in the one caller that happened to notice.
//
// BEHAVIOUR CHANGE, recorded: `ls` and `ps` output piped out of the controller used to
// carry escapes and now does not.

// stdoutIsTTY is a var so a test can force the colouring path on. Under `go test`
// stdout is a pipe, so every dispatch test would otherwise be asserting on plain text
// and would pass for the wrong reason.
var stdoutIsTTY = func() bool {
	fi, err := os.Stdout.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

func noColor() bool { return os.Getenv("NO_COLOR") != "" || !stdoutIsTTY() }

// colorizePeerOutput returns a coloured copy of a peer command's result for
// terminal display. command is the full command line that was sent (the verb
// selects the formatter); output is the raw result string.
func colorizePeerOutput(command, output string) string {
	if noColor() || output == "" {
		return output
	}
	switch firstToken(command) {
	case "ls":
		return colorizeLs(output)
	case "ps":
		return colorizePs(output)
	case "info":
		return colorizeKeyValue(output)
	case "env":
		return colorizeEnv(output)
	default:
		// Shape-based fallback: many commands print "Key: value" without having a
		// formatter here. Guarded in looksLikeKeyValue so prose with a colon is not
		// mangled — wrong colour is worse than no colour.
		if looksLikeKeyValue(output) {
			return colorizeKeyValue(output)
		}
		return output
	}
}

func firstToken(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexAny(s, " \t"); i >= 0 {
		s = s[:i]
	}
	return strings.ToLower(s)
}

// lsRow splits a `ls` table row into mode / gap / size / gap / name. The NAME
// column is greedy so file names containing spaces stay intact.
var lsRow = regexp.MustCompile(`^(\S+)(\s+)(\S+)(\s+)(.*)$`)

// colorizeLs paints the MODE/SIZE/NAME table produced by pkg/command/ls.go:
// directories bold-blue, symlinks cyan, executables green, devices/pipes/sockets
// yellow, and hidden entries dimmed — so folders and dotfiles stand out at a
// glance. The SIZE column is greyed to let names pop; MODE is left readable.
func colorizeLs(output string) string {
	lines := strings.Split(output, "\n")
	for i, line := range lines {
		if line == "" {
			continue
		}
		if i == 0 && strings.Contains(line, "MODE") && strings.Contains(line, "NAME") {
			lines[i] = tui.Bold + tui.Gray + line + tui.Reset
			continue
		}
		m := lsRow.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		mode, g1, size, g2, name := m[1], m[2], m[3], m[4], m[5]
		color, dim := lsNameStyle(mode, name)
		coloredName := name
		if color != "" {
			prefix := color
			if dim {
				prefix = tui.Dim + color
			}
			coloredName = prefix + name + tui.Reset
		} else if dim {
			coloredName = tui.Dim + name + tui.Reset
		}
		lines[i] = mode + g1 + tui.Gray + size + tui.Reset + g2 + coloredName
	}
	return strings.Join(lines, "\n")
}

// lsNameStyle returns the ANSI colour (may be empty) and a dim flag for a NAME
// given its Go FileMode.String() form. Go prints 'd' for directories, 'L' for
// symlinks, 'D' for devices, 'p' for named pipes and 'S' for sockets; a regular
// file starts with '-'.
func lsNameStyle(mode, name string) (string, bool) {
	trimmed := strings.TrimRight(name, " ")
	hidden := strings.HasPrefix(trimmed, ".") && trimmed != "." && trimmed != ".."
	if mode == "" {
		return "", hidden
	}
	switch mode[0] {
	case 'd':
		return tui.BrightBlue + tui.Bold, hidden
	case 'L', 'l':
		return tui.BrightCyan, hidden
	case 'D', 'p', 'S':
		return tui.Yellow, hidden
	}
	if strings.Contains(mode, "x") { // executable regular file
		return tui.BrightGreen, hidden
	}
	return "", hidden
}

// colorizePs paints the process list from pkg/command/ps.go. The rascal's own
// row (tagged "  (self)" by markSelfProcess) is shown in gold; rows whose
// process name signatures a known AV/EDR/security product (via the same
// pkg/recon database the `security` command uses) are coloured by risk and
// annotated with the product name.
func colorizePs(output string) string {
	lines := strings.Split(output, "\n")
	for i, line := range lines {
		if line == "" {
			continue
		}
		trimmed := strings.TrimRight(line, " ")
		switch {
		case i == 0 || isPsHeader(trimmed):
			lines[i] = tui.Bold + tui.Gray + line + tui.Reset
		case strings.HasPrefix(strings.TrimSpace(trimmed), "==="): // tasklist separator
			lines[i] = tui.Gray + line + tui.Reset
		case strings.HasSuffix(trimmed, "(self)"):
			lines[i] = tui.BrightYellow + tui.Bold + line + tui.Reset
		default:
			if prod, ok := psSecurityHit(line); ok {
				color := riskColor(prod.RiskLevel)
				tag := "  " + color + "⟵ " + prod.Name + " [" + strings.ToUpper(prod.Type) + "]" + tui.Reset
				lines[i] = color + line + tui.Reset + tag
			}
		}
	}
	return strings.Join(lines, "\n")
}

func isPsHeader(line string) bool {
	if !strings.Contains(line, "PID") {
		return false
	}
	return strings.Contains(line, "COMMAND") || strings.Contains(line, "USER") ||
		strings.Contains(line, "%CPU") || strings.Contains(line, "Image") ||
		strings.Contains(line, "Mem")
}

// psSecurityHit scans a process-list row's tokens against the security-product
// signature database and returns the first match.
func psSecurityHit(line string) (recon.SecurityProduct, bool) {
	for _, tok := range strings.Fields(line) {
		if p, ok := recon.LookupSecurityProduct(tok); ok {
			return p, true
		}
	}
	return recon.SecurityProduct{}, false
}

func riskColor(risk string) string {
	switch risk {
	case "high":
		return tui.BrightRed
	case "medium":
		return tui.Yellow
	default:
		return tui.BrightCyan
	}
}

// ── key/value and env ───────────────────────────────────────────────────────
//
// `info` and `env` are the two commands an operator runs first on a new peer, and
// both printed in one flat colour. Added here AND in the web UI's
// renderKeyValueCli/renderEnvCli at the same time, so the terminal and the browser
// do not start diverging again — that divergence is what made a peer's `ls` come
// back grey in the web UI while the terminal painted it.
//
// The TEXT is never changed, only wrapped in escapes: pkg/command/info.go marks
// Elevated / BOFLoader / Profile / Caps / SelfSHA256 as load-bearing keys that the
// controller and the web UI parse.

var kvLine = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9 _./-]{0,24}):(\s*)(.*)$`)

var hexDigest = regexp.MustCompile(`^(?i)[0-9a-f]{32}$|^(?i)[0-9a-f]{40}$|^(?i)[0-9a-f]{64}$`)

// looksLikeKeyValue is the guard for colourising a command that has no formatter:
// at least three lines, nearly all shaped like a short key plus a colon.
func looksLikeKeyValue(output string) bool {
	var lines, hits int
	for _, l := range strings.Split(output, "\n") {
		if strings.TrimSpace(l) == "" {
			continue
		}
		lines++
		if kvLine.MatchString(l) {
			hits++
		}
	}
	return lines >= 3 && hits >= 3 && hits >= lines-1
}

// kvValueColor picks a colour from what the value IS, so a new info line is
// coloured without editing this function. Elevated is the one key-specific case:
// `true` there means administrative rights on the peer, which is the most
// consequential line in the output and the only one that should shout.
func kvValueColor(key, value string) string {
	if strings.EqualFold(key, "elevated") {
		if value == "true" {
			return tui.BrightRed + tui.Bold
		}
		return tui.Gray
	}
	switch {
	case value == "true":
		return tui.Green
	case value == "false":
		return tui.Gray
	case hexDigest.MatchString(value):
		return tui.Gray // a digest is for copying, not reading
	case strings.HasPrefix(value, "/") || (len(value) > 2 && value[1] == ':' && value[2] == '\\'):
		return tui.Cyan
	}
	if allDigits.MatchString(value) {
		return tui.Blue
	}
	return ""
}

var allDigits = regexp.MustCompile(`^[0-9]+$`)

// colorizeKeyValue dims the key and colours the value by type.
func colorizeKeyValue(output string) string {
	lines := strings.Split(output, "\n")
	for i, line := range lines {
		m := kvLine.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		key, gap, value := m[1], m[2], m[3]
		col := kvValueColor(key, value)
		painted := value
		if col != "" && value != "" {
			painted = col + value + tui.Reset
		}
		lines[i] = tui.Gray + key + ":" + tui.Reset + gap + painted
	}
	return strings.Join(lines, "\n")
}

var envLine = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*)=(.*)$`)

// colorizeEnv colours the NAME of each variable: that is what an operator scans
// for, and the value is often a long path that reads better plain. A PATH-style
// list has its separators dimmed so the entries can be counted at a glance.
func colorizeEnv(output string) string {
	lines := strings.Split(output, "\n")
	for i, line := range lines {
		m := envLine.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		name, value := m[1], m[2]
		switch strings.ToUpper(name) {
		case "PATH", "LD_LIBRARY_PATH", "PYTHONPATH", "CLASSPATH", "GOPATH":
			if strings.Contains(value, ":") {
				value = strings.ReplaceAll(value, ":", tui.Gray+":"+tui.Reset)
			}
		}
		lines[i] = tui.Magenta + name + tui.Reset + tui.Gray + "=" + tui.Reset + value
	}
	return strings.Join(lines, "\n")
}

// ansiEscape matches an SGR colour sequence — the only kind this codebase emits.
var ansiEscape = regexp.MustCompile("\x1b\\[[0-9;]*m")

// stripANSI removes the colour sequences from s.
//
// It exists because `liner` REJECTS any prompt containing a control character
// (PromptWithSuggestion scans for unicode.C and returns ErrInvalidPrompt), and an ANSI
// escape starts with ESC = U+001B, category Cc. The REPL prompt is coloured, so liner
// refused it on the FIRST call and the controller silently dropped to its basic-input
// fallback — which means TAB completion, history and arrow keys never worked in the
// terminal at all. See getPromptPlain in main.go.
func stripANSI(s string) string { return ansiEscape.ReplaceAllString(s, "") }
