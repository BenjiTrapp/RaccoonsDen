package tui

import "fmt"

const (
	Reset   = "\033[0m"
	Bold    = "\033[1m"
	Dim     = "\033[2m"
	Italic  = "\033[3m"
	Underln = "\033[4m"

	Red     = "\033[31m"
	Green   = "\033[32m"
	Yellow  = "\033[33m"
	Blue    = "\033[34m"
	Magenta = "\033[35m"
	Cyan    = "\033[36m"
	White   = "\033[37m"
	Gray    = "\033[90m"

	BrightRed     = "\033[91m"
	BrightGreen   = "\033[92m"
	BrightYellow  = "\033[93m"
	BrightBlue    = "\033[94m"
	BrightMagenta = "\033[95m"
	BrightCyan    = "\033[96m"
	BrightWhite   = "\033[97m"

	BgRed   = "\033[41m"
	BgGreen = "\033[42m"
	BgBlue  = "\033[44m"
	BgCyan  = "\033[46m"
)

func C(color, text string) string {
	return color + text + Reset
}

func Tag(label, color string) string {
	return color + Bold + "[" + label + "]" + Reset
}

func Ok(text string) string {
	return Green + "✓ " + text + Reset
}

func Err(text string) string {
	return Red + "✗ " + text + Reset
}

func Warn(text string) string {
	return Yellow + "⚠ " + text + Reset
}

func Info(text string) string {
	return Cyan + "· " + text + Reset
}

func Peer(id string) string {
	if len(id) > 16 {
		return BrightCyan + id[:16] + Dim + id[16:] + Reset
	}
	return BrightCyan + id + Reset
}

func Cmd(name string) string {
	return BrightCyan + name + Reset
}

func Desc(text string) string {
	return Gray + text + Reset
}

func Header(text string) string {
	return Bold + BrightWhite + text + Reset
}

// sectionRule is the rule drawn either side of a section heading.
//
// IT IS BUILT BY REPEATING THE CHARACTER, not by slicing a longer string, and
// that is the whole fix. The previous version sliced a literal with `line[:10]`
// — and a Go string slices by BYTES, while `─` (U+2500) is THREE of them. Ten
// bytes is therefore three complete rules plus ONE BYTE of a fourth: an
// incomplete UTF-8 sequence, emitted by all 22 Section call sites across five
// files, in output an operator reads.
//
// WHAT IT ACTUALLY BROKE, which is how it was found: any downstream tool that
// decodes the output. `scripts/full-live-demo.sh` strips ANSI codes with sed,
// and sed stopped at the first invalid byte with "RE error: illegal byte
// sequence" — TRUNCATING the console transcript at the first section heading and
// silently failing every check that looked at anything after it. The checks
// reported the commands as broken; the commands were fine.
const sectionRule = "──────────"

func Section(text string) string {
	return fmt.Sprintf("\n  %s%s %s %s%s",
		Gray, sectionRule, Bold+BrightWhite+text+Reset, Gray, sectionRule+Reset)
}

func Table(label, value string) string {
	return fmt.Sprintf("  %s%-14s%s %s", Gray, label, Reset, value)
}
