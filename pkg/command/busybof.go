//go:build !nocap_bof

package command

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"strings"

	"internal/sync-mesh/pkg/bof"
	"internal/sync-mesh/pkg/bof/busybof"
)

// BusyBofCommand executes embedded BusyBOF tools (bf-ls, bf-cat, bf-grep, etc.)
// in-memory via the ELF BOF loader. Supports pipe chaining between BOFs.
type BusyBofCommand struct{}

func NewBusyBofCommand() *BusyBofCommand {
	return &BusyBofCommand{}
}

func (c *BusyBofCommand) Name() string {
	return "busybof"
}

func (c *BusyBofCommand) Description() string {
	return "Execute embedded BusyBOF tools (bf-ls, bf-cat, bf-grep, ...)"
}

// Execute handles:
//   - "busybof list"                    — list available tools
//   - "busybof <tool> [args]"           — run single tool (e.g. "busybof ls -la /tmp")
//   - "busybof <tool> [args] | <tool2>" — pipe chain
func (c *BusyBofCommand) Execute(ctx context.Context, rawArgs string) (string, error) {
	rawArgs = strings.TrimSpace(rawArgs)
	if rawArgs == "" {
		return c.usage(), nil
	}

	// "busybof list" — show available tools
	if rawArgs == "list" {
		return c.listTools(), nil
	}

	// Check if this is a pipe chain
	if strings.Contains(rawArgs, " | ") {
		return c.executePipeChain(ctx, rawArgs)
	}

	// Single tool execution
	return c.executeSingle(ctx, rawArgs, "")
}

func (c *BusyBofCommand) executeSingle(ctx context.Context, rawArgs string, pipeInput string) (string, error) {
	parts := strings.Fields(rawArgs)
	if len(parts) == 0 {
		return "", fmt.Errorf("no tool specified")
	}

	toolName := strings.TrimPrefix(parts[0], "bf-")
	toolArgs := ""
	if len(parts) > 1 {
		toolArgs = strings.Join(parts[1:], " ")
	}

	// Without the cgo ELF loader compiled in, no BOF can run — give the honest
	// reason up front instead of a cryptic "object not found". Unlike `run --bof`
	// there is no pure-Go DirectExec fallback for busybof.
	// The embedded tree is ELF for linux/{amd64,arm64} only — bofs/x64 and
	// bofs/arm64, with no OS dimension. On any other platform the loader would
	// refuse the object with "invalid magic number in record at byte 0x0", which
	// reads like a corrupt download rather than what it is: these objects are for
	// a different operating system.
	if runtime.GOOS != "linux" {
		return "", fmt.Errorf("busybof is linux-only: the embedded objects are ELF "+
			"(bofs/%s/*.o) and this rascal runs %s, whose loader needs its own object "+
			"format. `busybof list` still shows what a Linux rascal would have",
			map[bool]string{true: "arm64", false: "x64"}[runtime.GOARCH == "arm64"], runtime.GOOS)
	}
	if !bof.LoaderActive {
		return "", fmt.Errorf("busybof unavailable: this build has no in-memory ELF loader (built with CGO_ENABLED=0, bof.LoaderActive=false) — run `busybof list` for how to build a cgo-enabled rascal")
	}

	// Load embedded BOF
	objData, err := busybof.GetBOF(toolName)
	if err != nil {
		return "", fmt.Errorf("tool '%s' not available on %s/%s: %w", toolName, runtime.GOOS, runtime.GOARCH, err)
	}

	// Pack arguments for Beacon API
	// BusyBOF tools expect a single string argument via BeaconDataExtract
	args := bof.PackArgs(toolArgs)

	// If we have pipe input, set BOF_PIPE env var to a temp file
	var pipeFile string
	if pipeInput != "" {
		f, err := os.CreateTemp("", ".bofpipe-*")
		if err != nil {
			return "", fmt.Errorf("create pipe temp file: %w", err)
		}
		pipeFile = f.Name()
		defer os.Remove(pipeFile)

		if _, err := f.WriteString(pipeInput); err != nil {
			f.Close()
			return "", fmt.Errorf("write pipe input: %w", err)
		}
		f.Close()

		os.Setenv("BOF_PIPE", pipeFile)
		defer os.Unsetenv("BOF_PIPE")
	} else {
		os.Unsetenv("BOF_PIPE")
	}

	// Run the BOF. The name travels into the execution slot so that if this
	// tool blocks, the NEXT BOF's error says which one is in the way.
	result := bof.RunNamed("busybof bf-"+toolName, objData, "go", args)
	if result.Err != nil {
		return "", fmt.Errorf("bf-%s failed: %w", toolName, result.Err)
	}

	return result.Output, nil
}

func (c *BusyBofCommand) executePipeChain(ctx context.Context, rawArgs string) (string, error) {
	stages := strings.Split(rawArgs, " | ")

	var output string
	for i, stage := range stages {
		stage = strings.TrimSpace(stage)
		if stage == "" {
			continue
		}

		var pipeInput string
		if i > 0 {
			pipeInput = output
		}

		var err error
		output, err = c.executeSingle(ctx, stage, pipeInput)
		if err != nil {
			return "", fmt.Errorf("pipe stage %d (%s): %w", i+1, stage, err)
		}
	}

	return output, nil
}

// unavailableMsg explains, accurately for the current build, why busybof has no
// runnable tools — distinguishing "no cgo loader compiled in" from "loader is
// present but no .o objects were embedded for this arch". The old message
// pointed at `scripts/busybof && make`, a path that does not exist; the real
// build is scripts/build/build-busybof.sh + a cgo-enabled rascal build.
func (c *BusyBofCommand) unavailableMsg() string {
	flag, dir := "--x64", "x64"
	if runtime.GOARCH == "arm64" {
		flag, dir = "--arm64", "arm64"
	}
	if !bof.LoaderActive {
		return fmt.Sprintf(
			"BusyBOF is unavailable on this build (%s/%s): the in-memory ELF BOF loader\n"+
				"is compiled in only with cgo, and this binary was built with CGO_ENABLED=0\n"+
				"(bof.LoaderActive=false). `run --bof` has a pure-Go DirectExec fallback;\n"+
				"busybof does not.\n\n"+
				"To enable it, build a cgo-enabled Linux rascal (one command builds the\n"+
				"BOF objects AND the cgo rascal, using native cross-gcc or zig cc):\n"+
				"       ./scripts/build/build-rascal-cgo.sh          # both arches -> build/rascal-cgo/\n"+
				"  • Docker live demo: re-run it with BUSYBOF=1 (auto-uses cross-gcc or zig).",
			runtime.GOOS, runtime.GOARCH)
	}
	return fmt.Sprintf(
		"No BusyBOF tools embedded for %s/%s (the ELF loader IS compiled in, but no .o\n"+
			"objects are present). Build them (needs native cross-gcc or zig cc):\n"+
			"  ./scripts/build/build-busybof.sh %s   # populates pkg/bof/busybof/bofs/%s/*.o\n"+
			"  # then rebuild this rascal with cgo, or just: ./scripts/build/build-rascal-cgo.sh",
		runtime.GOOS, runtime.GOARCH, flag, dir)
}

func (c *BusyBofCommand) listTools() string {
	tools := busybof.ListTools()
	if !bof.LoaderActive || len(tools) == 0 {
		return c.unavailableMsg()
	}

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("BusyBOF Tools (%d available for %s/%s):\n\n", len(tools), runtime.GOOS, runtime.GOARCH))

	// Group by category
	categories := map[string][]busybof.Tool{
		"File & Dir":      {},
		"Permissions":     {},
		"Text":            {},
		"System":          {},
		"Network":         {},
		"Data & Encoding": {},
		"Path":            {},
		"Misc":            {},
	}

	catMap := map[string]string{
		"cat": "File & Dir", "cp": "File & Dir", "diff": "File & Dir", "find": "File & Dir",
		"ln": "File & Dir", "ls": "File & Dir", "mkdir": "File & Dir", "mv": "File & Dir",
		"rm": "File & Dir", "rmdir": "File & Dir", "stat": "File & Dir", "tar": "File & Dir",
		"touch": "File & Dir", "tree": "File & Dir",
		"chmod": "Permissions", "chown": "Permissions",
		"awk": "Text", "cut": "Text", "grep": "Text", "head": "Text", "nl": "Text",
		"paste": "Text", "rev": "Text", "sed": "Text", "sort": "Text", "tail": "Text",
		"tr": "Text", "uniq": "Text", "wc": "Text",
		"date": "System", "df": "System", "dmesg": "System", "du": "System", "env": "System",
		"free": "System", "groups": "System", "hostname": "System", "id": "System",
		"kill": "System", "lsmod": "System", "mount": "System", "ps": "System", "pwd": "System",
		"sysctl": "System", "uname": "System", "uptime": "System", "whoami": "System",
		"arp": "Network", "ifconfig": "Network", "netstat": "Network", "nslookup": "Network",
		"ping": "Network", "route": "Network", "traceroute": "Network", "wget": "Network",
		"base64": "Data & Encoding", "md5sum": "Data & Encoding", "od": "Data & Encoding",
		"sha256sum": "Data & Encoding", "strings": "Data & Encoding", "xxd": "Data & Encoding",
		"basename": "Path", "dirname": "Path",
		"logger": "Misc",
	}

	for _, t := range tools {
		cat := catMap[t.Name]
		if cat == "" {
			cat = "Misc"
		}
		categories[cat] = append(categories[cat], t)
	}

	order := []string{"File & Dir", "Permissions", "Text", "System", "Network", "Data & Encoding", "Path", "Misc"}
	for _, cat := range order {
		tt := categories[cat]
		if len(tt) == 0 {
			continue
		}
		sb.WriteString(fmt.Sprintf("  [%s]\n", cat))
		for _, t := range tt {
			sb.WriteString(fmt.Sprintf("    %-14s %s\n", t.CommandName, t.Description))
		}
	}

	sb.WriteString("\nUsage: busybof <tool> [args]")
	sb.WriteString("\nPipes:  busybof ls -la /tmp | grep .log | wc")
	return sb.String()
}

func (c *BusyBofCommand) usage() string {
	return `BusyBOF — Busybox-style BOF toolkit for *nix post-exploitation

Usage:
  busybof list                         — list available tools
  busybof <tool> [args]                — run a tool (e.g. busybof ls -la /tmp)
  busybof <t1> [args] | <t2> [args]   — pipe chain

Examples:
  busybof ls -laF /etc
  busybof cat /etc/passwd
  busybof ps
  busybof find /etc -name *.conf | grep password
  busybof env | grep SHELL
  busybof netstat -tlnp`
}
