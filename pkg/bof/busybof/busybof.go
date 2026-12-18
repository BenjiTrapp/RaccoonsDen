// Package busybof provides an embedded collection of BusyBOF tools — Busybox-style
// Beacon Object Files for *nix post-exploitation. BOFs are embedded at compile time
// for both x86_64 and aarch64 architectures.
//
// Build the BOFs first:
//
//	cd scripts/busybof && make
//
// This populates pkg/bof/busybof/bofs/x64/*.o and pkg/bof/busybof/bofs/arm64/*.o
// which are then embedded into the rascal binary.
package busybof

import (
	"embed"
	"fmt"
	"io/fs"
	"path"
	"runtime"
	"sort"
	"strings"
)

// Embedded BOF object files for both architectures.
// The build script places compiled .o files here before `go build`.
// We embed the entire bofs/ tree and filter at runtime.
//
//go:embed all:bofs
var bofFS embed.FS

// Tool represents a single BusyBOF tool.
type Tool struct {
	Name        string // e.g. "ls", "cat", "grep"
	CommandName string // e.g. "bf-ls", "bf-cat", "bf-grep"
	Description string
}

// Registry of all known BusyBOF tools with their descriptions.
var toolRegistry = map[string]string{
	// File & Directory
	"cat":   "concatenate and print files",
	"cp":    "copy files",
	"diff":  "compare files line by line",
	"find":  "search for files in directory hierarchy",
	"ln":    "create links between files",
	"ls":    "list directory contents",
	"mkdir": "create directories",
	"mv":    "move/rename files",
	"rm":    "remove files or directories",
	"rmdir": "remove empty directories",
	"stat":  "display file status",
	"tar":   "archive files",
	"touch": "change file timestamps",
	"tree":  "list directory tree",

	// Permissions
	"chmod": "change file permissions",
	"chown": "change file owner/group",

	// Text Processing
	"awk":   "pattern scanning and processing",
	"cut":   "cut out selected fields",
	"grep":  "search files for pattern matches",
	"head":  "output first part of files",
	"nl":    "number lines",
	"paste": "merge lines of files",
	"rev":   "reverse lines",
	"sed":   "stream editor (s/old/new/[g])",
	"sort":  "sort lines",
	"tail":  "output last part of files",
	"tr":    "translate characters",
	"uniq":  "filter duplicate lines",
	"wc":    "word, line, byte count",

	// System Info
	"date":     "display date and time",
	"df":       "report filesystem disk space",
	"dmesg":    "print kernel ring buffer",
	"du":       "estimate file space usage",
	"env":      "print environment variables",
	"free":     "display memory usage",
	"groups":   "print group memberships",
	"hostname": "show system hostname",
	"id":       "print user/group IDs",
	"kill":     "send signal to process",
	"lsmod":    "show loaded kernel modules",
	"mount":    "show mounted filesystems",
	"ps":       "report process status",
	"pwd":      "print working directory",
	"sysctl":   "read kernel parameters",
	"uname":    "print system information",
	"uptime":   "show system uptime",
	"whoami":   "print effective user name",

	// Network
	"arp":        "show ARP table",
	"ifconfig":   "show network interfaces",
	"netstat":    "show network connections",
	"nslookup":   "query DNS",
	"ping":       "send ICMP echo (needs CAP_NET_RAW)",
	"route":      "show routing table",
	"traceroute": "trace route to host (needs CAP_NET_RAW)",
	"wget":       "download files (HTTP only)",

	// Data & Encoding
	"base64":    "encode/decode base64",
	"md5sum":    "compute MD5 hash",
	"od":        "octal dump",
	"sha256sum": "compute SHA-256 hash",
	"strings":   "print printable strings",
	"xxd":       "hex dump",

	// Path
	"basename": "strip directory from path",
	"dirname":  "strip filename from path",

	// Misc
	"logger": "write to syslog",
}

// archDir returns the embed directory name for the current runtime architecture.
func archDir() string {
	switch runtime.GOARCH {
	case "arm64":
		return "arm64"
	default:
		return "x64"
	}
}

// GetBOF returns the compiled BOF object file bytes for the given tool name
// on the current architecture. Returns an error if the tool is not found.
func GetBOF(toolName string) ([]byte, error) {
	// Strip "bf-" prefix if present
	name := strings.TrimPrefix(toolName, "bf-")

	arch := archDir()
	objPath := path.Join("bofs", arch, name+".o")

	data, err := bofFS.ReadFile(objPath)
	if err != nil {
		return nil, fmt.Errorf("BOF '%s' not found for %s (%s): %w", name, runtime.GOARCH, objPath, err)
	}
	return data, nil
}

// ListTools returns all available BusyBOF tools that have embedded object files
// for the current architecture.
func ListTools() []Tool {
	arch := archDir()
	dir := path.Join("bofs", arch)

	entries, err := fs.ReadDir(bofFS, dir)
	if err != nil {
		return nil
	}

	var tools []Tool
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".o") {
			continue
		}
		name := strings.TrimSuffix(e.Name(), ".o")
		desc := toolRegistry[name]
		if desc == "" {
			desc = "BusyBOF tool"
		}
		tools = append(tools, Tool{
			Name:        name,
			CommandName: "bf-" + name,
			Description: desc,
		})
	}

	sort.Slice(tools, func(i, j int) bool {
		return tools[i].Name < tools[j].Name
	})
	return tools
}

// HasTool checks if a BOF exists for the given tool name on the current architecture.
func HasTool(toolName string) bool {
	name := strings.TrimPrefix(toolName, "bf-")
	arch := archDir()
	objPath := path.Join("bofs", arch, name+".o")
	_, err := bofFS.ReadFile(objPath)
	return err == nil
}

// ToolDescription returns the description for a tool name, or empty string.
func ToolDescription(toolName string) string {
	name := strings.TrimPrefix(toolName, "bf-")
	return toolRegistry[name]
}
