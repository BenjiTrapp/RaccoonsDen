package main

// Flag completion for the terminal REPL, derived from the per-command help.
//
// WHY DERIVED AND NOT A SECOND TABLE. Before this, exactly one command had flag
// completion — `socks start` — from a hardcoded list of six flags. Every other command
// with a flag surface had none, and the one list that existed was a copy that nobody had
// a reason to keep current.
//
// controller/cmdhelp.go already carries EVERY command's parameters in a structured form,
// and keeping it current is MANDATORY for every new or changed command (CLAUDE.md). Its
// `optional` entries literally are the flags. Deriving completion from it means a new
// flag is completable the moment it is documented, and there is no second list to drift.
//
// (This said "48 commands' parameters" until Guard B-2's hunt measured it at 57. The
// number did no work in the argument above — "every command's parameters" is the
// load-bearing claim and the one cmdHelpRegistry actually holds — so it is deleted
// rather than pinned.)
//
// HONEST LIMIT: a command with no cmdHelp entry has no flag completion. That is visible
// and fixable (write the help entry, which is required anyway) rather than silent.

import (
	"sort"
	"strings"
)

// subcommandTable lists the fixed subcommands a command takes. It lives at package level
// so the web UI's copy of the same table can be compared against it in a test: the two had
// already drifted — the browser could not complete `intercept`, `proxy`, `logtap`,
// `tunnel`, or `armory push|run|serve`, and nothing said so.
//
// Unlike the flags, these cannot be derived from cmdhelp.go: a subcommand is a positional
// word, and the help's `required` entries describe it as "<start|stop|status>" rather than
// enumerating it in a machine-readable way. Deriving it would mean parsing prose, so the
// table stays explicit and a test keeps the two copies equal.
var subcommandTable = map[string][]string{
	"armory":    {"list", "search", "info", "refresh", "exec", "push", "run", "install", "sources", "add", "remove", "serve"},
	"socks":     {"start", "stop", "status"},
	"forward":   {"start", "stop", "status"},
	"intercept": {"start", "stop", "status"},
	"proxy":     {"start", "stop", "status", "ca"},
	"logtap":    {"start", "stop", "status"},
	"hook":      {"start", "stop", "status", "list", "modules", "task", "loot", "payload", "blob"},
	"relay":     {"capture", "socks", "krb", "list", "hashes", "status"},
	"iwa":       {"deploy", "exec", "navigate", "status", "stop"},
	"tunnel":    {"deploy", "revert", "status"},
	"persist":   persistAdvertisedVerbs(),
	"bootstage": {"status", "deploy", "restore"},
	"rly":       {"deliver", "status", "close", "step"},
	"graph":     {"on", "off"},
	"privesc":   {"scan", "exploit"},
	"getsystem": {"detect", "selftest", "run"},
	// Only "list" is a real subcommand. Everything else is a TOOL NAME —
	// `busybof bf-ls /etc`, not `busybof exec bf-ls /etc`. This used to offer
	// "exec", which the rascal then dutifully looked up as a tool and rejected
	// with "tool 'exec' not available on linux/arm64: BOF 'exec' not found" —
	// an error about a missing object for a command that never existed. The
	// tool names themselves are deliberately absent: they depend on the
	// TARGET's architecture, so `busybof list` is the only honest source.
	"busybof": {"list"},
	"bluecheck": {"status", "check", "enable", "disable", "watch", "unwatch", "add", "rm", "interval", "tier", "webhook",
		"on-burn", "rebuild-config", "inventory", "rebuild", "morph", "history"},
	"bc": {"status", "check", "enable", "disable", "watch", "unwatch", "add", "rm", "interval", "tier", "webhook",
		"on-burn", "rebuild-config", "inventory", "rebuild", "morph", "history"},
	"nxc":      {"smb", "ldap", "winrm", "ssh", "mssql", "ftp", "rdp", "wmi", "nfs"},
	"netexec":  {"smb", "ldap", "winrm", "ssh", "mssql", "ftp", "rdp", "wmi", "nfs"},
	"gopacket": {"secretsdump", "getuserspns", "getadusers", "getadcomputers", "findDelegation", "smbclient", "smbexec", "wmiexec", "atexec", "psexec", "ntlmrelayx", "ticketer", "getST", "getTGT", "addcomputer", "rbcd", "dacledit"},
	"gp":       {"secretsdump", "getuserspns", "getadusers", "getadcomputers", "findDelegation", "smbclient", "smbexec", "wmiexec", "atexec", "psexec", "ntlmrelayx", "ticketer", "getST", "getTGT", "addcomputer", "rbcd", "dacledit"},
}

// flagTokens extracts the flag names from one help-argument display form. The forms in
// cmdhelp.go are written for humans, so several shapes occur:
//
//	"--https"                     -> --https
//	"--shell cmd|powershell"      -> --shell
//	"--raw, --no-seal"            -> --raw, --no-seal   (two flags on one line)
//	"--port N"                    -> --port
//	"-path"                       -> -path
//	"<host>"                      -> nothing (a positional, not a flag)
//
// Anything that does not start with '-' is skipped rather than guessed at.
func flagTokens(display string) []string {
	var out []string
	// Split on commas first so "--raw, --no-seal" yields both.
	for _, part := range strings.Split(display, ",") {
		part = strings.TrimSpace(part)
		if part == "" || !strings.HasPrefix(part, "-") {
			continue
		}
		// The flag is the first whitespace-delimited token; the rest is its value hint.
		if i := strings.IndexAny(part, " \t="); i > 0 {
			part = part[:i]
		}
		// Trailing punctuation from prose ("--foo." / "--foo:").
		part = strings.TrimRight(part, ".:;")
		if part == "-" || part == "--" {
			continue
		}
		out = append(out, part)
	}
	return out
}

// flagsForCommand returns the sorted, de-duplicated flags a command documents. Both
// required and optional are scanned: a few commands document a mandatory flag (the
// Kerberos form of `winrm`, for instance), and a flag an operator MUST pass is the last
// one that should be missing from completion.
func flagsForCommand(cmd string) []string {
	e, ok := cmdHelpRegistry[strings.ToLower(cmd)]
	if !ok {
		return nil
	}
	seen := map[string]bool{}
	for _, list := range [][]helpArg{e.required, e.optional} {
		for _, a := range list {
			for _, f := range flagTokens(a.name) {
				seen[f] = true
			}
		}
	}
	if len(seen) == 0 {
		return nil
	}
	out := make([]string, 0, len(seen))
	for f := range seen {
		out = append(out, f)
	}
	sort.Strings(out)
	return out
}

// completeFlag completes a flag for the command on the line. input is the raw line and
// words its fields; the caller has already established that the last word is being
// typed (no trailing space) and starts with '-'.
//
// It returns full replacement lines, which is the contract liner's completer expects.
func completeFlag(input string, words []string) []string {
	if len(words) < 2 {
		return nil
	}
	prefix := words[len(words)-1]
	flags := flagsForCommand(words[0])
	if len(flags) == 0 {
		return nil
	}
	// Flags already on the line are not offered again — repeating one is never what the
	// operator meant, and it keeps a long list short as they build the command up.
	used := map[string]bool{}
	for _, w := range words[1 : len(words)-1] {
		used[w] = true
	}
	head := strings.Join(words[:len(words)-1], " ")
	var matches []string
	for _, f := range flags {
		if used[f] || !strings.HasPrefix(f, prefix) {
			continue
		}
		matches = append(matches, head+" "+f)
	}
	return matches
}
