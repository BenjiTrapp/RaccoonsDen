package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path"
	"strconv"
	"strings"
	"time"

	"internal/sync-mesh/pkg/audit"
	"internal/sync-mesh/pkg/lateral"
	"internal/sync-mesh/pkg/tui"
)

// smbSession is the operator-side SMB session context for the REPL `smb` CLI
// (smbclient-ng-style). No persistent SMB connection is held on the rascal — the
// session merely remembers where/how to dial so each op re-connects through
// pkg/lateral (peer target) or directly (controller target). The secret lives in
// memory only and is never written to the audit log or echoed.
type smbSession struct {
	node   string // peer ID, or controllerFSNode ("__controller__") for a direct operator-host dial
	host   string
	port   int
	user   string
	secret string // plaintext password, 32-hex NT hash (PtH), or "-" for a null session
	domain string
	via    string // --via hop CSV (peer target only)
	scope  string // engagement scope CSV for write/destructive ops (default-deny once set)
	share  string // current share ("use")
	cwd    string // current directory within the share
}

// smbSess is the single active SMB session (guarded by mu). smbclient-ng supports
// multiple; we keep one for now and surface that as a documented limitation.
var smbSess *smbSession

// dispatchSMB is the REPL entry point for the `smb` command. It handles session
// verbs (connect/close/sessions/use/pwd/cd) locally and resolves the current
// session for the op verbs (shares/ls/stat/cat/tree/sizeof/get/put/mkdir/rm/
// rmdir/mv/info).
func dispatchSMB(args []string) {
	if len(args) == 0 {
		printSMBUsage()
		return
	}
	sub := strings.ToLower(args[0])
	rest := args[1:]

	switch sub {
	case "connect", "open":
		smbConnectREPL(rest)
		return
	case "sessions", "session", "status":
		smbShowSession()
		return
	case "close", "disconnect":
		mu.Lock()
		smbSess = nil
		mu.Unlock()
		fmt.Println(tui.Ok("SMB session closed"))
		return
	case "use":
		if len(rest) < 1 {
			fmt.Println(tui.Warn("usage: smb use <share>"))
			return
		}
		mu.Lock()
		if smbSess != nil {
			smbSess.share = rest[0]
			smbSess.cwd = ""
		}
		s := smbSess
		mu.Unlock()
		if s == nil {
			fmt.Println(tui.Warn("no SMB session — " + tui.Cmd("smb connect …") + tui.Yellow + " first"))
			return
		}
		fmt.Printf("  %s→%s using share %s%s%s\n", tui.Green, tui.Reset, tui.Cyan, rest[0], tui.Reset)
		return
	case "pwd":
		s := smbSnapshot()
		if s == nil {
			fmt.Println(tui.Warn("no SMB session"))
			return
		}
		fmt.Printf("  \\\\%s\\%s\\%s\n", s.host, s.share, strings.ReplaceAll(s.cwd, "/", "\\"))
		return
	case "cd":
		smbChdir(rest)
		return
	}

	// Op verbs need an active session.
	s := smbSnapshot()
	if s == nil {
		fmt.Println(tui.Warn("no SMB session — " + tui.Cmd("smb connect <node> <host> <user> <secret>") + tui.Yellow + " first"))
		return
	}

	switch sub {
	case "shares", "info", "ls", "stat", "cat", "tree", "sizeof", "get", "put", "mkdir", "rm", "rmdir", "mv":
		smbRunOp(s, sub, rest)
	default:
		fmt.Printf("  %sunknown smb subcommand %q%s\n", tui.Yellow, sub, tui.Reset)
		printSMBUsage()
	}
}

// smbSnapshot returns a copy of the current session under the lock, or nil.
func smbSnapshot() *smbSession {
	mu.RLock()
	defer mu.RUnlock()
	if smbSess == nil {
		return nil
	}
	cp := *smbSess
	return &cp
}

// smbConnectREPL opens a session: smb connect <node> <host[:port]> <user> <secret|-|-env> [--domain D] [--via P] [--scope S]
func smbConnectREPL(args []string) {
	if len(args) < 4 {
		fmt.Printf("  %sUsage:%s smb connect %s<node|%s> <host[:port]> <user> <pass|nthash|-|-env>%s\n",
			tui.Yellow, tui.Reset, tui.Dim, controllerFSNode, tui.Reset)
		fmt.Printf("  %s      [--domain D] [--via PEER[,PEER...]] [--scope CIDR,HOST,...]%s\n", tui.Gray, tui.Reset)
		fmt.Printf("  %s<node> is a selected/known peer ID (SMB dialled from that rascal, --via aware),%s\n", tui.Gray, tui.Reset)
		fmt.Printf("  %sor %s for a direct dial from the operator host (egresses from your IP; no --via).%s\n", tui.Gray, controllerFSNode, tui.Reset)
		fmt.Printf("  %s-env sources the secret from $RD_SMB_CRED (off argv/history). Secret never hits the audit log.%s\n", tui.Gray, tui.Reset)
		return
	}
	node, hostSpec, user, secret := args[0], args[1], args[2], args[3]
	if secret == "-env" {
		secret = os.Getenv("RD_SMB_CRED")
		if secret == "" {
			fmt.Println(tui.Err("RD_SMB_CRED not set (needed for -env)"))
			return
		}
	}
	host, port := splitHostPortDefault(hostSpec, 445)

	sess := &smbSession{node: node, host: host, port: port, user: user, secret: secret}
	rest := args[4:]
	for i := 0; i < len(rest); i++ {
		switch rest[i] {
		case "--domain":
			if i+1 < len(rest) {
				i++
				sess.domain = rest[i]
			}
		case "--via":
			if i+1 < len(rest) {
				i++
				sess.via = rest[i]
			}
		case "--scope":
			if i+1 < len(rest) {
				i++
				sess.scope = rest[i]
			}
		default:
			fmt.Printf("  %sunknown flag %q%s\n", tui.Yellow, rest[i], tui.Reset)
			return
		}
	}
	if sess.node == controllerFSNode && sess.via != "" {
		fmt.Println(tui.Warn("--via is ignored for a controller-local dial (no mesh node); connecting directly"))
		sess.via = ""
	}

	// Probe the connection (authenticate + enumerate shares) before storing it.
	fmt.Printf("  %s⟳%s connecting to %s%s%s as %s%s%s...\n", tui.Yellow, tui.Reset, tui.Cyan, host, tui.Reset, tui.Cyan, user, tui.Reset)
	raw, err := smbExec(sess, "info", nil)
	if err != nil {
		fmt.Println(tui.Err("connect failed: " + err.Error()))
		return
	}
	// A rascal/lateral error comes back as an "error: …" string, not JSON.
	if strings.HasPrefix(strings.TrimSpace(raw), "error:") {
		fmt.Println(tui.Err(strings.TrimSpace(raw)))
		return
	}
	mu.Lock()
	smbSess = sess
	mu.Unlock()
	if auditLog != nil {
		where := sess.node
		if where == controllerFSNode {
			where = "operator-host"
		}
		auditLog.Log(audit.EventCommandSent, where, fmt.Sprintf("smb connect %s %s (user=%s)", sess.host, "***", sess.user), "")
	}
	fmt.Println(tui.Ok(fmt.Sprintf("connected to %s (via %s)", host, smbNodeLabel(sess.node))))
	printSMBResults(raw)
}

// smbChdir changes the session cwd within the current share, honouring "..".
func smbChdir(args []string) {
	mu.Lock()
	defer mu.Unlock()
	if smbSess == nil {
		fmt.Println(tui.Warn("no SMB session"))
		return
	}
	if len(args) < 1 || args[0] == "\\" || args[0] == "/" {
		smbSess.cwd = ""
		return
	}
	target := strings.ReplaceAll(args[0], "\\", "/")
	var cur string
	if strings.HasPrefix(target, "/") {
		cur = strings.TrimLeft(target, "/") // absolute within share
	} else {
		cur = path.Join(smbSess.cwd, target)
	}
	cur = path.Clean(cur)
	if cur == "." || cur == "/" {
		cur = ""
	}
	smbSess.cwd = strings.TrimPrefix(cur, "/")
}

// smbRunOp resolves paths against the session and executes an op verb, either by
// relaying to the peer rascal or dialling directly for a controller-local target.
func smbRunOp(s *smbSession, op string, args []string) {
	if op != "shares" && op != "info" && s.share == "" {
		fmt.Println(tui.Warn("no share selected — " + tui.Cmd("smb use <share>") + tui.Yellow + " (see " + tui.Cmd("smb shares") + tui.Yellow + ")"))
		return
	}

	// Build op-specific flags, resolving relative paths against cwd.
	flags := []string{}
	switch op {
	case "shares", "info":
		// no path
	case "ls", "tree", "sizeof":
		dir := s.cwd
		if len(args) >= 1 {
			dir = smbResolve(s.cwd, args[0])
		}
		flags = append(flags, "--share", s.share)
		if dir != "" {
			flags = append(flags, "--path", dir)
		}
	case "stat", "cat", "rm":
		if len(args) < 1 {
			fmt.Println(tui.Warn("usage: smb " + op + " <path>"))
			return
		}
		flags = append(flags, "--share", s.share, "--path", smbResolve(s.cwd, args[0]))
	case "rmdir":
		if len(args) < 1 {
			fmt.Println(tui.Warn("usage: smb rmdir <dir> [--recursive]"))
			return
		}
		flags = append(flags, "--share", s.share, "--path", smbResolve(s.cwd, args[0]))
		for _, a := range args[1:] {
			if a == "--recursive" || a == "-r" {
				flags = append(flags, "--recursive")
			}
		}
	case "mkdir":
		if len(args) < 1 {
			fmt.Println(tui.Warn("usage: smb mkdir <dir>"))
			return
		}
		flags = append(flags, "--share", s.share, "--path", smbResolve(s.cwd, args[0]))
	case "mv":
		if len(args) < 2 {
			fmt.Println(tui.Warn("usage: smb mv <old> <new>"))
			return
		}
		flags = append(flags, "--share", s.share, "--path", smbResolve(s.cwd, args[0]), "--dest", smbResolve(s.cwd, args[1]))
	case "get":
		if len(args) < 2 {
			fmt.Println(tui.Warn("usage: smb get <remote> <local>"))
			return
		}
		flags = append(flags, "--share", s.share, "--path", smbResolve(s.cwd, args[0]), "--local", args[1])
	case "put":
		if len(args) < 2 {
			fmt.Println(tui.Warn("usage: smb put <local> <remote>"))
			return
		}
		flags = append(flags, "--share", s.share, "--path", smbResolve(s.cwd, args[1]), "--local", args[0])
	}

	raw, err := smbExec(s, op, flags)
	if err != nil {
		fmt.Println(tui.Err(err.Error()))
		return
	}
	printSMBResults(raw)
}

// smbResolve joins a user-supplied path against cwd, honouring an absolute
// (leading /) path and normalising separators.
func smbResolve(cwd, p string) string {
	p = strings.ReplaceAll(p, "\\", "/")
	var joined string
	if strings.HasPrefix(p, "/") {
		joined = strings.TrimLeft(p, "/")
	} else {
		joined = path.Join(cwd, p)
	}
	joined = path.Clean(joined)
	if joined == "." {
		return ""
	}
	return joined
}

// smbExec runs a single SMB op. For a peer target it relays `smb <op> <host>
// <user> <secret> <flags>` over IPC and waits; for the controller-local sentinel
// it dials directly via pkg/lateral and returns the same JSON envelope shape.
func smbExec(s *smbSession, op string, flags []string) (string, error) {
	if s.node == controllerFSNode {
		return smbExecLocal(s, op, flags)
	}

	// Peer relay. Assemble the argv the rascal `smb` command parses.
	argv := []string{op, smbHostArg(s), s.user, s.secretArg()}
	if s.domain != "" {
		argv = append(argv, "--domain", s.domain)
	}
	if s.via != "" {
		argv = append(argv, "--via", s.via)
	}
	if s.scope != "" {
		argv = append(argv, "--scope", s.scope)
	}
	argv = append(argv, flags...)

	// Audit with the secret redacted (4th token).
	if auditLog != nil {
		redacted := append([]string(nil), argv...)
		if len(redacted) >= 4 {
			redacted[3] = "***"
		}
		auditLog.Log(audit.EventCommandSent, s.node, "smb "+strings.Join(redacted, " "), "")
	}

	cmdID, err := client.Send("send", s.node, "smb "+strings.Join(argv, " "))
	if err != nil {
		return "", err
	}
	if cmdID == "" {
		return "", fmt.Errorf("no command id returned")
	}
	timeout := 120 * time.Second
	if op == "get" || op == "put" || op == "tree" {
		timeout = 300 * time.Second
	}
	resp, err := client.WaitAsync(cmdID, timeout)
	if err != nil {
		if err.Error() == "timeout" {
			return "", fmt.Errorf("sent (id %s); results will appear asynchronously", cmdID)
		}
		return "", err
	}
	return resp, nil
}

// smbExecLocal runs the op directly from the operator host via pkg/lateral (the
// __controller__ target). --via is unavailable here; get/put stream to/from an
// operator-local path.
func smbExecLocal(s *smbSession, op string, flags []string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	pass, hash := lateral.ParseSMBSecret(s.secret)
	creds := lateral.SMBCreds{User: s.user, Password: pass, Hash: hash, Domain: s.domain}

	// Parse the flags we assembled (--share/--path/--dest/--local/--recursive).
	fv := map[string]string{}
	recursive := false
	for i := 0; i < len(flags); i++ {
		switch flags[i] {
		case "--recursive":
			recursive = true
		case "--share", "--path", "--dest", "--local":
			if i+1 < len(flags) {
				fv[flags[i]] = flags[i+1]
				i++
			}
		}
	}
	share, p, dest, local := fv["--share"], fv["--path"], fv["--dest"], fv["--local"]

	guard, warn, gerr := smbScopeGuardLocal(s.scope)
	if gerr != nil {
		return "", gerr
	}

	res := smbLocalResult{Host: s.host, Action: op, Warning: warn}
	switch op {
	case "shares", "info":
		names, err := lateral.SMBEnumShares(ctx, s.host, s.port, creds)
		if err != nil {
			return "", err
		}
		res.Shares = names
		if op == "info" {
			res.Message = fmt.Sprintf("authenticated to %s as %s; %d share(s)", s.host, s.user, len(names))
		}
	case "ls":
		entries, err := lateral.SMBList(ctx, s.host, s.port, creds, share, p)
		if err != nil {
			return "", err
		}
		res.Entries = entries
	case "tree":
		entries, err := lateral.SMBSearch(ctx, s.host, s.port, creds, lateral.SearchOptions{Shares: []string{share}, MaxDepth: 6, MaxHits: 2000})
		if err != nil {
			return "", err
		}
		res.Entries = entries
	case "stat":
		e, err := lateral.SMBStat(ctx, s.host, s.port, creds, share, p)
		if err != nil {
			return "", err
		}
		res.Stat = &e
	case "cat":
		content, err := lateral.SMBCat(ctx, s.host, s.port, creds, share, p, 64*1024)
		if err != nil {
			return "", err
		}
		res.Content = content
	case "sizeof":
		total, files, err := lateral.SMBDirSize(ctx, s.host, s.port, creds, share, p)
		if err != nil {
			return "", err
		}
		res.Bytes, res.Files = total, files
	case "get":
		n, err := smbLocalGet(ctx, s, creds, share, p, local)
		if err != nil {
			return "", err
		}
		res.Bytes = n
		res.Message = fmt.Sprintf("wrote %d bytes to %s", n, local)
	case "put":
		n, err := smbLocalPut(ctx, s, creds, share, p, local, guard)
		if err != nil {
			return "", err
		}
		res.Bytes = n
		res.Message = fmt.Sprintf("wrote %d bytes to %s\\%s", n, share, p)
	case "mkdir":
		if err := lateral.SMBMkdir(ctx, s.host, s.port, creds, share, p, guard); err != nil {
			return "", err
		}
		res.Message = "created " + share + "\\" + p
	case "rm":
		if err := lateral.SMBRemove(ctx, s.host, s.port, creds, share, p, guard); err != nil {
			return "", err
		}
		res.Message = "removed " + share + "\\" + p
	case "rmdir":
		if err := lateral.SMBRemoveDir(ctx, s.host, s.port, creds, share, p, recursive, guard); err != nil {
			return "", err
		}
		res.Message = "removed dir " + share + "\\" + p
	case "mv":
		if err := lateral.SMBRename(ctx, s.host, s.port, creds, share, p, dest, guard); err != nil {
			return "", err
		}
		res.Message = "renamed " + share + "\\" + p + " -> " + dest
	default:
		return "", fmt.Errorf("unknown op %q", op)
	}

	// Audit (secret redacted; we never included it in the local path).
	if auditLog != nil {
		detail := op
		if share != "" {
			detail += " " + share + "\\" + p
		}
		auditLog.Log(audit.EventCommandSent, "operator-host", "smb "+detail, "")
	}
	out, _ := json.Marshal(res)
	return string(out), nil
}

// smbLocalGet streams an SMB file to a local operator path (controller target).
func smbLocalGet(ctx context.Context, s *smbSession, creds lateral.SMBCreds, share, remote, local string) (int64, error) {
	ra, size, closeFn, err := lateral.SMBOpenReaderAt(ctx, s.host, s.port, creds, share, remote)
	if err != nil {
		return 0, err
	}
	defer closeFn()
	f, err := os.Create(local)
	if err != nil {
		return 0, fmt.Errorf("create local %s: %w", local, err)
	}
	defer f.Close()
	return io.Copy(f, io.NewSectionReader(ra, 0, size))
}

// smbLocalPut streams a local operator file into SMB (controller target).
func smbLocalPut(ctx context.Context, s *smbSession, creds lateral.SMBCreds, share, remote, local string, guard *lateral.ScopeGuard) (int64, error) {
	f, err := os.Open(local)
	if err != nil {
		return 0, fmt.Errorf("open local %s: %w", local, err)
	}
	defer f.Close()
	return lateral.SMBPut(ctx, s.host, s.port, creds, share, remote, f, guard)
}

// smbScopeGuardLocal mirrors smbScopeGuard (pkg/command) for the controller-local
// path: empty scope → nil guard + warning; a set scope → default-deny guard.
func smbScopeGuardLocal(scopeCSV string) (*lateral.ScopeGuard, string, error) {
	scopeCSV = strings.TrimSpace(scopeCSV)
	if scopeCSV == "" {
		return nil, "no engagement scope set — write/destructive SMB op ran unguarded (set --scope on connect)", nil
	}
	var entries []string
	for _, e := range strings.Split(scopeCSV, ",") {
		if e = strings.TrimSpace(e); e != "" {
			entries = append(entries, e)
		}
	}
	g, err := lateral.NewScopeGuard(entries)
	if err != nil {
		return nil, "", err
	}
	return g, "", nil
}

// smbLocalResult mirrors pkg/command.smbResult so the controller-local path
// renders through the same printSMBResults.
type smbLocalResult struct {
	Host    string               `json:"host"`
	Action  string               `json:"action"`
	Shares  []string             `json:"shares,omitempty"`
	Entries []lateral.ShareEntry `json:"entries,omitempty"`
	Stat    *lateral.ShareEntry  `json:"stat,omitempty"`
	Content string               `json:"content,omitempty"`
	Bytes   int64                `json:"bytes,omitempty"`
	Files   int                  `json:"files,omitempty"`
	Message string               `json:"message,omitempty"`
	Warning string               `json:"warning,omitempty"`
}

func (s *smbSession) secretArg() string {
	if s.secret == "" {
		return "-"
	}
	return s.secret
}

// smbHostArg returns host or host:port for the rascal argv.
func smbHostArg(s *smbSession) string {
	if s.port != 0 && s.port != 445 {
		return s.host + ":" + strconv.Itoa(s.port)
	}
	return s.host
}

func smbNodeLabel(node string) string {
	if node == controllerFSNode {
		return "operator-host"
	}
	return tui.Peer(node)
}

// splitHostPortDefault splits "host:port"; a missing/invalid port yields def.
func splitHostPortDefault(hp string, def int) (string, int) {
	i := strings.LastIndex(hp, ":")
	if i < 0 || (strings.Count(hp, ":") > 1 && !strings.HasPrefix(hp, "[")) {
		return strings.Trim(hp, "[]"), def
	}
	p, err := strconv.Atoi(hp[i+1:])
	if err != nil || p <= 0 || p > 65535 {
		return strings.Trim(hp, "[]"), def
	}
	return strings.Trim(hp[:i], "[]"), p
}

func smbShowSession() {
	s := smbSnapshot()
	if s == nil {
		fmt.Println(tui.Warn("no active SMB session"))
		return
	}
	r := tui.Reset
	fmt.Printf("\n  %sSMB SESSION%s\n", tui.BrightWhite, r)
	fmt.Printf("    node    %s%s%s\n", tui.Cyan, smbNodeLabel(s.node), r)
	fmt.Printf("    host    %s%s:%d%s\n", tui.Cyan, s.host, s.port, r)
	fmt.Printf("    user    %s%s%s\n", tui.Cyan, s.user, r)
	if s.domain != "" {
		fmt.Printf("    domain  %s%s%s\n", tui.Cyan, s.domain, r)
	}
	if s.via != "" {
		fmt.Printf("    via     %s%s%s\n", tui.Cyan, s.via, r)
	}
	scope := s.scope
	if scope == "" {
		scope = tui.Yellow + "(unset — write ops run unguarded)" + r
	}
	fmt.Printf("    scope   %s\n", scope)
	fmt.Printf("    share   %s%s%s\n", tui.Cyan, orDash(s.share), r)
	fmt.Printf("    cwd     %s\\%s%s\n\n", tui.Cyan, strings.ReplaceAll(s.cwd, "/", "\\"), r)
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// printSMBResults renders a pkg/command.smbResult / smbLocalResult JSON envelope.
func printSMBResults(raw string) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return
	}
	if trimmed[0] != '{' {
		fmt.Println(trimmed) // error string / async notice / plain text
		return
	}
	var res struct {
		Host    string `json:"host"`
		Action  string `json:"action"`
		Shares  []string
		Entries []struct {
			Share string `json:"share"`
			Path  string `json:"path"`
			Size  int64  `json:"size"`
			IsDir bool   `json:"dir"`
		} `json:"entries"`
		Stat *struct {
			Path  string `json:"path"`
			Size  int64  `json:"size"`
			IsDir bool   `json:"dir"`
		} `json:"stat"`
		Content string `json:"content"`
		File    *struct {
			Path string `json:"path"`
			Size int    `json:"size"`
			Data string `json:"data"`
		} `json:"file"`
		Bytes   int64  `json:"bytes"`
		Files   int    `json:"files"`
		Message string `json:"message"`
		Warning string `json:"warning"`
	}
	if err := json.Unmarshal([]byte(trimmed), &res); err != nil {
		fmt.Println(trimmed)
		return
	}
	box, r := tui.Gray, tui.Reset

	switch {
	case len(res.Shares) > 0:
		fmt.Printf("\n  %s%s%s — %s%d%s share(s) on %s%s%s\n", tui.BrightWhite, "SMB SHARES", r, tui.BrightGreen, len(res.Shares), r, tui.Cyan, res.Host, r)
		for _, sh := range res.Shares {
			fmt.Printf("    %s•%s %s\n", box, r, sh)
		}
	case len(res.Entries) > 0:
		files, dirs := 0, 0
		for _, e := range res.Entries {
			if e.IsDir {
				dirs++
			} else {
				files++
			}
		}
		fmt.Printf("\n  %s%s%s — %s%d%s file(s), %s%d%s dir(s) on %s%s%s\n", tui.BrightWhite, strings.ToUpper(res.Action), r, tui.BrightGreen, files, r, tui.Yellow, dirs, r, tui.Cyan, res.Host, r)
		for _, e := range res.Entries {
			kind, size := tui.BrightCyan+"FILE"+r, fmt.Sprintf("%d", e.Size)
			if e.IsDir {
				kind, size = tui.Yellow+"DIR "+r, "-"
			}
			fmt.Printf("    %s[%s]%s %s\\%s  %s(%s)%s\n", box, kind, r, e.Share, e.Path, tui.Dim, size, r)
		}
	case res.Stat != nil:
		kind := "file"
		if res.Stat.IsDir {
			kind = "dir"
		}
		fmt.Printf("\n  %sSTAT%s %s  %s%s%s  %d bytes\n", tui.BrightWhite, r, res.Stat.Path, tui.Dim, kind, r, res.Stat.Size)
	case res.Content != "":
		fmt.Printf("\n  %s── %s (%d bytes preview) ──%s\n", box, res.Action, len(res.Content), r)
		fmt.Println(res.Content)
	case res.File != nil:
		if data, err := base64.StdEncoding.DecodeString(res.File.Data); err == nil {
			fmt.Printf("\n  %s── %s (%d bytes) ──%s\n", box, res.File.Path, res.File.Size, r)
			fmt.Println(string(data))
		} else {
			fmt.Printf("\n  %s✓%s got %s%s%s (%d bytes; base64 in raw result)\n", tui.Green, r, tui.Cyan, res.File.Path, r, res.File.Size)
		}
	case res.Action == "sizeof":
		fmt.Printf("\n  %sSIZEOF%s %s%d%s bytes across %s%d%s file(s) on %s%s%s\n", tui.BrightWhite, r, tui.BrightGreen, res.Bytes, r, tui.Yellow, res.Files, r, tui.Cyan, res.Host, r)
	case res.Message != "":
		fmt.Printf("\n  %s✓%s %s\n", tui.Green, r, res.Message)
	default:
		fmt.Printf("\n  %s(no output)%s\n", box, r)
	}
	if res.Warning != "" {
		fmt.Printf("  %s⚠ %s%s\n", tui.Yellow, res.Warning, r)
	}
	fmt.Println()
}

func printSMBUsage() {
	r := tui.Reset
	fmt.Printf("\n  %sSMB client%s (smbclient-style stateful session)\n", tui.BrightWhite, r)
	fmt.Printf("    %ssmb connect <node|%s> <host[:port]> <user> <pass|nthash|-|-env> [--domain D] [--via P] [--scope S]%s\n", tui.Gray, controllerFSNode, r)
	fmt.Printf("    %ssmb sessions | close%s\n", tui.Gray, r)
	fmt.Printf("    %ssmb shares | use <share> | pwd | cd <dir> | ls [dir] | tree [dir] | sizeof [dir]%s\n", tui.Gray, r)
	fmt.Printf("    %ssmb stat <p> | cat <p> | get <remote> <local> | put <local> <remote>%s\n", tui.Gray, r)
	fmt.Printf("    %ssmb mkdir <d> | rm <f> | rmdir <d> [--recursive] | mv <old> <new> | info%s\n", tui.Gray, r)
	fmt.Printf("  %sNTLMv2 + pass-the-hash only (no Kerberos). Write/destructive ops are scope-gated (default-deny once --scope set).%s\n", tui.Dim, r)
	fmt.Printf("  %sSecret rides the encrypted channel only — never in the audit log or on argv. Use -env ($RD_SMB_CRED).%s\n\n", tui.Dim, r)
}
