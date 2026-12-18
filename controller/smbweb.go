package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"strconv"
	"strings"
	"time"
)

// smbweb.go wires the /api/smb/* routes that back the SMB Browser web card
// (static/smbbrowser.gohtml). Every route builds a per-request, ephemeral
// *smbSession from the operator-supplied form/query params and reuses the same
// smbExec / smbExecLocal path as the REPL `smb` command (controller/smbrepl.go):
//
//   • a peer target relays `smb <op> <host> <user> <secret> <flags>` over IPC to
//     that rascal (which dials SMB, --via aware) and returns the JSON envelope;
//   • the __controller__ sentinel dials SMB directly from the operator host.
//
// Creds arrive per request and are NEVER logged (smbExec redacts the secret in
// the audit line; the routes below never write it anywhere). The console is
// loopback-only, so the creds stay on localhost. NTLMv2 + pass-the-hash only.

// registerSMBHandlers attaches the SMB Browser JSON API to the console mux.
func registerSMBHandlers(mux *http.ServeMux) {
	// Read/enumerate ops — all GET, all return the smbResult JSON envelope.
	mux.HandleFunc("/api/smb/connect", smbJSONHandler("info"))
	mux.HandleFunc("/api/smb/shares", smbJSONHandler("shares"))
	mux.HandleFunc("/api/smb/ls", smbJSONHandler("ls"))
	mux.HandleFunc("/api/smb/stat", smbJSONHandler("stat"))
	mux.HandleFunc("/api/smb/cat", smbJSONHandler("cat"))
	mux.HandleFunc("/api/smb/tree", smbJSONHandler("tree"))
	mux.HandleFunc("/api/smb/sizeof", smbJSONHandler("sizeof"))

	// Write/destructive ops — scope-gated on the far side (default-deny once a
	// scope is set). POST to keep them off the browser history / referrer.
	mux.HandleFunc("/api/smb/mkdir", smbJSONHandler("mkdir"))
	mux.HandleFunc("/api/smb/rm", smbJSONHandler("rm"))
	mux.HandleFunc("/api/smb/rmdir", smbJSONHandler("rmdir"))
	mux.HandleFunc("/api/smb/mv", smbJSONHandler("mv"))

	// Byte transfer: SMB → browser (get) and browser → SMB (put). Both stage the
	// bytes on the operator daemon's FS (the same shared-FS relay assumption as
	// /api/download and /api/upload) and reuse the /app/file/1.0.0 stream.
	mux.HandleFunc("/api/smb/get", smbGetHandler)
	mux.HandleFunc("/api/smb/put", smbPutHandler)

	// Operator-provided connection presets that drive the card's ⚡ Prefill
	// button. Empty unless the operator seeds them (see smbPrefillsHandler).
	mux.HandleFunc("/api/smb/prefills", smbPrefillsHandler)
}

// smbPreset is one connection template offered by the SMB card's ⚡ Prefill
// button. It is deliberately the same field set as the connect bar.
type smbPreset struct {
	Label       string `json:"label"`
	Node        string `json:"node"`
	Host        string `json:"host"`
	User        string `json:"user"`
	Secret      string `json:"secret"`
	Domain      string `json:"domain,omitempty"`
	Via         string `json:"via,omitempty"`
	Scope       string `json:"scope,omitempty"`
	Autoconnect bool   `json:"autoconnect,omitempty"`
}

// smbPrefillsHandler returns operator-provided SMB connection presets, sourced
// from the RD_SMB_PREFILLS env var (a bare JSON array or a {"entries":[…]}
// object). It is EMPTY by default — the card only reveals the ⚡ Prefill button
// when this returns at least one entry, so nothing appears in a normal build.
// A preset may carry a secret; that is fine here because the console is
// loopback-only and this value is never written to the audit log (like the
// connect creds). Callers keep the node selector fully dynamic: the browser
// only applies preset.node when it matches a live topology peer.
func smbPrefillsHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	entries := []smbPreset{}
	if raw := strings.TrimSpace(os.Getenv("RD_SMB_PREFILLS")); raw != "" {
		if raw[0] == '[' {
			_ = json.Unmarshal([]byte(raw), &entries)
		} else {
			var wrap struct {
				Entries []smbPreset `json:"entries"`
			}
			if json.Unmarshal([]byte(raw), &wrap) == nil {
				entries = wrap.Entries
			}
		}
	}
	if entries == nil {
		entries = []smbPreset{}
	}
	_ = json.NewEncoder(w).Encode(map[string]interface{}{"entries": entries})
}

// smbFormValue reads a parameter from the query string first, then the POST
// form, so the same builder works for GET and POST routes.
func smbFormValue(r *http.Request, key string) string {
	if v := r.URL.Query().Get(key); v != "" {
		return v
	}
	return r.FormValue(key)
}

// newSMBWebSession builds an ephemeral session from request params. It does NOT
// touch the shared REPL session (smbSess) — each web op is independent.
func newSMBWebSession(get func(string) string) (*smbSession, error) {
	node := get("id")
	host := get("host")
	if node == "" || host == "" {
		return nil, fmt.Errorf("missing id or host")
	}
	port := 445
	if p := get("port"); p != "" {
		if n, err := strconv.Atoi(p); err == nil && n > 0 && n < 65536 {
			port = n
		}
	}
	// host may carry an inline :port.
	host, port = splitHostPortDefault(host, port)
	s := &smbSession{
		node:   node,
		host:   host,
		port:   port,
		user:   get("user"),
		secret: get("secret"),
		domain: get("domain"),
		via:    get("via"),
		scope:  get("scope"),
		share:  get("share"),
	}
	// A peer target relays a whitespace-split wire command, so a space in any of
	// these fields would corrupt it — reject up front rather than truncate. The
	// __controller__ path calls pkg/lateral directly and has no such limit.
	if s.node != controllerFSNode {
		for _, f := range []string{s.host, s.user, s.secret, s.via, s.scope, s.share} {
			if strings.ContainsAny(f, " \t") {
				return nil, fmt.Errorf("a connection field contains whitespace, which the mesh command transport cannot represent (use the __controller__ target for such values)")
			}
		}
	}
	return s, nil
}

// smbPathFlags assembles the --share/--path (and optional --recursive/--dest)
// flags for a read/enumerate/manage op from the request.
func smbOpFlags(r *http.Request, op string) ([]string, error) {
	share := smbFormValue(r, "share")
	p := smbFormValue(r, "path")
	dest := smbFormValue(r, "dest")
	var flags []string
	if share != "" {
		flags = append(flags, "--share", share)
	}
	if p != "" {
		flags = append(flags, "--path", p)
	}
	if op == "mv" {
		if dest == "" {
			return nil, fmt.Errorf("mv needs dest")
		}
		flags = append(flags, "--dest", dest)
	}
	if op == "rmdir" && smbFormValue(r, "recursive") == "1" {
		flags = append(flags, "--recursive")
	}
	// Reject whitespace in path fields for a peer relay (see newSMBWebSession).
	if smbFormValue(r, "id") != controllerFSNode {
		for _, f := range []string{share, p, dest} {
			if strings.ContainsAny(f, " \t") {
				return nil, fmt.Errorf("a path field contains whitespace, which the mesh command transport cannot represent")
			}
		}
	}
	return flags, nil
}

// smbJSONHandler returns a handler that runs one SMB op and writes its JSON
// envelope straight through (smbExec already returns pkg/command.smbResult JSON).
func smbJSONHandler(op string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		get := func(k string) string { return smbFormValue(r, k) }
		sess, err := newSMBWebSession(get)
		if err != nil {
			json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}
		flags, err := smbOpFlags(r, op)
		if err != nil {
			json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}
		raw, err := smbExec(sess, op, flags)
		if err != nil {
			json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}
		if strings.TrimSpace(raw) == "" {
			json.NewEncoder(w).Encode(map[string]string{"error": "empty result"})
			return
		}
		// smbExec returns either a JSON envelope or a plain string (async notice).
		if t := strings.TrimSpace(raw); t[0] == '{' {
			io.WriteString(w, t)
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"message": strings.TrimSpace(raw)})
	}
}

// smbGetHandler streams an SMB file down to the browser: it has the target
// (peer or operator host) write the file to an operator-daemon tmp path over the
// same relay the REPL `smb get` uses, then serves those staged bytes as an
// attachment. Mirror of /api/download.
func smbGetHandler(w http.ResponseWriter, r *http.Request) {
	get := func(k string) string { return smbFormValue(r, k) }
	sess, err := newSMBWebSession(get)
	if err != nil {
		http.Error(w, `{"error":"`+jsonEscape(err.Error())+`"}`, 400)
		return
	}
	remote := smbFormValue(r, "path")
	share := smbFormValue(r, "share")
	if remote == "" || share == "" {
		http.Error(w, `{"error":"get needs share and path"}`, 400)
		return
	}
	if sess.node != controllerFSNode && strings.ContainsAny(remote+share, " \t") {
		http.Error(w, `{"error":"path/share contains whitespace, which the mesh transport cannot represent"}`, 400)
		return
	}

	tmpFile := fmt.Sprintf("%s/.smb-get-%d", os.TempDir(), time.Now().UnixNano())
	defer os.Remove(tmpFile)

	// --local is the operator-local destination (alias of --dest on the rascal).
	flags := []string{"--share", share, "--path", remote, "--local", tmpFile}
	if _, err := smbExec(sess, "get", flags); err != nil {
		http.Error(w, `{"error":"`+jsonEscape(err.Error())+`"}`, 502)
		return
	}
	f, err := os.Open(tmpFile)
	if err != nil {
		http.Error(w, `{"error":"transfer produced no file (path missing or unreadable?)"}`, 502)
		return
	}
	defer f.Close()
	info, _ := f.Stat()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+path.Base(remote)+`"`)
	if info != nil {
		w.Header().Set("Content-Length", strconv.FormatInt(info.Size(), 10))
	}
	io.Copy(w, f)
}

// smbPutHandler stages a browser-uploaded file to an operator-daemon tmp path,
// then has the target write it into SMB (scope-gated on the far side). Mirror of
// /api/upload; the remote path = destDir + uploaded base name.
func smbPutHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.Method != http.MethodPost {
		json.NewEncoder(w).Encode(map[string]string{"error": "POST required"})
		return
	}
	if err := r.ParseMultipartForm(64 << 20); err != nil {
		json.NewEncoder(w).Encode(map[string]string{"error": "invalid multipart form: " + err.Error()})
		return
	}
	get := func(k string) string { return smbFormValue(r, k) }
	sess, err := newSMBWebSession(get)
	if err != nil {
		json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	share := smbFormValue(r, "share")
	destDir := smbFormValue(r, "path")
	if share == "" {
		json.NewEncoder(w).Encode(map[string]string{"error": "put needs a share"})
		return
	}
	file, hdr, err := r.FormFile("file")
	if err != nil {
		json.NewEncoder(w).Encode(map[string]string{"error": "missing file: " + err.Error()})
		return
	}
	defer file.Close()

	remotePath := path.Base(hdr.Filename)
	if d := strings.Trim(strings.ReplaceAll(destDir, "\\", "/"), "/"); d != "" {
		remotePath = d + "/" + remotePath
	}
	if sess.node != controllerFSNode && strings.ContainsAny(remotePath+share, " \t") {
		json.NewEncoder(w).Encode(map[string]string{"error": "path/share contains whitespace, which the mesh transport cannot represent"})
		return
	}

	// Stage the bytes on the daemon-local FS; the target fetches this path.
	tmpFile := fmt.Sprintf("%s/.smb-put-%d", os.TempDir(), time.Now().UnixNano())
	out, err := os.Create(tmpFile)
	if err != nil {
		json.NewEncoder(w).Encode(map[string]string{"error": "stage failed: " + err.Error()})
		return
	}
	if _, err := io.Copy(out, file); err != nil {
		out.Close()
		os.Remove(tmpFile)
		json.NewEncoder(w).Encode(map[string]string{"error": "stage write failed: " + err.Error()})
		return
	}
	out.Close()
	defer os.Remove(tmpFile)

	flags := []string{"--share", share, "--path", remotePath, "--local", tmpFile}
	raw, err := smbExec(sess, "put", flags)
	if err != nil {
		json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	if t := strings.TrimSpace(raw); t != "" && t[0] == '{' {
		io.WriteString(w, t)
		return
	}
	json.NewEncoder(w).Encode(map[string]string{"message": strings.TrimSpace(raw)})
}

// jsonEscape minimally escapes a string for inlining into a hand-built JSON
// error body (quotes + backslashes only; error strings never contain controls).
func jsonEscape(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	return strings.ReplaceAll(s, `"`, `\"`)
}
