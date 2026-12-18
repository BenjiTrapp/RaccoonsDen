package server

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html/template"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"internal/sync-mesh/pkg/tlsview/auth"
	"internal/sync-mesh/pkg/tlsview/rules"
	"internal/sync-mesh/pkg/tlsview/store"
	"internal/sync-mesh/pkg/tlsview/wire"
)

type API struct {
	store *store.Store
	rules *rules.Set
	hub   *AgentHub
	auth  *auth.Guard
	ui    fs.FS
	// shutdown asks the process to stop gracefully. It exists because a
	// detached process on Windows cannot be signalled: there is no window to
	// close and no SIGTERM to deliver, so taskkill is the only alternative and
	// that drops in-flight requests and event streams. Authenticated, like
	// everything else here.
	shutdown func()
}

func NewAPI(st *store.Store, rs *rules.Set, hub *AgentHub, g *auth.Guard,
	ui fs.FS, shutdown func()) *API {
	return &API{store: st, rules: rs, hub: hub, auth: g, ui: ui, shutdown: shutdown}
}

func (a *API) Handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /api/sessions", a.getSessions)
	mux.HandleFunc("GET /api/rows", a.getRows)
	mux.HandleFunc("GET /api/capture/{seq}", a.getCapture)
	mux.HandleFunc("POST /api/clear", a.postClear)
	mux.HandleFunc("GET /api/rules", a.getRules)
	mux.HandleFunc("POST /api/rules", a.postRule)
	mux.HandleFunc("DELETE /api/rules/{id}", a.deleteRule)
	mux.HandleFunc("GET /api/intercept", a.getHeld)
	mux.HandleFunc("POST /api/resolve", a.postResolve)
	mux.HandleFunc("POST /api/replay", a.postReplay)
	mux.HandleFunc("GET /api/events", a.events)
	mux.HandleFunc("GET /api/status", a.getStatus)
	mux.HandleFunc("POST /api/shutdown", a.postShutdown)
	mux.HandleFunc("POST /api/auth", a.postAuth)
	mux.Handle("/", http.FileServer(http.FS(a.ui)))

	return a.guard(mux)
}

// guard rejects cross-origin and non-loopback requests, and enforces the shared
// secret. The viewer exposes decrypted traffic, so it must not become an open
// relay for any page the operator happens to have in another tab, nor for any
// other account on the machine.
func (a *API) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if h, _, err := splitHostPort(host); err == nil {
			host = h
		}
		if !isLoopbackName(host) {
			http.Error(w, "this viewer only serves loopback requests", http.StatusForbidden)
			return
		}

		// A browser attaches Origin to cross-origin requests and to same-origin
		// POSTs. Anything present has to come from this machine.
		//
		// This is a second layer, not the load-bearing one: the session cookie is
		// SameSite=Strict, so a remote page cannot get the browser to send it in
		// the first place. An opaque "null" origin is still refused, because it
		// carries no assurance either way.
		if origin := r.Header.Get("Origin"); !originIsLocal(origin) {
			a.refuseOrigin(w, r, origin)
			return
		}

		w.Header().Set("X-Content-Type-Options", "nosniff")
		/*
		 * same-origin rather than no-referrer, and the difference is not
		 * cosmetic.
		 *
		 * Per the Fetch standard, when a non-GET request in no-cors mode is sent
		 * under a no-referrer policy, the browser sets the Origin header to the
		 * literal "null". A form submission is exactly that, so no-referrer made
		 * the token form fail the cross-origin check with "refused: null". The
		 * header meant to protect the operator's privacy was breaking their
		 * login.
		 *
		 * same-origin keeps referrers off any cross-origin navigation, which is
		 * the whole privacy concern here, while leaving the real Origin intact
		 * for our own forms.
		 */
		w.Header().Set("Referrer-Policy", "same-origin")
		// The UI is fully self-hosted, so nothing needs to be fetched offsite.
		// form-action does not inherit from default-src, so the token form needs
		// it named explicitly to stay restricted to this origin.
		w.Header().Set("Content-Security-Policy",
			"default-src 'self'; style-src 'self' 'unsafe-inline'; "+
				"img-src 'self' data:; connect-src 'self'; form-action 'self'")

		if !a.authorise(w, r) {
			return
		}
		next.ServeHTTP(w, r)
	})
}

// authTokenCookie is where the browser keeps the secret after the first visit.
const authTokenCookie = "tlsi_token"

/*
 * authorise accepts the token from a cookie, a query parameter or a header.
 *
 * The query parameter exists so the operator can simply follow the URL the
 * viewer prints at startup; on a match the token moves into an HttpOnly cookie
 * and the client is redirected to a clean URL, so the secret stops appearing in
 * the address bar, in history, and in any Referer.
 */
func (a *API) authorise(w http.ResponseWriter, r *http.Request) bool {
	if a.auth.Disabled() {
		return true
	}

	// The form that submits the token cannot itself require the token. postAuth
	// performs its own check and is the only exemption.
	if r.URL.Path == authSubmitPath {
		return true
	}

	if c, err := r.Cookie(authTokenCookie); err == nil && a.auth.Check(c.Value) {
		return true
	}
	if t := r.Header.Get("X-TLSI-Token"); t != "" && a.auth.Check(t) {
		return true
	}

	if t := r.URL.Query().Get("token"); t != "" && a.auth.Check(t) {
		http.SetCookie(w, &http.Cookie{
			Name:     authTokenCookie,
			Value:    t,
			Path:     "/",
			HttpOnly: true,
			SameSite: http.SameSiteStrictMode,
		})
		clean := *r.URL
		q := clean.Query()
		q.Del("token")
		clean.RawQuery = q.Encode()
		http.Redirect(w, r, clean.RequestURI(), http.StatusFound)
		return false
	}

	// An API caller wants a diagnosable line, not a styled page.
	if strings.HasPrefix(r.URL.Path, "/api/") {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprint(w, "a token is required: send it as the X-TLSI-Token header, "+
			"or as ?token=... Run \"make status\" to see the current one.\n")
		return false
	}

	a.writeTokenPage(w, r.URL.RequestURI(), "")
	return false
}

/*
 * refuseOrigin turns a rejected origin into something the operator can act on.
 *
 * A bare 403 strands whoever was submitting the token form: they get a plain
 * error page with no way back. An opaque "null" origin is the case that actually
 * happens, and it is worth naming, because the usual causes are a browser
 * extension, a sandboxed frame, or the page having been reached through a
 * cross-origin redirect rather than anything malicious.
 */
func (a *API) refuseOrigin(w http.ResponseWriter, r *http.Request, origin string) {
	if r.URL.Path != authSubmitPath {
		http.Error(w, "requests from another origin are refused: "+origin,
			http.StatusForbidden)
		return
	}

	msg := "That submission arrived from another origin (" + origin + ") and was refused."
	if strings.EqualFold(origin, "null") {
		msg = "The browser sent an opaque origin, which cannot be trusted, so the " +
			"submission was refused. This usually means an extension, a sandboxed " +
			"frame, or a cross-origin redirect. Reaching the viewer directly at " +
			"http://127.0.0.1:8443/ normally clears it; \"make open\" does the same."
	}
	a.writeTokenPage(w, "/", msg)
}

// authSubmitPath receives the token from the form on the token page.
const authSubmitPath = "/api/auth"

/*
 * postAuth takes the token from a form rather than from the URL.
 *
 * A form POST keeps the secret out of the address bar, the history and any
 * Referer, which the ?token= path only achieves by redirecting immediately
 * afterwards. Cross-origin submissions are already refused upstream: a browser
 * attaches Origin to a cross-origin form POST and the guard rejects any Origin
 * that is not ours.
 */
func (a *API) postAuth(w http.ResponseWriter, r *http.Request) {
	if a.auth.Disabled() {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	if err := r.ParseForm(); err != nil {
		a.writeTokenPage(w, "/", "That submission could not be read.")
		return
	}

	token := strings.TrimSpace(r.PostFormValue("token"))
	next := safeNext(r.PostFormValue("next"))

	if !a.auth.Check(token) {
		// Deliberately vague: whether the value was empty, short or merely wrong
		// is not information worth handing out.
		a.writeTokenPage(w, next, "That token was not accepted.")
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     authTokenCookie,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
	http.Redirect(w, r, next, http.StatusSeeOther)
}

/*
 * safeNext keeps the post-login redirect inside this application.
 *
 * Only a rooted path is allowed, and never one beginning with two slashes, which
 * a browser reads as protocol-relative and would follow off-site. The viewer is
 * loopback-only so this is hygiene rather than a live hole, but an open redirect
 * is never worth leaving in.
 */
func safeNext(raw string) string {
	if raw == "" || raw[0] != '/' || strings.HasPrefix(raw, "//") {
		return "/"
	}
	if strings.Contains(raw, authSubmitPath) {
		return "/" // do not bounce straight back into the form
	}
	return raw
}

func (a *API) writeTokenPage(w http.ResponseWriter, next, errMsg string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusUnauthorized)

	data := struct {
		Next  string
		Error string
	}{Next: safeNext(next), Error: errMsg}

	if err := tokenPageTmpl.Execute(w, data); err != nil {
		log.Printf("rendering the token page: %v", err)
	}
}

/*
 * The page shown when the secret is missing.
 *
 * It deliberately does not contain the token. Anyone who can load this page can
 * reach the viewer, which is exactly the population the token exists to keep out,
 * so printing it here would undo the whole thing. Telling the operator where to
 * find it on their own machine costs an attacker nothing they did not already
 * have, and saves the operator from hunting through scrollback.
 */
/*
 * The page shown when the secret is missing.
 *
 * It offers a field to paste the token into, because the alternative is editing a
 * URL by hand. The form POSTs, so the secret never reaches the address bar, the
 * history or a Referer.
 *
 * The page deliberately does not contain the token. Anyone able to load it is
 * exactly the population the token exists to exclude, so printing the secret here
 * would undo the mechanism. Saying where to find it locally costs an attacker
 * nothing they did not already have.
 *
 * html/template rather than a string constant, so the error text and the return
 * path are escaped rather than concatenated.
 */
var tokenPageTmpl = template.Must(template.New("token").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>TLS Intercept: token required</title>
<style>
  body { background:#0d1424; color:#c7d3e8; font:14px/1.6 ui-monospace,Menlo,Consolas,monospace;
         margin:0; display:flex; align-items:center; justify-content:center; min-height:100vh; }
  main { max-width:40rem; padding:2rem; width:100%; box-sizing:border-box; }
  h1 { color:#4da3ff; font-size:1.1rem; letter-spacing:.5px; margin:0 0 1rem; }
  p { margin:0 0 1rem; }
  form { margin:0 0 1.4rem; display:flex; gap:.5rem; flex-wrap:wrap; }
  input[type=password] { flex:1 1 20rem; padding:.55rem .7rem; background:#0d1424;
        border:1px solid #22304d; border-radius:3px; color:#c7d3e8; font:inherit; }
  input[type=password]:focus { outline:1px solid #4da3ff; border-color:#4da3ff; }
  button { padding:.55rem 1.2rem; background:#0d1424; border:1px solid #4da3ff;
        border-radius:3px; color:#4da3ff; font:inherit; cursor:pointer; }
  button:hover { background:#16233c; }
  pre { background:#111a2d; border:1px solid #22304d; border-radius:4px;
        padding:.7rem .9rem; overflow-x:auto; margin:0 0 1rem; }
  code { color:#9ae6b4; }
  .dim { color:#7f90ad; }
  .err { color:#f87171; border-left:2px solid #f87171; padding-left:.7rem; }
</style>
</head>
<body>
<main>
  <h1>A token is required</h1>

  {{if .Error}}<p class="err">{{.Error}}</p>{{end}}

  <form method="POST" action="api/auth" autocomplete="off">
    <input type="password" name="token" placeholder="paste the token"
           autofocus spellcheck="false" aria-label="token">
    <input type="hidden" name="next" value="{{.Next}}">
    <button type="submit">Continue</button>
  </form>

  <p>The viewer serves decrypted traffic and accepts tamper rules. Loopback alone
  does not restrict that to you, because loopback TCP has no per-user check, so a
  shared secret guards it.</p>

  <p>To find the token, run either of these in the project directory. Both are
  kept in step with this page.</p>

  <pre><code>make status</code>
<span class="dim"># or, to print just the secret</span>
<code>cat .tls-viewer.token</code></pre>

  <p class="dim">Submitting it once stores it in an HttpOnly cookie, so you will
  not be asked again in this browser. <code>make open</code> skips this page
  entirely. If this machine has only your account, restart the viewer with
  <code>-no-auth</code>.</p>
</main>
</body>
</html>
`))

func splitHostPort(hostport string) (string, string, error) {
	i := strings.LastIndexByte(hostport, ':')
	if i < 0 {
		return hostport, "", nil
	}
	// Bare IPv6 without brackets has multiple colons; treat it as host only.
	if strings.Count(hostport, ":") > 1 && !strings.HasPrefix(hostport, "[") {
		return hostport, "", nil
	}
	return strings.Trim(hostport[:i], "[]"), hostport[i+1:], nil
}

/*
 * isLoopbackName reports whether a host names this machine.
 *
 * It parses rather than pattern-matches. An earlier version accepted any name
 * beginning with "127.", which let 127.0.0.1.evil.example through: an attacker
 * with their own DNS zone could serve a page from that name, the browser would
 * send it as the Origin, and the cross-origin check would wave it past. Anything
 * that is not literally "localhost" now has to parse as a loopback IP.
 */
func isLoopbackName(h string) bool {
	h = strings.ToLower(strings.Trim(h, "[]"))
	if h == "localhost" {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

/*
 * originIsLocal reports whether a browser-supplied Origin belongs to this
 * machine.
 *
 * The attack this defends against is a remote page submitting a form or issuing a
 * fetch to a service on the operator's loopback interface. A remote page cannot
 * forge Origin, so refusing every non-loopback origin closes it.
 *
 * What it deliberately does not do is compare the Origin to the request's Host as
 * a string. That was the first attempt and it rejected several perfectly ordinary
 * cases: an Origin carrying a trailing slash, and any mixture of localhost with
 * 127.0.0.1, which happens as soon as the operator reaches the viewer by a
 * different name than the one in their address bar. Those are the same machine,
 * so treating them as a cross-origin attack was wrong.
 *
 * The port is not compared either. A page able to occupy another local port
 * already runs code on this machine and could simply read the token file.
 *
 * An opaque origin, which arrives as the literal "null" from sandboxed documents
 * and some redirect chains, carries no assurance at all and is refused.
 */
func originIsLocal(origin string) bool {
	if origin == "" {
		return true // not a browser-initiated cross-origin request
	}
	if strings.EqualFold(origin, "null") {
		return false
	}
	u, err := url.Parse(strings.TrimSuffix(origin, "/"))
	if err != nil || u.Host == "" {
		return false
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
	default:
		return false
	}
	return isLoopbackName(u.Hostname())
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Printf("json encode: %v", err)
	}
}

func (a *API) getSessions(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, a.store.Sessions())
}

func (a *API) getRows(w http.ResponseWriter, r *http.Request) {
	limit := 2000
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 20000 {
			limit = n
		}
	}
	writeJSON(w, a.store.Rows(r.URL.Query().Get("session"), limit))
}

func (a *API) getCapture(w http.ResponseWriter, r *http.Request) {
	seq, err := strconv.ParseUint(r.PathValue("seq"), 10, 64)
	if err != nil {
		http.Error(w, "bad sequence number", http.StatusBadRequest)
		return
	}
	c, ok := a.store.Capture(seq)
	if !ok {
		http.Error(w, "capture not found, it may have been evicted", http.StatusNotFound)
		return
	}

	resp := struct {
		*store.Capture
		Pair *store.Capture `json:"pair,omitempty"`
	}{Capture: c}
	if pair, ok := a.store.Pair(seq); ok {
		resp.Pair = pair
	}
	writeJSON(w, resp)
}

func (a *API) postClear(w http.ResponseWriter, r *http.Request) {
	a.store.Clear()
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) getRules(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, a.rules.List())
}

func (a *API) postRule(w http.ResponseWriter, r *http.Request) {
	var in rules.Rule
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&in); err != nil {
		http.Error(w, "malformed rule: "+err.Error(), http.StatusBadRequest)
		return
	}
	saved, err := a.rules.Upsert(in)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	a.hub.BroadcastRules()
	writeJSON(w, saved)
}

func (a *API) deleteRule(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseUint(r.PathValue("id"), 10, 32)
	if err != nil {
		http.Error(w, "bad rule id", http.StatusBadRequest)
		return
	}
	if !a.rules.Delete(uint32(id)) {
		http.Error(w, "no such rule", http.StatusNotFound)
		return
	}
	a.hub.BroadcastRules()
	w.WriteHeader(http.StatusNoContent)
}

// getHeld returns the interactive-intercept queue: segments agents are blocking
// on, waiting for a Forward/Drop/Replace decision. Optionally filtered by
// ?session=.
func (a *API) getHeld(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, a.store.PendingHeld(r.URL.Query().Get("session")))
}

// resolveReq is the operator's decision for a held segment. Data carries the
// edited bytes for a "replace"; DataB64 is the binary-safe alternative and wins
// if both are set.
type resolveReq struct {
	SessionID string `json:"sessionId"`
	HoldID    uint32 `json:"holdId"`
	Action    string `json:"action"` // "forward" | "drop" | "replace"
	Data      string `json:"data,omitempty"`
	DataB64   string `json:"dataB64,omitempty"`
}

// postResolve delivers the operator's decision to the agent that owns the held
// segment. It removes the item from the shared queue first (so other operators
// stop seeing it), then pushes the RESOLVE frame down. A resolve for a segment
// that already timed out on the target is reported honestly rather than
// silently succeeding.
func (a *API) postResolve(w http.ResponseWriter, r *http.Request) {
	var in resolveReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<20)).Decode(&in); err != nil {
		http.Error(w, "malformed resolve: "+err.Error(), http.StatusBadRequest)
		return
	}
	if in.SessionID == "" {
		http.Error(w, "resolve requires a sessionId", http.StatusBadRequest)
		return
	}

	var decision uint8
	var data []byte
	switch in.Action {
	case "forward":
		decision = wire.HeldForward
	case "drop":
		decision = wire.HeldDrop
	case "replace":
		decision = wire.HeldReplace
		if in.DataB64 != "" {
			b, err := base64.StdEncoding.DecodeString(in.DataB64)
			if err != nil {
				http.Error(w, "bad dataB64: "+err.Error(), http.StatusBadRequest)
				return
			}
			data = b
		} else {
			data = []byte(in.Data)
		}
	default:
		http.Error(w, `action must be "forward", "drop", or "replace"`, http.StatusBadRequest)
		return
	}

	// Drop it from the shared view regardless; if it was already gone the agent
	// has failed open and the frame below is a harmless no-op it will ignore.
	found := a.store.ResolveHeld(in.SessionID, in.HoldID)

	frame := wire.EncodeResolve(in.HoldID, decision, data)
	if err := a.hub.SendResolve(in.SessionID, frame); err != nil {
		// The agent is gone: the segment has already auto-forwarded on the
		// target. Report it so the operator does not think their edit landed.
		http.Error(w, "could not deliver decision: "+err.Error(), http.StatusConflict)
		return
	}
	writeJSON(w, map[string]any{"resolved": found, "action": in.Action})
}

// replayReq is a Repeater send: resend (edited) request bytes to Host:Port on a
// forward-proxy session. TLS selects a TLS upstream; DataB64 is the binary-safe
// request body and wins over Data if both are set.
type replayReq struct {
	SessionID string `json:"sessionId"`
	Host      string `json:"host"`
	Port      uint16 `json:"port"`
	TLS       bool   `json:"tls,omitempty"`
	Data      string `json:"data,omitempty"`
	DataB64   string `json:"dataB64,omitempty"`
}

// postReplay hands a REPLAY frame to the forward-proxy agent that owns the
// session. The rascal re-validates the host against the session's scope guard
// (default-deny) before dialing, so an out-of-scope target is refused ON THE
// TARGET regardless of what the operator typed here — this endpoint does not get
// to widen blast radius. The response arrives asynchronously as ordinary DATA
// frames (shown in History/SSE), so a 200 here means "delivered", not "answered".
func (a *API) postReplay(w http.ResponseWriter, r *http.Request) {
	var in replayReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<20)).Decode(&in); err != nil {
		http.Error(w, "malformed replay: "+err.Error(), http.StatusBadRequest)
		return
	}
	if in.SessionID == "" || in.Host == "" || in.Port == 0 {
		http.Error(w, "replay requires sessionId, host, and port", http.StatusBadRequest)
		return
	}

	var data []byte
	if in.DataB64 != "" {
		b, err := base64.StdEncoding.DecodeString(in.DataB64)
		if err != nil {
			http.Error(w, "bad dataB64: "+err.Error(), http.StatusBadRequest)
			return
		}
		data = b
	} else {
		data = []byte(in.Data)
	}
	if len(data) == 0 {
		http.Error(w, "replay requires request bytes", http.StatusBadRequest)
		return
	}

	var flags uint16
	if in.TLS {
		flags |= wire.ReplayFlagTLS
	}
	frame := wire.EncodeReplay(in.Host, in.Port, flags, data)
	if err := a.hub.SendReplay(in.SessionID, frame); err != nil {
		http.Error(w, "could not deliver replay: "+err.Error(), http.StatusConflict)
		return
	}
	writeJSON(w, map[string]any{"delivered": true, "host": in.Host, "port": in.Port, "tls": in.TLS})
}

func (a *API) getStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, map[string]any{
		"agents":      a.hub.AgentCount(),
		"ruleVersion": a.rules.Version(),
	})
}

func (a *API) postShutdown(w http.ResponseWriter, r *http.Request) {
	if a.shutdown == nil {
		http.Error(w, "this build cannot shut itself down", http.StatusNotImplemented)
		return
	}
	w.WriteHeader(http.StatusAccepted)
	fmt.Fprint(w, "shutting down\n")
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
	// Return the response before tearing the server down, otherwise the caller
	// sees a dropped connection instead of an acknowledgement.
	go a.shutdown()
}

// events streams store updates as Server-Sent Events. One-way push is all the
// UI needs, and SSE reconnects on its own, so there is no handshake or ping
// bookkeeping to get wrong.
func (a *API) events(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	flusher.Flush()

	ch, cancel := a.store.Subscribe()
	defer cancel()

	// Periodic comments keep intermediaries from timing the stream out.
	keepalive := time.NewTicker(20 * time.Second)
	defer keepalive.Stop()

	enc := json.NewEncoder(w)
	for {
		select {
		case <-r.Context().Done():
			return

		case ev, ok := <-ch:
			if !ok {
				return
			}
			if _, err := fmt.Fprintf(w, "event: %s\ndata: ", ev.Kind); err != nil {
				return
			}
			if err := enc.Encode(ev); err != nil {
				return
			}
			if _, err := fmt.Fprint(w, "\n"); err != nil {
				return
			}
			flusher.Flush()

		case <-keepalive.C:
			if _, err := fmt.Fprint(w, ": keepalive\n\n"); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}
