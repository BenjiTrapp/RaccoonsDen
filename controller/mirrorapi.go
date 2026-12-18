package main

// Page Mirror — the viewer for what the `mirror` module brought back.
//
// THE SAFETY PROBLEM, FIRST, because it decides the whole design. A mirrored page is
// HTML from a host the operator does not control, fetched through a victim's session. The
// operator console is the one place in this project that must never run it: this mux
// signs commands with Ed25519 and holds an adiantum-encrypted engagement store, so
// injecting that HTML into the console DOM would be a self-XSS with the keys in reach.
//
// So the mirror is NEVER rendered into the console document. It is served from its own
// endpoint and displayed in an iframe with `sandbox` (no allow-scripts, no
// allow-same-origin), and the response carries a CSP that forbids everything the page
// might reach for — including a `sandbox` directive, so the restriction holds even if the
// URL is opened in a top-level tab where the iframe attribute would not apply.
//
// WHAT THAT COSTS, STATED RATHER THAN HIDDEN:
//   * No script runs, so a single-page application renders as whatever its server sent —
//     frequently an empty shell. The mirror shows the HTTP response, not the page a
//     browser would have assembled from it.
//   * No subresource loads. A page styled by an external stylesheet renders unstyled.
//     Allowing those fetches would be worse than ugly: the OPERATOR's browser would
//     connect to the target directly, putting the operator's own address in the target's
//     logs next to the victim's. That trade is not offered.
//   * Links inside the frame are inert (CSP blocks the navigation). Navigation happens
//     through the extracted link list instead, where each click is a NEW mirror task
//     through the victim — which is the only way the operator's browser never touches
//     the target.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/net/html"

	"internal/sync-mesh/pkg/browserhook"
)

func registerMirrorAPI(mux *http.ServeMux) {
	mux.HandleFunc("/api/hook/mirror", handleMirrorTask)
	mux.HandleFunc("/api/hook/mirror/state", handleMirrorState)
	mux.HandleFunc("/api/hook/mirror/view", handleMirrorView)
}

// mirrorPayload is what the hook's `mirror` module returns.
type mirrorPayload struct {
	URL     string            `json:"url"`
	Status  int               `json:"status"`
	Headers map[string]string `json:"headers"`
	Bytes   int               `json:"bytes"`
	Body    string            `json:"body"`
}

type mirrorLink struct {
	URL   string `json:"url"`
	Text  string `json:"text"`
	Local bool   `json:"local"`
}

type mirrorForm struct {
	Action string `json:"action"`
	Method string `json:"method"`
	Fields int    `json:"fields"`
	HasPW  bool   `json:"has_password"`
}

type mirrorStateView struct {
	Ready  bool   `json:"ready"`
	TaskID string `json:"task_id"`
	Err    string `json:"err,omitempty"`
	// Pending is true while the task is queued or dispatched but has not answered yet.
	// Separate from Err so the card can say "waiting for the next beacon" rather than
	// showing an error for a request that is merely in flight.
	Pending bool         `json:"pending"`
	URL     string       `json:"url,omitempty"`
	Status  int          `json:"status,omitempty"`
	Bytes   int          `json:"bytes,omitempty"`
	Title   string       `json:"title,omitempty"`
	CType   string       `json:"content_type,omitempty"`
	Links   []mirrorLink `json:"links"`
	Forms   []mirrorForm `json:"forms"`
	// Blocked counts the subresources that were NOT fetched, per kind. The card shows
	// this, because "the page looks wrong" and "the page IS wrong" are different findings.
	Blocked map[string]int `json:"blocked"`
	AgoMS   int64          `json:"ago_ms,omitempty"`
}

// handleMirrorTask queues a mirror fetch. It returns the task id so the card can poll for
// exactly that result rather than guessing which of several mirrors answered.
func handleMirrorTask(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"POST only"}`, http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Session string `json:"session"`
		URL     string `json:"url"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		json.NewEncoder(w).Encode(map[string]string{"error": "bad request"})
		return
	}
	if strings.TrimSpace(req.URL) == "" {
		json.NewEncoder(w).Encode(map[string]string{"error": "no url"})
		return
	}
	l, s, err := mirrorSession(req.Session)
	if err != nil {
		json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	// Through the listener, not through runHookOp's text output: the card needs the task
	// ID as data, and parsing it back out of a coloured human-readable line is the kind
	// of coupling the hook card was built to avoid.
	tk, err := l.Task(s.ID, "mirror", strings.TrimSpace(req.URL))
	if err != nil {
		json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	json.NewEncoder(w).Encode(map[string]any{
		"task_id": tk.ID, "session": s.ID,
		"note": "queued — it runs on the browser's next beacon",
	})
}

func handleMirrorState(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	task := r.URL.Query().Get("task")
	_, s, err := mirrorSession(r.URL.Query().Get("session"))
	if err != nil {
		json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	st := mirrorStateView{TaskID: task, Links: []mirrorLink{}, Forms: []mirrorForm{}, Blocked: map[string]int{}}
	res, ok := mirrorFind(s, task)
	if !ok {
		st.Pending = true
		json.NewEncoder(w).Encode(st)
		return
	}
	st.Ready = true
	st.AgoMS = time.Since(res.At).Milliseconds()
	if res.Err != "" {
		// A refusal is a finding: "cross-origin — the SOP blocks reading …" is the answer
		// to a question, not a malfunction, so it is reported verbatim.
		st.Err = res.Err
		json.NewEncoder(w).Encode(st)
		return
	}
	var p mirrorPayload
	if err := json.Unmarshal(res.Data, &p); err != nil {
		st.Err = "the mirror result could not be decoded: " + err.Error()
		json.NewEncoder(w).Encode(st)
		return
	}
	st.URL, st.Status, st.Bytes = p.URL, p.Status, p.Bytes
	st.CType = p.Headers["content-type"]
	st.Title, st.Links, st.Forms, st.Blocked = mirrorAnalyse(p.Body, p.URL)
	json.NewEncoder(w).Encode(st)
}

// handleMirrorView serves the mirrored body for the sandboxed iframe, or — with
// `source=1` — the UNMODIFIED body as plain text, which is how an operator reads the
// script a sandbox refuses to run.
func handleMirrorView(w http.ResponseWriter, r *http.Request) {
	_, s, err := mirrorSession(r.URL.Query().Get("session"))
	if err != nil {
		mirrorErrorPage(w, err.Error())
		return
	}
	res, ok := mirrorFind(s, r.URL.Query().Get("task"))
	if !ok {
		mirrorErrorPage(w, mirrorPendingMsg)
		return
	}
	if res.Err != "" {
		mirrorErrorPage(w, res.Err)
		return
	}
	var p mirrorPayload
	if err := json.Unmarshal(res.Data, &p); err != nil {
		mirrorErrorPage(w, "the mirror result could not be decoded")
		return
	}

	mirrorLockdown(w)

	if r.URL.Query().Get("source") != "" {
		// ESCAPED into a dark <pre>, not served as text/plain. Plain text was the first
		// version and it was unreadable: the browser paints a text/plain document with its
		// own default black-on-transparent, the frame behind it is the console's near-black,
		// and a parent cannot style a document with an opaque origin. So the wrapper is the
		// only place the colours can come from.
		//
		// The bytes shown are still exactly the response body — html.EscapeString means the
		// markup is DISPLAYED rather than parsed, which is the whole point of a source view,
		// and the CSP above blocks everything regardless.
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, `<!DOCTYPE html><meta charset="utf-8"><body style="margin:0;padding:12px 14px;`+
			`background:#0a0c10;color:#cfe3d4"><pre style="margin:0;font:12px/1.5 ui-monospace,`+
			`SFMono-Regular,Menlo,Consolas,monospace;white-space:pre-wrap;word-break:break-word">`+
			`%s</pre></body>`, html.EscapeString(p.Body))
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	// Served VERBATIM. Rewriting it would make the viewer lie about what the server sent,
	// and the sandbox plus the CSP above is what makes that safe — not sanitisation.
	fmt.Fprint(w, p.Body)
}

// mirrorPendingMsg is what the frame shows while a mirror task is in flight. Its own
// constant because it is the message an operator sees most often, and because "no result"
// must never read like "it failed": the request is waiting for a beacon, which is the
// documented cost of not holding a WebSocket open.
const mirrorPendingMsg = "no mirror result for that task yet — it runs on the browser's next beacon"

// mirrorLockdown is the ONE place the viewer's safety headers are set, so the error page
// cannot drift away from the page it replaces. `sandbox` with no tokens is the strongest
// form: opaque origin, no scripts, no forms, no top-level navigation — and because it is a
// HEADER it also holds if this URL is ever opened outside the iframe.
func mirrorLockdown(w http.ResponseWriter) {
	w.Header().Set("Content-Security-Policy",
		"default-src 'none'; style-src 'unsafe-inline'; img-src data:; font-src data:; "+
			"form-action 'none'; frame-ancestors 'self'; sandbox")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "no-store")
}

func mirrorErrorPage(w http.ResponseWriter, msg string) {
	mirrorLockdown(w)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK) // the frame must render the message, not a browser error page
	fmt.Fprintf(w, `<!DOCTYPE html><meta charset="utf-8"><body style="margin:0;padding:18px;`+
		`font:13px ui-monospace,monospace;background:#0d0f13;color:#e74c3c">%s</body>`,
		html.EscapeString(msg))
}

func mirrorSession(id string) (*browserhook.Listener, *browserhook.Session, error) {
	hookMu.Lock()
	l := hookListener
	hookMu.Unlock()
	if l == nil {
		return nil, nil, fmt.Errorf("no hook listener running")
	}
	if strings.TrimSpace(id) == "" {
		return nil, nil, fmt.Errorf("no session")
	}
	s, err := l.Session(id)
	if err != nil {
		return nil, nil, err
	}
	return l, s, nil
}

func mirrorFind(s *browserhook.Session, task string) (browserhook.Result, bool) {
	if strings.TrimSpace(task) == "" {
		return browserhook.Result{}, false
	}
	for _, r := range s.Results() {
		if r.TaskID == task {
			return r, true
		}
	}
	return browserhook.Result{}, false
}

// mirrorAnalyse walks the mirrored HTML once and reports what an operator needs in order
// to decide where to go next: the title, the links (resolved, same-origin flagged), the
// forms, and what did NOT load.
//
// Parsed with x/net/html rather than matched with a regular expression: this input is
// hostile by definition, and a tolerant parser is exactly what a browser would use.
func mirrorAnalyse(body, base string) (string, []mirrorLink, []mirrorForm, map[string]int) {
	links := []mirrorLink{}
	forms := []mirrorForm{}
	blocked := map[string]int{}
	title := ""

	baseURL, berr := url.Parse(base)
	doc, err := html.Parse(strings.NewReader(body))
	if err != nil {
		return "", links, forms, blocked
	}

	seen := map[string]bool{}
	attr := func(n *html.Node, name string) string {
		for _, a := range n.Attr {
			if strings.EqualFold(a.Key, name) {
				return a.Val
			}
		}
		return ""
	}
	resolve := func(ref string) (string, bool) {
		ref = strings.TrimSpace(ref)
		if ref == "" || strings.HasPrefix(ref, "#") ||
			strings.HasPrefix(strings.ToLower(ref), "javascript:") ||
			strings.HasPrefix(strings.ToLower(ref), "mailto:") ||
			strings.HasPrefix(strings.ToLower(ref), "data:") {
			return "", false
		}
		if berr != nil || baseURL == nil {
			return ref, false
		}
		u, err := baseURL.Parse(ref)
		if err != nil {
			return ref, false
		}
		return u.String(), u.Scheme == baseURL.Scheme && u.Host == baseURL.Host
	}

	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode {
			switch strings.ToLower(n.Data) {
			case "title":
				if title == "" && n.FirstChild != nil {
					title = strings.TrimSpace(n.FirstChild.Data)
				}
			case "a":
				if u, local := resolve(attr(n, "href")); u != "" && !seen[u] {
					seen[u] = true
					if len(links) < 300 {
						links = append(links, mirrorLink{URL: u, Text: mirrorText(n, 70), Local: local})
					}
				}
			case "form":
				f := mirrorForm{Method: strings.ToUpper(attr(n, "method"))}
				if f.Method == "" {
					f.Method = "GET"
				}
				if u, _ := resolve(attr(n, "action")); u != "" {
					f.Action = u
				} else {
					f.Action = base
				}
				var count func(*html.Node)
				count = func(c *html.Node) {
					if c.Type == html.ElementNode && strings.EqualFold(c.Data, "input") {
						f.Fields++
						if strings.EqualFold(attr(c, "type"), "password") {
							f.HasPW = true
						}
					}
					for ch := c.FirstChild; ch != nil; ch = ch.NextSibling {
						count(ch)
					}
				}
				count(n)
				if len(forms) < 50 {
					forms = append(forms, f)
				}
			case "link":
				if strings.Contains(strings.ToLower(attr(n, "rel")), "stylesheet") && attr(n, "href") != "" {
					blocked["stylesheet"]++
				}
			case "script":
				if attr(n, "src") != "" {
					blocked["script"]++
				}
			case "img":
				if s := attr(n, "src"); s != "" && !strings.HasPrefix(strings.ToLower(s), "data:") {
					blocked["image"]++
				}
			case "iframe":
				if attr(n, "src") != "" {
					blocked["iframe"]++
				}
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(doc)
	return title, links, forms, blocked
}

// mirrorText is an element's visible text, collapsed and capped — a link label, not a
// document.
func mirrorText(n *html.Node, max int) string {
	var b strings.Builder
	var walk func(*html.Node)
	walk = func(c *html.Node) {
		if c.Type == html.TextNode {
			b.WriteString(c.Data)
		}
		for ch := c.FirstChild; ch != nil; ch = ch.NextSibling {
			walk(ch)
		}
	}
	walk(n)
	t := strings.Join(strings.Fields(b.String()), " ")
	if len(t) > max {
		t = t[:max] + "…"
	}
	return t
}
