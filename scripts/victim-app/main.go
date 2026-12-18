// Command hookvictim is a deliberately vulnerable "support desk" used by
// scripts/browser-e2e.sh to exercise the browser hook in a REAL browser.
//
// It exists because every claim about pkg/browserhook that depends on BROWSER
// behaviour — not on the hook's own logic — was unverified: a real WebCrypto
// implementation, `credentials:"include"` attaching an HttpOnly cookie, a CSP
// refusal, and the secure-context rule that decides which cipher suite is used.
// node cannot model any of those.
//
// NOTE ON ITS LOCATION: this started life in scripts/testdata/, which .gitignore
// silently swallows (line 11, pattern "test*"), so it would never have been
// committed and the script would have been broken for everyone else. Hence
// scripts/victim-app/.
//
// It is INTENTIONALLY INSECURE and is never built into any shipped artefact:
//   - /queue renders stored ticket bodies UNESCAPED (a stored-XSS sink)
//   - /admin/vault is gated only by a session cookie
//
// It binds loopback by default and refuses to serve anything outside its own
// routes.
//
// The session cookie is HttpOnly ON PURPOSE. That is the whole point of the
// `mirror` test: the hook must reach /admin/vault without ever being able to read
// the cookie that gets it there.
package main

import (
	"flag"
	"fmt"
	"html"
	"log"
	"net/http"
	"sync"
)

var (
	addr = flag.String("addr", "127.0.0.1:8080", "listen address")

	mu      sync.Mutex
	tickets []string
	// sessions is a toy session store: the cookie value must be known here for
	// /admin/vault to answer, so a request that merely looks right is not enough.
	sessions = map[string]bool{}
	// implant is whatever the operator "compromised" the news site with. Its own
	// variable rather than reusing the ticket store: the two are different techniques
	// (a stored XSS in an app you can reach vs. a modified third-party site) and the
	// demo should not blur them.
	implant string
)

const vaultSecret = "VAULT-SECRET-7b3f1a9c"

// page wraps content in a small application shell.
//
// WHY IT MATTERS FOR THE MIRROR TEST: the styling is INLINE and there is a real nav. The
// Page Mirror loads no subresources on purpose (fetching them would make the operator's
// own browser connect to the target), so an app whose looks came from an external
// stylesheet would mirror as unstyled text and prove nothing about fidelity. Inline is
// also what a surprising number of internal tools actually do.
//
// The nav gives the mirror's link list somewhere to go, which is the only navigation it
// has: links inside the sandboxed frame are inert by construction.
func page(title, body string) string {
	return `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<title>` + html.EscapeString(title) + `</title>
<style>
 *{box-sizing:border-box} body{margin:0;font:14px/1.5 system-ui,-apple-system,Segoe UI,sans-serif;
  background:#eef1f5;color:#1b2430}
 header{background:#143259;color:#fff;padding:12px 20px;display:flex;align-items:center;gap:18px}
 header .brand{font-weight:700;font-size:16px}
 header .brand span{color:#4da3ff}
 header nav{display:flex;gap:6px}
 header nav a{color:#cfe0f5;text-decoration:none;padding:5px 11px;border-radius:5px;font-size:13px}
 header nav a.on{background:#2f6fb8;color:#fff}
 header .who{margin-left:auto;font-size:12px;color:#9fb8d6}
 main{max-width:860px;margin:22px auto;padding:0 16px}
 .card{background:#fff;border-radius:8px;padding:16px 18px;margin-bottom:12px;
  box-shadow:0 1px 2px rgba(16,34,56,.10)}
 h1{font-size:19px;margin:0 0 6px} h2{font-size:15px;margin:0 0 4px;color:#15529c}
 .pill{background:#e7f0fb;color:#15529c;border-radius:11px;padding:1px 9px;font-size:12px}
 .muted{color:#6b7a8d;font-size:12px} ul{margin:0;padding-left:18px}
 footer{color:#8794a6;font-size:12px;text-align:center;padding:10px 0 26px}
 table{border-collapse:collapse;width:100%;font-size:13px}
 td,th{text-align:left;padding:5px 8px;border-bottom:1px solid #e6eaf0}
 input,button{font:inherit;padding:6px 9px;border:1px solid #c6d0dc;border-radius:5px}
 button{background:#2f6fb8;color:#fff;border-color:#2f6fb8;cursor:pointer}
</style></head><body>
<header><div class="brand">Northwind <span>Support</span></div>
<nav>` + navHTML(title) + `</nav>
<div class="who">signed in as agent</div></header>
<main>` + body + `</main>
<footer>Northwind Support Desk &middot; authorized lab use only</footer>
</body></html>`
}

func navHTML(active string) string {
	out := ""
	for _, it := range []struct{ label, href string }{
		{"Queue", "/queue"}, {"Agents", "/agents"}, {"Settings", "/settings"}, {"Vault", "/admin/vault"},
	} {
		cls := ""
		if len(active) >= len(it.label) && active[:len(it.label)] == it.label {
			cls = ` class="on"`
		}
		out += `<a href="` + it.href + `"` + cls + `>` + it.label + `</a>`
	}
	return out
}

func main() {
	flag.Parse()
	mux := http.NewServeMux()

	// A visit here establishes the authenticated session the mirror test rides.
	// HttpOnly, so document.cookie cannot see it.
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		sid := "sess-" + fmt.Sprint(len(sessions)+1) + "-abcdef"
		mu.Lock()
		sessions[sid] = true
		mu.Unlock()
		http.SetCookie(w, &http.Cookie{
			Name: "agent_session", Value: sid, Path: "/", HttpOnly: true,
		})
		// A second, NON-HttpOnly cookie, so the capture module has something it is
		// legitimately allowed to see. The contrast is the lesson.
		http.SetCookie(w, &http.Cookie{Name: "ui_theme", Value: "dark", Path: "/"})
		http.Redirect(w, r, "/queue", http.StatusFound)
	})

	// The stored-XSS sink. Ticket bodies are written into the page unescaped.
	mux.HandleFunc("/queue", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		items := append([]string(nil), tickets...)
		mu.Unlock()
		body := ""
		for i, t := range items {
			body += fmt.Sprintf("<li>#%d %s</li>\n", i+1, t) // deliberately unescaped
		}
		if csp := r.URL.Query().Get("csp"); csp != "" {
			// A strict policy that allows only this origin's scripts, so a hook
			// served from elsewhere is refused. Used for the negative test.
			w.Header().Set("Content-Security-Policy", "script-src 'self'; object-src 'none'")
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		// The ticket bodies are STILL written unescaped — that is the stored-XSS sink the
		// whole harness depends on, and the shell around it does not change that.
		fmt.Fprint(w, page("Queue — Northwind Support",
			`<div class="card"><h1>Review queue</h1>`+
				`<p class="muted">Agent console. Tickets render inline for fast triage.</p>`+
				`<span class="pill">`+fmt.Sprint(len(items))+` open</span></div>`+
				`<div class="card"><h2>Tickets</h2><ul>`+body+`</ul></div>`))
	})

	// Two more pages, so the Page Mirror has somewhere to navigate. /agents is
	// session-gated like the vault: mirroring it proves the fetch rides the HttpOnly
	// cookie, and doing so TWICE in a row is what the paired Sigma rule keys on.
	mux.HandleFunc("/agents", func(w http.ResponseWriter, r *http.Request) {
		if !authed(r) {
			denied(w)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		rows := ""
		for _, a := range [][3]string{
			{"a.cheng@northwind.example", "Tier 2", "online"},
			{"r.silva@northwind.example", "Tier 1", "away"},
			{"m.chen@northwind.example", "Tier 3 · payroll", "offline"},
		} {
			rows += "<tr><td>" + a[0] + "</td><td>" + a[1] + "</td><td class=\"muted\">" + a[2] + "</td></tr>"
		}
		fmt.Fprint(w, page("Agents — Northwind Support",
			`<div class="card"><h1>Agents</h1><table>`+
				`<tr><th>Account</th><th>Queue</th><th>Status</th></tr>`+rows+`</table></div>`+
				`<div class="card"><h2>Escalation</h2><p class="muted">`+
				`Payroll exports are handled by Tier 3 only. <a href="/admin/vault">Open the vault</a>.</p></div>`))
	})

	mux.HandleFunc("/settings", func(w http.ResponseWriter, r *http.Request) {
		if !authed(r) {
			denied(w)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		// A form, so the mirror's form analysis has something to report — including the
		// password field, which is the part an operator acts on.
		fmt.Fprint(w, page("Settings — Northwind Support",
			`<div class="card"><h1>Settings</h1><p class="muted">Desk preferences.</p></div>`+
				`<div class="card"><h2>Re-authenticate to change the SMTP relay</h2>`+
				`<form method="post" action="/settings">`+
				`<p><input name="username" value="agent" size="26"></p>`+
				`<p><input name="password" type="password" placeholder="Password" size="26"></p>`+
				`<p><button type="submit">Confirm</button></p></form></div>`))
	})

	// The attacker stores a ticket. Plain form post so curl can drive it.
	mux.HandleFunc("/ticket", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		mu.Lock()
		tickets = append(tickets, r.FormValue("body"))
		n := len(tickets)
		mu.Unlock()
		fmt.Fprintf(w, "stored ticket #%d\n", n)
	})

	// Session-gated. Reachable only with a valid agent_session cookie — which the
	// hook can never read, only use.
	mux.HandleFunc("/admin/vault", func(w http.ResponseWriter, r *http.Request) {
		if !authed(r) {
			denied(w)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("X-Vault", "gated")
		// The secret stays in a <code> element and is still escaped: the assertion in
		// browser-e2e.sh greps for the literal, and the shell around it must not change it.
		fmt.Fprint(w, page("Vault — Northwind Support",
			`<div class="card"><h1>Credential Vault</h1>`+
				`<p class="muted">Shared service credentials. Rotation is manual.</p>`+
				`<code>`+html.EscapeString(vaultSecret)+`</code></div>`))
	})

	// ── the watering hole ────────────────────────────────────────────────
	//
	// A SECOND, SEPARATE site: an industry-news page that the desk's agents read, which
	// is not the application they log into. That separation is the whole point of a
	// watering hole — the operator cannot reach the target's app, so they compromise
	// something the target VISITS and let the browser carry them in.
	//
	// THE COMPROMISE ITSELF IS SIMULATED, and the demo says so out loud: `POST /implant`
	// stores a tag that `/news` then renders. A real watering hole needs an actual
	// weakness in the third-party site (a vulnerable CMS plugin, a stolen deploy key, a
	// supply-chained analytics include). Nothing in this repo finds that for you, and
	// pretending the POST is the hard part would be the dishonest half of the demo.
	mux.HandleFunc("/news", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		tag := implant
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		// Served WITHOUT a Referrer-Policy on purpose: the listener's --referer rule
		// depends on the browser sending one, and a real site with
		// `Referrer-Policy: no-referrer` would break that rule — which is the caveat
		// `hook target` prints next to it.
		fmt.Fprint(w, newsPage(tag))
	})

	// The "compromise": whatever is posted here is rendered into /news unescaped.
	mux.HandleFunc("/implant", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		mu.Lock()
		implant = r.FormValue("tag")
		mu.Unlock()
		fmt.Fprintf(w, "implanted %d byte(s) into /news\n", len(r.FormValue("tag")))
	})

	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "ok\n")
	})

	log.Printf("hookvictim (INTENTIONALLY VULNERABLE) on %s", *addr)
	srv := &http.Server{Addr: *addr, Handler: mux}
	log.Fatal(srv.ListenAndServe())
}

// authed is the toy gate. The cookie VALUE has to be one this process issued, so a request
// that merely carries a plausible-looking cookie is refused — otherwise the mirror test
// would pass without the session cookie ever being attached.
func authed(r *http.Request) bool {
	c, err := r.Cookie("agent_session")
	if err != nil {
		return false
	}
	mu.Lock()
	defer mu.Unlock()
	return sessions[c.Value]
}

func denied(w http.ResponseWriter) {
	w.WriteHeader(http.StatusForbidden)
	fmt.Fprint(w, page("403", `<div class="card"><h1>403</h1>`+
		`<p class="muted">agent session required</p></div>`))
}

// newsPage is the watering hole: a partner/industry news site, deliberately NOT the
// application the target logs into. Its own look, so a screenshot cannot be mistaken for
// the support desk — a watering hole that looks like the target's own app would teach the
// wrong lesson about where the hook is running.
func newsPage(implantTag string) string {
	return `<!DOCTYPE html><html lang="de"><head><meta charset="utf-8">
<title>Nordbrücke Branchenpost — Logistik &amp; Handel</title>
<style>
 *{box-sizing:border-box} body{margin:0;background:#faf8f4;color:#23201c;
  font:15px/1.6 Georgia,"Times New Roman",serif}
 header{border-bottom:3px solid #8c2f24;background:#fff}
 .wrap{max-width:900px;margin:0 auto;padding:0 20px}
 .masthead{display:flex;align-items:baseline;gap:12px;padding:16px 0 10px}
 .masthead h1{margin:0;font-size:27px;letter-spacing:-0.5px;color:#8c2f24}
 .masthead span{font:12px/1 system-ui,sans-serif;color:#7a7268;text-transform:uppercase;letter-spacing:1.5px}
 nav{display:flex;gap:18px;padding:0 0 12px;font:13px/1 system-ui,sans-serif}
 nav a{color:#5c564e;text-decoration:none} nav a.on{color:#8c2f24;font-weight:600}
 main{padding:26px 0 60px}
 article{background:#fff;border:1px solid #e6e0d6;padding:20px 24px;margin-bottom:18px}
 article h2{margin:0 0 4px;font-size:21px}
 .meta{font:12px/1 system-ui,sans-serif;color:#8a8278;margin-bottom:12px}
 .lead{font-size:16px;color:#3c3730}
 aside{background:#f1ece2;border-left:4px solid #c9a227;padding:12px 16px;font-size:14px}
 footer{border-top:1px solid #e6e0d6;color:#8a8278;font:12px/1.6 system-ui,sans-serif;
  padding:14px 0 40px}
</style></head><body>
<header><div class="wrap">
 <div class="masthead"><h1>Nordbrücke Branchenpost</h1><span>Logistik &amp; Handel</span></div>
 <nav><a href="/news" class="on">Startseite</a><a href="/news">Hafenumschlag</a>
  <a href="/news">Zoll &amp; Recht</a><a href="/news">Stellenmarkt</a>
  <a href="/queue">Partner-Login</a></nav>
</div></header>
<main class="wrap">
 <article>
  <h2>Terminalerweiterung Nordbrücke: Ausbau der Schiene beschlossen</h2>
  <div class="meta">Heute, 06:40 · Redaktion</div>
  <p class="lead">Der Aufsichtsrat hat die zweite Ausbaustufe freigegeben. Die
  Umschlagkapazität soll bis 2029 um 40 Prozent steigen.</p>
  <p>Für Speditionen und Zollagenten ändern sich damit die Abfertigungsfenster.
  Die Partnerliste wird im Laufe der Woche aktualisiert.</p>
 </article>
 <article>
  <h2>Zollsoftware: Übergangsfrist endet</h2>
  <div class="meta">Gestern, 17:12 · Zoll &amp; Recht</div>
  <p>Betriebe, die noch über das alte Portal abfertigen, müssen bis Monatsende
  umstellen. Supportanfragen laufen über den Partner-Login.</p>
 </article>
 <aside><b>Hinweis für Partnerbetriebe:</b> Zugänge zum Abfertigungsportal werden
 turnusmäßig überprüft. Halten Sie Ihre Kontaktdaten aktuell.</aside>
</main>
<footer class="wrap">Nordbrücke Branchenpost · Fachredaktion · nur für Laborzwecke
 &mdash; diese Seite ist absichtlich manipulierbar</footer>
` + implantTag + `
</body></html>`
}
