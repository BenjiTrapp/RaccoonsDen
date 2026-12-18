package server

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"testing/fstest"

	"internal/sync-mesh/pkg/tlsview/auth"
	"internal/sync-mesh/pkg/tlsview/rules"
	"internal/sync-mesh/pkg/tlsview/store"
)

func newTestAPI(t *testing.T, token string) http.Handler {
	t.Helper()

	st := store.New(0)
	rs := rules.NewSet()
	guard, err := auth.New(token == "", token, "")
	if err != nil {
		t.Fatal(err)
	}
	hub := NewAgentHub(st, rs, guard)
	ui := fstest.MapFS{
		"index.html": &fstest.MapFile{Data: []byte("<html>ui</html>")},
	}
	return NewAPI(st, rs, hub, guard, ui, func() {}).Handler()
}

func get(t *testing.T, h http.Handler, target string, cookie string) *http.Response {
	t.Helper()
	r := httptest.NewRequest("GET", "http://127.0.0.1:8443"+target, nil)
	if cookie != "" {
		r.AddCookie(&http.Cookie{Name: authTokenCookie, Value: cookie})
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Result()
}

/*
 * The page shown when the token is missing must not contain the token.
 *
 * Anyone able to load it is exactly the population the token exists to exclude,
 * so printing the secret there would undo the whole mechanism. The page is
 * allowed to say where to find it locally; that costs an attacker nothing.
 */
func TestUnauthorisedPageDoesNotLeakTheToken(t *testing.T) {
	const secret = "very-secret-token-value"
	h := newTestAPI(t, secret)

	res := get(t, h, "/", "")
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", res.StatusCode)
	}
	body, _ := io.ReadAll(res.Body)

	if strings.Contains(string(body), secret) {
		t.Error("the unauthorised page contains the token")
	}
	if !strings.Contains(string(body), "make status") {
		t.Error("the page does not say how to find the token")
	}
	if ct := res.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Errorf("Content-Type = %q, want html for a browser", ct)
	}
	if cc := res.Header.Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q; a 401 must not be cached", cc)
	}
}

// API callers get a diagnosable line rather than a styled page.
func TestUnauthorisedApiIsPlainText(t *testing.T) {
	h := newTestAPI(t, "secret")

	res := get(t, h, "/api/rows", "")
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", res.StatusCode)
	}
	if ct := res.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Errorf("Content-Type = %q, want plain text for an API call", ct)
	}
	body, _ := io.ReadAll(res.Body)
	if !strings.Contains(string(body), "X-TLSI-Token") {
		t.Error("the message does not name the header to use")
	}
}

// The token arrives once in the URL and then moves into a cookie, so it stops
// appearing in the address bar, in history and in any Referer.
func TestTokenInQueryRedirectsAndSetsCookie(t *testing.T) {
	const secret = "url-token"
	h := newTestAPI(t, secret)

	r := httptest.NewRequest("GET", "http://127.0.0.1:8443/?token="+url.QueryEscape(secret), nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	res := w.Result()

	if res.StatusCode != http.StatusFound {
		t.Fatalf("status = %d, want 302", res.StatusCode)
	}
	if loc := res.Header.Get("Location"); strings.Contains(loc, "token") {
		t.Errorf("Location %q still carries the token", loc)
	}

	var found *http.Cookie
	for _, c := range res.Cookies() {
		if c.Name == authTokenCookie {
			found = c
		}
	}
	if found == nil {
		t.Fatal("no token cookie was set")
	}
	if found.Value != secret {
		t.Errorf("cookie value = %q", found.Value)
	}
	if !found.HttpOnly {
		t.Error("the cookie is not HttpOnly, so scripts could read the token")
	}
	if found.SameSite != http.SameSiteStrictMode {
		t.Error("the cookie is not SameSite=Strict")
	}

	// And the cookie alone is then sufficient.
	if res2 := get(t, h, "/", secret); res2.StatusCode != http.StatusOK {
		t.Errorf("with the cookie, status = %d, want 200", res2.StatusCode)
	}
}

func TestWrongCookieIsRefusedButQueryStillWorks(t *testing.T) {
	const secret = "right"
	h := newTestAPI(t, secret)

	if res := get(t, h, "/", "wrong"); res.StatusCode != http.StatusUnauthorized {
		t.Errorf("a wrong cookie gave %d, want 401", res.StatusCode)
	}

	// A stale cookie must not block recovery through the URL.
	r := httptest.NewRequest("GET", "http://127.0.0.1:8443/?token="+secret, nil)
	r.AddCookie(&http.Cookie{Name: authTokenCookie, Value: "wrong"})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Result().StatusCode != http.StatusFound {
		t.Errorf("recovery through the URL gave %d, want 302", w.Result().StatusCode)
	}
}

func TestNoAuthServesWithoutAToken(t *testing.T) {
	h := newTestAPI(t, "") // empty token means -no-auth
	if res := get(t, h, "/", ""); res.StatusCode != http.StatusOK {
		t.Errorf("status = %d, want 200 with authentication disabled", res.StatusCode)
	}
}

// Non-loopback and cross-origin requests are refused before authentication is
// even considered, since the viewer must not become a relay for another page.
func TestNonLoopbackAndCrossOriginAreRefused(t *testing.T) {
	h := newTestAPI(t, "")

	r := httptest.NewRequest("GET", "http://192.168.1.10:8443/", nil)
	r.Host = "192.168.1.10:8443"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Result().StatusCode != http.StatusForbidden {
		t.Errorf("a non-loopback Host gave %d, want 403", w.Result().StatusCode)
	}

	r = httptest.NewRequest("GET", "http://127.0.0.1:8443/api/rows", nil)
	r.Header.Set("Origin", "http://evil.example")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Result().StatusCode != http.StatusForbidden {
		t.Errorf("a cross-origin request gave %d, want 403", w.Result().StatusCode)
	}
}

// ------------------------------------------------------- token via a form post

func postForm(t *testing.T, h http.Handler, form url.Values, origin string) *http.Response {
	t.Helper()
	r := httptest.NewRequest("POST", "http://127.0.0.1:8443/api/auth",
		strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if origin != "" {
		r.Header.Set("Origin", origin)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Result()
}

/*
 * The form exists so the token never has to be typed into a URL. A POST keeps it
 * out of the address bar, the history and any Referer.
 */
func TestTokenFormAcceptsCorrectToken(t *testing.T) {
	const secret = "form-token"
	h := newTestAPI(t, secret)

	// The page must actually offer somewhere to put it.
	body, _ := io.ReadAll(get(t, h, "/", "").Body)
	for _, want := range []string{`action="api/auth"`, `name="token"`, `name="next"`} {
		if !strings.Contains(string(body), want) {
			t.Errorf("the token page is missing %s", want)
		}
	}
	if strings.Contains(string(body), secret) {
		t.Error("the token page contains the token")
	}

	res := postForm(t, h, url.Values{"token": {secret}, "next": {"/"}}, "")
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303", res.StatusCode)
	}
	if loc := res.Header.Get("Location"); loc != "/" {
		t.Errorf("Location = %q", loc)
	}

	var c *http.Cookie
	for _, got := range res.Cookies() {
		if got.Name == authTokenCookie {
			c = got
		}
	}
	if c == nil {
		t.Fatal("no cookie was set")
	}
	if !c.HttpOnly || c.SameSite != http.SameSiteStrictMode {
		t.Error("the cookie is not HttpOnly and SameSite=Strict")
	}
	if res2 := get(t, h, "/", c.Value); res2.StatusCode != http.StatusOK {
		t.Errorf("the cookie from the form does not grant access: %d", res2.StatusCode)
	}
}

func TestTokenFormRejectsWrongToken(t *testing.T) {
	h := newTestAPI(t, "right")

	for _, bad := range []string{"wrong", "", "  "} {
		res := postForm(t, h, url.Values{"token": {bad}}, "")
		if res.StatusCode != http.StatusUnauthorized {
			t.Errorf("token %q gave %d, want 401", bad, res.StatusCode)
		}
		body, _ := io.ReadAll(res.Body)
		if !strings.Contains(string(body), "not accepted") {
			t.Errorf("token %q: no error shown on the page", bad)
		}
		for _, got := range res.Cookies() {
			if got.Name == authTokenCookie {
				t.Errorf("token %q set a cookie anyway", bad)
			}
		}
	}
}

// A cross-origin form post must not be granted a session, so another page cannot
// log the operator's browser into this viewer. The form path answers with the page
// and an explanation rather than a bare 403, since a stranded operator is the more
// likely reader of it, but no cookie is issued either way.
func TestTokenFormRefusesCrossOrigin(t *testing.T) {
	const secret = "right"
	h := newTestAPI(t, secret)

	res := postForm(t, h, url.Values{"token": {secret}}, "http://evil.example")
	if res.StatusCode != http.StatusUnauthorized {
		t.Errorf("cross-origin post gave %d, want 401 with the form re-rendered",
			res.StatusCode)
	}
	for _, c := range res.Cookies() {
		if c.Name == authTokenCookie {
			t.Fatal("a cross-origin post was granted a session")
		}
	}
	body, _ := io.ReadAll(res.Body)
	if !strings.Contains(string(body), "another origin") {
		t.Error("the page does not say why the submission was refused")
	}
}

/*
 * The return path is attacker-controlled through the hidden field, so it is
 * constrained to a rooted local path. A protocol-relative value would otherwise
 * send the browser off-site after a successful login.
 */
func TestSafeNextRejectsOffsiteRedirects(t *testing.T) {
	cases := map[string]string{
		"/":                    "/",
		"/api/rows?limit=5":    "/api/rows?limit=5",
		"":                     "/",
		"//evil.example":       "/",
		"https://evil.example": "/",
		"http://evil.example":  "/",
		"evil.example":         "/",
		"/api/auth":            "/",
	}
	for in, want := range cases {
		if got := safeNext(in); got != want {
			t.Errorf("safeNext(%q) = %q, want %q", in, got, want)
		}
	}
}

// With -no-auth the form is pointless and simply lets the caller through.
func TestTokenFormWithAuthDisabled(t *testing.T) {
	h := newTestAPI(t, "")
	res := postForm(t, h, url.Values{"token": {"anything"}}, "")
	if res.StatusCode != http.StatusSeeOther {
		t.Errorf("status = %d, want 303 with authentication disabled", res.StatusCode)
	}
}

// The token page names the commands that print the secret. If those change, this
// fails, which is the point: the advice has been wrong once already.
func TestTokenPageNamesWorkingCommands(t *testing.T) {
	h := newTestAPI(t, "secret")
	body, _ := io.ReadAll(get(t, h, "/", "").Body)
	for _, want := range []string{"make status", "cat .tls-viewer.token", "-no-auth"} {
		if !strings.Contains(string(body), want) {
			t.Errorf("the page no longer mentions %q", want)
		}
	}
}

// ------------------------------------------------------------ origin handling

/*
 * The cross-origin check has to let the operator's own browser through and stop
 * remote pages. Both halves had bugs.
 *
 * Comparing Origin to Host as a string refused an Origin carrying a trailing
 * slash, and any mixture of localhost with 127.0.0.1, which happens as soon as
 * the viewer is reached by a different name than the one in the address bar. That
 * is the same machine, and it broke the token form in normal use.
 */
func TestOriginIsLocalAcceptsThisMachine(t *testing.T) {
	for _, origin := range []string{
		"",                       // no Origin at all
		"http://localhost:8443",  //
		"http://localhost:8443/", // trailing slash
		"http://127.0.0.1:8443",  // reached by address instead of name
		"http://127.0.0.2:8443",  // the whole 127/8 range is loopback
		"http://[::1]:8443",      // IPv6 loopback
		"http://localhost:9999",  // another local port
		"HTTP://LOCALHOST:8443",  // scheme and host are case-insensitive
		"https://localhost:8443",
	} {
		if !originIsLocal(origin) {
			t.Errorf("originIsLocal(%q) = false, want true", origin)
		}
	}
}

/*
 * The other half: an earlier version accepted any host beginning with "127.",
 * which let 127.0.0.1.evil.example through. An attacker with their own DNS zone
 * could serve a page from that name and the browser would hand it over as the
 * Origin, waving a genuinely remote page past the check.
 */
func TestOriginIsLocalRefusesRemote(t *testing.T) {
	for _, origin := range []string{
		"http://127.0.0.1.evil.example", // the prefix hole
		"http://localhost.evil.example",
		"http://127.0.0.1@evil.example", // userinfo, not a host
		"http://evil.example",
		"https://evil.example",
		"http://192.168.1.10:8443",
		"http://10.0.0.5",
		"null", // opaque origin from a sandboxed document
		"NULL", //
		"file://",
		"http://",
		"not a url at all",
		"ftp://localhost",
	} {
		if originIsLocal(origin) {
			t.Errorf("originIsLocal(%q) = true, want false", origin)
		}
	}
}

func TestIsLoopbackName(t *testing.T) {
	local := []string{"localhost", "LOCALHOST", "127.0.0.1", "127.1.2.3", "::1", "[::1]"}
	for _, h := range local {
		if !isLoopbackName(h) {
			t.Errorf("isLoopbackName(%q) = false, want true", h)
		}
	}
	remote := []string{
		"127.0.0.1.evil.example", "localhost.evil.example", "evil.example",
		"192.168.1.10", "10.0.0.5", "0.0.0.0", "", "127",
	}
	for _, h := range remote {
		if isLoopbackName(h) {
			t.Errorf("isLoopbackName(%q) = true, want false", h)
		}
	}
}

// The end the operator actually meets: submitting the token from a page reached
// by one loopback name while the request carries the other must work.
func TestTokenFormAcrossLoopbackNames(t *testing.T) {
	const secret = "mixed-names"
	h := newTestAPI(t, secret)

	cases := []struct{ host, origin string }{
		{"localhost:8443", "http://localhost:8443"},
		{"localhost:8443", "http://127.0.0.1:8443"},
		{"127.0.0.1:8443", "http://localhost:8443"},
		{"localhost:8443", "http://localhost:8443/"},
	}
	for _, tc := range cases {
		form := url.Values{"token": {secret}, "next": {"/"}}
		r := httptest.NewRequest("POST", "http://"+tc.host+"/api/auth",
			strings.NewReader(form.Encode()))
		r.Host = tc.host
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", tc.origin)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)

		if w.Result().StatusCode != http.StatusSeeOther {
			t.Errorf("Host %s with Origin %s gave %d, want 303",
				tc.host, tc.origin, w.Result().StatusCode)
		}
	}
}

/*
 * The referrer policy and the Origin check interact in a way that is easy to
 * reintroduce.
 *
 * Per the Fetch standard, a non-GET request in no-cors mode sent under a
 * no-referrer policy has its Origin header set to the literal "null". A form
 * submission is exactly that, so serving Referrer-Policy: no-referrer made the
 * token form fail its own cross-origin check with "refused: null". The header
 * added for privacy was breaking the login.
 *
 * same-origin keeps referrers off cross-origin navigations, which is the entire
 * privacy concern for a loopback tool, and leaves the real Origin intact.
 */
func TestReferrerPolicyDoesNotBreakFormOrigin(t *testing.T) {
	h := newTestAPI(t, "secret")
	res := get(t, h, "/", "")

	got := res.Header.Get("Referrer-Policy")
	if got == "no-referrer" {
		t.Error("Referrer-Policy is no-referrer, which makes browsers send " +
			"Origin: null on form posts and breaks the token form")
	}
	if got != "same-origin" {
		t.Errorf("Referrer-Policy = %q, want same-origin", got)
	}
}

// An opaque origin must still be refused, but not with a dead end: whoever was
// submitting the token needs the form back and an explanation.
func TestOpaqueOriginOnFormGetsTheFormBack(t *testing.T) {
	const secret = "right"
	h := newTestAPI(t, secret)

	res := postForm(t, h, url.Values{"token": {secret}}, "null")
	if res.StatusCode != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401 with the form re-rendered", res.StatusCode)
	}
	body, _ := io.ReadAll(res.Body)
	if !strings.Contains(string(body), `name="token"`) {
		t.Error("the form was not offered again")
	}
	if !strings.Contains(string(body), "opaque origin") {
		t.Error("the page does not explain what went wrong")
	}
	for _, c := range res.Cookies() {
		if c.Name == authTokenCookie {
			t.Error("an opaque origin was granted a session anyway")
		}
	}
	if strings.Contains(string(body), secret) {
		t.Error("the page leaked the token")
	}
}

// Other paths keep the terse plain-text refusal; only the form needs a page.
func TestOpaqueOriginElsewhereIsPlainForbidden(t *testing.T) {
	h := newTestAPI(t, "secret")

	r := httptest.NewRequest("POST", "http://127.0.0.1:8443/api/clear", nil)
	r.Header.Set("Origin", "null")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)

	if w.Result().StatusCode != http.StatusForbidden {
		t.Errorf("status = %d, want 403", w.Result().StatusCode)
	}
}

/*
 * The cookie is what actually stops cross-site requests reaching the
 * authenticated endpoints: SameSite=Strict means a remote page cannot get the
 * browser to attach it at all. The Origin check is a second layer. Asserting the
 * attribute here records which of the two is load-bearing.
 */
func TestSessionCookieIsSameSiteStrict(t *testing.T) {
	const secret = "s"
	h := newTestAPI(t, secret)

	res := postForm(t, h, url.Values{"token": {secret}}, "http://127.0.0.1:8443")
	for _, c := range res.Cookies() {
		if c.Name != authTokenCookie {
			continue
		}
		if c.SameSite != http.SameSiteStrictMode {
			t.Error("the session cookie is not SameSite=Strict")
		}
		if !c.HttpOnly {
			t.Error("the session cookie is not HttpOnly")
		}
		return
	}
	t.Fatal("no session cookie was set")
}
