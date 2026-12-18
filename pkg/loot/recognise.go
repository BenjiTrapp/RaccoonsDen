package loot

// AUTOMATIC COLLECTION — what a tool's output said it found, filed with where
// it came from.
//
// THE PROBLEM THIS SOLVES. pkg/harvest walks a host for DPAPI blobs, SSH keys,
// browser credential stores and cloud tokens, and reports them as structured
// findings. Nothing persisted them: they appeared in one command's output and
// were gone when the operator scrolled. Traffic Bender sees every Set-Cookie
// and Authorization header that crosses a MITM session and fed nothing at all.
//
// THE PROBLEM THIS CREATES, and it is the harder one. A credential store that
// fills itself from command output is a store full of whatever a regular
// expression thought looked like a secret. A base64 blob in a BOF's debug line
// becomes a "token"; a password-shaped string in a help text becomes a
// credential; and the report then contains findings nobody can reproduce.
//
// So the rule here is: TRUST STRUCTURE, MARK PATTERNS.
//
//   - A tool that reports findings in JSON is believed, because it decided.
//   - Anything scraped out of text carries a note saying it was pattern-matched
//     and from which command, so an operator reading a report knows which
//     findings a tool asserted and which a regex guessed.
//   - Everything NOT recognised is counted and reported, because "I found 3
//     things in 200 lines" invites the question "what about the rest", and the
//     answer has to exist.

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// PatternNote prefixes every item that came out of text rather than structure.
// It is a constant so a report generator can find them all.
const PatternNote = "PATTERN-MATCHED from command output, not reported by the tool"

// Recognition is what a command's output yielded.
type Recognition struct {
	Items []Item `json:"items"`
	// Skipped counts what was looked at and not taken. Without it a result of
	// "3 items" cannot be told apart from "3 items and 40 missed".
	Skipped int      `json:"skipped"`
	Honesty []string `json:"honesty,omitempty"`
}

// harvestFinding mirrors pkg/harvest.Finding closely enough to read its JSON
// without importing it.
//
// IT IS A SEPARATE STRUCT ON PURPOSE. Importing pkg/harvest here would make
// every build that includes loot also include the harvest collectors, and this
// package is meant to be readable by the controller alone. The field names are
// harvest's and a test pins them against its actual output shape.
type harvestFinding struct {
	Collector string `json:"collector"`
	Type      string `json:"type"`
	Path      string `json:"path,omitempty"`
	Encrypted bool   `json:"encrypted,omitempty"`
	Preview   string `json:"preview,omitempty"`
	Detail    string `json:"detail,omitempty"`
	Value     string `json:"value,omitempty"`
	// NO Source FIELD. harvest.Finding has none — the first version of this
	// mirror carried one, which meant the cookie-domain derivation below read a
	// field that was never populated and silently produced no domain. A mirror
	// that claims a field the original does not have is a mirror that lies in
	// the quietest possible way.
}

// harvestReport mirrors harvest.Result. The type is called Result there; the
// name here says what it is for.
type harvestReport struct {
	Findings []harvestFinding `json:"findings"`
}

// Patterns for the text path. Each is deliberately narrow: a pattern that
// matches more is a pattern that files more rubbish, and rubbish in a
// credential store is worse than a gap.
var (
	// Set-Cookie: name=value; Path=/; Domain=.x.test; Secure; HttpOnly
	reSetCookie = regexp.MustCompile(`(?i)\bset-cookie:\s*([^=\s;]+)=([^;\r\n]*)`)
	// Authorization: Bearer <token> — at least 20 chars, because anything
	// shorter is a placeholder in documentation.
	reBearer = regexp.MustCompile(`(?i)\bauthorization:\s*bearer\s+([A-Za-z0-9._~+/=-]{20,})`)
	// Authorization: Basic <base64>
	reBasic = regexp.MustCompile(`(?i)\bauthorization:\s*basic\s+([A-Za-z0-9+/=]{8,})`)
	// A net-NTLMv2 response as Responder and friends print it.
	reNetNTLM = regexp.MustCompile(`([^\s:]+)::([^\s:]+):([0-9A-Fa-f]{16}):([0-9A-Fa-f]{32}):([0-9A-Fa-f]+)`)
	// A Kerberoast hash.
	reKrb = regexp.MustCompile(`\$krb5(?:tgs|asrep)\$[^\s]{20,}`)
	// An NT hash on its own line, as a pwdump-style line user:rid:lm:nt:::
	rePwdump = regexp.MustCompile(`(?m)^([^\s:]+):(\d+):([0-9A-Fa-f]{32}):([0-9A-Fa-f]{32}):::`)
	// A cookie header the other way round, as a browser sends it.
	//
	// IT MUST NOT MATCH "Set-Cookie:", which CONTAINS "Cookie:". The first
	// version used \bcookie: and matched every response header too — so each
	// Set-Cookie was also split on ";" and every attribute counted as a skipped
	// candidate. Measured: four Set-Cookie lines produced a skip count of 14.
	// Anchored to the start of a line instead.
	reCookieHeader = regexp.MustCompile(`(?im)^[ \t]*cookie:[ \t]*([^\r\n]+)`)
)

// cookieNamesWorthTaking are the session cookies that matter. A MITM session
// carries dozens of analytics and consent cookies, and filing all of them turns
// the loot list into a browser's cookie jar.
//
// THE LIST IS A FILTER, NOT A CLASSIFIER: a cookie not on it is counted as
// skipped and the count is reported, so a session held together by some
// application's own cookie name is visibly absent rather than silently
// discarded.
var cookieNamesWorthTaking = []string{
	"estsauth", "estsauthpersistent", "estsauthlight", "sids", "sid", "ssosid",
	"jsessionid", "phpsessid", "asp.net_sessionid", "aspxauth", ".aspxauth",
	"connect.sid", "session", "sessionid", "_session", "laravel_session",
	"remember_token", "auth_token", "access_token", "id_token",
	"fedauth", "fedauth1", "rtfa", "msisauth", "msisauthenticated",
	"__host-", "__secure-",
}

func cookieWorthTaking(name string) bool { return CookieWorthTakingKind(name) != "" }

// CookieWorthTakingKind says how a name matched the list, not only whether:
// "name" for an exact entry, "prefix" for a "__" entry such as __Host-, and ""
// for no match. It is for pkg/ridersession's session finder, which has to
// propose the same cookies this collector files but must not tell an operator
// that __Host-cookieconsent is a recognised session name. A __Host- or
// __Secure- prefix constrains how a cookie is scoped and says nothing about
// what it holds, so the two matches are not equal evidence.
//
// It is a function and not the exported slice because an exported slice lets
// any caller append to or edit the one list the collector's filter depends on.
// The cost is that a caller can ask a question of the list but not read it.
func CookieWorthTakingKind(name string) string {
	n := strings.ToLower(strings.TrimSpace(name))
	for _, w := range cookieNamesWorthTaking {
		if strings.HasPrefix(w, "__") {
			if strings.HasPrefix(n, w) {
				return "prefix"
			}
			continue
		}
		if n == w {
			return "name"
		}
	}
	return ""
}

// Recognise reads a command's output and files what it can attribute.
//
// src carries the peer and the command; everything produced here inherits it,
// which is why automatic collection can satisfy the provenance rule for free:
// at this point we know exactly which implant ran exactly what.
func Recognise(command, output string, src Provenance) Recognition {
	var rec Recognition
	if src.Collector == "" {
		src.Collector = "auto"
	}

	// ── structured first ─────────────────────────────────────────────────
	//
	// A tool that reports findings as JSON has already decided what they are.
	// Believing it is both more accurate and cheaper than scraping its prose.
	if items, ok := recogniseHarvestJSON(output, src); ok {
		rec.Items = append(rec.Items, items...)
		rec.Honesty = append(rec.Honesty,
			fmt.Sprintf("%d item(s) came from a tool's own JSON report and are believed "+
				"as reported — the tool decided what they were, not a pattern here.",
				len(items)))
		return rec
	}

	// ── then patterns, each marked as such ───────────────────────────────
	before := len(rec.Items)
	rec.Items = append(rec.Items, recognisePatterns(command, output, src, &rec.Skipped)...)
	found := len(rec.Items) - before

	if found > 0 {
		rec.Honesty = append(rec.Honesty, fmt.Sprintf(
			"%d item(s) were PATTERN-MATCHED out of this command's text output. A tool "+
				"did not report them as findings — a regular expression recognised their "+
				"shape. Each carries that note so a report can tell the two apart.", found))
	}
	if rec.Skipped > 0 {
		rec.Honesty = append(rec.Honesty, fmt.Sprintf(
			"%d candidate(s) were looked at and NOT taken: a cookie whose name is not a "+
				"known session cookie, or a value too short to be a credential. They are "+
				"counted rather than dropped silently, because \"3 found\" and \"3 found "+
				"out of 40\" are different answers.", rec.Skipped))
	}
	return rec
}

func recogniseHarvestJSON(output string, src Provenance) ([]Item, bool) {
	t := strings.TrimSpace(output)
	if !strings.HasPrefix(t, "{") || !strings.Contains(t, `"findings"`) {
		return nil, false
	}
	var rep harvestReport
	if err := json.Unmarshal([]byte(t), &rep); err != nil {
		return nil, false
	}
	if len(rep.Findings) == 0 {
		// A report with no findings IS a successful structured answer, and
		// returning ok=true stops the pattern path from scraping the JSON
		// itself for base64 that looks like a token.
		return nil, true
	}
	var out []Item
	for _, f := range rep.Findings {
		if strings.TrimSpace(f.Value) == "" {
			// The collector found it and did not carry the material — a
			// located-but-not-extracted artefact. That belongs in findings,
			// not in loot: there is nothing to use.
			continue
		}
		s := src
		if f.Collector != "" {
			s.Collector = f.Collector
		}
		if f.Path != "" {
			s.Path = f.Path
		}

		it := Item{
			Kind:   Classify(f.Type+" "+f.Path, f.Value),
			User:   f.Preview,
			Realm:  f.Detail,
			Secret: f.Value,
			Source: s,
		}
		if it.Kind == KindCookie {
			// harvest reports no domain, so a cookie it finds in a browser
			// store cannot be injected from here. It is still filed — the
			// value is real — and the export will count it as unusable rather
			// than inventing a domain.
			it.Note = "harvest reports no cookie domain; this cannot be exported " +
				"for injection without one"
			// Nor any attribute: none of them is a fact.
			it.Unrecorded = append([]string(nil), CookieAttrNames...)
		}
		if it.Validate() == nil {
			out = append(out, it)
		}
	}
	return out, true
}

func recognisePatterns(command, output string, src Provenance, skipped *int) []Item {
	var out []Item
	note := PatternNote
	if c := strings.TrimSpace(command); c != "" {
		note += " (" + firstWord(c) + ")"
	}
	src.Command = command
	now := time.Now()

	add := func(it Item) {
		if it.Note == "" {
			it.Note = note
		} else {
			it.Note = note + " · " + it.Note
		}
		it.Source = src
		if it.Validate() == nil {
			out = append(out, it)
		} else {
			*skipped++
		}
	}

	// Set-Cookie, which is what a MITM workbench sees.
	for _, m := range reSetCookie.FindAllStringSubmatch(output, -1) {
		name, value := m[1], m[2]
		if !cookieWorthTaking(name) {
			*skipped++
			continue
		}
		// The attributes follow the value on the same header line, and are read
		// from this header onwards, not from anywhere on the line.
		line := lineAround(output, m[0])
		header := line
		if i := strings.Index(line, m[0]); i >= 0 {
			header = line[i:]
		}
		it := parseSetCookieAttrs(header, now)
		it.Kind, it.User, it.Secret = KindCookie, name, strings.TrimSpace(value)
		if it.Domain == "" {
			// A Set-Cookie with no Domain applies to the host that sent it,
			// which this output does not necessarily name. Without a domain a
			// cookie cannot be injected, so it is counted rather than filed
			// against a guess.
			*skipped++
			continue
		}
		add(it)
	}

	// A browser's own Cookie: header, which carries several at once.
	for _, m := range reCookieHeader.FindAllStringSubmatch(output, -1) {
		for _, pair := range strings.Split(m[1], ";") {
			kv := strings.SplitN(strings.TrimSpace(pair), "=", 2)
			if len(kv) != 2 || !cookieWorthTaking(kv[0]) {
				*skipped++
				continue
			}
			// A Cookie: header names no domain at all — it is what the browser
			// sent, not what the server set. Counted, never guessed.
			*skipped++
		}
	}

	for _, m := range reBearer.FindAllStringSubmatch(output, -1) {
		add(Item{Kind: KindToken, User: "Bearer", Secret: m[1]})
	}
	for _, m := range reBasic.FindAllStringSubmatch(output, -1) {
		add(Item{Kind: KindPassword, User: "Basic", Secret: m[1],
			Note: "base64 of user:password from an Authorization header"})
	}
	for _, m := range reNetNTLM.FindAllStringSubmatch(output, -1) {
		add(Item{Kind: KindHash, User: m[1], Realm: m[2], Secret: m[0]})
	}
	for _, m := range reKrb.FindAllString(output, -1) {
		add(Item{Kind: KindHash, Secret: m})
	}
	for _, m := range rePwdump.FindAllStringSubmatch(output, -1) {
		add(Item{Kind: KindHash, User: m[1], Secret: m[3] + ":" + m[4]})
	}
	return out
}

func firstWord(s string) string {
	if i := strings.IndexAny(s, " \t"); i > 0 {
		return s[:i]
	}
	return s
}

// lineAround returns the output line containing needle, so a Set-Cookie's
// attributes can be read from the same header rather than from anywhere in the
// output.
func lineAround(output, needle string) string {
	i := strings.Index(output, needle)
	if i < 0 {
		return ""
	}
	start := strings.LastIndexByte(output[:i], '\n') + 1
	end := strings.IndexByte(output[i:], '\n')
	if end < 0 {
		return output[start:]
	}
	return output[start : i+end]
}
