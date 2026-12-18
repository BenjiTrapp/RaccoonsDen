// Package loot turns what an engagement has COLLECTED into something an
// operator can act on, and keeps the answer to "where did this come from"
// attached to it.
//
// WHY THIS IS NOT JUST A LIST. A credential without provenance is unusable in
// both directions: it cannot go in a report, because nobody can say how it was
// obtained, and it cannot be handed to a client for revocation, because nobody
// can say which host leaked it. So Provenance is not optional here — an item
// that cannot say where it came from is refused rather than stored.
//
// WHY IT IS A PACKAGE AND NOT A HANDLER. Three things in here are the kind that
// look right when they are wrong, and none of them can be tested through a
// browser:
//
//   - the cookie export format, whose rules are three lines of someone else's
//     source code and whose failure mode is a browser that silently ignores
//     the import;
//   - the classification, which decides whether a blob is a password, a hash,
//     a ticket or a session — and a ticket shown as a password sends an
//     operator to type it into a login form;
//   - the redaction, which is the difference between a console that can be
//     screenshotted and one that cannot.
package loot

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Kind is what a piece of loot IS. The distinction matters because each kind is
// used differently: a password is typed, a hash is passed, a cookie is injected
// into a browser, a ticket is loaded into a session.
type Kind string

const (
	KindPassword Kind = "password"
	KindHash     Kind = "hash"    // NT / NTLM / net-NTLMv2 — crackable or passable
	KindCookie   Kind = "cookie"  // a browser session cookie
	KindToken    Kind = "token"   // a bearer/refresh/PRT assertion
	KindTicket   Kind = "ticket"  // Kerberos
	KindKey      Kind = "key"     // an SSH or API key
	KindUnknown  Kind = "unknown" // kept as unknown rather than guessed
)

// Provenance is where a piece of loot came from. Every field exists because a
// report or a revocation request needs it.
type Provenance struct {
	// Peer is the implant that produced it. Without this nobody can say which
	// host leaked the credential.
	Peer string `json:"peer,omitempty"`
	// Collector names the mechanism: loginclone, dpapi, logtap, ad-breaker…
	Collector string `json:"collector"`
	// Command is what was actually run, with the credential masked. It is the
	// difference between "we obtained it" and "we can show how".
	Command string `json:"command,omitempty"`
	// Host is the target the loot is FOR, which is not the peer it came from.
	Host string `json:"host,omitempty"`
	When string `json:"when,omitempty"`
	// Path is where it was found on the host, when that is known.
	Path string `json:"path,omitempty"`
}

// Item is one piece of loot.
type Item struct {
	Kind Kind `json:"kind"`
	// Realm is the domain, tenant or site the credential belongs to.
	Realm string `json:"realm,omitempty"`
	User  string `json:"user,omitempty"`
	// Secret is the value. It is NEVER included in a list response — see
	// Redacted, which is what the card renders.
	Secret string     `json:"secret,omitempty"`
	Source Provenance `json:"source"`
	// Note carries what the operator should know about this specific item:
	// that a hash is net-NTLMv2 and therefore crackable but not passable, that
	// a cookie is httpOnly and cannot be set from a page.
	Note string `json:"note,omitempty"`

	// Cookie fields, set only for KindCookie.
	Domain   string `json:"domain,omitempty"`
	Path     string `json:"path,omitempty"`
	HTTPOnly bool   `json:"http_only,omitempty"`
	Secure   bool   `json:"secure,omitempty"`
	Expires  int64  `json:"expires,omitempty"`
	// Unrecorded names the cookie attributes above (CookieAttrNames) that were
	// never recorded, so their zero values are not facts. See cookieattrs.go.
	Unrecorded []string `json:"unrecorded,omitempty"`
}

// ErrNoProvenance is returned for an item that cannot say where it came from.
type ErrNoProvenance struct{ What string }

func (e ErrNoProvenance) Error() string {
	return "loot without provenance is unusable in both directions — it cannot go in a " +
		"report and it cannot be handed over for revocation: " + e.What
}

// Validate refuses an item that cannot be attributed or has nothing in it.
func (it Item) Validate() error {
	if it.Source.Collector == "" {
		return ErrNoProvenance{What: "no collector"}
	}
	if it.Secret == "" && it.Kind != KindUnknown {
		return fmt.Errorf("a %s with no value is not loot", it.Kind)
	}
	if it.Kind == KindCookie && it.Domain == "" {
		return fmt.Errorf("a cookie with no domain cannot be injected anywhere")
	}
	return nil
}

// ---------------------------------------------------------------- redaction

// Redacted is the shape the console lists. THE SECRET IS NOT IN IT.
//
// A console that shows secrets in a list cannot be screenshotted, shared in a
// standup, or left open on a second monitor — and operators do all three. The
// value is fetched by an explicit, audited reveal.
type Redacted struct {
	Kind   Kind       `json:"kind"`
	Realm  string     `json:"realm,omitempty"`
	User   string     `json:"user,omitempty"`
	Hint   string     `json:"hint"`
	Length int        `json:"length"`
	Source Provenance `json:"source"`
	Note   string     `json:"note,omitempty"`
	Domain string     `json:"domain,omitempty"`
}

// Redact produces the list shape.
//
// THE HINT IS DELIBERATELY NOT THE FIRST FEW CHARACTERS of a password. Those
// are the part a human remembers and the part that makes a guess from a
// password list work. For a password the hint is only its length and shape; for
// a cookie or a token, where the first bytes are a format marker and not a
// secret, a short prefix is useful and safe.
func Redact(it Item) Redacted {
	r := Redacted{
		Kind: it.Kind, Realm: it.Realm, User: it.User,
		Length: len(it.Secret), Source: it.Source, Note: it.Note,
		Domain: it.Domain,
	}
	switch it.Kind {
	case KindPassword:
		r.Hint = describeShape(it.Secret)
	case KindHash:
		// A hash is already a digest; its prefix identifies the format, which
		// is what an operator needs to choose a tool.
		r.Hint = prefix(it.Secret, 8) + "… (" + hashFormat(it.Secret) + ")"
	case KindCookie, KindToken, KindTicket, KindKey:
		r.Hint = prefix(it.Secret, 12) + "…"
	default:
		r.Hint = "(" + fmt.Sprintf("%d", len(it.Secret)) + " bytes)"
	}
	return r
}

func prefix(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// describeShape says what a password looks like without leaking any of it.
// "14 chars, upper+lower+digits+symbol" is enough for an operator to recognise
// a pattern across an estate and tells an onlooker nothing.
func describeShape(s string) string {
	var up, low, dig, sym bool
	for _, c := range s {
		switch {
		case c >= 'A' && c <= 'Z':
			up = true
		case c >= 'a' && c <= 'z':
			low = true
		case c >= '0' && c <= '9':
			dig = true
		default:
			sym = true
		}
	}
	var classes []string
	if up {
		classes = append(classes, "upper")
	}
	if low {
		classes = append(classes, "lower")
	}
	if dig {
		classes = append(classes, "digits")
	}
	if sym {
		classes = append(classes, "symbol")
	}
	if len(classes) == 0 {
		return fmt.Sprintf("%d chars", len(s))
	}
	return fmt.Sprintf("%d chars, %s", len(s), strings.Join(classes, "+"))
}

// hashFormat names a hash by its shape so the operator knows what it is good
// for. The distinction that matters: an NT hash can be PASSED, a net-NTLMv2
// response can only be CRACKED, and confusing them wastes an engagement.
func hashFormat(s string) string {
	t := strings.TrimSpace(s)
	switch {
	case strings.Count(t, ":") >= 4 && strings.Contains(strings.ToUpper(t), "::"):
		return "net-NTLMv2 — crackable, NOT passable"
	case len(t) == 65 && t[32] == ':':
		return "LM:NT — passable"
	case len(t) == 32 && isHex(t):
		return "NT — passable"
	case strings.HasPrefix(t, "$krb5"):
		return "Kerberos — crackable"
	case strings.HasPrefix(t, "aad3b435b51404eeaad3b435b51404ee:"):
		return "LM:NT with an empty LM — passable"
	default:
		return "unrecognised format"
	}
}

func isHex(s string) bool {
	for _, c := range s {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return len(s) > 0
}

// ---------------------------------------------------------------- classify

// Classify guesses a kind from a value and a hint, and says UNKNOWN when it
// cannot.
//
// IT RETURNS UNKNOWN RATHER THAN PASSWORD AS A DEFAULT. A Kerberos ticket shown
// as a password sends an operator to type it into a login form; a hash shown as
// a password sends them to crack something that is already the thing they need.
// "I do not know what this is" is a usable answer.
func Classify(name, value string) Kind {
	n := strings.ToLower(strings.TrimSpace(name))
	v := strings.TrimSpace(value)

	switch {
	case strings.Contains(n, "cookie"):
		return KindCookie
	case strings.Contains(n, "ticket") || strings.HasPrefix(v, "doIF") ||
		strings.HasPrefix(v, "$krb5"):
		// doIF… is the base64 of a .kirbi's ASN.1 header, which is how a
		// Kerberos ticket arrives from every tool that exports one.
		return KindTicket
	case strings.Contains(n, "refreshtoken") || strings.Contains(n, "token") ||
		strings.HasPrefix(v, "eyJ"):
		// eyJ… is base64 '{"' — a JWT, which is a token and not a password.
		return KindToken
	case strings.HasPrefix(v, "-----BEGIN") || strings.Contains(n, "privatekey") ||
		strings.Contains(n, "id_rsa") || strings.Contains(n, "id_ed25519"):
		return KindKey
	case hashFormat(v) != "unrecognised format":
		return KindHash
	case strings.Contains(n, "password") || strings.Contains(n, "passwd") ||
		strings.Contains(n, "pwd") || strings.Contains(n, "secret"):
		return KindPassword
	// pkg/harvest's OWN TYPE VOCABULARY. These are the names its collectors
	// emit, and none of them contains the word "password" — so a browser-stored
	// credential arrived here as "unknown" and the one kind that says "type
	// this into a login form" was the one it did not get. Found by feeding the
	// classifier a real harvest finding rather than a constructed one.
	case strings.Contains(n, "login_data") || strings.Contains(n, "logindata") ||
		strings.Contains(n, "credential") || strings.Contains(n, "keychain") ||
		strings.Contains(n, "wifi") || strings.Contains(n, "unattend") ||
		strings.Contains(n, "autologon") || strings.Contains(n, "vnc") ||
		strings.Contains(n, "rdp"):
		return KindPassword
	default:
		return KindUnknown
	}
}

// ---------------------------------------------------------------- export

// browserCookie is the shape a Chrome cookie-import extension consumes.
//
// THE FIELD NAMES AND THE RULES BELOW ARE NOT INVENTED. They are evilginx2's
// own `cookieTokensToJSON`, read from its source rather than recalled, because
// the failure mode of getting them wrong is not an error: the extension imports
// the JSON, the browser accepts it, and the session simply does not work. Three
// rules in particular:
//
//	expirationDate  now + 365 days, in Unix SECONDS (not milliseconds — a
//	                millisecond value is ~year 56000 and Chrome discards it)
//	secure          set from the NAME, for __Host- and __Secure- prefixes
//	hostOnly        false when the domain starts with a dot, true otherwise
//
// The `secure` rule is a limitation we inherit knowingly: evilginx derives it
// from the prefix because its own capture does not record the flag. Where WE do
// know the real flag we use it, and ExportHonesty says which happened.
type browserCookie struct {
	Path           string `json:"path"`
	Domain         string `json:"domain"`
	ExpirationDate int64  `json:"expirationDate"`
	Value          string `json:"value"`
	Name           string `json:"name"`
	HTTPOnly       bool   `json:"httpOnly"`
	HostOnly       bool   `json:"hostOnly"`
	Secure         bool   `json:"secure"`
	Session        bool   `json:"session"`
}

// CookieExport is the JSON plus what it could not carry.
type CookieExport struct {
	JSON    string   `json:"json"`
	Count   int      `json:"count"`
	Honesty []string `json:"honesty"`
}

// ExportCookies renders cookie loot in the format a browser importer eats.
//
// now is a parameter so the expiry is testable: a function that reads the clock
// cannot be checked against a known value, and the expiry is one of the three
// rules most likely to be silently wrong.
func ExportCookies(items []Item, now time.Time) (CookieExport, error) {
	var out []browserCookie
	var derivedSecure, knownSecure, sessionOnly int

	for _, it := range items {
		if it.Kind != KindCookie {
			continue
		}
		if it.Domain == "" || it.User == "" {
			// User carries the cookie NAME for KindCookie. A nameless cookie
			// cannot be set.
			continue
		}
		c := browserCookie{
			Path:     it.Path,
			Domain:   it.Domain,
			Value:    it.Secret,
			Name:     it.User,
			HTTPOnly: it.HTTPOnly,
			Session:  false,
		}
		if c.Path == "" {
			c.Path = "/"
		}
		// Unix SECONDS. Chrome's cookie API takes seconds; a millisecond value
		// lands around the year 56000 and is discarded without a message.
		if it.Expires > 0 {
			c.ExpirationDate = it.Expires
		} else {
			c.ExpirationDate = now.Add(365 * 24 * time.Hour).Unix()
			sessionOnly++
		}
		// The real flag when we have it; evilginx's prefix rule when we do not.
		if it.Secure {
			c.Secure = true
			knownSecure++
		} else if strings.HasPrefix(c.Name, "__Host-") ||
			strings.HasPrefix(c.Name, "__Secure-") {
			c.Secure = true
			derivedSecure++
		}
		// hostOnly is the inverse of "the domain is a suffix match".
		c.HostOnly = !strings.HasPrefix(c.Domain, ".")
		out = append(out, c)
	}

	if len(out) == 0 {
		return CookieExport{}, fmt.Errorf("no cookie loot to export: %d item(s) were "+
			"considered and none was a cookie with both a name and a domain", len(items))
	}

	// Stable order so two exports of the same session are comparable.
	sort.Slice(out, func(i, j int) bool {
		if out[i].Domain != out[j].Domain {
			return out[i].Domain < out[j].Domain
		}
		return out[i].Name < out[j].Name
	})

	b, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return CookieExport{}, err
	}

	ex := CookieExport{JSON: string(b), Count: len(out)}
	ex.Honesty = append(ex.Honesty,
		"This is the field layout evilginx2 emits, which is what the Chrome cookie "+
			"importers consume. It is not a format we chose; it is read from their source.")
	if sessionOnly > 0 {
		ex.Honesty = append(ex.Honesty, fmt.Sprintf(
			"%d cookie(s) had no recorded expiry and were given one YEAR from now, which "+
				"is what evilginx does. A session cookie imported that way outlives the "+
				"session it came from — the server may still invalidate it at any time.",
			sessionOnly))
	}
	if derivedSecure > 0 {
		ex.Honesty = append(ex.Honesty, fmt.Sprintf(
			"%d cookie(s) got their `secure` flag GUESSED from the __Host-/__Secure- name "+
				"prefix, because the capture did not record it. A cookie that was Secure "+
				"without such a prefix is exported as secure:false, and the browser will "+
				"then send it over http as well.", derivedSecure))
	}
	if knownSecure > 0 {
		ex.Honesty = append(ex.Honesty, fmt.Sprintf(
			"%d cookie(s) carried a real `secure` flag from the capture and use it.",
			knownSecure))
	}
	ex.Honesty = append(ex.Honesty,
		"httpOnly is exported as captured. An httpOnly cookie CANNOT be set by page "+
			"JavaScript — it needs an extension with the cookies permission, which is "+
			"what these importers are for.")
	ex.Honesty = append(ex.Honesty,
		"EditThisCookie is gone: it never moved to manifest v3. evilginx's own source "+
			"points at StorageAce instead, and the Evilginx cookie-importer extension "+
			"consumes this same layout.")
	return ex, nil
}

// ---------------------------------------------------------------- dedup

// Dedup collapses items that are the same secret for the same principal, and
// KEEPS EVERY PROVENANCE. Two hosts leaking one password is a different finding
// from one host leaking it twice, and a dedup that discarded the second source
// would erase the difference.
func Dedup(items []Item) []Item {
	type key struct {
		kind, realm, user, secret, domain string
	}
	order := []key{}
	merged := map[key]Item{}
	sources := map[key][]Provenance{}

	for _, it := range items {
		k := key{string(it.Kind), it.Realm, it.User, it.Secret, it.Domain}
		if _, seen := merged[k]; !seen {
			merged[k] = it
			order = append(order, k)
		}
		dup := false
		for _, p := range sources[k] {
			if p == it.Source {
				dup = true
			}
		}
		if !dup {
			sources[k] = append(sources[k], it.Source)
		}
	}

	out := make([]Item, 0, len(order))
	for _, k := range order {
		it := merged[k]
		if n := len(sources[k]); n > 1 {
			var where []string
			for _, p := range sources[k] {
				w := p.Collector
				if p.Peer != "" {
					w += "@" + prefix(p.Peer, 12)
				}
				where = append(where, w)
			}
			note := fmt.Sprintf("seen %d times: %s", n, strings.Join(where, ", "))
			if it.Note != "" {
				note = it.Note + " · " + note
			}
			it.Note = note
		}
		out = append(out, it)
	}
	return out
}
