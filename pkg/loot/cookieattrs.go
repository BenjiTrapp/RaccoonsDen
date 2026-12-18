package loot

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// COOKIE ATTRIBUTES SURVIVE FILING IN THE NOTE.
//
// store.Finding has no fields for a cookie's Path, Secure, HttpOnly or expiry,
// and every collector in the tree shares that type, so they travel in Detail —
// which the read path maps to Item.Note — as one stable, machine-readable
// segment appended last:
//
//	cookie attributes: {"path":"/","secure":true,"http_only":false,"expires":0}
//
// A key that is ABSENT was not recorded. That is the point of the encoding: a
// Set-Cookie with no Path attribute does not say "/" (the browser derives a
// default path from a request URL the output does not carry), and a cookie
// filed before this encoding existed says nothing at all. Reading either as
// "Path=/, not Secure, not HttpOnly, session" would be inventing values nobody
// chose; Unrecorded names what is missing so a consumer can refuse instead.
// expires is Unix seconds; 0 means a session cookie, which is a recorded fact.
//
// The marker contains a space so cookieDomainOf, which reads Detail as a last
// resort and takes only a dotted word with no space, can never mistake the
// segment for a domain.

// CookieAttrMarker introduces the encoded segment.
const CookieAttrMarker = "cookie attributes: "

// The four attribute names, as Unrecorded reports them.
const (
	CookieAttrPath     = "path"
	CookieAttrSecure   = "secure"
	CookieAttrHTTPOnly = "http_only"
	CookieAttrExpires  = "expires"
)

// CookieAttrNames is every attribute the encoding carries, in a fixed order.
var CookieAttrNames = []string{CookieAttrPath, CookieAttrSecure, CookieAttrHTTPOnly, CookieAttrExpires}

type cookieAttrs struct {
	Path     *string `json:"path,omitempty"`
	Secure   *bool   `json:"secure,omitempty"`
	HTTPOnly *bool   `json:"http_only,omitempty"`
	Expires  *int64  `json:"expires,omitempty"`
}

// EncodeCookieAttrs is the segment for a cookie item: its recorded attributes,
// and none of the ones it.Unrecorded names.
func EncodeCookieAttrs(it Item) string {
	var a cookieAttrs
	missing := map[string]bool{}
	for _, n := range it.Unrecorded {
		missing[n] = true
	}
	if !missing[CookieAttrPath] {
		p := it.Path
		a.Path = &p
	}
	if !missing[CookieAttrSecure] {
		s := it.Secure
		a.Secure = &s
	}
	if !missing[CookieAttrHTTPOnly] {
		h := it.HTTPOnly
		a.HTTPOnly = &h
	}
	if !missing[CookieAttrExpires] {
		e := it.Expires
		if e < 0 {
			e = 0
		}
		a.Expires = &e
	}
	b, _ := json.Marshal(a)
	return CookieAttrMarker + string(b)
}

// WithCookieAttrs appends the segment to a note, " · "-separated as notes are.
func WithCookieAttrs(note string, it Item) string {
	seg := EncodeCookieAttrs(it)
	if strings.TrimSpace(note) == "" {
		return seg
	}
	return note + " · " + seg
}

// ApplyCookieAttrs reads the segment out of a stored note into it: the recorded
// attributes are set, the rest are listed in it.Unrecorded, and it.Note is the
// note with the segment removed. With no segment (a cookie filed before the
// encoding, or by a collector that never wrote one) every attribute is
// unrecorded. The LAST segment is the one read, because the filer appends its
// own after whatever text a collector supplied.
func ApplyCookieAttrs(it *Item, note string) {
	it.Note = note
	it.Path, it.Secure, it.HTTPOnly, it.Expires = "", false, false, 0
	var a cookieAttrs
	if i := strings.LastIndex(note, CookieAttrMarker); i >= 0 {
		dec := json.NewDecoder(strings.NewReader(note[i+len(CookieAttrMarker):]))
		if dec.Decode(&a) == nil {
			rest := strings.TrimSpace(note[:i])
			rest = strings.TrimSpace(strings.TrimSuffix(rest, "·"))
			it.Note = rest
		} else {
			a = cookieAttrs{}
		}
	}
	it.Unrecorded = nil
	if a.Path != nil {
		it.Path = *a.Path
	} else {
		it.Unrecorded = append(it.Unrecorded, CookieAttrPath)
	}
	if a.Secure != nil {
		it.Secure = *a.Secure
	} else {
		it.Unrecorded = append(it.Unrecorded, CookieAttrSecure)
	}
	if a.HTTPOnly != nil {
		it.HTTPOnly = *a.HTTPOnly
	} else {
		it.Unrecorded = append(it.Unrecorded, CookieAttrHTTPOnly)
	}
	if a.Expires != nil {
		it.Expires = *a.Expires
	} else {
		it.Unrecorded = append(it.Unrecorded, CookieAttrExpires)
	}
}

// parseSetCookieAttrs reads the attributes after the name=value pair of one
// Set-Cookie header value, token by token. The old reading looked for
// "secure" and "httponly" anywhere on the line, so a cookie NAMED __Secure-x,
// or a Domain of secure.x.test, came out Secure whatever it said.
//
// Path is unrecorded when absent, because the browser's default path comes from
// the request URL. Secure and HttpOnly are flags: absent means false, which is
// recorded. With neither Expires nor Max-Age it is a session cookie; Max-Age
// wins over Expires, as in RFC 6265, and is counted from now, the time the
// output is read. An Expires that does not parse leaves the expiry unrecorded.
func parseSetCookieAttrs(header string, now time.Time) (it Item) {
	parts := strings.Split(header, ";")
	var expires, maxAge string
	var haveExpires, haveMaxAge, havePath bool
	for _, p := range parts[1:] {
		k, v, _ := strings.Cut(strings.TrimSpace(p), "=")
		k, v = strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)
		switch k {
		case "domain":
			it.Domain = v
		case "path":
			it.Path, havePath = v, true
		case "secure":
			it.Secure = true
		case "httponly":
			it.HTTPOnly = true
		case "expires":
			expires, haveExpires = v, true
		case "max-age":
			maxAge, haveMaxAge = v, true
		}
	}
	if !havePath || !strings.HasPrefix(it.Path, "/") {
		it.Path = ""
		it.Unrecorded = append(it.Unrecorded, CookieAttrPath)
	}
	switch {
	case haveMaxAge:
		n, err := strconv.ParseInt(maxAge, 10, 64)
		switch {
		case err != nil:
			it.Unrecorded = append(it.Unrecorded, CookieAttrExpires)
		case n <= 0:
			// A deletion: recorded as already expired, so applying it is refused.
			it.Expires = now.Unix()
		default:
			it.Expires = now.Unix() + n
		}
	case haveExpires:
		if t, ok := parseCookieDate(expires); ok {
			it.Expires = t.Unix()
		} else {
			it.Unrecorded = append(it.Unrecorded, CookieAttrExpires)
		}
	}
	return it
}

// parseCookieDate reads an Expires value in the HTTP date forms and in the
// dashed form servers commonly send in Set-Cookie ("Wed, 21-Oct-2026 07:28:00 GMT").
func parseCookieDate(v string) (time.Time, bool) {
	if t, err := http.ParseTime(v); err == nil && t.Unix() > 0 {
		return t, true
	}
	for _, layout := range []string{time.RFC1123, "Mon, 02-Jan-2006 15:04:05 MST", "Monday, 02-Jan-2006 15:04:05 MST", "Mon, 02-Jan-06 15:04:05 MST"} {
		if t, err := time.Parse(layout, v); err == nil && t.Unix() > 0 {
			return t, true
		}
	}
	return time.Time{}, false
}
