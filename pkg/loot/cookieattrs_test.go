package loot

import (
	"strings"
	"testing"
	"time"
)

func TestSetCookieAttributesAreReadAsTokensNotSubstrings(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	it := parseSetCookieAttrs("Set-Cookie: __Secure-x=v; Domain=secure.httponly.test; Path=/", now)
	if it.Secure || it.HTTPOnly {
		t.Errorf("a name and a domain containing secure/httponly made the cookie secure=%v httpOnly=%v", it.Secure, it.HTTPOnly)
	}
	if it.Domain != "secure.httponly.test" || it.Path != "/" || len(it.Unrecorded) != 0 || it.Expires != 0 {
		t.Errorf("got %+v", it)
	}
	it = parseSetCookieAttrs("Set-Cookie: a=v; secure; HTTPONLY; path=/x", now)
	if !it.Secure || !it.HTTPOnly || it.Path != "/x" {
		t.Errorf("flags in another case were not read: %+v", it)
	}
}

func TestAMissingPathAndAnUnreadableExpiryAreUnrecordedNotDefaulted(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	it := parseSetCookieAttrs("Set-Cookie: a=v; Domain=.x.test; Expires=someday", now)
	if strings.Join(it.Unrecorded, ",") != "path,expires" || it.Path != "" || it.Expires != 0 {
		t.Errorf("got %+v", it)
	}
}

func TestExpiryFormsAndMaxAge(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	want := time.Date(2037, 10, 21, 7, 28, 0, 0, time.UTC).Unix()
	for _, v := range []string{"Wed, 21 Oct 2037 07:28:00 GMT", "Wed, 21-Oct-2037 07:28:00 GMT"} {
		if got := parseSetCookieAttrs("Set-Cookie: a=v; Path=/; Expires="+v, now).Expires; got != want {
			t.Errorf("Expires=%s read as %d, want %d", v, got, want)
		}
	}
	if got := parseSetCookieAttrs("Set-Cookie: a=v; Path=/; Expires=Wed, 21 Oct 2037 07:28:00 GMT; Max-Age=60", now).Expires; got != now.Unix()+60 {
		t.Errorf("Max-Age did not win over Expires: %d", got)
	}
	if got := parseSetCookieAttrs("Set-Cookie: a=v; Path=/; Max-Age=0", now).Expires; got != now.Unix() {
		t.Errorf("Max-Age=0 is a deletion and must read as already expired: %d", got)
	}
}

func TestTheEncodedAttributesRoundTripAndTheLastSegmentWins(t *testing.T) {
	in := Item{Kind: KindCookie, Path: "/a;b", Secure: true, HTTPOnly: true, Expires: 2_000_000_000}
	// A collector's own text that imitates the segment comes first; the
	// filer's segment is appended after it and is the one read.
	note := WithCookieAttrs(`note · cookie attributes: {"path":"/evil","secure":false}`, in)
	var out Item
	ApplyCookieAttrs(&out, note)
	if out.Path != "/a;b" || !out.Secure || !out.HTTPOnly || out.Expires != 2_000_000_000 || len(out.Unrecorded) != 0 {
		t.Errorf("round trip gave %+v", out)
	}
	partial := in
	partial.Unrecorded = []string{CookieAttrPath, CookieAttrExpires}
	ApplyCookieAttrs(&out, WithCookieAttrs("", partial))
	if strings.Join(out.Unrecorded, ",") != "path,expires" || out.Path != "" || out.Expires != 0 || !out.Secure {
		t.Errorf("unrecorded attributes came back as values: %+v", out)
	}
	ApplyCookieAttrs(&out, "no segment at all")
	if len(out.Unrecorded) != 4 || out.Note != "no segment at all" {
		t.Errorf("a note with no segment reads as %+v", out)
	}
}

func TestTheMarkerCannotBeReadAsADomain(t *testing.T) {
	if !strings.Contains(CookieAttrMarker, " ") {
		t.Error("cookieDomainOf takes a dotted word with no space from Detail; the marker must contain a space")
	}
}
