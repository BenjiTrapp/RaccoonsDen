package ridersession

import (
	"strings"
	"testing"
)

func TestACookieWhoseDomainDoesNotCoverTheRiddenURLIsRefused(t *testing.T) {
	c := Cookie{Name: "SID", Value: "v", Domain: ".contoso.test", Path: "/"}
	if _, err := c.SetCookieParams("https://login.microsoftonline.com/"); err == nil {
		t.Error("a cookie for .contoso.test was accepted for login.microsoftonline.com")
	} else if !strings.Contains(err.Error(), "does not cover") {
		t.Errorf("the refusal does not say the domain does not cover the URL: %v", err)
	}
	if _, err := c.SetCookieParams("https://www.contoso.test/x"); err != nil {
		t.Errorf("a cookie for .contoso.test was refused for www.contoso.test: %v", err)
	}
}

func TestADotDomainCoversTheApexAndSubdomainsButNotALookalikeSuffix(t *testing.T) {
	c := Cookie{Name: "SID", Value: "v", Domain: ".contoso.test", Path: "/"}
	if _, err := c.SetCookieParams("https://contoso.test/"); err != nil {
		t.Errorf("a cookie for .contoso.test was refused for the apex contoso.test: %v", err)
	}
	if _, err := c.SetCookieParams("https://evilcontoso.test/"); err == nil {
		t.Error("a cookie for .contoso.test was accepted for evilcontoso.test")
	} else if !strings.Contains(err.Error(), "does not cover") {
		t.Errorf("the refusal does not say the domain does not cover the URL: %v", err)
	}
}

func TestADomainWithoutADotRequiresTheExactHost(t *testing.T) {
	c := Cookie{Name: "SID", Value: "v", Domain: "contoso.test", Path: "/"}
	if _, err := c.SetCookieParams("https://www.contoso.test/"); err == nil {
		t.Error("a cookie for contoso.test, with no leading dot, was accepted for a subdomain")
	}
	if _, err := c.SetCookieParams("https://contoso.test:8443/"); err != nil {
		t.Errorf("a port in the URL stopped an exact host match: %v", err)
	}
}

func TestAHostOnlyCookieIsNotOfferedToSubdomainsEvenIfItKeptItsDot(t *testing.T) {
	c := Cookie{Name: "SID", Value: "v", Domain: ".contoso.test", Path: "/", HostOnly: true}
	if _, err := c.SetCookieParams("https://www.contoso.test/"); err == nil {
		t.Error("a host-only cookie for contoso.test was accepted for a subdomain")
	}
}

func TestAURLWithNoUsableHostIsRefused(t *testing.T) {
	c := Cookie{Name: "SID", Value: "v", Domain: ".contoso.test", Path: "/"}
	for _, u := range []string{"", "contoso.test", "https:///x", "://bad"} {
		if _, err := c.SetCookieParams(u); err == nil {
			t.Errorf("%q was accepted as a ride URL", u)
		}
	}
}

func TestThePrefixRulesChromeEnforcesAreCheckedHere(t *testing.T) {
	host := Cookie{Name: "__Host-A", Value: "v", Domain: ".x.test", Path: "/", Secure: true}
	if _, err := host.SetCookieParams("https://x.test/"); err == nil {
		t.Error("a __Host- cookie with a Domain was accepted; Chrome rejects it")
	} else if !strings.Contains(err.Error(), "__Host-") {
		t.Errorf("the refusal does not name the prefix rule: %v", err)
	}
	sec := Cookie{Name: "__Secure-B", Value: "v", Domain: ".x.test", Path: "/"}
	if _, err := sec.SetCookieParams("https://x.test/"); err == nil {
		t.Error("a __Secure- cookie without Secure was accepted; Chrome rejects it")
	} else if !strings.Contains(err.Error(), "__Secure-") {
		t.Errorf("the refusal does not name the prefix rule: %v", err)
	}
}

func TestAHostPrefixedCookieNeedsSecureAndTheRootPath(t *testing.T) {
	noSecure := Cookie{Name: "__Host-A", Value: "v", Domain: "x.test", Path: "/", HostOnly: true}
	if _, err := noSecure.SetCookieParams("https://x.test/"); err == nil {
		t.Error("a __Host- cookie without Secure was accepted")
	} else if !strings.Contains(err.Error(), "__Host-") {
		t.Errorf("the refusal does not name the prefix rule: %v", err)
	}
	narrow := Cookie{Name: "__Host-A", Value: "v", Domain: "x.test", Path: "/app", HostOnly: true, Secure: true}
	if _, err := narrow.SetCookieParams("https://x.test/"); err == nil {
		t.Error("a __Host- cookie with a path other than / was accepted")
	} else if !strings.Contains(err.Error(), "__Host-") {
		t.Errorf("the refusal does not name the prefix rule: %v", err)
	}
}

func TestAHostPrefixedCookieWithNoDomainTakesItsHostFromTheRideURL(t *testing.T) {
	c := Cookie{Name: "__Host-A", Value: "v", Path: "/", HostOnly: true, Secure: true}
	p, err := c.SetCookieParams("https://x.test:8443/app")
	if err != nil {
		t.Fatalf("the legitimate shape of a __Host- cookie was refused: %v", err)
	}
	if p["domain"] != "x.test" {
		t.Errorf("the domain was not taken from the ride URL: %v", p["domain"])
	}
	notHostOnly := Cookie{Name: "__Host-A", Value: "v", Path: "/", Secure: true}
	if _, err := notHostOnly.SetCookieParams("https://x.test/"); err == nil {
		t.Error("a __Host- cookie with no domain and HostOnly unset was accepted; nothing says it was host-only")
	}
}

func TestAHostPrefixedCookieCapturedWithItsHostAsDomainIsAccepted(t *testing.T) {
	c := Cookie{Name: "__Host-A", Value: "v", Domain: "x.test", Path: "/", HostOnly: true, Secure: true}
	p, err := c.SetCookieParams("https://x.test/")
	if err != nil {
		t.Fatalf("a host-only __Host- cookie exported with its host as domain was refused: %v", err)
	}
	if p["domain"] != "x.test" {
		t.Errorf("domain: %v", p["domain"])
	}
}

func TestHostOnlyAndSessionMapToWhatCDPExpects(t *testing.T) {
	p, err := Cookie{Name: "n", Value: "v", Domain: "x.test", Path: "/",
		HostOnly: true, Session: true, HTTPOnly: true, SameSite: "Lax"}.
		SetCookieParams("https://x.test/")
	if err != nil {
		t.Fatal(err)
	}
	if p["domain"] != "x.test" {
		t.Errorf("a host-only cookie kept a leading dot: %v", p["domain"])
	}
	if _, ok := p["expires"]; ok {
		t.Error("a session cookie carries an expires field; CDP treats that as persistent")
	}
	if p["httpOnly"] != true || p["sameSite"] != "Lax" {
		t.Errorf("flags were not mapped: %v", p)
	}
}

func TestASessionCookieDropsExpiresEvenWhenOneWasCaptured(t *testing.T) {
	p, err := Cookie{Name: "n", Value: "v", Domain: ".x.test", Session: true, Expires: 1893456000}.
		SetCookieParams("https://x.test/")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := p["expires"]; ok {
		t.Error("a session cookie kept the expires it was captured with")
	}
}

func TestAPersistentCookieCarriesItsExpiresInUnixSeconds(t *testing.T) {
	p, err := Cookie{Name: "n", Value: "v", Domain: ".x.test", Expires: 1893456000}.
		SetCookieParams("https://x.test/")
	if err != nil {
		t.Fatal(err)
	}
	if p["expires"] != int64(1893456000) {
		t.Errorf("expires was not carried through as Unix seconds: %#v", p["expires"])
	}
	p, err = Cookie{Name: "n", Value: "v", Domain: ".x.test"}.SetCookieParams("https://x.test/")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := p["expires"]; ok {
		t.Error("a cookie captured with no expiry was given one")
	}
}

func TestAnEmptySameSiteAndPathAreNotSentAsEmptyStrings(t *testing.T) {
	p, err := Cookie{Name: "n", Value: "v", Domain: ".x.test"}.SetCookieParams("https://x.test/")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := p["sameSite"]; ok {
		t.Errorf("an empty SameSite was sent: %#v", p["sameSite"])
	}
	if p["path"] != "/" {
		t.Errorf("an empty path was not defaulted: %#v", p["path"])
	}
	if p["domain"] != ".x.test" {
		t.Errorf("a domain cookie lost its leading dot: %#v", p["domain"])
	}
}

func TestACookieThatFailsValidationIsStillRefusedHere(t *testing.T) {
	if _, err := (Cookie{Value: "v", Domain: ".x.test"}).SetCookieParams("https://x.test/"); err == nil {
		t.Error("a nameless cookie was accepted")
	}
	if _, err := (Cookie{Name: "n", Value: "v"}).SetCookieParams("https://x.test/"); err == nil {
		t.Error("a domainless, non-__Host- cookie was accepted")
	}
}

func TestSameSiteNoneWithoutSecureIsRefusedNamingBoth(t *testing.T) {
	for _, ss := range []string{"None", "none", "NONE"} {
		c := Cookie{Name: "n", Value: "v", Domain: ".x.test", Path: "/", SameSite: ss}
		_, err := c.SetCookieParams("https://x.test/")
		if err == nil {
			t.Errorf("SameSite=%q without Secure was accepted; Chrome drops it", ss)
			continue
		}
		if !strings.Contains(err.Error(), "SameSite") || !strings.Contains(err.Error(), "Secure") {
			t.Errorf("the refusal for %q does not name both SameSite and Secure: %v", ss, err)
		}
	}
	for _, ok := range []Cookie{
		{Name: "n", Value: "v", Domain: ".x.test", SameSite: "None", Secure: true},
		{Name: "n", Value: "v", Domain: ".x.test", SameSite: "Lax"},
	} {
		if _, err := ok.SetCookieParams("https://x.test/"); err != nil {
			t.Errorf("a cookie with SameSite=%q, Secure=%v was refused: %v", ok.SameSite, ok.Secure, err)
		}
	}
}

func TestASecureCookieOnAnInsecureRideURLIsRefusedNamingTheScheme(t *testing.T) {
	c := Cookie{Name: "n", Value: "v", Domain: ".x.test", Path: "/", Secure: true}
	_, err := c.SetCookieParams("http://x.test/")
	if err == nil {
		t.Fatal("a Secure cookie was accepted for an http:// ride URL; Chrome drops it")
	}
	if !strings.Contains(err.Error(), "http") || !strings.Contains(err.Error(), "Secure") {
		t.Errorf("the refusal does not name the scheme and the Secure flag: %v", err)
	}
	if _, err := c.SetCookieParams("https://x.test/"); err != nil {
		t.Errorf("a Secure cookie was refused for an https:// ride URL: %v", err)
	}
	notSecure := Cookie{Name: "n", Value: "v", Domain: ".x.test", Path: "/"}
	if _, err := notSecure.SetCookieParams("http://x.test/"); err != nil {
		t.Errorf("a non-Secure cookie was refused for an http:// ride URL: %v", err)
	}
}

func TestASecureCookieIsAcceptedOnLoopbackOverHTTPBecauseChromeTreatsItAsSecure(t *testing.T) {
	for _, tc := range []struct{ url, domain string }{
		{"http://localhost:8080/", "localhost"},
		{"http://127.0.0.1:8080/", "127.0.0.1"},
		{"http://[::1]:8080/", "::1"},
	} {
		c := Cookie{Name: "n", Value: "v", Domain: tc.domain, Path: "/", Secure: true, HostOnly: true}
		if _, err := c.SetCookieParams(tc.url); err != nil {
			t.Errorf("a Secure cookie was refused for %s: %v", tc.url, err)
		}
	}
}

func TestAHostOnlyCookieCapturedWithALeadingDotIsSetWithoutIt(t *testing.T) {
	c := Cookie{Name: "n", Value: "v", Domain: ".x.test", Path: "/", HostOnly: true}
	p, err := c.SetCookieParams("https://x.test/")
	if err != nil {
		t.Fatal(err)
	}
	if p["domain"] != "x.test" {
		t.Errorf("a host-only cookie captured as .x.test kept its dot and would be set as a domain cookie for every subdomain: %#v", p["domain"])
	}
}

func TestCookiePrefixesAreHeldToTheirRulesWhateverTheirCase(t *testing.T) {
	cases := []struct {
		name   string
		cookie Cookie
		prefix string
	}{
		{"lowercase __secure- without Secure", Cookie{Name: "__secure-x", Value: "v", Domain: ".x.test", Path: "/"}, "__Secure-"},
		{"mixed-case __SECURE- without Secure", Cookie{Name: "__SECURE-x", Value: "v", Domain: ".x.test", Path: "/"}, "__Secure-"},
		{"lowercase __host- with a Domain", Cookie{Name: "__host-x", Value: "v", Domain: ".x.test", Path: "/", Secure: true}, "__Host-"},
		{"mixed-case __HoSt- without Secure", Cookie{Name: "__HoSt-x", Value: "v", Domain: "x.test", Path: "/", HostOnly: true}, "__Host-"},
		{"lowercase __host- with a narrow path", Cookie{Name: "__host-x", Value: "v", Domain: "x.test", Path: "/app", HostOnly: true, Secure: true}, "__Host-"},
	}
	for _, tc := range cases {
		_, err := tc.cookie.SetCookieParams("https://x.test/")
		if err == nil {
			t.Errorf("%s was accepted; Chrome matches prefixes case-insensitively and drops it", tc.name)
			continue
		}
		if !strings.Contains(err.Error(), tc.prefix) {
			t.Errorf("%s: the refusal does not name the %s rule: %v", tc.name, tc.prefix, err)
		}
	}
	ok := Cookie{Name: "__host-x", Value: "v", Domain: "x.test", Path: "/", HostOnly: true, Secure: true}
	if _, err := ok.SetCookieParams("https://x.test/"); err != nil {
		t.Errorf("a lowercase __host- cookie that satisfies the rules was refused: %v", err)
	}
}

func TestANonPositiveExpiresIsNoExpiryRatherThanADeletion(t *testing.T) {
	for _, e := range []int64{0, -1} {
		p, err := Cookie{Name: "n", Value: "v", Domain: ".x.test", Expires: e}.SetCookieParams("https://x.test/")
		if err != nil {
			t.Fatal(err)
		}
		if v, ok := p["expires"]; ok {
			t.Errorf("Expires %d was sent as expires=%v; Chrome reads a past expiry as a deletion", e, v)
		}
	}
}
