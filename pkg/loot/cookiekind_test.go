package loot

import "testing"

func TestAnExactCookieNameAndAPrefixAreReportedAsDifferentMatches(t *testing.T) {
	cases := []struct{ name, want string }{
		{"ESTSAUTH", "name"},
		{" jsessionid ", "name"},
		{"__Host-cookieconsent", "prefix"},
		{"__SECURE-3PSID", "prefix"},
		{"_ga", ""},
		{"", ""},
	}
	for _, c := range cases {
		if got := CookieWorthTakingKind(c.name); got != c.want {
			t.Errorf("CookieWorthTakingKind(%q)=%q, want %q", c.name, got, c.want)
		}
		if want := c.want != ""; cookieWorthTaking(c.name) != want {
			t.Errorf("cookieWorthTaking(%q) disagrees with its kind %q", c.name, c.want)
		}
	}
}
