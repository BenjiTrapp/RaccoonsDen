package ridersession

import (
	"strings"
	"testing"
)

func TestKnownSessionCookiesAreProposedWithTheirReason(t *testing.T) {
	jar := []Cookie{
		{Name: "ESTSAUTHPERSISTENT", Domain: ".login.microsoftonline.com", HTTPOnly: true, Session: true},
		{Name: "_ga", Domain: ".x.test"},
		{Name: "__Host-GAPS", Domain: "", Secure: true, HTTPOnly: true},
		{Name: "cookieconsent", Domain: ".x.test"},
	}
	cands, skipped, honesty := FindSession(jar)
	names := map[string]Candidate{}
	for _, c := range cands {
		names[c.Cookie.Name] = c
	}
	if _, ok := names["ESTSAUTHPERSISTENT"]; !ok {
		t.Error("a known Entra session cookie was not proposed")
	}
	if _, ok := names["_ga"]; ok {
		t.Error("an analytics cookie was proposed")
	}
	if names["ESTSAUTHPERSISTENT"].Why == "" {
		t.Error("a candidate carries no reason, so the proposal cannot be argued with")
	}
	if skipped != 2 {
		t.Errorf("skipped=%d, want 2 — what was not proposed has to be counted, or "+
			"\"2 candidates\" hides \"and 61 ignored\"", skipped)
	}
	if !strings.Contains(strings.Join(honesty, " "), "proposal") {
		t.Errorf("the result does not say it is a proposal: %v", honesty)
	}
}

func TestAnUnknownNameIsProposedOnItsShapeAndSaysSo(t *testing.T) {
	cands, _, _ := FindSession([]Cookie{
		{Name: "app_sess_v2", Domain: ".corp.test", HTTPOnly: true, Secure: true, Session: true},
	})
	if len(cands) != 1 {
		t.Fatalf("%d candidates for an unknown HttpOnly+Secure session cookie", len(cands))
	}
	if !strings.Contains(cands[0].Why, "shape") {
		t.Errorf("the reason does not distinguish a shape match from a known name: %q",
			cands[0].Why)
	}
}

func TestAKnownNameIsNotDescribedAsAShapeGuess(t *testing.T) {
	cands, _, _ := FindSession([]Cookie{
		{Name: "JSESSIONID", Domain: ".corp.test"},
	})
	if len(cands) != 1 {
		t.Fatalf("%d candidates for a known session cookie name", len(cands))
	}
	if strings.Contains(cands[0].Why, "shape") {
		t.Errorf("a cookie proposed on its name is described as a shape guess: %q", cands[0].Why)
	}
}

func TestAnUnknownCookieMissingAnyOfTheThreeShapeFlagsIsNotProposed(t *testing.T) {
	flags := []Cookie{
		{Name: "x1", Domain: ".a.test", Secure: true, Session: true},
		{Name: "x2", Domain: ".a.test", HTTPOnly: true, Session: true},
		{Name: "x3", Domain: ".a.test", HTTPOnly: true, Secure: true},
	}
	cands, skipped, _ := FindSession(flags)
	if len(cands) != 0 {
		t.Errorf("%d cookies proposed on a partial shape: %+v", len(cands), cands)
	}
	if skipped != 3 {
		t.Errorf("skipped=%d, want 3", skipped)
	}
}

func TestEveryCandidateCarriesAReasonAndCandidatesPlusSkippedCoverTheJar(t *testing.T) {
	jar := []Cookie{
		{Name: "SID", Domain: ".a.test"},
		{Name: "app_sess", Domain: ".a.test", HTTPOnly: true, Secure: true, Session: true},
		{Name: "_gid", Domain: ".a.test"},
		{Name: "__Secure-3PSID", Domain: ".a.test", Secure: true},
		{Name: "theme", Domain: ".a.test"},
	}
	cands, skipped, _ := FindSession(jar)
	for _, c := range cands {
		if c.Why == "" {
			t.Errorf("candidate %q has no reason", c.Cookie.Name)
		}
	}
	if len(cands)+skipped != len(jar) {
		t.Errorf("%d candidates + %d skipped != %d cookies in the jar", len(cands), skipped, len(jar))
	}
}

func TestAKnownNameOutranksAShapeMatch(t *testing.T) {
	cands, _, _ := FindSession([]Cookie{
		{Name: "app_sess", Domain: ".a.test", HTTPOnly: true, Secure: true, Session: true},
		{Name: "JSESSIONID", Domain: ".a.test"},
	})
	if len(cands) != 2 {
		t.Fatalf("%d candidates, want 2", len(cands))
	}
	if cands[0].Cookie.Name != "JSESSIONID" {
		t.Errorf("a shape guess is listed ahead of a recognised name: %q first", cands[0].Cookie.Name)
	}
	if cands[0].Score <= cands[1].Score {
		t.Errorf("known name scored %d, shape guess %d; recognition must score higher", cands[0].Score, cands[1].Score)
	}
}

func TestTheOrderOfCandidatesDoesNotDependOnTheOrderOfTheJar(t *testing.T) {
	a := Cookie{Name: "app_a", Domain: ".a.test", HTTPOnly: true, Secure: true, Session: true}
	b := Cookie{Name: "app_b", Domain: ".a.test", HTTPOnly: true, Secure: true, Session: true}
	c := Cookie{Name: "SID", Domain: ".a.test"}

	first, _, _ := FindSession([]Cookie{a, b, c})
	second, _, _ := FindSession([]Cookie{c, b, a})
	if len(first) != len(second) {
		t.Fatalf("%d candidates one way, %d the other", len(first), len(second))
	}
	for i := range first {
		if first[i].Cookie.Name != second[i].Cookie.Name {
			t.Errorf("position %d is %q for one jar order and %q for the other; the list "+
				"would reshuffle under the operator", i, first[i].Cookie.Name, second[i].Cookie.Name)
		}
	}
}

func TestFindSessionDoesNotReorderTheCallersJar(t *testing.T) {
	jar := []Cookie{
		{Name: "app_b", Domain: ".a.test", HTTPOnly: true, Secure: true, Session: true},
		{Name: "app_a", Domain: ".a.test", HTTPOnly: true, Secure: true, Session: true},
		{Name: "SID", Domain: ".a.test"},
	}
	FindSession(jar)
	if jar[0].Name != "app_b" || jar[1].Name != "app_a" || jar[2].Name != "SID" {
		t.Errorf("the caller's jar was reordered: %v, %v, %v", jar[0].Name, jar[1].Name, jar[2].Name)
	}
}

func TestAnEmptyJarStillSaysItIsAProposal(t *testing.T) {
	cands, skipped, honesty := FindSession(nil)
	if len(cands) != 0 || skipped != 0 {
		t.Errorf("empty jar gave %d candidates, %d skipped", len(cands), skipped)
	}
	if !strings.Contains(strings.Join(honesty, " "), "proposal") {
		t.Errorf("an empty result does not say it is a proposal: %v", honesty)
	}
}

func TestAPrefixMatchDoesNotClaimTheNameIsKnownAndAnExactMatchDoes(t *testing.T) {
	cands, _, _ := FindSession([]Cookie{
		{Name: "__Host-cookieconsent", Domain: "", Secure: true, HostOnly: true},
		{Name: "ESTSAUTH", Domain: ".login.microsoftonline.com"},
	})
	byName := map[string]Candidate{}
	for _, c := range cands {
		byName[c.Cookie.Name] = c
	}
	prefixed, ok := byName["__Host-cookieconsent"]
	if !ok {
		t.Fatal("a __Host- cookie is no longer proposed at all")
	}
	if strings.Contains(prefixed.Why, "known") {
		t.Errorf("a cookie matched only on its prefix is described as a known name: %q", prefixed.Why)
	}
	if !strings.Contains(prefixed.Why, "prefix") {
		t.Errorf("the reason does not say the match was on the prefix: %q", prefixed.Why)
	}
	if !strings.Contains(prefixed.Why, "scoped") {
		t.Errorf("the reason does not say a prefix describes scope, not contents: %q", prefixed.Why)
	}
	exact := byName["ESTSAUTH"]
	if !strings.Contains(exact.Why, "known") {
		t.Errorf("an exact name match is not described as recognition: %q", exact.Why)
	}
	if strings.Contains(exact.Why, "prefix") {
		t.Errorf("an exact name match is described as a prefix match: %q", exact.Why)
	}
}

func TestAPrefixMatchAloneRanksBelowAnExactNameAndBelowAShapeGuess(t *testing.T) {
	cands, _, _ := FindSession([]Cookie{
		{Name: "__Secure-x", Domain: ".a.test", Secure: true},
		{Name: "app_sess", Domain: ".a.test", HTTPOnly: true, Secure: true, Session: true},
		{Name: "SID", Domain: ".a.test"},
	})
	var order []string
	for _, c := range cands {
		order = append(order, c.Cookie.Name)
	}
	want := []string{"SID", "app_sess", "__Secure-x"}
	if strings.Join(order, ",") != strings.Join(want, ",") {
		t.Errorf("order %v, want %v: a prefix is weaker evidence than a name or a shape", order, want)
	}
}

func TestACookieWithAKnownNameAndTheShapeOutranksEitherAloneAndShowsBothGrounds(t *testing.T) {
	cands, _, _ := FindSession([]Cookie{
		{Name: "SID", Domain: ".a.test"},
		{Name: "app_sess", Domain: ".a.test", HTTPOnly: true, Secure: true, Session: true},
		{Name: "FedAuth", Domain: ".a.test", HTTPOnly: true, Secure: true, Session: true},
	})
	if len(cands) != 3 {
		t.Fatalf("%d candidates, want 3", len(cands))
	}
	both := cands[0]
	if both.Cookie.Name != "FedAuth" {
		t.Fatalf("%q ranked first, want the cookie with both grounds", both.Cookie.Name)
	}
	if both.Score <= cands[1].Score || both.Score <= cands[2].Score {
		t.Errorf("both grounds scored %d, not above %d and %d", both.Score, cands[1].Score, cands[2].Score)
	}
	if !strings.Contains(both.Why, "known") || !strings.Contains(both.Why, "HttpOnly") {
		t.Errorf("the reason does not show both the recognised name and the flags: %q", both.Why)
	}
	if strings.Contains(both.Why, "shape") {
		t.Errorf("a recognised name is described as a shape guess: %q", both.Why)
	}
}

func TestEqualScoresAreOrderedByDomainThenPathWhateverTheJarOrder(t *testing.T) {
	mk := func(domain, path string) Cookie {
		return Cookie{Name: "SID", Domain: domain, Path: path}
	}
	jar := []Cookie{
		mk(".b.test", "/"), mk(".a.test", "/b"), mk(".a.test", ""), mk(".a.test", "/a"),
	}
	want := []string{".a.test|/", ".a.test|/a", ".a.test|/b", ".b.test|/"}
	rotations := [][]int{{0, 1, 2, 3}, {3, 2, 1, 0}, {1, 3, 0, 2}, {2, 0, 3, 1}}
	for _, r := range rotations {
		shuffled := make([]Cookie, len(jar))
		for i, j := range r {
			shuffled[i] = jar[j]
		}
		cands, _, _ := FindSession(shuffled)
		var got []string
		for _, c := range cands {
			got = append(got, c.Cookie.Domain+"|"+c.Cookie.EffectivePath())
		}
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Errorf("jar order %v gave %v, want %v", r, got, want)
		}
	}
}

func TestAPrefixCookieWithTheShapeKeepsThePrefixCaveatAndRanksBetweenANameAndAShapeGuess(t *testing.T) {
	cands, _, _ := FindSession([]Cookie{
		{Name: "app_sess", Domain: ".a.test", HTTPOnly: true, Secure: true, Session: true},
		{Name: "SID", Domain: ".a.test"},
		{Name: "__Secure-cookieconsent", Domain: ".a.test", HTTPOnly: true, Secure: true, Session: true},
	})
	if len(cands) != 3 {
		t.Fatalf("%d candidates, want 3", len(cands))
	}
	byName := map[string]Candidate{}
	for _, c := range cands {
		byName[c.Cookie.Name] = c
	}
	p := byName["__Secure-cookieconsent"]
	if strings.Contains(p.Why, "known") {
		t.Errorf("a prefix match with the shape is described as a known name: %q", p.Why)
	}
	if !strings.Contains(p.Why, "prefix") || !strings.Contains(p.Why, "scoped") {
		t.Errorf("the reason does not carry the prefix caveat: %q", p.Why)
	}
	if p.Score >= byName["SID"].Score {
		t.Errorf("a prefix match scored %d, not below an exact name at %d", p.Score, byName["SID"].Score)
	}
	if p.Score <= byName["app_sess"].Score {
		t.Errorf("a prefix match with the shape scored %d, not above a shape-only guess at %d",
			p.Score, byName["app_sess"].Score)
	}
	var order []string
	for _, c := range cands {
		order = append(order, c.Cookie.Name)
	}
	if want := "SID,__Secure-cookieconsent,app_sess"; strings.Join(order, ",") != want {
		t.Errorf("order %v, want %s", order, want)
	}
}

func TestAPersistentHttpOnlySecurePrefixCookieIsRankedWithShapeGuessesAndSaysWhy(t *testing.T) {
	cands, _, _ := FindSession([]Cookie{
		{Name: "__Host-login", Domain: "", HostOnly: true, Path: "/", HTTPOnly: true, Secure: true, Expires: 1893456000},
		{Name: "app_sess", Domain: ".a.test", HTTPOnly: true, Secure: true, Session: true},
		{Name: "__Secure-plain", Domain: ".a.test", Secure: true},
		{Name: "__Secure-httponly", Domain: ".a.test", HTTPOnly: true},
		{Name: "SID", Domain: ".a.test"},
	})
	byName := map[string]Candidate{}
	for _, c := range cands {
		byName[c.Cookie.Name] = c
	}
	login, ok := byName["__Host-login"]
	if !ok {
		t.Fatal("a persistent HttpOnly+Secure __Host- cookie was not proposed")
	}
	if login.Score < byName["app_sess"].Score {
		t.Errorf("persistent HttpOnly+Secure prefix cookie scored %d, below a shape-only guess at %d",
			login.Score, byName["app_sess"].Score)
	}
	if login.Score <= byName["__Secure-plain"].Score {
		t.Errorf("it scored %d, no higher than a bare prefix at %d", login.Score, byName["__Secure-plain"].Score)
	}
	if got := byName["__Secure-httponly"].Score; got >= byName["app_sess"].Score {
		t.Errorf("a prefix cookie that is HttpOnly but not Secure scored %d, lifted to the shape tier at %d",
			got, byName["app_sess"].Score)
	}
	if login.Score >= byName["SID"].Score {
		t.Errorf("it scored %d, not below an exact name at %d", login.Score, byName["SID"].Score)
	}
	if strings.Contains(login.Why, "known") {
		t.Errorf("a prefix match is described as a known name: %q", login.Why)
	}
	if !strings.Contains(login.Why, "prefix") || !strings.Contains(login.Why, "HttpOnly") {
		t.Errorf("the reason does not say it is a prefix match lifted by HttpOnly and Secure: %q", login.Why)
	}
}

func TestHonestyStatesThatSkippedIsTheCountOfCookiesNotProposed(t *testing.T) {
	_, _, honesty := FindSession([]Cookie{{Name: "_ga", Domain: ".a.test"}})
	var line string
	for _, h := range honesty {
		if strings.Contains(h, "skipped") {
			line = h
		}
	}
	if line == "" {
		t.Fatalf("no line explains what skipped counts: %v", honesty)
	}
	if !strings.Contains(line, "not proposed") {
		t.Errorf("the line about skipped does not say it counts what was not proposed: %q", line)
	}
}
