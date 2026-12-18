package ridersession

import (
	"reflect"
	"strings"
	"testing"

	yaml "go.yaml.in/yaml/v2"

	"internal/sync-mesh/pkg/loginclone"
)

func TestAuthTokensKeepsADottedAndAnUndottedHostApart(t *testing.T) {
	out, _, err := AuthTokens([]Cookie{
		{Name: "ESTSAUTH", Domain: ".login.microsoftonline.com"},
		{Name: "SignInStateCookie", Domain: "login.microsoftonline.com"},
		{Name: "FedAuth", Domain: ".sharepoint.test"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "auth_tokens:") {
		t.Errorf("the output is not an auth_tokens block: %q", out)
	}
	// THREE, not two. phishlet.go:164-173 records the reference o365 phishlet
	// carrying one host twice — dotted for ESTSAUTH, undotted for
	// SignInStateCookie — and records collapsing them as a shipped bug.
	if got := strings.Count(out, "domain:"); got != 3 {
		t.Errorf("%d domain groups, want 3; a dotted and an undotted host were "+
			"merged, which stops the host-only cookie from matching:\n%s", got, out)
	}
	if !strings.Contains(out, "domain: .login.microsoftonline.com") {
		t.Error("the captured leading dot was dropped")
	}
	if !strings.Contains(out, "domain: login.microsoftonline.com") {
		t.Error("a dot was added to a host-only cookie's domain; evilginx matches " +
			"the cookie's Domain attribute, so it would no longer match")
	}
}

func TestTheOutputUnmarshalsIntoTheRealPhishletType(t *testing.T) {
	// The emitter is only worth having if its output merges into the generator
	// in pkg/loginclone. Resemblance is not compatibility, so this parses it
	// with that package's own type. Test-only import: the production package
	// stays free of pkg/loginclone, which pulls in pkg/tunnel.
	out, _, err := AuthTokens([]Cookie{
		{Name: "ESTSAUTH", Domain: ".login.microsoftonline.com"},
		{Name: "ESTSAUTHPERSISTENT", Domain: ".login.microsoftonline.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		AuthTokens []loginclone.AuthToken `yaml:"auth_tokens"`
	}
	if err := yaml.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("the emitted block does not parse as the phishlet type: %v\n%s", err, out)
	}
	if len(got.AuthTokens) != 1 {
		t.Fatalf("%d auth_tokens entries, want 1", len(got.AuthTokens))
	}
	if len(got.AuthTokens[0].Keys) != 2 {
		t.Errorf("keys = %v, want both cookie names on the one domain",
			got.AuthTokens[0].Keys)
	}
}

func TestAnEmptyAuthTokensBlockIsRefusedWithACount(t *testing.T) {
	if _, _, err := AuthTokens(nil); err == nil {
		t.Error("an empty selection produced a config")
	} else if !strings.Contains(err.Error(), "0 cookies") {
		t.Errorf("the refusal does not say the selection was empty: %v", err)
	}
}

func TestTheOrderOfGroupsDoesNotDependOnTheOrderOfTheSelection(t *testing.T) {
	// Enough groups that Go's randomised map iteration cannot match the
	// sorted order by luck often enough to hide an unsorted implementation.
	a := []Cookie{
		{Name: "b", Domain: "z.test"},
		{Name: "a", Domain: ".a.test"},
		{Name: "d", Domain: "z.test"},
		{Name: "c", Domain: "a.test"},
		{Name: "e", Domain: ".m.test"},
		{Name: "f", Domain: "m.test"},
		{Name: "g", Domain: ".q.test"},
		{Name: "h", Domain: "b.test"},
		{Name: "i", Domain: ".c.test"},
	}
	b := make([]Cookie, len(a))
	for i := range a {
		b[len(a)-1-i] = a[i]
	}
	outA, _, err := AuthTokens(a)
	if err != nil {
		t.Fatal(err)
	}
	outB, _, err := AuthTokens(b)
	if err != nil {
		t.Fatal(err)
	}
	if outA != outB {
		t.Errorf("the same cookies in a different order gave a different block, "+
			"so a re-run would produce an unreadable diff:\n%s\n--- vs ---\n%s", outA, outB)
	}
	if strings.Index(outA, "domain: .a.test") > strings.Index(outA, "domain: z.test") {
		t.Errorf("groups are not in a fixed domain order:\n%s", outA)
	}
}

func TestACookieThatCannotBeAKeyRefusesTheWholeSelection(t *testing.T) {
	for name, bad := range map[string]Cookie{
		"no name":   {Domain: ".x.test"},
		"no domain": {Name: "sid"},
	} {
		out, _, err := AuthTokens([]Cookie{{Name: "ok", Domain: ".x.test"}, bad})
		if err == nil {
			t.Errorf("%s: a block was produced that silently lacks a selected cookie:\n%s", name, out)
		}
		if out != "" {
			t.Errorf("%s: config returned alongside an error: %q", name, out)
		}
	}
}

func TestDuplicateNamesOnOneDomainAreListedOnce(t *testing.T) {
	out, _, err := AuthTokens([]Cookie{
		{Name: "sid", Domain: ".x.test", Path: "/"},
		{Name: "sid", Domain: ".x.test", Path: "/app"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(out, "sid"); got != 1 {
		t.Errorf("sid appears %d times, want 1:\n%s", got, out)
	}
}

func TestTheHonestyNoticeSaysThisIsOnlyOneBlock(t *testing.T) {
	_, honesty, err := AuthTokens([]Cookie{{Name: "sid", Domain: ".x.test"}})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(honesty, "\n")
	for _, want := range []string{"auth_tokens", "proxy_hosts", "credential", "merge"} {
		if !strings.Contains(joined, want) {
			t.Errorf("the honesty notice does not mention %q: %v", want, honesty)
		}
	}
}

func TestTheDomainSurvivesTheRealPhishletTypeExactlyAsCaptured(t *testing.T) {
	out, _, err := AuthTokens([]Cookie{
		{Name: "ESTSAUTH", Domain: ".login.microsoftonline.com"},
		{Name: "SignInStateCookie", Domain: "login.microsoftonline.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		AuthTokens []loginclone.AuthToken `yaml:"auth_tokens"`
	}
	if err := yaml.Unmarshal([]byte(out), &got); err != nil {
		t.Fatal(err)
	}
	var domains []string
	for _, a := range got.AuthTokens {
		domains = append(domains, a.Domain)
	}
	want := []string{".login.microsoftonline.com", "login.microsoftonline.com"}
	if strings.Join(domains, "|") != strings.Join(want, "|") {
		t.Errorf("domains read back through loginclone.AuthToken = %q, want %q; "+
			"a field tag has drifted from the real type or a dot was changed", domains, want)
	}
}

func TestKeysAreSortedWhateverOrderTheyWereSelectedIn(t *testing.T) {
	// Eight keys in one group: a random permutation equals the sorted order
	// once in 40320 runs. With two keys that was one run in two, which made an
	// unsorted implementation pass about a quarter of the time and the test a
	// coin flip rather than a check.
	names := []string{"hotel", "alpha", "foxtrot", "charlie", "golf", "bravo", "echo", "delta"}
	var cookies []Cookie
	for _, n := range names {
		cookies = append(cookies, Cookie{Name: n, Domain: ".x.test"})
	}
	out, _, err := AuthTokens(cookies)
	if err != nil {
		t.Fatal(err)
	}
	var got authTokensBlock
	if err := yaml.Unmarshal([]byte(out), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.AuthTokens) != 1 {
		t.Fatalf("%d groups, want 1:\n%s", len(got.AuthTokens), out)
	}
	want := []string{"alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel"}
	if !reflect.DeepEqual(got.AuthTokens[0].Keys, want) {
		t.Errorf("keys = %v, want %v; an unsorted block reshuffles between runs "+
			"and makes the operator's diff unreadable", got.AuthTokens[0].Keys, want)
	}
}

func TestDomainsDifferingOnlyInCaseStayApart(t *testing.T) {
	// "Exactly as captured" includes case. Folding it would merge entries the
	// consuming tool, which matches the Domain attribute literally, treats as
	// different strings.
	out, _, err := AuthTokens([]Cookie{
		{Name: "a", Domain: ".Example.com"},
		{Name: "b", Domain: ".example.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(out, "domain:"); got != 2 {
		t.Errorf("%d domain groups, want 2; domains differing in case were merged:\n%s", got, out)
	}
	if !strings.Contains(out, "domain: .Example.com") {
		t.Errorf("the captured case was changed:\n%s", out)
	}
}

func TestTheLocalAuthTokenMatchesLogincloneFieldForField(t *testing.T) {
	// The production file cannot import loginclone (it pulls in pkg/tunnel), so
	// it carries a copy of AuthToken. YAML ignores unknown keys, so a field
	// added to the real type would never fail a round-trip test; comparing the
	// types is the only way to notice.
	ours, theirs := reflect.TypeOf(authToken{}), reflect.TypeOf(loginclone.AuthToken{})
	if ours.NumField() != theirs.NumField() {
		t.Fatalf("authToken has %d fields, loginclone.AuthToken has %d; the emitted "+
			"block can no longer be said to be that type's shape, so the copy in "+
			"authtokens.go must be brought back in line", ours.NumField(), theirs.NumField())
	}
	for i := 0; i < theirs.NumField(); i++ {
		l, r := ours.Field(i), theirs.Field(i)
		if l.Name != r.Name || l.Type != r.Type || l.Tag.Get("yaml") != r.Tag.Get("yaml") {
			t.Errorf("field %d drifted: local %s %v `yaml:%q`, loginclone %s %v `yaml:%q`; "+
				"the emitted YAML would no longer be read the way the generator reads it",
				i, l.Name, l.Type, l.Tag.Get("yaml"), r.Name, r.Type, r.Tag.Get("yaml"))
		}
	}
}

func TestTheBlockUnmarshalsIntoTheRealPhishletItself(t *testing.T) {
	// The other compatibility tests parse into a wrapper declared in this
	// package, which would agree with a renamed parent tag because it carries
	// its own copy. Phishlet is the struct the block is actually merged into.
	out, _, err := AuthTokens([]Cookie{
		{Name: "ESTSAUTH", Domain: ".login.microsoftonline.com"},
		{Name: "SignInStateCookie", Domain: "login.microsoftonline.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	var p loginclone.Phishlet
	if err := yaml.Unmarshal([]byte(out), &p); err != nil {
		t.Fatal(err)
	}
	if len(p.AuthTokens) != 2 {
		t.Fatalf("%d entries in Phishlet.AuthTokens, want 2; the block's parent key "+
			"does not match the real struct's:\n%s", len(p.AuthTokens), out)
	}
}
