package main

// AD EXPLORER's controller half: the command it renders, the cache key it
// derives, and the one thing that must never leak.
//
// The browse path puts a credential on a command line. That is unavoidable — it
// is how the implant's `ldap` takes it — so what matters is everything else:
// the cache key must not contain it, the cache must not hold it, the queue and
// audit entries must carry it masked, and the response must not echo it. Each of
// those is a separate way to write a password down, so each gets a check.

import (
	"encoding/json"
	"strings"
	"testing"
)

const testSecret = "Sup3rSecret!PleaseDoNotLog"

func testQuery() adQuery {
	return adQuery{
		Peer: "12D3KooWTarget", Host: "dc01.corp.local",
		User: `corp\svc_ldap`, Secret: testSecret,
		BaseDN: "OU=Domain Controllers,DC=corp,DC=local",
		Scope:  "one", Limit: 200,
		StartTLS: true, Insecure: true, SimpleBind: true,
	}
}

// Spaces in a DN must survive into the command, quoted. This is the AD case:
// "OU=Domain Controllers" is the most important container in a domain, and the
// command is quote-aware precisely so it can be addressed.
func TestTheCommandQuotesValuesWithSpaces(t *testing.T) {
	cmd, err := adBuildCommand(testQuery())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(cmd, `--base-dn "OU=Domain Controllers,DC=corp,DC=local"`) {
		t.Errorf("the base DN is not quoted in the command:\n  %s", cmd)
	}
	if !strings.Contains(cmd, "--scope one") {
		t.Errorf("the scope is missing; a browse would pull the whole subtree:\n  %s", cmd)
	}
	if !strings.Contains(cmd, "--format json") {
		t.Errorf("the command does not ask for JSON, so nothing can parse it:\n  %s", cmd)
	}
	// A value that cannot be expressed is REFUSED rather than cut at the quote.
	bad := testQuery()
	bad.BaseDN = `OU=we"ird,DC=corp`
	if _, err := adBuildCommand(bad); err == nil {
		t.Error("a DN containing a double quote was accepted; it would have been " +
			"truncated at the quote and searched the wrong part of the tree")
	}
}

// An invalid scope is refused HERE, before a peer is contacted — the same
// discipline pkg/recon applies, for the same reason: a typo must not cost a
// query against a domain controller.
func TestAnInvalidScopeIsRefusedBeforeDispatch(t *testing.T) {
	q := testQuery()
	q.Scope = "children"
	_, err := adBuildCommand(q)
	if err == nil {
		t.Fatal("an unknown scope was accepted")
	}
	if !strings.Contains(err.Error(), "scope") {
		t.Errorf("the refusal is not about the scope: %v", err)
	}
}

// A filter and a preset answer different questions. Preferring one silently
// would hide the other, and the operator would read the wrong answer as theirs.
func TestAFilterAndAPresetTogetherAreRefused(t *testing.T) {
	q := testQuery()
	q.Filter = "(objectClass=user)"
	q.Preset = "unconstrained"
	if _, err := adBuildCommand(q); err == nil {
		t.Fatal("a filter and a preset together were accepted")
	}
}

// THE CACHE KEY MUST NOT CONTAIN THE CREDENTIAL. A key is kept in memory for as
// long as the entry lives, and a key is the easiest place to forget a password.
func TestTheCacheKeyHoldsNoCredential(t *testing.T) {
	q := testQuery()
	key := adCacheKey(q)
	if strings.Contains(key, testSecret) {
		t.Fatalf("the cache key contains the credential: %q", key)
	}
	if strings.Contains(key, q.User) {
		// The user is less sensitive than the password but still identifying;
		// the vantage point is the peer and the host, which is what is keyed.
		t.Errorf("the cache key contains the bind user: %q", key)
	}
	// Two different credentials against the same vantage point must key the
	// same, or the cache would be per-password — which means keeping passwords.
	q2 := q
	q2.Secret = "something-else"
	if adCacheKey(q2) != key {
		t.Error("the cache key changes with the credential, so the cache is keyed " +
			"on something it must not be keeping")
	}
	// A different scope or base DN is a different question and must key apart.
	q3 := q
	q3.Scope = "sub"
	if adCacheKey(q3) == key {
		t.Error("one level and a whole subtree share a cache key; a browse would " +
			"be served a hunt's answer")
	}
}

// The response that goes to the browser must not carry the credential, in any
// field, including an error message.
func TestNoResponseEchoesTheCredential(t *testing.T) {
	// A dispatch with no controller client fails early; that error is the one an
	// operator sees most often, so it is the one most worth checking.
	resp := adRun(testQuery(), 0)
	blob, err := json.Marshal(resp)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(blob), testSecret) {
		t.Fatalf("the response echoes the credential: %s", blob)
	}

	// And the redaction the queue/audit entries rely on must actually mask the
	// token this command puts there.
	cmd, berr := adBuildCommand(testQuery())
	if berr != nil {
		t.Fatal(berr)
	}
	if strings.Contains(redactCommandForQueue(cmd), testSecret) {
		t.Errorf("the queue/audit redaction does not mask the credential in:\n  %s",
			redactCommandForQueue(cmd))
	}
}

// The cache serves a repeat and says so, and a refresh forgets. Without the
// "cached" flag the saving would be unmeasurable and a stale answer
// indistinguishable from a fresh one.
func TestTheCacheReportsItselfAndCanBeDropped(t *testing.T) {
	q := testQuery()
	q.Host = "cache-test-host"
	key := adCacheKey(q)
	adCachePut(key, adResponse{BaseDN: q.BaseDN, Count: 3})

	got, age, ok := adCacheGet(key)
	if !ok {
		t.Fatal("what was just cached is not in the cache")
	}
	if got.Count != 3 {
		t.Errorf("the cached entry came back as %+v", got)
	}
	if age < 0 {
		t.Errorf("a negative cache age: %v", age)
	}
	if n := adCacheDrop(q.Peer, q.Host); n == 0 {
		t.Error("dropping the target's cache removed nothing")
	}
	if _, _, ok := adCacheGet(key); ok {
		t.Error("the entry survived a drop; a refresh would keep showing the old tree")
	}
}

// Normalising must not invent. A name and a class are derived for the renderer,
// and a truncated result has to stay visibly truncated.
func TestNormalisingDerivesNamesAndKeepsTruncationVisible(t *testing.T) {
	raw := []byte(`{
      "filter":"(objectClass=*)","base_dn":"DC=corp,DC=local","scope":"one",
      "count":2,"truncated":true,
      "entries":[
        {"DN":"CN=DC01,OU=Domain Controllers,DC=corp,DC=local",
         "Attributes":{"objectClass":["top","computer"],"cn":["DC01"]}},
        {"DN":"OU=Workstations,DC=corp,DC=local","Attributes":{}}
      ]}`)
	resp, err := adNormalise(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Entries) != 2 {
		t.Fatalf("%d entries decoded", len(resp.Entries))
	}
	if resp.Entries[0].Name != "DC01" || resp.Entries[0].Class != "computer" {
		t.Errorf("the first entry normalised to name=%q class=%q",
			resp.Entries[0].Name, resp.Entries[0].Class)
	}
	// No attributes at all: the label must still be readable, from the RDN.
	if resp.Entries[1].Name != "Workstations" {
		t.Errorf("an entry with no attributes got the label %q; the RDN is the "+
			"fallback because a tree of full DNs is unreadable", resp.Entries[1].Name)
	}
	if !resp.Truncated {
		t.Error("the truncation flag was dropped; a tree showing the first 1000 of " +
			"5000 children without saying so is a tree that lies")
	}
	var saidSo bool
	for _, h := range resp.Honesty {
		if strings.Contains(h, "PARTIAL") {
			saidSo = true
		}
	}
	if !saidSo {
		t.Error("truncation is flagged but not explained to the operator")
	}
}

// A count the directory reported and a count that arrived must not disagree
// silently — the list is what the operator can see, and the difference is worth
// a sentence.
func TestADisagreeingCountIsReportedNotTrusted(t *testing.T) {
	raw := []byte(`{"count":99,"entries":[{"DN":"CN=A,DC=x","Attributes":{}}]}`)
	resp, err := adNormalise(raw)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Count != 1 {
		t.Errorf("the response reports %d entries but carries %d", resp.Count, len(resp.Entries))
	}
	if len(resp.Honesty) == 0 {
		t.Error("the mismatch between the reported and the delivered count was not mentioned")
	}
}

// THE SITE AND LOCATION LABELS COME FROM MORE THAN ONE ATTRIBUTE NAME.
//
// Active Directory stores a subnet's site in `siteObject` (a DN) and its label
// in `location`. Standard LDAP uses `l` for locality. Reading only AD's names
// would flatten every non-AD directory into one anonymous "(no site)" group,
// which looks like a finding ("no sites are declared") when it is really just
// the wrong attribute being read.
func TestSubnetSiteAndLocationAreReadFromEitherConvention(t *testing.T) {
	entries := []adEntry{
		{
			DN:   "CN=10.1.10.0/24,CN=Subnets,CN=Sites,CN=Configuration,DC=corp,DC=test",
			Name: "10.1.10.0/24",
			Attrs: map[string][]string{
				"cn":         {"10.1.10.0/24"},
				"siteObject": {"CN=Kingslanding,CN=Sites,CN=Configuration,DC=corp,DC=test"},
				"location":   {"Red Keep"},
			},
		},
		{
			DN:   "cn=172.23.0.0/24,ou=Sites,dc=corp,dc=test",
			Name: "172.23.0.0/24",
			Attrs: map[string][]string{
				"cn": {"172.23.0.0/24"},
				"l":  {"Frankfurt"},
			},
		},
	}
	got := adSubnetsFrom(entries)
	if len(got) != 2 {
		t.Fatalf("%d subnets, want 2", len(got))
	}
	if got[0].CIDR != "10.1.10.0/24" {
		t.Errorf("the CIDR is %q", got[0].CIDR)
	}
	// The site is the FIRST RDN VALUE of the DN, not the whole DN: an operator
	// recognises "Kingslanding", not a 60-character path.
	if got[0].Site != "Kingslanding" {
		t.Errorf("the site is %q, want %q — siteObject is a DN and only its first "+
			"RDN value is the name", got[0].Site, "Kingslanding")
	}
	if got[0].Location != "Red Keep" {
		t.Errorf("the location is %q", got[0].Location)
	}
	// `l` is the standard LDAP locality attribute and means the same thing.
	if got[1].Location != "Frankfurt" {
		t.Errorf("a subnet labelled with `l` came back with location %q; reading "+
			"only AD's `location` drops the label on every non-AD directory",
			got[1].Location)
	}
	// A subnet with neither is not invented into one.
	if got[1].Site != "" {
		t.Errorf("a subnet with no site attribute was given the site %q", got[1].Site)
	}
}
