package reconcmd

//
// `ldap` tokenized its arguments with strings.Fields, so
//
//	--base-dn "OU=Domain Controllers,DC=corp,DC=local"
//
// was impossible — quoted or not, it split at the space and the following token
// came back as `unknown flag "Controllers,DC=corp,DC=local"`. The same applied
// to `--group "Domain Admins"`, which is the group the group-members preset
// exists for, and to every default AD container: Builtin, Program Data, Managed
// Service Accounts, ForeignSecurityPrincipals.
//
// Measured against a real directory before and after: before, the error above;
// after, `--base-dn "ou=Domain Controllers,dc=corp,dc=test" --scope one`
// returns the two domain controllers in it.
//
// The tests below need no server: argument parsing happens before any
// connection, so "unknown flag" is the signal that the tokenizer broke the
// value apart, and its absence is the signal that the value survived whole.

import (
	"context"
	"strings"
	"testing"
)

// A value with spaces must survive as one token when quoted — and the failure
// that proves it is specific: "unknown flag" naming the tail of the value.
func TestQuotedArgumentsWithSpacesSurviveTokenizing(t *testing.T) {
	c := NewLDAPCommand(nil)

	cases := []struct {
		name string
		args string
		// tail is the fragment that appeared as a bogus flag before the fix.
		tail string
	}{{
		name: "the Domain Controllers OU as a base DN",
		args: `dc01 corp\\svc pass --base-dn "OU=Domain Controllers,DC=corp,DC=local" ` +
			`--query (objectClass=*) --scope one`,
		tail: "Controllers",
	}, {
		name: "Domain Admins as a group for the group-members preset",
		args: `dc01 corp\\svc pass --preset group-members --group "Domain Admins"`,
		tail: "Admins",
	}, {
		name: "single quotes work too",
		args: `dc01 corp\\svc pass --base-dn 'CN=Managed Service Accounts,DC=corp,DC=local'`,
		tail: "Service",
	}, {
		name: "a filter with a space inside a quoted value",
		args: `dc01 corp\\svc pass --query "(description=service account)"`,
		tail: "account",
	}}

	for _, tc := range cases {
		_, err := c.Execute(context.Background(), tc.args)
		if err == nil {
			continue // parsed and went on to the network; nothing to complain about
		}
		if strings.Contains(err.Error(), "unknown flag") {
			t.Errorf("%s: the value was split apart — %v", tc.name, err)
			continue
		}
		if strings.Contains(err.Error(), tc.tail) &&
			strings.Contains(err.Error(), "unknown") {
			t.Errorf("%s: %q leaked into an error as its own token — %v",
				tc.name, tc.tail, err)
		}
	}
}

// Unquoted spaces still break, and they MUST — the alternative is guessing
// which words belong to which flag. What matters is that the refusal is loud.
func TestAnUnquotedValueWithSpacesIsRefusedLoudly(t *testing.T) {
	c := NewLDAPCommand(nil)
	_, err := c.Execute(context.Background(),
		`dc01 corp\\svc pass --base-dn OU=Domain Controllers,DC=corp,DC=local`)
	if err == nil {
		t.Fatal("an unquoted DN with a space was accepted; the second word would " +
			"have been read as a flag")
	}
	if !strings.Contains(err.Error(), "unknown flag") {
		t.Logf("note: refused for another reason, which is fine: %v", err)
	}
}

// An unclosed quote is an error, not a silent truncation: a base DN cut in half
// would search the wrong part of the tree and return a plausible answer.
func TestAnUnclosedQuoteIsAnError(t *testing.T) {
	c := NewLDAPCommand(nil)
	_, err := c.Execute(context.Background(),
		`dc01 corp\\svc pass --base-dn "OU=Domain Controllers,DC=corp`)
	if err == nil {
		t.Fatal("an unclosed quote was accepted")
	}
	if !strings.Contains(err.Error(), "unclosed") {
		t.Errorf("the refusal does not mention the unclosed quote: %v", err)
	}
}

// `ldap --presets` must keep working: it is the one invocation with no host, no
// credential and no network, and the tokenizer change runs before that branch.
func TestThePresetListStillWorksAfterTheTokenizerChange(t *testing.T) {
	c := NewLDAPCommand(nil)
	out, err := c.Execute(context.Background(), "--presets")
	if err != nil {
		t.Fatalf("`ldap --presets` failed: %v", err)
	}
	for _, want := range []string{"unconstrained", "rbcd", "subnets", "cert-templates"} {
		if !strings.Contains(out, want) {
			t.Errorf("the preset list no longer mentions %q", want)
		}
	}
}
