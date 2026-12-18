package recon

// LDAP SEARCH SCOPE, which decides whether a question is answerable at all.
//
// SearchRaw hardcoded whole-subtree. That is right for a hunting query ("every
// account with an SPN") and wrong for BROWSING: an ADExplorer-style tree expands
// one level at a time, and a subtree search at every node pulls the whole domain
// for each click an operator makes.
//
// The tests below pin two things:
//
//  1. each spelling maps to the scope the protocol means — getting this wrong
//     does not fail, it answers a DIFFERENT QUESTION and returns a plausible
//     number of objects;
//  2. an unrecognised scope is REFUSED. The difference between one level and a
//     subtree is the difference between twelve objects and twelve thousand, and
//     a typo must not decide that silently.

import (
	"context"
	"strings"
	"testing"

	"github.com/go-ldap/ldap/v3"
)

func TestScopeNamesMapToTheProtocolsScopes(t *testing.T) {
	cases := []struct {
		in   Scope
		want int
	}{
		// The historical behaviour, and what an empty scope must keep meaning:
		// every existing caller passed no scope and got a subtree.
		{"", ldap.ScopeWholeSubtree},
		{ScopeSubtree, ldap.ScopeWholeSubtree},
		{"subtree", ldap.ScopeWholeSubtree},
		{"wholesubtree", ldap.ScopeWholeSubtree},

		{ScopeOne, ldap.ScopeSingleLevel},
		{"onelevel", ldap.ScopeSingleLevel},
		{"single", ldap.ScopeSingleLevel},
		{"singlelevel", ldap.ScopeSingleLevel},

		{ScopeBase, ldap.ScopeBaseObject},
		{"baseobject", ldap.ScopeBaseObject},
		{"self", ldap.ScopeBaseObject},
	}
	for _, c := range cases {
		got, err := c.in.ldapScope()
		if err != nil {
			t.Errorf("scope %q was refused: %v", string(c.in), err)
			continue
		}
		if got != c.want {
			t.Errorf("scope %q maps to %d, want %d — the same filter would answer "+
				"a different question", string(c.in), got, c.want)
		}
	}
}

// A scope nobody recognises must not become a subtree. That is the silent-wrong
// -answer case: the query succeeds, returns thousands of objects, and nothing
// says the browser asked for one level.
func TestAnUnknownScopeIsRefusedAndNamesTheAlternatives(t *testing.T) {
	for _, bad := range []Scope{"one-level", "children", "deep", "ONE", "*", "0"} {
		_, err := bad.ldapScope()
		if err == nil {
			t.Errorf("scope %q was accepted", string(bad))
			continue
		}
		for _, want := range []string{"base", "one", "sub"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("the refusal of %q does not name %q as an option: %v",
					string(bad), want, err)
			}
		}
	}
	// And the command-side gate refuses before any connection is opened.
	if _, err := ValidateScope("children"); err == nil {
		t.Error("ValidateScope accepted a scope the search would refuse; the command " +
			"would then open a connection to a domain controller to learn that")
	}
	if _, err := ValidateScope(ScopeOne); err != nil {
		t.Errorf("ValidateScope rejected a valid scope: %v", err)
	}
}

// The scope travels back in the result. A result that does not say which
// question it answered cannot be read — a browser showing twelve objects and a
// hunt showing twelve thousand look identical in a JSON blob otherwise.
func TestTheResultReportsTheScopeItUsed(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // no server needed: the cancellation path still fills the result
	res, err := SearchScoped(ctx, nil, testBaseDN, "(objectClass=*)", nil, 0, ScopeOne)
	if err == nil {
		t.Fatal("a cancelled context was not reported")
	}
	if res.Scope != ScopeOne {
		t.Errorf("the result reports scope %q, want %q", string(res.Scope), string(ScopeOne))
	}

	// An invalid scope must fail BEFORE the context is even consulted, because
	// the refusal is free and a connection is not.
	res, err = SearchScoped(context.Background(), nil, testBaseDN, "(objectClass=*)", nil, 0, "children")
	if err == nil {
		t.Fatal("an invalid scope was accepted")
	}
	if !strings.Contains(err.Error(), "unknown LDAP scope") {
		t.Errorf("the failure is not about the scope: %v", err)
	}
}

// SearchRaw keeps meaning what it meant. Every caller that passed no scope
// relied on a subtree, and silently narrowing them to one level would make
// hunting queries return almost nothing while looking perfectly healthy.
func TestSearchRawStillMeansSubtree(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	res, _ := SearchRaw(ctx, nil, testBaseDN, "(objectClass=*)", nil, 0)
	if res.Scope != ScopeSubtree {
		t.Errorf("SearchRaw now uses scope %q; it must stay %q or every existing "+
			"hunting query silently answers a narrower question",
			string(res.Scope), string(ScopeSubtree))
	}
}
