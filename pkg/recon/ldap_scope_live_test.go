package recon_test

// SCOPE, MEASURED AGAINST A REAL LDAP SERVER.
//
// The unit tests in ldap_scope_test.go pin the mapping from a name to the
// protocol's constant. They cannot show what the difference is WORTH, and that
// is the whole reason the parameter exists: a tree browser that expands one
// level must not pull the subtree below it.
//
// This test needs a directory. It SKIPS when none answers, rather than passing
// vacuously — on a machine with no LDAP server there is nothing to measure and
// a green tick would be a lie.
//
//	docker run -d --name rd-ldap -p 127.0.0.1:3890:389 \
//	  -e LDAP_ORGANISATION="Raccoon Demo" -e LDAP_DOMAIN="corp.test" \
//	  -e LDAP_ADMIN_PASSWORD="DemoOnly123" osixia/openldap:1.5.0
//
// then seed a few OUs with children (scripts/ad-demo.sh does this). Point the
// test somewhere else with RD_LDAP_ADDR / RD_LDAP_BASE / RD_LDAP_BIND /
// RD_LDAP_PASS.

import (
	"context"
	"net"
	"os"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"internal/sync-mesh/pkg/recon"
)

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func liveConn(t *testing.T) (*ldap.Conn, string) {
	t.Helper()
	addr := env("RD_LDAP_ADDR", "127.0.0.1:3890")
	base := env("RD_LDAP_BASE", "dc=corp,dc=test")
	bind := env("RD_LDAP_BIND", "cn=admin,dc=corp,dc=test")
	pass := env("RD_LDAP_PASS", "DemoOnly123")

	c, err := ldap.DialURL("ldap://"+addr, ldap.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}))
	if err != nil {
		t.Skipf("no LDAP server on %s (%v) — nothing to measure here", addr, err)
	}
	t.Cleanup(func() { c.Close() })
	if err := c.Bind(bind, pass); err != nil {
		t.Skipf("cannot bind as %s: %v", bind, err)
	}
	return c, base
}

// THE MEASUREMENT. One level under the base must return only its immediate
// children; the subtree must return everything. If the two come back equal, the
// scope is being ignored — which is exactly what happened before the parameter
// existed, and it looked like a working browser.
func TestOneLevelIsNotTheSubtree(t *testing.T) {
	conn, base := liveConn(t)
	ctx := context.Background()
	const filter = "(objectClass=*)"

	sub, err := recon.SearchScoped(ctx, conn, base, filter, nil, 0, recon.ScopeSubtree)
	if err != nil {
		t.Fatalf("subtree search: %v", err)
	}
	one, err := recon.SearchScoped(ctx, conn, base, filter, nil, 0, recon.ScopeOne)
	if err != nil {
		t.Fatalf("one-level search: %v", err)
	}
	self, err := recon.SearchScoped(ctx, conn, base, filter, nil, 0, recon.ScopeBase)
	if err != nil {
		t.Fatalf("base search: %v", err)
	}

	t.Logf("%s: base=%d, one level=%d, whole subtree=%d objects",
		base, self.Count, one.Count, sub.Count)

	if self.Count != 1 {
		t.Errorf("a base-object search returned %d entries, want exactly the named "+
			"object", self.Count)
	}
	if one.Count == 0 {
		t.Fatalf("a one-level search under %s returned nothing; seed the directory "+
			"with at least one child before reading anything into this", base)
	}
	if sub.Count <= one.Count {
		t.Errorf("the subtree returned %d objects and one level returned %d. They "+
			"must differ, or the scope is being ignored and a browser would pull "+
			"the whole directory on every click", sub.Count, one.Count)
	}
	// Every one-level hit must be a DIRECT child: one more comma than the base.
	// A subtree result passed off as one level fails this.
	for _, e := range one.Entries {
		if depth(e.DN) != depth(base)+1 {
			t.Errorf("one-level result %q is not an immediate child of %q", e.DN, base)
		}
	}
	if one.Scope != recon.ScopeOne || sub.Scope != recon.ScopeSubtree {
		t.Errorf("the results do not report their own scopes (%q / %q)",
			string(one.Scope), string(sub.Scope))
	}
}

// depth counts the RDN components of a DN.
func depth(dn string) int {
	n := 1
	inEscape := false
	for i := 0; i < len(dn); i++ {
		switch {
		case inEscape:
			inEscape = false
		case dn[i] == '\\':
			inEscape = true
		case dn[i] == ',':
			n++
		}
	}
	return n
}
