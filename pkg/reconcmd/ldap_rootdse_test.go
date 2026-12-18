package reconcmd

// THE ONE QUERY THAT NEEDS NO CREDENTIAL.
//
// Active Directory serves the RootDSE to an unauthenticated bind, and that
// single read answers what the target form otherwise asks the operator to know
// from memory: which domain this is, what its DN is, what the DC is actually
// called, and whether a Kerberos or NTLM bind is on offer.
//
// WHY THAT MATTERS BEYOND CONVENIENCE. A mode with no credential has nothing to
// mask in the audit log, nothing to leak if the host is wrong, and nothing to
// lock out if the account is — because there is no account. It is also the
// quietest query this tool can make: one bind, one base-scope search of a
// zero-length DN.
//
// The failure mode these tests guard against is a parser that invents
// requirements, or one that silently ACCEPTS a credential for a query that does
// not use it. The second is worse: it teaches the operator that the password
// they typed was sent, when it was not — or that it was not, when it was.

import (
	"context"
	"strings"
	"testing"
)

func TestRootDSENeedsNoUserOrPassword(t *testing.T) {
	c := &LDAPCommand{}
	// A host and the flag. No user, no secret. The arity check for
	// "<host> <user> <secret>" must not reject it.
	//
	// PORT 1 ON LOOPBACK, not a black-hole address. The first version used
	// 192.0.2.1 (TEST-NET-1), which SWALLOWS packets — every case waited out
	// the full dial timeout and the whole file blew past two minutes. A test
	// nobody waits for is a test nobody runs.
	_, err := c.Execute(context.Background(), "127.0.0.1 --rootdse --port 1")
	if err == nil {
		t.Fatal("a RootDSE read against a black-hole address returned no error at all")
	}
	if strings.Contains(err.Error(), "usage:") {
		t.Errorf("the parser demanded a user and a secret for a query that uses "+
			"neither: %v", err)
	}
	// It must have got as far as the network — which is the proof it was parsed
	// rather than rejected.
	low := strings.ToLower(err.Error())
	if !strings.Contains(low, "dial") && !strings.Contains(low, "timeout") &&
		!strings.Contains(low, "deadline") && !strings.Contains(low, "refused") &&
		!strings.Contains(low, "unreachable") && !strings.Contains(low, "no route") {
		t.Errorf("the error does not look like a failed connection, so the command "+
			"may not have been parsed: %v", err)
	}
}

// A FLAG THAT IS SILENTLY IGNORED TEACHES THE OPERATOR THAT THE TOOL READS
// THEIR MIND. Being told "this mode takes no credential" teaches them what
// actually happened.
func TestRootDSERefusesFlagsItWouldIgnore(t *testing.T) {
	c := &LDAPCommand{}
	for _, args := range []string{
		"dc01.invalid --rootdse --kerberoast",
		"dc01.invalid --rootdse --preset unconstrained",
		"dc01.invalid --rootdse --simple-bind",
		"dc01.invalid --rootdse --domain corp.local",
		"dc01.invalid --rootdse --base-dn DC=corp,DC=local",
	} {
		_, err := c.Execute(context.Background(), args)
		if err == nil {
			t.Errorf("%q was accepted", args)
			continue
		}
		if !strings.Contains(err.Error(), "uses no credential") &&
			!strings.Contains(err.Error(), "takes only") {
			t.Errorf("%q was refused, but not for the right reason: %v", args, err)
		}
	}
	// And the flags it DOES take must not be refused — the transport is the one
	// thing a RootDSE read genuinely needs to know.
	for _, args := range []string{
		"127.0.0.1 --rootdse --ldaps --port 1",
		"127.0.0.1 --rootdse --starttls --insecure --port 1",
		"127.0.0.1 --rootdse --ldaps --insecure --port 1",
	} {
		_, err := c.Execute(context.Background(), args)
		if err != nil && (strings.Contains(err.Error(), "takes only") ||
			strings.Contains(err.Error(), "usage:")) {
			t.Errorf("%q was refused by the parser: %v", args, err)
		}
	}
	// A bad port is still a bad port.
	if _, err := c.Execute(context.Background(), "dc01.invalid --rootdse --port 99999"); err == nil {
		t.Error("--port 99999 was accepted")
	}
	if _, err := c.Execute(context.Background(), "dc01.invalid --rootdse --port"); err == nil {
		t.Error("--port with no value was accepted")
	}
}

// The usage line has to mention the mode, or nobody finds it.
func TestTheUsageLineMentionsRootDSE(t *testing.T) {
	if !strings.Contains(ldapUsage, "--rootdse") {
		t.Error("the usage line does not mention --rootdse")
	}
	// And it shows that the mode takes a host alone, not host/user/secret.
	if !strings.Contains(ldapUsage, "ldap <host> --rootdse") {
		t.Error("the usage line does not show that --rootdse needs only a host")
	}
}
