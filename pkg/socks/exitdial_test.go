package socks

import (
	"context"
	"errors"
	"net"
	"testing"
)

// The exit must NOT resolve target names through net.DefaultResolver, because
// the rascal replaces that with DNS-over-HTTPS by default (rascal/main.go's
// --doh defaults to Cloudflare) and a public resolver cannot answer an internal
// name. These are the regression guards for a fault that was silent end to end:
// the exit replied 0x01, the operator's listener reset the connection, and the
// only visible symptom was a forward with 0 bytes transferred.
//
// WHAT IS AND IS NOT TESTED HERE, because the first version of this file got it
// wrong. Poisoning net.DefaultResolver and dialling "localhost" PASSED with the
// fix and also passed WITHOUT it: Go answers localhost from the hosts file
// before any resolver is consulted, so the assertion proved nothing. A control
// test caught that. Behaviour against a real internal name needs real DNS and a
// real segment, so that proof lives in demos/rdp-mesh's smoke test, which
// forwards to `desk-target:3389` through a pivot. What is checked here is the
// MECHANISM: that this code path consults the dialer's own Resolver field, and
// that the field is not the global one.

func TestExitDialerDoesNotUseTheGlobalResolver(t *testing.T) {
	if exitDialer.Resolver == nil {
		t.Fatal("exitDialer has no Resolver, so it falls back to net.DefaultResolver — " +
			"which the implant replaces with DoH, and a public resolver cannot answer " +
			"an internal target name")
	}
	if exitDialer.Resolver == net.DefaultResolver {
		t.Error("exitDialer uses net.DefaultResolver itself")
	}
	if !systemResolver.PreferGo {
		t.Error("systemResolver must be PreferGo: the implant is built CGO_ENABLED=0, so a " +
			"cgo resolver is not available to fall back on")
	}
}

// Proof that the Resolver field is actually consulted by dialExitTarget — the
// thing that would silently stop being true if someone reverted to
// net.DialTimeout. Poisoning the EXIT dialer's own resolver (not the global
// one) must break a name-based dial; an IP must still work, because an IP needs
// no resolution at all.
func TestDialExitTargetConsultsItsOwnResolver(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			c.Close()
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())

	saved := exitDialer.Resolver
	t.Cleanup(func() { exitDialer.Resolver = saved })
	exitDialer.Resolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return nil, errors.New("poisoned: stands in for a resolver that cannot answer")
		},
	}

	// A name that cannot come from the hosts file, so a resolver MUST be asked.
	if c, derr := dialExitTarget(net.JoinHostPort("exit-dial-probe.invalid", port)); derr == nil {
		c.Close()
		t.Error("dialExitTarget resolved a name while its Resolver was poisoned — the field " +
			"is not being consulted, so setting it buys nothing")
	}

	// An IP needs no resolver and must be unaffected.
	c, derr := dialExitTarget(net.JoinHostPort("127.0.0.1", port))
	if derr != nil {
		t.Fatalf("dialExitTarget to an IP failed with a poisoned resolver: %v — resolution "+
			"must not be in the path for a literal address", derr)
	}
	c.Close()
}
