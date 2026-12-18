//go:build nocap_recon

package main

import (
	"context"
	"strings"
	"testing"
	"time"

	"internal/sync-mesh/pkg/command"
)

// Fail closed, through the handler main builds. With recon compiled out, `ldap`
// is a stub; a missing table, source or key must leave it exactly that stub,
// and not a different refusal that suggests a fetch was tried.
func TestScopedHandlerKeepsTheStubWhenAnyInputIsAbsent(t *testing.T) {
	n := modulesTestNode(t, modulesPSK)
	op := modulesTestNode(t, modulesPSK)
	good := moduleBake{Table: validTable(t), Source: op.Host().ID().String()}

	refusal := func(b moduleBake, keyed bool) string {
		t.Helper()
		h := newCommandHandler(context.Background(), n, modulesPSK, b, keyed)
		_, err := h.Executor().Execute(context.Background(), "ldap --dc 10.0.0.1")
		if err == nil || !strings.HasPrefix(err.Error(), command.CapUnavailablePrefix) {
			t.Fatalf("ldap answered %v, want a capability refusal", err)
		}
		return err.Error()
	}
	stub := refusal(moduleBake{}, true)
	if !strings.Contains(stub, command.CauseNotBakedNoSource) {
		t.Fatalf("the plain stub is %q, want cause %s", stub, command.CauseNotBakedNoSource)
	}
	for name, c := range map[string]struct {
		b     moduleBake
		keyed bool
	}{
		"table, no source":                   {moduleBake{Table: good.Table}, true},
		"table, source that is not a peer":   {moduleBake{Table: good.Table, Source: "x"}, true},
		"table and source, no signing key":   {good, false},
		"corrupt table with source and key":  {moduleBake{Table: "%%%", Source: good.Source}, true},
		"table that parses but is not a set": {moduleBake{Table: "bnVsbA==", Source: good.Source}, true},
	} {
		if got := refusal(c.b, c.keyed); got != stub {
			t.Errorf("%s: ldap answers %q, want the stub %q — a build that cannot fetch must not look as if it tried", name, got, stub)
		}
	}

	// Positive control: with everything present the command is no longer the
	// stub, so the equalities above are not trivially true.
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	h := newCommandHandler(ctx, n, modulesPSK, good, true)
	_, err := h.Executor().Execute(ctx, "ldap --dc 10.0.0.1")
	if err == nil || err.Error() == stub {
		t.Errorf("with a table, a source and a key ldap still answers the stub (%v) — the wiring is not connected", err)
	}
}
