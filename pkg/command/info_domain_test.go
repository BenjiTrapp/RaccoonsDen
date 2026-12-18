package command

import (
	"context"
	"regexp"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/evasion"
)

var infoDomainLine = regexp.MustCompile(`(?m)^Domain:    (\S+) \((netapi32|krb5|sssd|samba)\)$`)

// The line is optional: CI hosts are joined to nothing, so absence passes. When
// present it must be exactly what adsight.FromInfo parses — lower-case "how",
// and a name with at least two labels.
func TestInfoCarriesTheDomainLineOnlyWhenAHostHasOne(t *testing.T) {
	out, err := NewInfoCommand().Execute(context.Background(), "")
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if !strings.Contains(out, "Domain:") {
		return
	}
	m := infoDomainLine.FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("Domain line present but malformed:\n%s", out)
	}
	if !strings.Contains(m[1], ".") {
		t.Fatalf("Domain name %q has a single label", m[1])
	}
	if strings.Count(out, "Domain:") != 1 {
		t.Fatalf("expected at most one Domain line:\n%s", out)
	}
	if strings.Index(out, "Domain:") < strings.Index(out, "Elevated:") {
		t.Fatalf("Domain line must follow the Elevated line:\n%s", out)
	}
}

func TestTheDomainReadHappensOncePerProcess(t *testing.T) {
	n1, h1, ok1 := evasion.DomainName()
	out1, err := NewInfoCommand().Execute(context.Background(), "")
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	n2, h2, ok2 := evasion.DomainName()
	out2, err := NewInfoCommand().Execute(context.Background(), "")
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if n1 != n2 || h1 != h2 || ok1 != ok2 {
		t.Fatalf("DomainName changed between calls: (%q,%q,%v) vs (%q,%q,%v)", n1, h1, ok1, n2, h2, ok2)
	}
	if got := infoDomainLine.FindString(out1); got != infoDomainLine.FindString(out2) {
		t.Fatalf("info Domain line changed between calls: %q vs %q", got, infoDomainLine.FindString(out2))
	}
	if ok1 && !strings.Contains(out1, "Domain:    "+n1+" ("+h1+")\n") {
		t.Fatalf("info does not carry the name DomainName reported (%q, %q):\n%s", n1, h1, out1)
	}
	if !ok1 && strings.Contains(out1, "Domain:") {
		t.Fatalf("info carries a Domain line though DomainName reported none:\n%s", out1)
	}
	if c := evasion.DomainReads.Load(); c != 1 {
		t.Fatalf("platform domain read ran %d times; want exactly once per process", c)
	}
}
