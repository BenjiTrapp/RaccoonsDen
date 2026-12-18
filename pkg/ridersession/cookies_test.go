package ridersession

import (
	"strings"
	"testing"
)

func TestACookieWithoutANameOrDomainIsRefusedWithTheReason(t *testing.T) {
	if err := (Cookie{Value: "v", Domain: ".x.test"}).Validate(); err == nil {
		t.Error("a nameless cookie was accepted")
	} else if !strings.Contains(err.Error(), "no name") {
		t.Errorf("the refusal does not name the field: %v", err)
	}
	if err := (Cookie{Name: "n", Value: "v"}).Validate(); err == nil {
		t.Error("a cookie with no domain was accepted; it cannot be injected")
	} else if !strings.Contains(err.Error(), "cannot be injected") {
		t.Errorf("the refusal does not say why a domain is required: %v", err)
	}
	if err := (Cookie{Name: "n", Value: "v", Domain: ".x.test", Path: "/"}).Validate(); err != nil {
		t.Errorf("a complete cookie was refused: %v", err)
	}
}

func TestAnEmptyPathDefaultsToSlashRatherThanBeingRefused(t *testing.T) {
	c := Cookie{Name: "n", Value: "v", Domain: ".x.test"}
	if err := c.Validate(); err != nil {
		t.Fatalf("an empty path was refused: %v", err)
	}
	if got := c.EffectivePath(); got != "/" {
		t.Errorf("EffectivePath() = %q, want \"/\"", got)
	}
	// Without this, an EffectivePath that always answers "/" passes: the
	// default would silently widen every captured cookie to the whole site.
	narrow := Cookie{Name: "n", Value: "v", Domain: ".x.test", Path: "/admin"}
	if got := narrow.EffectivePath(); got != "/admin" {
		t.Errorf("EffectivePath() = %q for a captured path, want \"/admin\"", got)
	}
}
