package reconcmd

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
)

// The gate is how a delivered module asks the agent's scope allowlist before it
// touches a host. Two things must hold for each network command: the gate sees
// the hosts the command would REALLY contact (after expansion, not the string
// the operator typed), and a refusal stops the command before the first contact.

func TestRelayScanAsksTheGateAboutEveryExpandedHost(t *testing.T) {
	var asked []string
	c := NewRelayScanCommand()
	c.Gate = func(hosts ...string) error { asked = append(asked, hosts...); return nil }

	// --no-smb --no-coercion leave the scan nothing to do, so this does not touch the network.
	if _, err := c.Execute(context.Background(), "192.0.2.1-3 --no-smb --no-coercion"); err != nil {
		t.Fatalf("Execute: %v", err)
	}

	want := []string{"192.0.2.1", "192.0.2.2", "192.0.2.3"}
	if !reflect.DeepEqual(asked, want) {
		t.Errorf("gate saw %v, want %v: a range must be checked host by host, or one in-scope address would carry a whole /24 past the allowlist", asked, want)
	}
}

func TestRelayScanStopsWhenTheGateRefuses(t *testing.T) {
	c := NewRelayScanCommand()
	c.Gate = func(hosts ...string) error {
		return errors.New("scope: target " + hosts[0] + " is outside the engagement scope")
	}

	out, err := c.Execute(context.Background(), "192.0.2.1 --no-smb --no-coercion")

	if err == nil || !strings.Contains(err.Error(), "outside the engagement scope") {
		t.Fatalf("Execute = (%q, %v), want the gate's refusal", out, err)
	}
	if out != "" {
		t.Errorf("a refused scan returned output %q: it must not have scanned", out)
	}
}

func TestRelayScanWithNoGateBehavesAsBefore(t *testing.T) {
	c := NewRelayScanCommand() // the agent's construction: no gate
	if _, err := c.Execute(context.Background(), "192.0.2.1 --no-smb --no-coercion"); err != nil {
		t.Errorf("Execute without a gate: %v", err)
	}
}

func TestWQLStopsWhenTheGateRefuses(t *testing.T) {
	var asked []string
	c := NewWQLCommand()
	c.Gate = func(hosts ...string) error { asked = hosts; return errors.New("scope: denied") }

	out, err := c.Execute(context.Background(), `192.0.2.7 admin pw --raw "SELECT Name FROM Win32_Process"`)

	if err == nil || !strings.Contains(err.Error(), "denied") {
		t.Fatalf("Execute = (%q, %v), want the gate's refusal", out, err)
	}
	if !reflect.DeepEqual(asked, []string{"192.0.2.7"}) {
		t.Errorf("gate saw %v, want the target host: wql connects to exactly this one", asked)
	}
}

func TestWQLCatalogListingNeedsNoGate(t *testing.T) {
	c := NewWQLCommand()
	c.Gate = func(hosts ...string) error {
		t.Error("gate consulted for a local catalog listing")
		return errors.New("x")
	}
	if _, err := c.Execute(context.Background(), "list"); err != nil {
		t.Errorf("wql list: %v", err)
	}
}
