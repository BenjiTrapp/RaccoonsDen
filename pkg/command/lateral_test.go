//go:build !nocap_lateral

package command

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"
)

func TestDiscoverCommand_Meta(t *testing.T) {
	c := NewDiscoverCommand()
	if c.Name() != "discover" {
		t.Errorf("Name() = %q", c.Name())
	}
	if c.Description() == "" {
		t.Error("empty description")
	}
}

func TestDiscoverCommand_Execute_ReturnsJSON(t *testing.T) {
	c := NewDiscoverCommand()
	out, err := c.Execute(context.Background(), "")
	if err != nil {
		t.Fatalf("Execute error: %v", err)
	}
	// Output must always be valid JSON (possibly an empty array on a host with
	// no discoverable neighbours), never a bare error.
	var v []map[string]any
	if err := json.Unmarshal([]byte(out), &v); err != nil {
		t.Errorf("output is not a JSON array: %q (%v)", out, err)
	}
}

func TestValidateCommand_Meta(t *testing.T) {
	c := NewValidateCommand()
	if c.Name() != "validate" {
		t.Errorf("Name() = %q", c.Name())
	}
}

func TestValidateCommand_Execute_UsageError(t *testing.T) {
	c := NewValidateCommand()
	if _, err := c.Execute(context.Background(), ""); err == nil {
		t.Error("want usage error for no args")
	}
	if _, err := c.Execute(context.Background(), "10.0.0.5 root"); err == nil {
		t.Error("want usage error for missing secret")
	}
}

func TestDeployCommand_Meta(t *testing.T) {
	c := NewDeployCommand()
	if c.Name() != "deploy" {
		t.Errorf("Name() = %q", c.Name())
	}
	if c.Description() == "" {
		t.Error("empty description")
	}
}

func TestDeployCommand_Execute_UsageAndScopeGuards(t *testing.T) {
	c := NewDeployCommand()
	// too few args
	if _, err := c.Execute(context.Background(), "10.0.0.5 root"); err == nil {
		t.Error("want usage error for too few args")
	}
	// missing scope= → must be rejected before any SSH attempt
	if _, err := c.Execute(context.Background(), "10.0.0.5 root hunter2 dir=/tmp"); err == nil {
		t.Error("want error when scope= is absent")
	}
	// out-of-scope target → refused (no connection attempted)
	if _, err := c.Execute(context.Background(), "203.0.113.9 root hunter2 scope=10.0.0.0/24"); err == nil {
		t.Error("want out-of-scope refusal")
	}
}

func TestSplitHostsArg(t *testing.T) {
	got := splitHostsArg("10.0.0.5, 10.0.0.6 ,,10.0.0.7")
	want := []string{"10.0.0.5", "10.0.0.6", "10.0.0.7"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("splitHostsArg = %v, want %v", got, want)
	}
}
