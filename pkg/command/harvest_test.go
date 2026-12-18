//go:build !nocap_creds

package command

import (
	"context"
	"encoding/json"
	"testing"
)

func TestHarvestCommand_Meta(t *testing.T) {
	c := NewHarvestCommand()
	if c.Name() != "harvest" {
		t.Errorf("Name() = %q", c.Name())
	}
	if c.Description() == "" {
		t.Error("empty description")
	}
}

func TestHarvestCommand_Execute_ReturnsJSON(t *testing.T) {
	c := NewHarvestCommand()
	out, err := c.Execute(context.Background(), "")
	if err != nil {
		t.Fatalf("Execute error: %v", err)
	}
	// Must always be a valid Result object, never a bare error string.
	var res struct {
		Findings []map[string]any `json:"findings"`
		Full     bool             `json:"full"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Errorf("output is not a JSON Result: %q (%v)", out, err)
	}
	if res.Full {
		t.Error("full should default to false")
	}
}

func TestHarvestCommand_Execute_FullFlagSetsWarning(t *testing.T) {
	c := NewHarvestCommand()
	out, err := c.Execute(context.Background(), "full")
	if err != nil {
		t.Fatalf("Execute error: %v", err)
	}
	var res struct {
		Warnings []string `json:"warnings"`
		Full     bool     `json:"full"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("bad JSON: %v", err)
	}
	if !res.Full {
		t.Error("full flag not honored")
	}
	if len(res.Warnings) == 0 {
		t.Error("full flag should produce an OpSec warning")
	}
}

func TestFlagIs(t *testing.T) {
	if !flagIs("browser", "browser") {
		t.Error("bare flag not matched")
	}
	if !flagIs("browser=true", "browser") {
		t.Error("=true form not matched")
	}
	if !flagIs("FULL=1", "full") {
		t.Error("case/1 form not matched")
	}
	if flagIs("browsers", "browser") {
		t.Error("prefix false-positive")
	}
}
