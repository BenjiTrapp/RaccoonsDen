package main

import (
	"strings"
	"testing"
)

// The Evasion Builder posts a capability choice; resolveCapSelection is the single
// place that turns it into build tags + the Caps stamp. These tests lock the
// contract the UI relies on — in particular that a bad value is an error rather
// than a silent full build (the operator asked for a scoped implant).

func TestResolveCapSelection_DefaultsToFull(t *testing.T) {
	for _, in := range []string{"", "full", "  "} {
		name, tags, stamp, err := resolveCapSelection(in, "")
		if err != nil {
			t.Fatalf("resolveCapSelection(%q): %v", in, err)
		}
		if name != "full" || len(tags) != 0 || stamp != "" {
			t.Errorf("resolveCapSelection(%q) = (%q, %v, %q), want full/no-gating", in, name, tags, stamp)
		}
	}
}

func TestResolveCapSelection_NamedProfile(t *testing.T) {
	name, tags, stamp, err := resolveCapSelection("minimal", "")
	if err != nil {
		t.Fatal(err)
	}
	if name != "minimal" {
		t.Errorf("name = %q, want minimal", name)
	}
	if stamp != "core,bof" {
		t.Errorf("stamp = %q, want core,bof (minimal keeps the BOF extension path)", stamp)
	}
	joined := strings.Join(tags, ",")
	for _, want := range []string{"nocap_recon", "nocap_media", "nocap_tap", "nocap_creds", "nocap_vmloot"} {
		if !strings.Contains(joined, want) {
			t.Errorf("tags %q missing %s", joined, want)
		}
	}
	if strings.Contains(joined, "nocap_bof") {
		t.Errorf("tags %q must not gate bof for the minimal profile", joined)
	}
}

func TestResolveCapSelection_SleeperDropsBof(t *testing.T) {
	_, tags, stamp, err := resolveCapSelection("sleeper", "")
	if err != nil {
		t.Fatal(err)
	}
	if stamp != "core" {
		t.Errorf("stamp = %q, want core", stamp)
	}
	if !strings.Contains(strings.Join(tags, ","), "nocap_bof") {
		t.Error("sleeper must gate the bof capability — that is what removes the injection API names")
	}
}

func TestResolveCapSelection_ExplicitCapsWinsAndReportsCustom(t *testing.T) {
	name, tags, stamp, err := resolveCapSelection("minimal", "recon,bof")
	if err != nil {
		t.Fatal(err)
	}
	if name != "custom" {
		t.Errorf("name = %q, want custom (an explicit list overrides the picker)", name)
	}
	if stamp != "core,bof,recon" {
		t.Errorf("stamp = %q, want core,bof,recon", stamp)
	}
	if strings.Contains(strings.Join(tags, ","), "nocap_recon") {
		t.Error("an explicitly kept capability must not be gated")
	}
}

func TestResolveCapSelection_RejectsUnknown(t *testing.T) {
	if _, _, _, err := resolveCapSelection("minimnal", ""); err == nil {
		t.Error("a misspelled profile must be an error, not a silent full build")
	}
	if _, _, _, err := resolveCapSelection("", "recon,nope"); err == nil {
		t.Error("an unknown capability group must be an error")
	}
}
