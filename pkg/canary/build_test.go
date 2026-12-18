package canary

import (
	"testing"

	"internal/sync-mesh/pkg/evasion"
)

func TestParseReaction(t *testing.T) {
	cases := map[string]string{
		"":              "notify",
		"notify":        "notify",
		"morph":         "notify+morph",
		"scrub":         "notify+scrub",
		"morph,scrub":   "notify+morph+scrub",
		"notify+morph":  "notify+morph",
		"all":           "notify+morph+scrub",
		"everything":    "notify+morph+scrub",
		"morph / scrub": "notify+morph+scrub",
		"bogus":         "notify", // unknown word ignored, folds to notify
	}
	for in, want := range cases {
		if got := ParseReaction(in).String(); got != want {
			t.Errorf("ParseReaction(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestMintBuildIDUnique(t *testing.T) {
	a, err := MintBuildID()
	if err != nil {
		t.Fatalf("mint: %v", err)
	}
	b, _ := MintBuildID()
	if a == b {
		t.Fatal("two mints returned the same build id")
	}
	if len(a) != 16 {
		t.Errorf("build id len = %d, want 16 hex chars", len(a))
	}
}

func TestAssembleEmptyIsDisabled(t *testing.T) {
	cfg, err := BuildSpec{}.Assemble("deadbeef", nil)
	if err != nil {
		t.Fatalf("assemble: %v", err)
	}
	if cfg.Enabled() {
		t.Fatalf("empty spec must produce a disabled config, got %+v", cfg)
	}
	b64, _ := cfg.EncodeB64()
	if b64 != "" {
		t.Errorf("disabled config must encode to empty, got %q", b64)
	}
}

func TestAssembleTokensAndSelfCheck(t *testing.T) {
	spec := BuildSpec{
		Reaction:   "morph",
		Sandbox:    true,
		Honeyfiles: []string{"~/.aws/credentials", "", "  "}, // blanks dropped
		DNS:        []string{"abc.canary.example.com"},
		HTTP:       []string{"https://sink.example.com/t/xyz"},
	}
	cfg, err := spec.Assemble("build01", nil)
	if err != nil {
		t.Fatalf("assemble: %v", err)
	}
	if !cfg.Enabled() {
		t.Fatal("spec with a sandbox check + tokens must be enabled")
	}
	if !cfg.SelfCheck.Enabled || !cfg.SelfCheck.Sandbox {
		t.Errorf("self-check/sandbox not set: %+v", cfg.SelfCheck)
	}
	if !cfg.SelfCheck.Honeyfiles {
		t.Error("a honeyfile token must arm the honeyfile watcher")
	}
	if got := len(cfg.TokensByKind(KindHoneyfile)); got != 1 {
		t.Errorf("honeyfile tokens = %d, want 1 (blanks dropped)", got)
	}
	if len(cfg.TokensByKind(KindDNS)) != 1 || len(cfg.TokensByKind(KindHTTP)) != 1 {
		t.Errorf("dns/http tokens not minted: %+v", cfg.Tokens)
	}
	if cfg.Reaction.String() != "notify+morph" {
		t.Errorf("reaction = %q, want notify+morph", cfg.Reaction.String())
	}
	// Token ids must be unique (Validate enforces it; assert it did not error above).
	if err := cfg.Validate(); err != nil {
		t.Errorf("assembled config failed validation: %v", err)
	}
}

func TestAssembleOutOfScopeNeedsKeying(t *testing.T) {
	// OutOfScope with no meaningful keying → the check is dropped (warning, not error),
	// and with nothing else armed the whole config folds to disabled.
	cfg, err := BuildSpec{OutOfScope: true}.Assemble("b", &evasion.KeyingConfig{})
	if err != nil {
		t.Fatalf("assemble: %v", err)
	}
	if cfg.Enabled() {
		t.Fatalf("out-of-scope without keying must not arm anything, got %+v", cfg)
	}

	// With meaningful keying it arms and bakes the constraints.
	key := &evasion.KeyingConfig{RequireDomainSuffix: "corp.example.com"}
	cfg, err = BuildSpec{OutOfScope: true}.Assemble("b", key)
	if err != nil {
		t.Fatalf("assemble: %v", err)
	}
	if !cfg.SelfCheck.OutOfScope || cfg.Keying == nil {
		t.Fatalf("out-of-scope with keying must bake the constraints: %+v", cfg)
	}
	if cfg.Keying.RequireDomainSuffix != "corp.example.com" {
		t.Errorf("keying not carried: %+v", cfg.Keying)
	}
}
