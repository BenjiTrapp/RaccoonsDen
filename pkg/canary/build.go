package canary

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"

	"internal/sync-mesh/pkg/evasion"
)

// BuildSpec is the operator-facing, flat description of the canaries to bake into
// one build. It is what the build surfaces (kitgen flags, the web Evasion-Builder
// form) collect; Assemble expands it into a full Config — minting the token ids and
// folding in the reaction/keying — so the two surfaces share one source of truth
// and cannot drift. It carries no secrets: honeyfile paths and DNS/HTTP token
// values are decoy identifiers, not keys.
type BuildSpec struct {
	// Reaction is a compact list of any of notify,morph,scrub (separators: any of
	// "+ ,/"). Empty → notify. notify is always implied (a silent canary is useless).
	Reaction string `json:"reaction,omitempty"`
	// IntervalSec throttles the self-check loop (0 → DefaultIntervalSec).
	IntervalSec int `json:"interval_sec,omitempty"`

	// Self-check classes (mesh-native, no external infra). Any one true arms the
	// runtime loop.
	Sandbox    bool `json:"sandbox,omitempty"`
	Debugger   bool `json:"debugger,omitempty"`
	DoH        bool `json:"doh,omitempty"`
	OutOfScope bool `json:"out_of_scope,omitempty"`

	// Honeyfiles are on-disk decoy paths to plant + watch (each → a KindHoneyfile
	// token). ~ and $VAR expand on the target at plant time.
	Honeyfiles []string `json:"honeyfiles,omitempty"`
	// DNS/HTTP are passive token values pointed at operator-controlled infra (each
	// → a KindDNS / KindHTTP token). They need external infra to observe a hit —
	// an honest rest-gap surfaced by RestGaps.
	DNS  []string `json:"dns,omitempty"`
	HTTP []string `json:"http,omitempty"`
}

// ParseReaction turns a compact operator string (e.g. "notify+morph", "all",
// "morph,scrub") into a Reaction. "all"/"everything" enables every reaction.
// Unknown words are ignored (warnings-not-refusals); the result is normalized so
// notify is always set.
func ParseReaction(s string) Reaction {
	var r Reaction
	for _, w := range strings.FieldsFunc(strings.ToLower(s), func(c rune) bool {
		return c == '+' || c == ',' || c == ' ' || c == '/'
	}) {
		switch w {
		case "all", "everything", "*":
			r.Notify, r.Morph, r.Scrub = true, true, true
		case "notify", "alarm", "alert":
			r.Notify = true
		case "morph", "rebuild":
			r.Morph = true
		case "scrub", "burn", "selfdestruct", "self-destruct":
			r.Scrub = true
		}
	}
	return r.Normalize()
}

// MintBuildID returns a fresh short hex build identifier for a canary Config. It is
// distinct from buildtag.BuildID (which the linker mints per build): the runtime
// prefers this value so a trip is stable and traceable to the exact canary bake the
// operator recorded. 8 bytes → 16 hex chars, matching buildtag's own build id width.
func MintBuildID() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("canary: mint build id: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

// Assemble expands the spec into a full, validated Config with the given build id.
// keying supplies the environmental-keying constraints for the OutOfScope check
// (reuse the build's evasion profile keying so the trip fires under exactly the
// rules the build was keyed with); pass nil when none is baked. It returns a
// disabled zero Config with no error when the spec arms nothing — the fail-quiet
// "no canaries" state — so callers can unconditionally Assemble+EncodeB64.
func (s BuildSpec) Assemble(buildID string, keying *evasion.KeyingConfig) (Config, error) {
	cfg := Config{
		BuildID:  buildID,
		Reaction: ParseReaction(s.Reaction),
		SelfCheck: SelfCheck{
			IntervalSec:  s.IntervalSec,
			Sandbox:      s.Sandbox,
			Debugger:     s.Debugger,
			DoHSelfCheck: s.DoH,
			OutOfScope:   s.OutOfScope,
		},
	}

	// Mint tokens. IDs are short and unique within the build (kind prefix + index)
	// so a trip traces back to the exact token; sequential keeps them deterministic
	// for tests and for the operator's own bake record.
	for i, v := range s.Honeyfiles {
		if v = strings.TrimSpace(v); v != "" {
			cfg.Tokens = append(cfg.Tokens, Token{ID: fmt.Sprintf("h%d", i+1), Kind: KindHoneyfile, Value: v})
		}
	}
	for i, v := range s.DNS {
		if v = strings.TrimSpace(v); v != "" {
			cfg.Tokens = append(cfg.Tokens, Token{ID: fmt.Sprintf("d%d", i+1), Kind: KindDNS, Value: v})
		}
	}
	for i, v := range s.HTTP {
		if v = strings.TrimSpace(v); v != "" {
			cfg.Tokens = append(cfg.Tokens, Token{ID: fmt.Sprintf("u%d", i+1), Kind: KindHTTP, Value: v})
		}
	}

	// Honeyfiles arm the honeyfile watcher; any self-check class arms the loop.
	if len(cfg.TokensByKind(KindHoneyfile)) > 0 {
		cfg.SelfCheck.Honeyfiles = true
	}
	if cfg.SelfCheck.Sandbox || cfg.SelfCheck.Debugger || cfg.SelfCheck.DoHSelfCheck ||
		cfg.SelfCheck.OutOfScope || cfg.SelfCheck.Honeyfiles {
		cfg.SelfCheck.Enabled = true
	}

	// OutOfScope needs meaningful keying to evaluate. Warnings-not-refusals: if the
	// operator asked for it without any keying baked, drop the check rather than bake
	// an invalid config — the caller surfaces the note.
	if cfg.SelfCheck.OutOfScope {
		if keyingMeaningful(keying) {
			k := *keying
			cfg.Keying = &k
		} else {
			cfg.SelfCheck.OutOfScope = false
		}
	}

	// Re-evaluate Enabled after the OutOfScope drop above.
	if !(cfg.SelfCheck.Sandbox || cfg.SelfCheck.Debugger || cfg.SelfCheck.DoHSelfCheck ||
		cfg.SelfCheck.OutOfScope || cfg.SelfCheck.Honeyfiles) {
		cfg.SelfCheck.Enabled = false
	}

	if !cfg.Enabled() {
		return Config{}, nil // nothing armed → fail-quiet zero config
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// keyingMeaningful reports whether a keying config actually constrains anything
// (so an OutOfScope self-check has something to evaluate). A nil or all-zero config
// is not meaningful.
func keyingMeaningful(k *evasion.KeyingConfig) bool {
	if k == nil {
		return false
	}
	return k.RequireHostname != "" || k.RequireUsername != "" || k.RequireDomainSuffix != "" ||
		k.RequireDomainJoined || k.RequireIPCIDR != "" || k.MinCPUs > 0 || k.MinMemoryMB > 0 ||
		k.AbortIfDebugged
}
