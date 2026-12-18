// Package canary implements burn tripwires: build-unique tokens that raise an
// operator alarm when an artifact is discovered or a live agent notices it is
// under analysis. It is the framework's analog of Sliver's DNS canaries,
// generalized to four variants that share one config, one codec and one trip model:
//
//   - DNS      (passive) — a unique per-build FQDN; resolution by a sandbox/analyst
//     lands in the operator's authoritative zone. Needs external infra.
//   - HTTP     (passive) — a unique callback URL pointed at the operator's own
//     egress drop-sink; a detonation/curl lands in the operator's store.
//   - Self     (mesh-native) — the running agent self-detects analysis
//     (sandbox/debugger/out-of-scope keying/DoH self-check) and alarms over the mesh.
//   - Honeyfile(mesh-native) — a decoy artifact whose access by a defender alarms.
//
// This package is dependency-light and shared by the agent (runtime self-check),
// the controller (config/alarm surfacing) and the builder (bake). It holds no
// keys and performs no network I/O itself; carriers live in the transport
// packages. Detection guidance is in trip.go alongside the check that produces it.
package canary

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"

	"internal/sync-mesh/pkg/evasion"
)

// Kind classifies a canary token.
type Kind string

const (
	// KindDNS is a fully-qualified domain name resolved (only) on analysis; the
	// operator observes the query in an authoritative zone they control.
	KindDNS Kind = "dns"
	// KindHTTP is a callback URL fetched (only) on analysis; the hit lands in the
	// operator's egress drop-sink / object store.
	KindHTTP Kind = "http"
	// KindHoneyfile is a decoy on-disk artifact whose access signals investigation.
	KindHoneyfile Kind = "honeyfile"
)

// Token is one baked canary. Value is Kind-specific: an FQDN (dns), a URL (http),
// or a filesystem path/template (honeyfile). ID is short and unique within a build
// so a trip can be traced back to the exact token and, via BuildID, the exact host.
type Token struct {
	ID    string `json:"id"`
	Kind  Kind   `json:"kind"`
	Value string `json:"value"`
	Label string `json:"label,omitempty"`
}

// Reaction is the configured response to a trip. Notify is the safe default; Morph
// and Scrub are opt-in per engagement (P5 blast-radius / P4 ephemeral). All three
// compose — "everything" is Notify+Morph+Scrub.
type Reaction struct {
	Notify bool `json:"notify"`
	Morph  bool `json:"morph"`
	Scrub  bool `json:"scrub"`
}

// Normalize guarantees at least Notify is set — a canary that trips silently is
// worse than useless, so an all-false reaction folds to notify-only.
func (r Reaction) Normalize() Reaction {
	if !r.Notify && !r.Morph && !r.Scrub {
		r.Notify = true
	}
	if r.Morph || r.Scrub {
		// A reaction always notifies; morph/scrub are additive, never silent.
		r.Notify = true
	}
	return r
}

// String renders the reaction as a compact, stable label (e.g. "notify+morph").
func (r Reaction) String() string {
	r = r.Normalize()
	parts := []string{"notify"}
	if r.Morph {
		parts = append(parts, "morph")
	}
	if r.Scrub {
		parts = append(parts, "scrub")
	}
	return strings.Join(parts, "+")
}

// SelfCheck configures the runtime (mesh-native) tripwire loop. Each boolean gates
// one class of check; IntervalSec throttles the loop (0 → DefaultIntervalSec).
type SelfCheck struct {
	Enabled     bool `json:"enabled"`
	IntervalSec int  `json:"interval_sec,omitempty"`
	// Sandbox enables VM/sandbox heuristics (low core/RAM, known artifacts).
	Sandbox bool `json:"sandbox,omitempty"`
	// Debugger trips when a debugger/tracer is attached.
	Debugger bool `json:"debugger,omitempty"`
	// OutOfScope trips when the host fails the environmental-keying constraints
	// (Keying below) — i.e. the agent is running somewhere it was not keyed for.
	OutOfScope bool `json:"out_of_scope,omitempty"`
	// DoHSelfCheck resolves this build's own DNS canary and trips if it already
	// resolves to an unexpected answer (a sign the zone/token is being probed).
	DoHSelfCheck bool `json:"doh_self_check,omitempty"`
	// Honeyfiles enables planting + watching KindHoneyfile tokens.
	Honeyfiles bool `json:"honeyfiles,omitempty"`
}

// DefaultIntervalSec is the self-check cadence when SelfCheck.IntervalSec is unset.
const DefaultIntervalSec = 300

// Interval returns the effective self-check cadence in seconds.
func (s SelfCheck) Interval() int {
	if s.IntervalSec > 0 {
		return s.IntervalSec
	}
	return DefaultIntervalSec
}

// Config is the full baked canary configuration for one build. It is JSON-encoded,
// base64-wrapped and injected at link time as buildtag.CanaryTokensB64, so it must
// stay small and secret-free (tokens are decoy identifiers, not keys).
type Config struct {
	BuildID   string    `json:"build_id"`
	Tokens    []Token   `json:"tokens,omitempty"`
	SelfCheck SelfCheck `json:"self_check"`
	Reaction  Reaction  `json:"reaction"`
	// Keying mirrors the evasion keying constraints so an OutOfScope self-check
	// reuses the exact same target-lock rules the build was keyed with. Optional.
	Keying *evasion.KeyingConfig `json:"keying,omitempty"`
}

// Enabled reports whether this build carries any active canary. A zero Config
// (no BuildID, no tokens, self-check off) means "no canaries baked" — the common
// case for builds that opted out, and the fail-quiet default.
func (c Config) Enabled() bool {
	if c.BuildID == "" {
		return false
	}
	return len(c.Tokens) > 0 || c.SelfCheck.Enabled
}

// TokensByKind returns the baked tokens of a given kind (nil if none).
func (c Config) TokensByKind(k Kind) []Token {
	var out []Token
	for _, t := range c.Tokens {
		if t.Kind == k {
			out = append(out, t)
		}
	}
	return out
}

// EncodeB64 marshals the config to base64(JSON). The result is safe inside a
// single-quoted `-ldflags -X` token (no quotes/spaces/newlines), matching how the
// evasion profile is baked. An empty/disabled config encodes to "" so no-canary
// builds carry no baggage.
func (c Config) EncodeB64() (string, error) {
	if !c.Enabled() {
		return "", nil
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return "", fmt.Errorf("canary: marshal config: %w", err)
	}
	return base64.StdEncoding.EncodeToString(raw), nil
}

// DecodeB64 reverses EncodeB64. An empty string yields a zero (disabled) config
// with no error — that is the fail-quiet "no canaries baked" state.
func DecodeB64(s string) (Config, error) {
	var c Config
	s = strings.TrimSpace(s)
	if s == "" {
		return c, nil
	}
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return c, fmt.Errorf("canary: decode config: %w", err)
	}
	if err := json.Unmarshal(raw, &c); err != nil {
		return c, fmt.Errorf("canary: unmarshal config: %w", err)
	}
	return c, nil
}

// Validate checks structural invariants an operator build must satisfy. It is
// advisory (warnings-not-refusals): callers surface the message but need not abort.
func (c Config) Validate() error {
	if !c.Enabled() {
		return nil
	}
	if c.BuildID == "" {
		return fmt.Errorf("canary: enabled config has no build id")
	}
	seen := map[string]bool{}
	for i, t := range c.Tokens {
		if t.ID == "" {
			return fmt.Errorf("canary: token %d has no id", i)
		}
		if seen[t.ID] {
			return fmt.Errorf("canary: duplicate token id %q", t.ID)
		}
		seen[t.ID] = true
		switch t.Kind {
		case KindDNS, KindHTTP, KindHoneyfile:
		default:
			return fmt.Errorf("canary: token %q has unknown kind %q", t.ID, t.Kind)
		}
		if t.Value == "" {
			return fmt.Errorf("canary: token %q (%s) has no value", t.ID, t.Kind)
		}
	}
	if c.SelfCheck.OutOfScope && c.Keying == nil {
		return fmt.Errorf("canary: out-of-scope self-check enabled but no keying constraints baked")
	}
	return nil
}
