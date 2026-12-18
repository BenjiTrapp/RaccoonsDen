package canary

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"
)

// Source classifies where a trip was observed.
type Source string

const (
	// SourceSelf is a mesh-native trip: the running agent detected analysis and
	// raised the alarm itself over the mesh.
	SourceSelf Source = "self"
	// SourceDNS is a passive trip: the operator's authoritative zone observed a
	// resolution of a KindDNS token.
	SourceDNS Source = "dns"
	// SourceHTTP is a passive trip: the operator's drop-sink observed a fetch of a
	// KindHTTP token.
	SourceHTTP Source = "http"
)

// Trip reason slugs. Compound reasons append the token id (e.g. "honeyfile:h1").
const (
	ReasonSandbox    = "sandbox"
	ReasonDebugger   = "debugger"
	ReasonOutOfScope = "out_of_scope"
	ReasonDoH        = "doh"
	ReasonHoneyfile  = "honeyfile"
	ReasonDNS        = "dns"
	ReasonHTTP       = "http"
)

// TripEvent is the record of a canary trip. It is the payload sealed onto the mesh
// alarm plane (self trips) and the shape the controller ingests for passive trips.
// It carries no secrets — only decoy-token identity and coarse host context — so it
// is safe to log in the Operator audit trail.
type TripEvent struct {
	BuildID string `json:"build_id"`
	Source  Source `json:"source"`
	Reason  string `json:"reason"`
	TokenID string `json:"token_id,omitempty"`
	Host    string `json:"host,omitempty"`
	User    string `json:"user,omitempty"`
	Detail  string `json:"detail,omitempty"`
	// Reaction is the reaction the agent applied (self trips) or that the operator
	// config dictates (passive trips) — surfaced so the Operator Log shows what
	// actually happened, not just what was configured.
	Reaction string `json:"reaction,omitempty"`
	TS       int64  `json:"ts"`
}

// NewTrip builds a TripEvent stamped with the current host/user/time. now is
// injected so callers (and tests) control the clock; pass time.Now() in production.
func NewTrip(buildID string, src Source, reason, tokenID, detail string, now time.Time) TripEvent {
	host, _ := os.Hostname()
	return TripEvent{
		BuildID: buildID,
		Source:  src,
		Reason:  reason,
		TokenID: tokenID,
		Host:    host,
		User:    currentUser(),
		Detail:  detail,
		TS:      now.Unix(),
	}
}

// Summary renders a one-line, secret-free description for the Operator Log.
func (t TripEvent) Summary() string {
	loc := t.Host
	if t.User != "" {
		loc = t.User + "@" + t.Host
	}
	r := t.Reason
	if t.TokenID != "" && !strings.Contains(t.Reason, ":") {
		r = t.Reason + ":" + t.TokenID
	}
	s := fmt.Sprintf("canary trip [%s] build=%s reason=%s", t.Source, shortID(t.BuildID), r)
	if loc != "" && loc != "@" {
		s += " host=" + loc
	}
	if t.Detail != "" {
		s += " (" + t.Detail + ")"
	}
	return s
}

// Marshal serializes the trip for the mesh alarm plane (plaintext JSON; the
// carrier seals it under a PSK-derived key, exactly like opchat/handoff).
func (t TripEvent) Marshal() ([]byte, error) { return json.Marshal(t) }

// UnmarshalTrip parses a trip received on the alarm plane.
func UnmarshalTrip(b []byte) (TripEvent, error) {
	var t TripEvent
	if err := json.Unmarshal(b, &t); err != nil {
		return t, fmt.Errorf("canary: unmarshal trip: %w", err)
	}
	return t, nil
}

// EvaluateKeying runs the baked environmental-keying constraints against the live
// host and, if the host is out of scope, returns an out-of-scope trip. It returns
// nil when the OutOfScope self-check is disabled, no keying is baked, or the host
// is in scope. This reuses evasion.KeyingConfig.Evaluate so the trip fires under
// exactly the rules the build was keyed with — a sandbox/analyst VM that fails the
// keying is, by definition, not the intended target.
//
// Detection guidance: like environmental keying, this manifests as a process that
// reads host identity (hostname/username/CPU/domain) shortly after start. Unlike
// plain keying (which just exits), a canary-armed agent that fails the check will
// ALSO emit one outbound mesh publish before reacting — sensors watching a
// short-lived process that self-profiles and then makes a single encrypted
// connection should treat it as a possible keyed implant.
func (c Config) EvaluateKeying(now time.Time) *TripEvent {
	if !c.SelfCheck.Enabled || !c.SelfCheck.OutOfScope || c.Keying == nil {
		return nil
	}
	res := c.Keying.Evaluate()
	if res.OK {
		return nil
	}
	t := NewTrip(c.BuildID, SourceSelf, ReasonOutOfScope, "", res.Reason, now)
	return &t
}

// shortID trims a build id for display without losing traceability.
func shortID(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

// currentUser mirrors evasion's env-based lookup (avoids os/user cgo); best-effort.
func currentUser() string {
	for _, k := range []string{"USER", "USERNAME", "LOGNAME"} {
		if v := os.Getenv(k); v != "" {
			return v
		}
	}
	return ""
}
