package recon

// Orchestrated SMB reconnaissance.
//
// Chains the pieces that are REAL today — SMB2 signing/reachability probe →
// authentication → share enumeration → per-host operational risk verdict — and
// surfaces the local execution-host security posture. The
// orchestration is a transport-agnostic engine driven by injected backends so
// the sequencing and the risk-verdict logic are unit-tested offline; the
// command layer wires the live relayscan/lateral/recon backends.
//
// HONESTY CONTRACT — what this does NOT collect (and why), reported verbatim in
// ReconReport.RestGaps so the operator is never misled into thinking a blank
// field means "clean":
//   - Domain users + password policy: the SAMR opnum chain now exists
//     (samr.go — spec-implemented, marshaling-tested) but is UNVERIFIED against
//     a live DC and is deliberately NOT wired into this orchestration, so this
//     report does not collect it. Use QueryPasswordPolicy/EnumerateUsers
//     directly, treating the result as advisory.
//   - Active sessions / logged-on users + shares: the SRVSVC opnum chain now
//     exists (srvsvc.go — NetrSessionEnum / NetrShareEnum, spec-implemented,
//     marshaling-tested) but is UNVERIFIED against a live server and is
//     deliberately NOT wired into this orchestration. So is the LSARPC domain
//     identity / account enumeration (lsarpc.go — LsarQueryInformationPolicy /
//     LsarEnumerateAccounts). Use those clients directly, treating the result
//     as advisory.
//   - LAPS (ms-Mcs-AdmPwd): LDAP, not implemented.
//   - Remote AV/EDR on the TARGET: security-product enumeration is local-process-signature based
//     and only sees the rascal's OWN host — it cannot enumerate the target's
//     products. The execution-host posture is reported for exactly that reason:
//     it tells the operator how detectable follow-on actions are FROM this
//     rascal, not what runs on the target.

import (
	"context"
	"sort"
	"strings"
)

// HostRecon is the collected picture of one target.
type HostRecon struct {
	Host            string   `json:"host"`
	Reachable       bool     `json:"reachable"`
	SigningEnabled  bool     `json:"signing_enabled"`
	SigningRequired bool     `json:"signing_required"`
	Authenticated   bool     `json:"authenticated"`
	AuthOutcome     string   `json:"auth_outcome"`
	Shares          []string `json:"shares,omitempty"`
	AdminShare      bool     `json:"admin_share"` // C$/ADMIN$ reachable with the creds
	Risk            string   `json:"risk"`        // low | medium | high
	RiskNotes       []string `json:"risk_notes,omitempty"`
	Error           string   `json:"error,omitempty"`
}

// ReconReport is the operator-facing orchestration result. Credentials never
// appear here.
type ReconReport struct {
	Protocol      string      `json:"protocol"`
	Domain        string      `json:"domain,omitempty"`
	Targets       int         `json:"targets"`
	Hosts         []HostRecon `json:"hosts"`
	ExecutionHost *Report     `json:"execution_host,omitempty"` // local security posture
	RestGaps      []string    `json:"rest_gaps"`
	Note          string      `json:"note,omitempty"`
}

// ReconBackend injects the live probes. Any backend may be nil, in which case
// that step is skipped (and noted). This is what makes the engine offline-
// testable: tests pass fakes.
type ReconBackend struct {
	// Signing probes SMB2 negotiate: reports whether signing is enabled/required
	// and whether the host answered at all (reachable). An error means
	// unreachable/timeout.
	Signing func(ctx context.Context, host string) (enabled, required bool, err error)
	// Auth attempts authentication and classifies the result.
	Auth func(ctx context.Context, host string) (Outcome, error)
	// Shares enumerates readable shares once authenticated.
	Shares func(ctx context.Context, host string) ([]string, error)
	// LocalSecurity reports the execution host's AV/EDR posture.
	LocalSecurity func(ctx context.Context) (*Report, error)
}

// reconRestGaps is the fixed, honest list of what the orchestrated recon does NOT collect yet.
var reconRestGaps = []string{
	"domain users + password policy (SAMR opnum chain exists in samr.go but is UNVERIFIED against a live DC and not wired into this orchestration)",
	"active sessions / logged-on users + shares (SRVSVC NetrSessionEnum/NetrShareEnum exist in srvsvc.go but are UNVERIFIED against a live server and not wired here)",
	"domain identity + LSA account SIDs (LSARPC LsarQueryInformationPolicy/LsarEnumerateAccounts exist in lsarpc.go but are UNVERIFIED and not wired here)",
	"LAPS ms-Mcs-AdmPwd (LDAP — not implemented)",
	"remote AV/EDR on the target (local-only; execution-host posture is reported instead)",
}

// ReconSMB orchestrates the recon of each target with the injected backend. It
// never fabricates data: a nil backend step is skipped and the corresponding
// field stays zero, with the rest-gap list explaining absences.
func ReconSMB(ctx context.Context, targets []string, domain string, b ReconBackend) ReconReport {
	rep := ReconReport{
		Protocol: "smb",
		Domain:   domain,
		Targets:  len(targets),
		RestGaps: append([]string(nil), reconRestGaps...),
		Note: "Absent fields are rest-gaps, not proof of a clean host (see rest_gaps). " +
			"execution_host is the RASCAL's own AV/EDR posture, not the target's.",
	}

	for _, host := range targets {
		h := HostRecon{Host: host, Risk: "low"}

		if b.Signing != nil {
			enabled, required, err := b.Signing(ctx, host)
			if err != nil {
				h.Error = "signing probe: " + err.Error()
				h.Reachable = false
				rep.Hosts = append(rep.Hosts, h)
				continue // unreachable — nothing else to try
			}
			h.Reachable = true
			h.SigningEnabled = enabled
			h.SigningRequired = required
		}

		if b.Auth != nil {
			outcome, err := b.Auth(ctx, host)
			h.AuthOutcome = outcome.String()
			switch outcome {
			case OutcomeValid:
				h.Authenticated = true
			case OutcomeError:
				if err != nil && h.Error == "" {
					h.Error = "auth: " + err.Error()
				}
			}
		}

		if h.Authenticated && b.Shares != nil {
			shares, err := b.Shares(ctx, host)
			if err != nil {
				if h.Error == "" {
					h.Error = "shares: " + err.Error()
				}
			} else {
				sort.Strings(shares)
				h.Shares = shares
				h.AdminShare = hasAdminShare(shares)
			}
		}

		h.Risk, h.RiskNotes = verdict(h)
		rep.Hosts = append(rep.Hosts, h)
	}

	if b.LocalSecurity != nil {
		if posture, err := b.LocalSecurity(ctx); err == nil {
			rep.ExecutionHost = posture
		}
	}

	return rep
}

// hasAdminShare reports whether an administrative share (C$, ADMIN$, or any
// other drive-letter admin share) is present — the signal for remote code
// execution / lateral movement feasibility.
func hasAdminShare(shares []string) bool {
	for _, s := range shares {
		u := strings.ToUpper(s)
		if u == "ADMIN$" || (len(u) == 2 && u[1] == '$' && u[0] >= 'A' && u[0] <= 'Z') {
			return true
		}
	}
	return false
}

// verdict computes the per-host operational risk from what was actually
// observed. It is pure and unit-tested.
func verdict(h HostRecon) (string, []string) {
	if !h.Reachable {
		return "low", []string{"host unreachable on SMB — not assessed"}
	}
	risk := "low"
	var notes []string

	if !h.SigningRequired {
		notes = append(notes, "SMB signing not enforced — candidate NTLM-relay target")
		risk = raise(risk, "medium")
	}
	switch {
	case h.Authenticated && h.AdminShare:
		notes = append(notes, "valid credentials + administrative share reachable — remote exec / lateral movement feasible")
		risk = raise(risk, "high")
	case h.Authenticated:
		notes = append(notes, "valid credentials (non-admin access)")
		risk = raise(risk, "medium")
	case h.AuthOutcome == OutcomeLocked.String():
		notes = append(notes, "account lockout observed during auth — back off")
	}
	return risk, notes
}

// raise returns the higher of two risk levels (low < medium < high).
func raise(cur, next string) string {
	rank := map[string]int{"low": 0, "medium": 1, "high": 2}
	if rank[next] > rank[cur] {
		return next
	}
	return cur
}
