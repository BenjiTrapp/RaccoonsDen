package command

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"internal/sync-mesh/pkg/appbundle"
)

// GatekeeperCommand inspects — or strips — the com.apple.quarantine extended
// attribute on a path, i.e. whether macOS Gatekeeper will assess (and, for an
// unsigned/un-notarized bundle, block or prompt on) it at launch. mac-10 of the
// macOS track, the victim-side companion to the app-bundle + SMB delivery path
// (pkg/appbundle, pkg/smbserve): a bundle that reaches the target over a
// NON-quarantining transport (a mounted SMB volume, an internal copy) never
// receives the quarantine attribute, so Gatekeeper does not assess it.
//
// HONESTY: this reads/clears ONE extended attribute. It does NOT verify code
// signing or notarization (Gatekeeper's other inputs) — so "no quarantine" means
// "Gatekeeper will not assess it on a default Mac", not "Apple trusts it". The
// quarantine xattr is darwin-only; off-target the command WARNS rather than
// silently reporting a false result. `clear` is an active Gatekeeper-evasion
// primitive — authorized-lab-only.
type GatekeeperCommand struct{}

// errGatekeeperUsage is a value rather than a formatted string so the vectors
// and Execute cannot drift on the one line an operator reads when they mistype.
//
// IT USED TO SIT BETWEEN GatekeeperCommand's DOC AND THE TYPE, with no blank
// line, so Go read the whole fourteen-line explanation above as THIS
// variable's doc — and `go doc GatekeeperCommand` showed nothing at all. The
// honesty paragraph and the authorized-lab-only warning were invisible to
// anyone reading the package rather than the file.
var errGatekeeperUsage = errors.New("usage: gatekeeper <path> [clear] [json]")

func NewGatekeeperCommand() *GatekeeperCommand { return &GatekeeperCommand{} }

func (c *GatekeeperCommand) Name() string { return "gatekeeper" }
func (c *GatekeeperCommand) Description() string {
	return "inspect (or clear) the com.apple.quarantine attr on a path — whether macOS Gatekeeper will assess/block it at launch"
}

type gatekeeperReport struct {
	Path              string   `json:"path"`
	Supported         bool     `json:"supported"` // false off-darwin
	QuarantinePresent bool     `json:"quarantine_present"`
	QuarantineValue   string   `json:"quarantine_value,omitempty"`
	Cleared           bool     `json:"cleared,omitempty"`
	Assessment        string   `json:"assessment"`
	Notes             []string `json:"notes,omitempty"`
	Err               string   `json:"error,omitempty"`
}

// Execute usage:
//
//	gatekeeper <path>          → report quarantine state + honest assessment
//	gatekeeper <path> clear    → strip com.apple.quarantine (evasion; lab-only)
//	gatekeeper <path> json     → machine-readable JSON
func (c *GatekeeperCommand) Execute(ctx context.Context, args string) (string, error) {
	var (
		path    string
		asJSON  bool
		doClear bool
	)
	for _, p := range strings.Fields(args) {
		switch {
		case flagIs(p, "json"):
			asJSON = true
		case flagIs(p, "clear"):
			doClear = true
		case path == "":
			path = p
		}
	}
	if path == "" {
		return "", errGatekeeperUsage
	}

	rep := &gatekeeperReport{Path: path, Supported: true}

	present, value, err := appbundle.Quarantine(path)
	if errors.Is(err, appbundle.ErrUnsupported) {
		rep.Supported = false
		rep.Assessment = "com.apple.quarantine is a macOS-only attribute — run this ON the target macOS host; here it cannot be read"
		rep.Notes = append(rep.Notes, "off-target: reporting no result rather than a misleading 'clean' verdict")
		return renderGatekeeper(rep, asJSON), nil
	}
	if err != nil {
		rep.Err = err.Error()
		return renderGatekeeper(rep, asJSON), fmt.Errorf("gatekeeper: read quarantine on %s: %w", path, err)
	}
	rep.QuarantinePresent = present
	rep.QuarantineValue = value

	if doClear {
		if !present {
			rep.Assessment = "no quarantine attribute present — nothing to clear; Gatekeeper already will not assess this path"
			rep.Notes = append(rep.Notes, "clear was a no-op (idempotent)")
			return renderGatekeeper(rep, asJSON), nil
		}
		if cerr := appbundle.ClearQuarantine(path); cerr != nil {
			rep.Err = cerr.Error()
			return renderGatekeeper(rep, asJSON), fmt.Errorf("gatekeeper: clear quarantine on %s: %w", path, cerr)
		}
		rep.Cleared = true
		rep.QuarantinePresent = false
		rep.Assessment = "quarantine attribute STRIPPED — Gatekeeper will no longer assess this path on launch (active evasion; authorized-lab-only)"
		rep.Notes = append(rep.Notes,
			"code signing / notarization are NOT checked here; 'cleared' ≠ 'trusted by Apple'",
			"a quarantined copy (browser/Mail/AirDrop) would re-acquire the attribute")
		return renderGatekeeper(rep, asJSON), nil
	}

	if present {
		rep.Assessment = "QUARANTINED — Gatekeeper WILL assess this on first launch; an unsigned/un-notarized bundle is blocked or prompts. `clear` strips it."
	} else {
		rep.Assessment = "NOT quarantined — Gatekeeper will NOT assess this on a default Mac; even an unsigned bundle launches without a prompt (the goal of a non-quarantining/SMB delivery)."
	}
	rep.Notes = append(rep.Notes, "this checks ONLY the quarantine xattr, not code signature/notarization")
	return renderGatekeeper(rep, asJSON), nil
}

func renderGatekeeper(rep *gatekeeperReport, asJSON bool) string {
	if asJSON {
		data, _ := json.Marshal(rep)
		return string(data)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Gatekeeper: %s\n", rep.Path)
	if !rep.Supported {
		fmt.Fprintf(&b, "  ⚠  %s\n", rep.Assessment)
	} else {
		fmt.Fprintf(&b, "  quarantine: present=%v", rep.QuarantinePresent)
		if rep.QuarantineValue != "" {
			fmt.Fprintf(&b, "  value=%q", rep.QuarantineValue)
		}
		if rep.Cleared {
			b.WriteString("  (cleared)")
		}
		b.WriteString("\n")
		fmt.Fprintf(&b, "  %s\n", rep.Assessment)
	}
	for _, n := range rep.Notes {
		fmt.Fprintf(&b, "  ⚠  %s\n", n)
	}
	if rep.Err != "" {
		fmt.Fprintf(&b, "  error: %s\n", rep.Err)
	}
	return strings.TrimRight(b.String(), "\n")
}
