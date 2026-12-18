package command

import (
	"fmt"
	"os/exec"
	"runtime"
	"strings"

	"internal/sync-mesh/pkg/persistwire"
)

// ProbeResult describes the feasibility of a single persistence technique at
// the CURRENT privilege level. Probing is strictly non-destructive: each probe
// inspects permissions, binary availability, and preconditions only — it never
// writes a file, edits a crontab, adds a registry value, or registers a
// service. It answers "would install succeed here?" without leaving artifacts.
type ProbeResult struct {
	Name      string // technique identifier, e.g. "systemd-user"
	Feasible  bool   // could `persist install`-style use of this technique work now?
	Reason    string // short human explanation of the verdict
	RiskLevel string // detection/noise risk if used: "low" | "medium" | "high"
	Detection string // one-line hint for the paired detection engineering
}

// ProbeAll runs every persistence probe for the current OS and returns the
// results. It dispatches to the platform-specific probeAll (see the
// persist_probe_<os>.go files). All checks are read-only.
func ProbeAll() []ProbeResult {
	return probeAll()
}

// RenderProbes formats probe results the way the blueprint's example shows:
// a ✓/✗ line per technique plus a recommendation.
func RenderProbes(results []ProbeResult) string {
	return renderProbesFor(runtime.GOOS, results)
}

// renderProbesFor is RenderProbes with the platform as a PARAMETER rather than
// read from runtime.
//
// IT EXISTS SO THE PLATFORM NAME IS NOT THE ONE THING A TEST CANNOT VARY. The
// first line carries the GOOS, so a conformance vector produced on one host
// could only ever be replayed on that host — and a second implementation's
// Linux and Windows renderings would then be checked on Linux and Windows
// alone, which on this repo's hosts means never. Everything else here is
// already platform-independent; this makes the whole function so.
func renderProbesFor(goos string, results []ProbeResult) string {
	var b strings.Builder
	fmt.Fprintf(&b, "persist probe (%s)\n", goos)

	// Column-align the names for readability.
	width := 0
	for _, r := range results {
		if len(r.Name) > width {
			width = len(r.Name)
		}
	}

	for _, r := range results {
		mark := "✗" // ✗
		if r.Feasible {
			mark = "✓" // ✓
		}
		fmt.Fprintf(&b, "  %s %-*s — %s [risk: %s]\n", mark, width, r.Name, r.Reason, r.RiskLevel)
	}

	if rec := recommend(results); rec != "" {
		fmt.Fprintf(&b, "  Recommended: %s\n", rec)
	}
	return strings.TrimRight(b.String(), "\n")
}

// recommend picks the least-noisy feasible technique. It prefers a low-risk
// feasible option, then any feasible option, and returns "" if none are
// feasible.
func recommend(results []ProbeResult) string {
	var firstFeasible string
	for _, r := range results {
		if !r.Feasible {
			continue
		}
		if firstFeasible == "" {
			firstFeasible = r.Name
		}
		if r.RiskLevel == "low" {
			return fmt.Sprintf("%s (%s)", r.Name, r.Detection)
		}
	}
	if firstFeasible != "" {
		return firstFeasible
	}
	return ""
}

// binaryExists reports whether name is an executable found on PATH. This is a
// read-only lookup (no execution).
func binaryExists(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

// reasonIf returns yes when ok, otherwise no. Small helper for probe verdicts.
func reasonIf(ok bool, yes, no string) string {
	if ok {
		return yes
	}
	return no
}

// proxyFeasibilityUnprobeableReason is persist_probe_windows.go's and
// persist_probe_darwin.go's shared answer for every dll-proxy/dylib-proxy
// catalogue row (spec §8.6). probeAll() takes no parameters, so it sees
// neither a position nor a host-binary — the two inputs this family's own
// locate needs to answer feasibility at all (artefactKind aside, a hijack
// position only exists once a dllhunt/dylibscan finding names one; without
// a position there is nothing to be feasible about). Reporting Feasible:
// true here would be anti-goal 3 in miniature — a confident yes this probe
// has no basis for — and Feasible: false with no reason would grey out a
// row that may be the best technique on the host with nothing telling the
// operator why. This is kept as one constant, shared by both platform
// files, rather than two independently-typed copies of the same sentence
// that could drift apart one character at a time.
const proxyFeasibilityUnprobeableReason = "needs a dllhunt/dylibscan finding; feasibility is per-position and is answered by probe-locator"

// vscodeExtFeasibilityUnprobeableReason is the parameterless probe's
// shared answer for every vscode-extension catalogue row — the identical
// shape proxyFeasibilityUnprobeableReason states above for its own two
// families, applied here because this family has the same structural
// gap: probeAll() takes no parameters, so it has no publisher, name or
// version to derive a locator from at all, and vscodeExtFamily.locate
// cannot answer feasibility (including occupancy) without that triple —
// the same way dllProxyFamily/dylibProxyFamily.locate cannot without a
// position. Reporting Feasible: true here would be inventing a yes this
// probe has no basis for; Feasible: false with no reason would grey out
// a row that may still be the best technique on the host, with nothing
// telling the operator why. One constant, shared by all three platform
// files, rather than three independently-typed copies of the same
// sentence that could drift apart one character at a time.
const vscodeExtFeasibilityUnprobeableReason = "needs publisher/name/version to derive a locator; feasibility is answered by probe-locator"

// wireProbeLines converts ProbeAll's results to persistwire.ProbeLine, the
// wire shape EncodeProbeReply renders. Kept as two types rather than one,
// for the same reason persist_apply.go's wireScanHits is: ProbeResult is
// this file's own full picture of a probe's verdict, Detection included,
// and pkg/persistwire must carry none of that (its own doc comment, and
// the guard on it) — Detection is dropped here, not merely left unused,
// because the card reads detection from the catalogue (Technique.Detection
// is the authoritative side, Ruling R3) and shipping ProbeResult's own
// Detection hint too would be the duplication B6 exists to prevent.
func wireProbeLines(results []ProbeResult) []persistwire.ProbeLine {
	out := make([]persistwire.ProbeLine, len(results))
	for i, r := range results {
		out[i] = persistwire.ProbeLine{Name: r.Name, Feasible: r.Feasible, Reason: r.Reason, Risk: r.RiskLevel}
	}
	return out
}
