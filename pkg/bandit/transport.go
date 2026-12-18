package bandit

import (
	"fmt"
	"strings"
)

// TransportProfile describes one plane: what it is for, what it costs, and the
// case where it is the wrong answer. The last field is the one that matters —
// a catalogue that only lists upsides is a sales sheet, not guidance.
type TransportProfile struct {
	ID       int
	Name     string
	Summary  string
	UseWhen  []string
	AvoidIf  []string
	Egress   string // what a network defender sees
	Needs    string // what has to exist before this plane works
	PerOS    map[string]string
	Strength string // the OpSec property this plane actually buys
}

// TransportProfiles returns both planes. Both are always built into the blob;
// the config picks the primary and FlagFallback allows the other as a retry.
func TransportProfiles() []TransportProfile {
	return []TransportProfile{
		{
			ID:      TransportHTTP,
			Name:    "http",
			Summary: "Bandit POSTs to a URL and reads its tasks from the reply.",
			UseWhen: []string{
				"the host has outbound web access and no Rascal is on it yet — this is the standalone beachhead case",
				"the foothold is a single box you may lose at any moment and you want tasking without first landing 30 MB",
				"you already run a redirector (pkg/egress rotation) and want Bandit behind it",
			},
			AvoidIf: []string{
				"the operator console is the thing listening — that puts an inbound internet listener on your own infrastructure, which is a deanonymisation risk, not a transport choice",
				"the environment inspects TLS and you cannot put a redirector in front (the Windows ClientHello is schannel's, not a browser's)",
				"the target is a segmented host with no egress — use the local plane instead",
			},
			Egress: "one POST per beacon interval to a single host/path, JSON body, " +
				"base64 payload. The shape is pkg/polling's, which is deliberate: it " +
				"passes content-inspecting proxies. The CADENCE is the tell — set " +
				"--jitter-pct or it beacons like a beacon.",
			Needs: "a listener speaking the Bandit wire contract: the controller, or a " +
				"handler Rascal, reachable from the target.",
			PerOS: map[string]string{
				"windows": "WinHTTP, real TLS, honours the system/WPAD proxy. " +
					"Fingerprint is the OS schannel stack — a KNOWN fingerprint, just not a browser's.",
				"linux": "raw socket, PLAINTEXT HTTP/1.1, literal IPv4 only (no TLS, no " +
					"resolver — neither fits the size budget). Only sane behind a " +
					"TLS-terminating redirector or against an internal handler.",
			},
			Strength: "reach: works with nothing else deployed.",
		},
		{
			ID:      TransportLocal,
			Name:    "local",
			Summary: "Bandit talks to a named pipe (windows) or a unix socket (linux) on its own host.",
			UseWhen: []string{
				"a Rascal already lives on the host or can reach it, and that Rascal bridges Bandit into the mesh — Bandit's traffic then never leaves the machine",
				"the host is in a segment with no egress at all, where an HTTP beacon would simply fail",
				"you want the quietest possible posture: no socket to an external address, nothing for a network sensor to see, nothing for egress filtering to block",
				"Bandit was injected into a process whose outbound connections would be anomalous (a process that has no business talking to the internet)",
			},
			AvoidIf: []string{
				"nothing is listening on that host yet — the local plane does not bootstrap itself, and a Bandit with only this plane configured is inert until a handler arrives",
				"you need the foothold to survive the handler dying; the local plane has no independent path home (pair it with --fallback)",
			},
			Egress: "none. A defender sees a pipe/socket connection between two local " +
				"processes, which is the ordinary shape of IPC on both platforms.",
			Needs: "a handler process on the same host serving the pipe/socket.",
			PerOS: map[string]string{
				"windows": `\\.\pipe\<name>. Derive the name the way pkg/ipc does rather ` +
					"than picking one, so it is not a constant across the estate.",
				"linux": "an AF_UNIX stream path, capped at 100 bytes by sockaddr_un. " +
					"$XDG_RUNTIME_DIR is the natural home.",
			},
			Strength: "quiet: the strongest OpSec posture of the two, by a wide margin.",
		},
	}
}

// TransportByName resolves a plane name.
func TransportByName(s string) (int, error) {
	for _, p := range TransportProfiles() {
		if p.Name == s {
			return p.ID, nil
		}
	}
	return 0, fmt.Errorf("bandit: unknown transport %q, want http or local", s)
}

// TransportName is the inverse.
func TransportName(id int) string {
	for _, p := range TransportProfiles() {
		if p.ID == id {
			return p.Name
		}
	}
	return fmt.Sprintf("transport-%d", id)
}

// Guidance renders the two profiles for the operator, optionally narrowed to
// one OS. It is printed by `kitgen bandit transports` and by `kitgen bandit
// generate --explain`.
func Guidance(goos string) string {
	var sb strings.Builder
	sb.WriteString("Bandit transport planes — both are compiled in, the config picks the primary\n")
	sb.WriteString("and --fallback allows the other as a retry.\n")
	for _, p := range TransportProfiles() {
		fmt.Fprintf(&sb, "\n  %s — %s\n", strings.ToUpper(p.Name), p.Strength)
		fmt.Fprintf(&sb, "    %s\n", p.Summary)
		fmt.Fprintf(&sb, "    needs:  %s\n", p.Needs)
		fmt.Fprintf(&sb, "    egress: %s\n", wrapAt(p.Egress, 72, "            "))
		if goos != "" {
			if note, ok := p.PerOS[goos]; ok {
				fmt.Fprintf(&sb, "    on %s: %s\n", goos, wrapAt(note, 72, "            "))
			}
		} else {
			for _, os := range []string{"windows", "linux"} {
				fmt.Fprintf(&sb, "    on %-7s %s\n", os+":", wrapAt(p.PerOS[os], 72, "            "))
			}
		}
		sb.WriteString("    use when:\n")
		for _, u := range p.UseWhen {
			fmt.Fprintf(&sb, "      + %s\n", wrapAt(u, 70, "        "))
		}
		sb.WriteString("    do NOT use if:\n")
		for _, a := range p.AvoidIf {
			fmt.Fprintf(&sb, "      - %s\n", wrapAt(a, 70, "        "))
		}
	}
	sb.WriteString("\n  Recommendation, in order:\n")
	sb.WriteString("    1. local, handled by a Rascal on the host      (quietest; needs a Rascal)\n")
	sb.WriteString("    2. http to a handler Rascal in the same network (internal traffic only)\n")
	sb.WriteString("    3. http to a redirector you control             (reach; your infra is exposed)\n")
	sb.WriteString("    4. http straight to the operator console        (lab only — inbound listener on your own host)\n")
	return sb.String()
}

func wrapAt(s string, width int, indent string) string {
	words := strings.Fields(s)
	var sb strings.Builder
	col := 0
	for i, w := range words {
		if col > 0 && col+1+len(w) > width {
			sb.WriteString("\n" + indent)
			col = 0
		} else if i > 0 {
			sb.WriteString(" ")
			col++
		}
		sb.WriteString(w)
		col += len(w)
	}
	return sb.String()
}
