//go:build !nocap_lateral

package command

// The `rly` peer command: deliver the relay capability to a host that was never
// built for it, then watch and close what was delivered.
//
// WHY IT IS IN THE `lateral` CAPABILITY GROUP, which is the one placement
// decision here worth arguing. `rly deliver` is `deploy`'s shape aimed at the
// local host: operator-supplied bytes, a default-deny scope allowlist, and a
// rascal launched into the same mesh. The two belong in the same group because
// the group's real subject is DELIVERY, and because gating them together is
// what makes a narrow kit narrow in the way that matters — a `minimal` or
// `sleeper` build on a crown-jewel host cannot deliver anything, including a
// sibling. That is also what stops the shape P5 forbids, and the SCOPE of that
// has to be said plainly because an earlier version of this header overstated
// it: a sibling BUILT TO rlysibling.BuildRecipe ships on the `sleeper` capset
// (rlysibling.Capset) and so cannot deliver a sibling. That is BUILD
// DISCIPLINE, not an enforced check. rlysibling.CheckImage validates the
// image's magic bytes and nothing else, so a `full`-capset kit handed to `--kit`
// comes up with `rly deliver` and the inherited $MESH_PSK and can deliver again
// — and this command cannot tell, because a launcher cannot read the capset of
// an image it is handed. What bounds propagation on EVERY hop is the mandatory
// default-deny --scope allowlist below: no hop happens without an operator
// naming the host it lands on. That is the autonomy property P5 asks for and it
// is enforced; "there is no chain at all" is not, so it is not claimed here.
//
// The cost is named rather than hidden: `lateral` also carries the SMB client,
// so a kit that wants sibling delivery and no SMB cannot have one without
// `--caps` surgery. A host with a narrow kit reaches the capability the way the
// capset doctrine already says to — `--via` a peer that has it, which for this
// feature is better than it sounds, since a relay sibling anywhere on the
// segment is a bridge for every plain-TCP peer on it.
//
// NOTHING HERE IS BEHIND relayalt, and that is the whole point of the task:
// the DELIVERING agent is an ordinary untagged build. pkg/rlysibling reaches no
// relay package (its own tests measure that with the toolchain), so delivering
// the capability does not mean carrying it.

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"

	"internal/sync-mesh/pkg/node"
	"internal/sync-mesh/pkg/rlysibling"
	"internal/sync-mesh/pkg/scope"
)

// meshPSKEnv is the environment variable the rascal reads its PSK from. It is
// named here because it is the CHANNEL the secret travels to the sibling
// through — see the deliver path's PSK check and rlysibling.SiblingArgs.
const meshPSKEnv = "MESH_PSK"

// RlyCommand owns the one sibling this host may have.
//
// ONE AT A TIME, and the refusal names the PID that is in the way. The reason
// is the same one pkg/bof's single execution slot gives in its own words: a
// second holder of a long-lived resource produces a failure that reads as a
// dead agent. Here the resource is the host's relay posture — a second sibling
// would take a second allocation to the same public infrastructure from the
// same host, double the observable for no reach, and give the operator two
// bridges where `rly close` can only mean one.
type RlyCommand struct {
	node *node.Node
	fh   *FileHandler

	mu      sync.Mutex
	sibling *rlysibling.Handle
}

func NewRlyCommand(n *node.Node, fh *FileHandler) *RlyCommand {
	return &RlyCommand{node: n, fh: fh}
}

func (c *RlyCommand) Name() string { return "rly" }

func (c *RlyCommand) Description() string {
	return "Deliver the relay transport to this host as a sibling process and manage it — deliver|status|close"
}

// Execute dispatches the three subcommands.
//
//	rly deliver (--from <operator-path> | --kit <target-path>) --scope <csv> [--as <name>] [--arg <flag>]
//	rly status
//	rly close
func (c *RlyCommand) Execute(ctx context.Context, rawArgs string) (string, error) {
	parts := strings.Fields(strings.TrimSpace(rawArgs))
	if len(parts) == 0 {
		return "usage: rly deliver|status|close  (see `help rly`)", nil
	}
	switch parts[0] {
	case "deliver":
		return c.deliver(ctx, parts[1:])
	case "status":
		return c.status()
	case "close":
		return c.close()
	default:
		return "", fmt.Errorf("rly: unknown subcommand %q (want deliver|status|close)", parts[0])
	}
}

// rlyExtraArgs collects repeated --arg <flag> occurrences, so an operator can
// pass a sibling flag this command does not know about without this command
// growing a copy of the rascal's flag set.
//
// IT IS A FILTERED PASSTHROUGH AND NOT A BLIND ONE. The extras are the only
// operator-controlled part of the child's argv and they land AFTER the flags
// SiblingArgs forces, so a blind passthrough would hand an operator two ways to
// break this command's own rules: `--arg -psk --arg <secret>` would put the mesh
// PSK on a child's argv — visible in `ps` to every user on the host, and
// recorded in the controller's audit log, which is a persisted artefact — and
// `--arg -transport --arg tcp` would win on Go's last-occurrence rule and
// produce a sibling with NO relay leg that still reported as delivered. The
// refusal is here so the operator gets it before any kit is transferred;
// rlysibling.SiblingArgs refuses the same tokens at the boundary where argv is
// built, which is the half that cannot be bypassed. One table, in
// rlysibling.forbiddenExtraArgs, with the reason per flag.
//
// `rejected` EXISTS BECAUSE flag's OWN ERROR LEAKS THE VALUE. flag.FlagSet wraps
// a Set failure as `invalid value %q for flag -arg: %v`, which puts the operator's
// token — `-psk=<secret>` in the one shape that matters — into an error string
// this command returns as its RESULT, where the controller prints it and stores
// it. So the reason is kept here and deliver returns THIS error instead of the
// one flag built.
type rlyExtraArgs struct {
	args     []string
	rejected error
}

func (a *rlyExtraArgs) String() string { return strings.Join(a.args, " ") }
func (a *rlyExtraArgs) Set(v string) error {
	v = strings.TrimSpace(v)
	if v == "" {
		a.rejected = fmt.Errorf("rly deliver: empty --arg")
		return a.rejected
	}
	if err := rlysibling.RejectExtraArg(v); err != nil {
		a.rejected = fmt.Errorf("rly deliver: %w", err)
		return a.rejected
	}
	a.args = append(a.args, v)
	return nil
}

// deliver stages the sibling kit and launches it.
//
// THE ORDER OF THE CHECKS IS DELIBERATE and runs cheapest-and-most-refusable
// first: the scope gate before anything is read, the PSK before anything is
// transferred, and the single-sibling rule before tens of megabytes cross the
// mesh. Every one of them is a refusal an operator should get in under a
// second rather than after a transfer.
func (c *RlyCommand) deliver(ctx context.Context, args []string) (string, error) {
	fs := flag.NewFlagSet("rly deliver", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	from := fs.String("from", "", "")
	kit := fs.String("kit", "", "")
	scopeCSV := fs.String("scope", "", "")
	as := fs.String("as", rlysibling.DefaultName, "")
	var extra rlyExtraArgs
	fs.Var(&extra, "arg", "")
	if err := fs.Parse(args); err != nil {
		// A refused --arg is reported from rlyExtraArgs.rejected and NOT from
		// flag's own error, which quotes the offending token back and would
		// carry a `-psk=<secret>` into this command's result.
		if extra.rejected != nil {
			return "", extra.rejected
		}
		return "", fmt.Errorf("rly deliver: %w", err)
	}

	// Exactly one source. The two routes have DIFFERENT disk consequences, so
	// asking for both or neither is a decision the operator has not made:
	// --from streams the kit over the mesh into memory and is the only route
	// that is fileless end to end on Linux; --kit reads a file already on this
	// host, which is how a kit staged through an existing loader gets launched.
	switch {
	case strings.TrimSpace(*from) == "" && strings.TrimSpace(*kit) == "":
		return "", fmt.Errorf("rly deliver: one of --from <operator-path> (streamed over the mesh into memory) " +
			"or --kit <path-on-this-host> is required, plus --scope")
	case strings.TrimSpace(*from) != "" && strings.TrimSpace(*kit) != "":
		return "", fmt.Errorf("rly deliver: --from and --kit are two different delivery routes with " +
			"different disk consequences; pass exactly one")
	}

	// P5, default-deny, mandatory — the same posture as `deploy` and NOT the
	// warn-and-proceed one `bootstage` uses. Delivery is an active technique
	// that starts a process and opens a channel to third-party infrastructure
	// from this host; running it with no allowlist is not a thing an operator
	// should be able to do by forgetting a flag.
	if strings.TrimSpace(*scopeCSV) == "" {
		return "", fmt.Errorf("rly deliver: --scope <cidr,host,…> is required (default-deny target " +
			"allowlist, P5). The sibling lands on THIS host, so the scope must contain it — by " +
			"hostname or by its routable address; 127.0.0.1 is not accepted, because every host " +
			"answers to it")
	}
	if err := c.scopeAllowsThisHost(*scopeCSV); err != nil {
		return "", err
	}

	if c.node == nil {
		return "", fmt.Errorf("rly deliver: no mesh node — the sibling is paired by handing it this " +
			"agent's own loopback address, and there is none to hand")
	}
	bootstrap, err := pickLoopbackAddr(c.node.FullAddrs())
	if err != nil {
		return "", err
	}
	if err := c.pskReachesTheSibling(); err != nil {
		return "", err
	}

	// The single-sibling rule, checked before the transfer.
	c.mu.Lock()
	if c.sibling != nil && c.sibling.Running() {
		pid := c.sibling.PID
		c.mu.Unlock()
		return "", fmt.Errorf("rly deliver: a relay sibling is already running (pid %d) — close it "+
			"first (`rly close`). A second one would take a second allocation to the same public "+
			"infrastructure from this host and give no extra reach", pid)
	}
	c.mu.Unlock()

	bin, src, err := c.readKit(ctx, *from, *kit)
	if err != nil {
		return "", err
	}

	siblingArgs, err := rlysibling.SiblingArgs(bootstrap, extra.args)
	if err != nil {
		return "", fmt.Errorf("rly deliver: %w", err)
	}
	h, err := rlysibling.LaunchAs(ctx, bin, siblingArgs, *as)
	if err != nil {
		return "", fmt.Errorf("rly deliver: %w", err)
	}

	c.mu.Lock()
	c.sibling = h
	c.mu.Unlock()

	var b strings.Builder
	fmt.Fprintf(&b, "delivered the relay capability as a sibling process\n")
	fmt.Fprintf(&b, "  kit       : %d KiB from %s\n", len(bin)/1024, src)
	fmt.Fprintf(&b, "  pairing   : -bootstrap %s (loopback only — two local processes, nothing on the segment)\n", bootstrap)
	fmt.Fprintf(&b, "%s\n", h.Describe())
	return strings.TrimRight(b.String(), "\n"), nil
}

// scopeAllowsThisHost is the P5 gate for an operation whose target is the host
// the implant is on.
func (c *RlyCommand) scopeAllowsThisHost(scopeCSV string) error {
	var entries []string
	for _, e := range strings.Split(scopeCSV, ",") {
		if e = strings.TrimSpace(e); e != "" {
			entries = append(entries, e)
		}
	}
	g, err := scope.NewGuard(entries)
	if err != nil {
		return fmt.Errorf("rly deliver: bad --scope: %w", err)
	}
	ids := localScopeIdentities()
	for _, id := range ids {
		if g.Allows(id) {
			return nil
		}
	}
	return fmt.Errorf("rly deliver: this host (%s) is not in --scope (%s) — refusing to deliver "+
		"(default-deny). Add this host's name or routable address to the allowlist",
		strings.Join(ids, ", "), scopeCSV)
}

// pskReachesTheSibling refuses a launch whose sibling could not join the mesh.
//
// THE SIBLING GETS THE PSK THROUGH THE INHERITED ENVIRONMENT AND NOWHERE ELSE.
// It needs it — the relay transport is refused without one, and the PSK seals
// every signaling frame and derives both rendezvous labels — and this command
// will not put it on the child's argv, which `ps` shows to every user on the
// host. So the check is on the ENVIRONMENT, not on what this agent happens to
// know, and the three outcomes are distinguished because the fix differs:
//
//   - this agent has no PSK at all: the relay transport cannot run anywhere in
//     this deployment, and a sibling would not help;
//   - this agent has one but it is not in the environment (it arrived as -psk
//     on the command line): the sibling would come up on a DIFFERENT, public
//     network and never pair, which from the console looks like a sibling that
//     started and did nothing;
//   - both are present and differ: the same failure, with a cause that is worth
//     separating because it looks like a working setup.
//
// NOTHING BELOW LOGS OR RETURNS EITHER VALUE. The third case compares them and
// reports only that they differ.
func (c *RlyCommand) pskReachesTheSibling() error {
	own := c.node.Config().PSK
	env := os.Getenv(meshPSKEnv)
	switch {
	case strings.TrimSpace(own) == "":
		return fmt.Errorf("rly deliver: this agent runs without a mesh PSK, and the relay transport " +
			"refuses to start without one (it seals every signaling frame and derives both " +
			"rendezvous labels) — a sibling would not change that")
	case env == "":
		return fmt.Errorf("rly deliver: the mesh PSK is not in this agent's environment ($%s), so the "+
			"sibling cannot inherit it — and this command will not copy a PSK onto a child's argv, "+
			"where `ps` shows it to every user on the host. Relaunch this agent with the PSK in "+
			"$%s (an inherited environment is readable at /proc/<pid>/environ by the same user and "+
			"by root, which is the limit of what this buys)", meshPSKEnv, meshPSKEnv)
	case env != own:
		return fmt.Errorf("rly deliver: $%s is set but is NOT the PSK this agent is running with, so "+
			"the sibling would inherit the wrong one, come up on a different private network and "+
			"never pair", meshPSKEnv)
	}
	return nil
}

// readKit returns the sibling image and a description of where it came from.
func (c *RlyCommand) readKit(ctx context.Context, from, kit string) ([]byte, string, error) {
	if path := strings.TrimSpace(kit); path != "" {
		bin, err := os.ReadFile(path)
		if err != nil {
			return nil, "", fmt.Errorf("rly deliver: read --kit: %w", err)
		}
		if len(bin) > rlysibling.MaxKitSize {
			return nil, "", fmt.Errorf("rly deliver: --kit is %d MiB, over the %d MiB cap",
				len(bin)>>20, rlysibling.MaxKitSize>>20)
		}
		// The file is NOT removed: the operator put it there by some route this
		// command knows nothing about (an existing loader, a staged upload),
		// and deleting somebody else's staging is not this command's call. It
		// is named in the output so the operator can.
		return bin, path + " (already on this host — THIS FILE REMAINS; `rly close` does not remove it)", nil
	}

	// --from: pull the kit over the mesh's own file plane, into memory. This is
	// the route that is fileless end to end on Linux. It is a STREAM and not a
	// command payload for a measured reason: `run --reflect` caps its inline
	// base64 image at ~1.94 MiB to stay under the wire frame cap, and a rascal
	// kit is tens of megabytes, so the command channel cannot carry one at all.
	path := strings.TrimSpace(from)
	operatorID, _ := ctx.Value("source_peer").(string)
	if operatorID == "" {
		return nil, "", fmt.Errorf("rly deliver: --from streams the kit from the operator over the " +
			"mesh and this command did not arrive from a peer, so there is nobody to stream from " +
			"(use --kit for a file already on this host)")
	}
	if c.fh == nil {
		return nil, "", fmt.Errorf("rly deliver: no file-transfer plane on this agent")
	}
	stream, err := c.fh.OpenFileStream(ctx, operatorID, FileHeader{Cmd: "fetch", Path: path})
	if err != nil {
		return nil, "", fmt.Errorf("rly deliver: open kit stream to the operator: %w", err)
	}
	defer stream.Close()

	r := bufio.NewReader(stream)
	line, err := r.ReadString('\n')
	if err != nil {
		return nil, "", fmt.Errorf("rly deliver: kit stream gave no status line: %w", err)
	}
	line = strings.TrimSpace(line)
	if strings.HasPrefix(line, "ERROR") {
		return nil, "", fmt.Errorf("rly deliver: the operator could not open %s: %s", path, line)
	}
	// "OK <size>" — the size is a hint, used only to refuse early. The read is
	// capped independently, because a size nobody verified must not size a
	// buffer on the target.
	if f := strings.Fields(line); len(f) >= 2 && strings.EqualFold(f[0], "OK") {
		if n, convErr := strconv.ParseInt(f[1], 10, 64); convErr == nil && n > int64(rlysibling.MaxKitSize) {
			return nil, "", fmt.Errorf("rly deliver: the operator offers %d MiB, over the %d MiB cap",
				n>>20, rlysibling.MaxKitSize>>20)
		}
	}
	bin, err := io.ReadAll(io.LimitReader(r, int64(rlysibling.MaxKitSize)+1))
	if err != nil {
		return nil, "", fmt.Errorf("rly deliver: read kit: %w", err)
	}
	if len(bin) > rlysibling.MaxKitSize {
		return nil, "", fmt.Errorf("rly deliver: kit exceeds the %d MiB cap", rlysibling.MaxKitSize>>20)
	}
	return bin, "the operator over the mesh file plane (never written to this host's disk)", nil
}

// status reports the sibling, or says plainly that there is none.
func (c *RlyCommand) status() (string, error) {
	c.mu.Lock()
	h := c.sibling
	c.mu.Unlock()
	if h == nil {
		return "no sibling: this agent has not delivered the relay capability to this host.\n" +
			"  build one with: " + rlysibling.BuildRecipe(), nil
	}
	return h.Describe(), nil
}

// close stops the sibling and removes whatever its launch wrote.
func (c *RlyCommand) close() (string, error) {
	c.mu.Lock()
	h := c.sibling
	c.sibling = nil
	c.mu.Unlock()
	if h == nil {
		return "no sibling to close", nil
	}
	path, fileless := h.Path, h.Fileless
	if err := h.Close(); err != nil {
		return "", fmt.Errorf("rly close: %w", err)
	}
	msg := fmt.Sprintf("closed the relay sibling (pid %d): signalled so it could release its relay "+
		"allocation, then reaped", h.PID)
	if !fileless && path != "" {
		msg += "\n  removed its on-disk image: " + path
	}
	return msg, nil
}

// pickLoopbackAddr chooses the address the sibling is told to dial.
//
// LOOPBACK ONLY, AND IT IS A REFUSAL WHEN THERE IS NONE. The sibling is on the
// SAME host, so handing it a routable address would put a connection between
// two local processes onto the segment — visible to the host's own NIC and to
// whatever watches that segment — for a pairing that never needs to leave the
// machine. A /ws address is rejected for a different reason: the sibling's
// -bootstrap dials plain TCP, so a WebSocket multiaddr would produce a
// rendezvous that silently never connects.
//
// It takes the address list rather than the node so the choice is a pure
// function and every case is testable without a mesh.
func pickLoopbackAddr(addrs []string) (string, error) {
	for _, a := range addrs {
		if strings.Contains(a, "/ws") || strings.Contains(a, "/wss") {
			continue
		}
		if strings.HasPrefix(a, "/ip4/127.0.0.1/tcp/") || strings.HasPrefix(a, "/ip6/::1/tcp/") {
			return a, nil
		}
	}
	return "", fmt.Errorf("rly deliver: this agent has no plain-TCP loopback mesh address to pair the "+
		"sibling with (it has: %s). The sibling meets its parent over loopback and nowhere else — "+
		"either family, /ip4/127.0.0.1/tcp/… or /ip6/::1/tcp/…, both of which the loop above accepts — "+
		"so a parent with no TCP leg on either, a relay-only or WebSocket-only kit, cannot be paired "+
		"with one", strings.Join(addrs, ", "))
}
