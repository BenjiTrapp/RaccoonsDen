package main

// The `proxylib` console verb drives pkg/proxylib (Tasks 1-3's generator)
// directly from the operator console, so the proxy library — a Windows DLL
// or macOS dylib that runs operator code on load and forwards every export
// a host program expects through to the genuine library — can be built and
// inspected on its own, before any persistence technique ever calls the
// same package. Design §8.1's closing paragraph names this directly: "a
// `proxylib` console verb with --json, so the generator is reachable and
// testable on its own, before any persistence is involved."
//
// LOCAL, STRUCTURALLY — NOT BY CONVENTION. This command never contacts a
// peer or the mesh: pkg/proxylib shells out to a C compiler (zig cc / clang),
// which has no business inside an implant (one degree stronger than
// pkg/persist's own console-side reasoning — see that package's doc
// comment). It is registered only in main.go's globalCommands, never in
// peerCommands, and TestProxylibIsALocalCommandAndNotAPeerCommand pins that
// by grepping main.go's OWN SOURCE TEXT for the peerCommands literal —
// deliberately not by trusting this file's own behaviour, since the thing
// that test exists to catch is a future edit to main.go landing "proxylib"
// in the wrong list without ever touching this file at all.
//
// NO --platform FLAG, AND THAT IS DELIBERATE. pkg/proxylib.Request carries
// a Platform field, but neither BuildWindows nor BuildDarwin ever reads it
// — the generator already derives the target ARCHITECTURE from
// --host-binary's own PE/Mach-O header rather than from a flag (Request.
// HostBinary's own doc comment), specifically because a flag can disagree
// with the file it names and the file is what actually gets loaded. This
// verb derives PLATFORM off the identical file the identical way:
// proxylibPlatformFromHeader sniffs --host-binary's own magic bytes to
// decide which of BuildWindows/BuildDarwin to call, so there is no second
// flag that could name a platform the file itself contradicts.
//
// NO --position FLAG either, for a different and simpler reason: the
// generator has no position input at all. pkg/proxylib.Request carries
// none, because where the finished library gets planted on a target is the
// persistence family's business (Tasks 5+), and this verb's only job is to
// hand back a file.
import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"internal/sync-mesh/pkg/mutate"
	"internal/sync-mesh/pkg/proxylib"
	"internal/sync-mesh/pkg/tui"
)

// proxylibOptions is the flag set runProxylib parses, before any of it is
// checked against pkg/proxylib's own rules. Keeping "parse" and "validate"
// as two separate steps (parseProxylibArgs, then validateProxylibOptions)
// is what lets a MISSPELLED flag ("--host-binry") fail during parsing, by
// its own name ("unrecognised argument"), as a DIFFERENT error from a
// correctly spelled flag the operator simply left out (caught afterward,
// naming which required flag is missing). A single combined pass would
// report both failures identically the first time either happens to
// trigger it, and an operator staring at "bad arguments" cannot tell a
// typo from an omission.
type proxylibOptions struct {
	mode       string
	genuine    string
	hostBinary string
	proxyName  string
	forwardTo  string
	payload    string
	marker     string
	out        string
	asJSON     bool
}

// parseProxylibArgs tokenises args the way pkg/command/dllhunt.go's own
// Execute does: two-token "--flag value" (or "-flag value"; no
// "--flag=value" form — dllhunt.go has none either), plus bareFlag's
// three-way tolerance for the one boolean flag here ("--json", "-json",
// bare "json"). dllhunt.go's own comment records that its first version
// rejected the very spelling its own docs showed; this parser is built
// with that tolerance from the start instead of rediscovering the same
// gap.
func parseProxylibArgs(args string) (proxylibOptions, error) {
	var opts proxylibOptions
	toks := strings.Fields(args)

	needVal := func(i int, flag string) (string, error) {
		if i+1 >= len(toks) {
			return "", fmt.Errorf("proxylib: %s requires a value", flag)
		}
		return toks[i+1], nil
	}
	// bareFlag accepts "--json", "-json" and the bare "json" — see this
	// function's own doc comment for why dllhunt.go's identical helper
	// exists at all.
	bareFlag := func(tok, name string) bool {
		return strings.EqualFold(strings.TrimLeft(tok, "-"), name)
	}

	for i := 0; i < len(toks); i++ {
		t := toks[i]
		switch {
		case t == "--mode" || t == "-mode":
			v, err := needVal(i, t)
			if err != nil {
				return opts, err
			}
			opts.mode = v
			i++
		case t == "--genuine" || t == "-genuine":
			v, err := needVal(i, t)
			if err != nil {
				return opts, err
			}
			opts.genuine = v
			i++
		case t == "--host-binary" || t == "-host-binary":
			v, err := needVal(i, t)
			if err != nil {
				return opts, err
			}
			opts.hostBinary = v
			i++
		case t == "--proxy-name" || t == "-proxy-name":
			v, err := needVal(i, t)
			if err != nil {
				return opts, err
			}
			opts.proxyName = v
			i++
		case t == "--forward-to" || t == "-forward-to":
			v, err := needVal(i, t)
			if err != nil {
				return opts, err
			}
			opts.forwardTo = v
			i++
		case t == "--payload" || t == "-payload":
			v, err := needVal(i, t)
			if err != nil {
				return opts, err
			}
			opts.payload = v
			i++
		case t == "--marker" || t == "-marker":
			v, err := needVal(i, t)
			if err != nil {
				return opts, err
			}
			opts.marker = v
			i++
		case t == "--out" || t == "-out":
			v, err := needVal(i, t)
			if err != nil {
				return opts, err
			}
			opts.out = v
			i++
		case bareFlag(t, "json"):
			opts.asJSON = true
		default:
			// Every token here is a flag — there is deliberately no
			// positional form (this file's own doc comment explains why
			// there is no --position either, one layer up). An
			// unrecognised token is refused HERE, by its own name,
			// rather than silently read as a positional or dropped —
			// which is what makes a misspelled flag a different, EARLIER
			// failure than a correctly spelled flag the operator left
			// out (validateProxylibOptions catches that one, below).
			return opts, fmt.Errorf("proxylib: unrecognised argument %q — every value here is a "+
				"flag (--mode, --genuine, --host-binary, --proxy-name, --forward-to, --payload, "+
				"--marker, --out, --json); there is no positional form", t)
		}
	}
	return opts, nil
}

// validateProxylibOptions names every required flag the operator left out,
// together, rather than stopping at the first — finding out about three
// missing flags across three separate runs is not a kinder operator
// experience than one error that names all three.
//
// Mode-conditional requirements (--genuine and --forward-to, both load-
// bearing only in ModeForward) are deliberately NOT re-checked here.
// pkg/proxylib's own BuildWindows/BuildDarwin already refuse those by name
// with the mode-specific reasoning attached — prepareReexportTarget's own
// doc comment, for instance, explains exactly why ForwardTo must be
// non-empty before a scratch copy can even be retagged. Duplicating that
// check in this file would risk a second copy of the same rule drifting
// from the first; the three flags checked here (--mode, --host-binary,
// --proxy-name) are the ones every build needs regardless of mode, which
// is the one line this file is in a position to draw on pkg/proxylib's
// behalf.
func validateProxylibOptions(opts proxylibOptions) error {
	var missing []string
	if opts.mode == "" {
		missing = append(missing, "--mode")
	}
	if opts.hostBinary == "" {
		missing = append(missing, "--host-binary")
	}
	if opts.proxyName == "" {
		missing = append(missing, "--proxy-name")
	}
	if len(missing) > 0 {
		return fmt.Errorf("proxylib: missing required flag(s): %s", strings.Join(missing, ", "))
	}
	return nil
}

// proxylibModeFromFlag maps --mode's value to proxylib.Mode. Anything other
// than the two the generator actually understands is refused by its own
// value, not silently treated as one of the two.
func proxylibModeFromFlag(v string) (proxylib.Mode, error) {
	switch strings.ToLower(v) {
	case string(proxylib.ModeForward):
		return proxylib.ModeForward, nil
	case string(proxylib.ModeStub):
		return proxylib.ModeStub, nil
	default:
		return "", fmt.Errorf("proxylib: --mode %q is neither %q nor %q", v,
			proxylib.ModeForward, proxylib.ModeStub)
	}
}

// proxylibPlatformFromHeader decides which of BuildWindows/BuildDarwin to
// call from --host-binary's OWN header bytes — never from a flag, for the
// identical reason Request.HostBinary's own doc comment gives for deriving
// Arch the same way: a flag can disagree with the file it names, and the
// file is what the generator (and, later, the target's loader) actually
// reads.
//
// Three outcomes, not two — the task's own named three-state place. A PE or
// Mach-O header picks a real builder. An ELF header is a RECOGNISED format
// this generator simply has no pipeline for at all (design §8.1 only
// defines windows and darwin rows) — reported by its own name, never
// folded into a generic "unsupported." And a header mutate.Sniff cannot
// place at all — truncated, corrupt, or not an executable in the first
// place — is reported as "could not determine," never guessed into either
// of the other two outcomes. Collapsing that third case into "ELF" or into
// a silently-assumed default would be exactly the three-states-into-two
// mistake this task was dispatched to avoid.
func proxylibPlatformFromHeader(hostBinary string, raw []byte) (proxylib.Platform, error) {
	switch mutate.Sniff(raw) {
	case mutate.FormatPE:
		return proxylib.PlatformWindows, nil
	case mutate.FormatMachO:
		return proxylib.PlatformDarwin, nil
	case mutate.FormatELF:
		return "", fmt.Errorf("proxylib: %q is an ELF — proxylib has no Linux proxy-library "+
			"pipeline at all (design §8.1 defines only windows and darwin rows); only a PE or "+
			"Mach-O host binary can be proxied", hostBinary)
	default:
		return "", fmt.Errorf("proxylib: could not determine %q's platform from its own header — "+
			"it is neither a PE (MZ) nor a Mach-O (thin 64-bit or fat) image; pass the real host "+
			"binary that will load this proxy, not a truncated or corrupt one", hostBinary)
	}
}

// proxylibForwardJSON is proxylib.Forward on the wire.
type proxylibForwardJSON struct {
	Name   string `json:"name"`
	Target string `json:"target"`
}

// proxylibReplyJSON is proxylib.Built on the wire, with the Mode the
// operator asked for alongside it. Every field but Mode is read back from
// pkg/proxylib's own Built — the file the compiler actually produced —
// which is the one property --json exists to preserve: this struct only
// reshapes Built for JSON, it never substitutes a value out of opts or
// Request in its place. Mode itself is not a property of the emitted file
// (there is nothing in a DLL's or dylib's bytes that says "this was built
// in ModeStub"), so it is the one field here that legitimately comes from
// what was asked for rather than from what was emitted.
type proxylibReplyJSON struct {
	Path      string                `json:"path"`
	Machine   string                `json:"machine"`
	SHA256    string                `json:"sha256"`
	Forwarded []proxylibForwardJSON `json:"forwarded"`
	Exported  []string              `json:"exported"`
	Mode      string                `json:"mode"`
}

func proxylibJSONFromBuilt(built proxylib.Built, mode proxylib.Mode) proxylibReplyJSON {
	forwarded := make([]proxylibForwardJSON, len(built.Forwarded))
	for i, f := range built.Forwarded {
		forwarded[i] = proxylibForwardJSON{Name: f.Name, Target: f.Target}
	}
	return proxylibReplyJSON{
		Path:      built.Path,
		Machine:   built.Machine,
		SHA256:    built.SHA256,
		Forwarded: forwarded,
		Exported:  built.Exported,
		Mode:      string(mode),
	}
}

// renderProxylibText is the human-readable rendering of a successful
// build. len(built.Forwarded) == 0 is never printed as an error here: it
// is what a correct ModeStub build looks like (pkg/proxylib's own Mode doc
// comment), and the generator itself already refuses a ModeForward build
// that forwards nothing before this function is ever reached — so the two
// zero-forwarder shapes design §5.1/§5.2 distinguish never both land here
// as the same "none" line without the mode that explains it.
func renderProxylibText(built proxylib.Built, mode proxylib.Mode) string {
	var b strings.Builder
	fmt.Fprintf(&b, "\n  %sProxy library built%s  mode=%s\n", tui.Bold+tui.BrightWhite, tui.Reset, mode)
	fmt.Fprintf(&b, "  %sPath:%s    %s\n", tui.Gray, tui.Reset, built.Path)
	fmt.Fprintf(&b, "  %sMachine:%s %s\n", tui.Gray, tui.Reset, built.Machine)
	fmt.Fprintf(&b, "  %sSHA256:%s  %s\n", tui.Gray, tui.Reset, built.SHA256)
	if len(built.Forwarded) == 0 {
		fmt.Fprintf(&b, "  %sForwards:%s none — %s has no genuine library to forward to\n",
			tui.Gray, tui.Reset, mode)
	} else {
		fmt.Fprintf(&b, "  %sForwards:%s\n", tui.Gray, tui.Reset)
		for _, f := range built.Forwarded {
			fmt.Fprintf(&b, "    %s\u2022%s %s -> %s\n", tui.Cyan, tui.Reset, f.Name, f.Target)
		}
	}
	if len(built.Exported) > 0 {
		fmt.Fprintf(&b, "  %sExported:%s %s\n", tui.Gray, tui.Reset, strings.Join(built.Exported, ", "))
	}
	return b.String()
}

// runProxylib is the whole of the `proxylib` console verb: parse, derive
// the platform from --host-binary's own header, build, and render. It
// never touches a peer or the mesh — see this file's own doc comment for
// why that is structural rather than incidental.
func runProxylib(args string) (string, error) {
	opts, err := parseProxylibArgs(args)
	if err != nil {
		return "", err
	}
	if err := validateProxylibOptions(opts); err != nil {
		return "", err
	}
	mode, err := proxylibModeFromFlag(opts.mode)
	if err != nil {
		return "", err
	}

	raw, err := os.ReadFile(opts.hostBinary)
	if err != nil {
		return "", fmt.Errorf("proxylib: reading --host-binary %q: %w", opts.hostBinary, err)
	}
	platform, err := proxylibPlatformFromHeader(opts.hostBinary, raw)
	if err != nil {
		return "", err
	}

	outDir := opts.out
	if outDir == "" {
		outDir = filepath.Join(os.TempDir(), "proxylib-build")
	}

	req := proxylib.Request{
		Platform:   platform,
		Mode:       mode,
		Genuine:    opts.genuine,
		HostBinary: opts.hostBinary,
		ProxyName:  opts.proxyName,
		ForwardTo:  opts.forwardTo,
		Payload:    opts.payload,
		Marker:     opts.marker,
	}

	var built proxylib.Built
	switch platform {
	case proxylib.PlatformWindows:
		built, err = proxylib.BuildWindows(req, outDir)
	case proxylib.PlatformDarwin:
		built, err = proxylib.BuildDarwin(req, outDir)
	default:
		// Unreachable given proxylibPlatformFromHeader's own two success
		// cases above — but named rather than silently falling through to
		// a zero Built and a nil err if Platform's own type ever grows a
		// third value this switch was not updated for.
		return "", fmt.Errorf("proxylib: internal error — platform %q has no builder wired up", platform)
	}
	// err here covers BOTH a build that never produced a file at all (zig
	// or clang exiting non-zero) and a build that produced one pkg/proxylib's
	// own re-parse then refused (a corrupt export table, a missing
	// LC_REEXPORT_DYLIB, forwarded == 0) — verifyBuilt's own doc comment in
	// pkg/proxylib/windows.go is explicit that an export table that could
	// not be READ "must not be reported as" a build that forwards nothing.
	// BuildWindows/BuildDarwin already draw that distinction inside the
	// message they return (each wraps its own cause with %w), so err is
	// returned HERE completely unwrapped and unmodified — adding a second
	// "build failed:" layer on top would not lose any information, but it
	// would bury the specific cause under a generic prefix an operator has
	// to read past, which is the flattening this task was dispatched to
	// avoid repeating one layer up from where pkg/proxylib already avoided it.
	if err != nil {
		return "", err
	}

	if opts.asJSON {
		data, merr := json.Marshal(proxylibJSONFromBuilt(built, mode))
		if merr != nil {
			return "", fmt.Errorf("proxylib: marshalling the JSON reply: %w", merr)
		}
		return string(data), nil
	}
	return renderProxylibText(built, mode), nil
}
