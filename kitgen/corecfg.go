package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"internal/sync-mesh/pkg/corecfg"
)

// `kitgen corecfg` writes and reads the configuration blob appended to a core
// image (pkg/corecfg).
//
// WHY IT EXISTS BEFORE THE RUST PATH DOES. The blob has to be producible and
// inspectable before anything can be built against it: milestone 4's Rust
// reader is developed against pkg/corecfg's vectors, and the batch tooling that
// configures N prebuilt cores is then a loop over a command that already works.
// `show` is also the only way an operator can answer the one question that
// matters after a hash burns — which variant is on this host.
//
// EVERY SECRET RULE THIS FILE FOLLOWS is the one kitgen/capmod.go arrived at the
// hard way: no flag carries a secret value, and no error echoes an argument.
// The second half is not caution for its own sake — capmod.go had SEVEN echo
// paths, closed one at a time, and the flag parser's own errors were among them,
// because a URL-safe base64 key can begin with '-' and be read as a flag.
//
// It takes no PSK of any kind, unlike `capmod sign`. The blob carries
// configuration and one PUBLIC key; there is no secret in it to protect.

func cmdCorecfg() {
	if err := runCorecfg(os.Args[2:], os.Getenv, os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

// runCorecfg has its inputs made explicit — args, environment, output streams —
// so what it prints, and what it refuses to print, is testable.
func runCorecfg(args []string, env func(string) string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		printCorecfgUsage(stderr)
		return fmt.Errorf("corecfg needs a subcommand: append or show")
	}
	switch args[0] {
	case "append":
		return corecfgAppend(args[1:], stdout)
	case "show":
		return corecfgShow(args[1:], stdout)
	case "help", "-h", "--help":
		printCorecfgUsage(stdout)
		return nil
	default:
		printCorecfgUsage(stderr)
		// Not quoted, in case it is a secret someone typed in the wrong place.
		return fmt.Errorf("unknown corecfg subcommand: want append or show")
	}
}

func printCorecfgUsage(w io.Writer) {
	fmt.Fprint(w, `
Usage:
  kitgen corecfg append --in <core> --out <configured> --key <pubkey-file> \
      [--profile P] [--caps C] [--build-id ID] [--argv0 NAME] [--identify S] \
      [--canary-tokens <file>] [--module-table <file>] [--module-source PEER] \
      [--salt <file>] [--variant N] [--variant-checksum SUM] [--force]
  kitgen corecfg show --in <configured> [--json]

append puts a core's build-time configuration in a blob appended to its own
image, for a core that cannot be stamped at link time. show reads it back.

The operator PUBLIC key is required and is read from a FILE. There is no PSK
flag of any kind: the blob carries configuration and one public key, and no
secret. Values that can be long or structured — the canary tokens, the module
table, the deployment salt — are read from files for the same reason.
`)
}

// corecfgFlags is the parsed form. Every field here is a file path or a plain
// value; none of them is a secret.
type corecfgFlags struct {
	in, out    string
	keyFile    string
	profile    string
	caps       string
	buildID    string
	argv0      string
	identify   string
	canaryFile string
	tableFile  string
	modSource  string
	saltFile   string
	variant    int
	variantSum string
	force      bool
	jsonOut    bool
}

// parseCorecfgFlags is deliberately hand-rolled rather than using the flag
// package: `flag` quotes the offending argument in its own error text, which is
// exactly the echo path this file must not have.
func parseCorecfgFlags(args []string) (corecfgFlags, error) {
	var f corecfgFlags
	str := map[string]*string{
		"--in": &f.in, "--out": &f.out, "--key": &f.keyFile,
		"--profile": &f.profile, "--caps": &f.caps, "--build-id": &f.buildID,
		"--argv0": &f.argv0, "--identify": &f.identify,
		"--canary-tokens": &f.canaryFile, "--module-table": &f.tableFile,
		"--module-source": &f.modSource, "--salt": &f.saltFile,
		"--variant-checksum": &f.variantSum,
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if p, ok := str[a]; ok {
			i++
			if i >= len(args) {
				return f, fmt.Errorf("%s needs a value", a)
			}
			*p = args[i]
			continue
		}
		switch a {
		case "--variant":
			i++
			if i >= len(args) {
				return f, fmt.Errorf("--variant needs a value")
			}
			n, err := strconv.Atoi(args[i])
			if err != nil || n < 0 {
				// The value is not echoed: a count is cheap to re-type and a
				// mistyped secret must not land in a log.
				return f, fmt.Errorf("--variant: not a non-negative number")
			}
			f.variant = n
		case "--force":
			f.force = true
		case "--json":
			f.jsonOut = true
		default:
			// Named flags are listed so the message is useful without echoing
			// what was typed.
			return f, fmt.Errorf("unknown flag (not quoted, in case it is a secret); " +
				"append takes --in --out --key --profile --caps --build-id --argv0 " +
				"--identify --canary-tokens --module-table --module-source --salt " +
				"--variant --variant-checksum --force, show takes --in --json")
		}
	}
	return f, nil
}

// readFileNoEcho reads a file and never lets its path reach an error.
//
// os.ReadFile returns a *PathError, and %v on one PRINTS THE PATH — so the
// obvious `fmt.Errorf("reading %s: %v", what, err)` leaks it for every failure
// that is not ENOENT: permission denied, ENOTDIR, a name over the OS limit. A
// reviewer found that gap after the ENOENT case had been handled carefully,
// which is exactly the shape of the seven echo paths kitgen/capmod.go closed
// one at a time. Unwrapping to the bare syscall error is the fix.
func readFileNoEcho(path, what string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err == nil {
		return b, nil
	}
	if os.IsNotExist(err) {
		return nil, fmt.Errorf("the %s does not exist (path not quoted, in case it is a secret)", what)
	}
	var pe *os.PathError
	if errors.As(err, &pe) {
		// pe.Err is the bare cause ("permission denied") with no path in it.
		return nil, fmt.Errorf("cannot read the %s: %v (path not quoted, in case it is a secret)", what, pe.Err)
	}
	return nil, fmt.Errorf("cannot read the %s (path not quoted, in case it is a secret)", what)
}

// readTrimmed reads a file whose content is one line: a key, a base64 table, a
// salt.
func readTrimmed(path, what string) (string, error) {
	b, err := readFileNoEcho(path, what+" file")
	if err != nil {
		return "", err
	}
	s := strings.TrimSpace(string(b))
	if s == "" {
		return "", fmt.Errorf("the %s file is empty", what)
	}
	if strings.ContainsAny(s, "\r\n") {
		return "", fmt.Errorf("the %s file holds more than one line; it must hold exactly one value", what)
	}
	return s, nil
}

func corecfgAppend(args []string, stdout io.Writer) error {
	f, err := parseCorecfgFlags(args)
	if err != nil {
		return err
	}
	for name, v := range map[string]string{"--in": f.in, "--out": f.out, "--key": f.keyFile} {
		if v == "" {
			return fmt.Errorf("corecfg append: %s is required", name)
		}
	}

	pub, err := readTrimmed(f.keyFile, "operator public key")
	if err != nil {
		return err
	}

	c := corecfg.Config{
		Profile:         f.profile,
		Caps:            f.caps,
		BuildID:         f.buildID,
		ModuleSource:    f.modSource,
		PublicKeyB64:    pub,
		Argv0:           f.argv0,
		IdentifyAgent:   f.identify,
		VariantIndex:    f.variant,
		VariantChecksum: f.variantSum,
	}
	for _, opt := range []struct {
		path string
		what string
		dst  *string
	}{
		{f.canaryFile, "canary tokens", &c.CanaryTokensB64},
		{f.tableFile, "module table", &c.ModuleTableB64},
		{f.saltFile, "deployment salt", &c.DeploymentSalt},
	} {
		if opt.path == "" {
			continue
		}
		v, err := readTrimmed(opt.path, opt.what)
		if err != nil {
			return err
		}
		*opt.dst = v
	}

	image, err := readFileNoEcho(f.in, "--in core")
	if err != nil {
		return err
	}
	// The output must be runnable: CreateTemp makes a 0600 file and Rename keeps
	// that mode, so without this a configured core cannot be executed at all.
	mode := os.FileMode(0o755)
	if st, serr := os.Stat(f.in); serr == nil {
		mode = st.Mode().Perm()
	}

	if !f.force {
		if _, err := os.Stat(f.out); err == nil {
			// Clobbering silently would leave an operator unable to notice they
			// configured the wrong file.
			return fmt.Errorf("the --out path already exists; pass --force to replace it")
		}
	}

	out, err := corecfg.Append(image, c)
	if err != nil {
		return err
	}
	// Written to a temp file in the same directory and renamed, so a failure
	// cannot leave a half-configured core where a whole one is expected.
	tmp, err := os.CreateTemp(filepath.Dir(f.out), ".corecfg-*")
	if err != nil {
		return fmt.Errorf("creating the output: %v", err)
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(out); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return fmt.Errorf("writing the output: %v", err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("closing the output: %v", err)
	}
	if err := os.Chmod(tmpName, mode); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("setting the output's mode: %v", err)
	}
	if err := os.Rename(tmpName, f.out); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("finishing the output: %v", err)
	}

	// Paths are NOT printed. An operator passing a secret to --in or --out by
	// mistake would otherwise have it captured by any CI that logs stdout, and
	// they already know which files they named.
	fmt.Fprintf(stdout, "[✓] configured a %d-byte core (+%d bytes of configuration)\n", len(image), len(out)-len(image))
	fmt.Fprintf(stdout, "    profile=%s caps=%s build-id=%s\n", orDash(c.Profile), orDash(c.Caps), orDash(c.BuildID))
	if c.VariantIndex != 0 || c.VariantChecksum != "" {
		fmt.Fprintf(stdout, "    variant %d (%s)\n", c.VariantIndex, orDash(c.VariantChecksum))
	}
	fmt.Fprintf(stdout, "    the blob is integrity-checked, NOT signed: image authenticity is\n")
	fmt.Fprintf(stdout, "      pkg/morph's job. `kitgen corecfg show` reads it back.\n")
	return nil
}

func corecfgShow(args []string, stdout io.Writer) error {
	f, err := parseCorecfgFlags(args)
	if err != nil {
		return err
	}
	if f.in == "" {
		return fmt.Errorf("corecfg show: --in is required")
	}
	image, err := readFileNoEcho(f.in, "--in core")
	if err != nil {
		return err
	}

	c, err := corecfg.Parse(image)
	if err != nil {
		// The three cases are already distinguished by pkg/corecfg and the
		// distinction is the point: "not configured yet" and "configured and
		// broken" call for different actions.
		return err
	}

	if f.jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(c)
	}

	for _, row := range [][2]string{
		{"profile", c.Profile},
		{"caps", c.Caps},
		{"build id", c.BuildID},
		{"argv0", c.Argv0},
		{"identify", c.IdentifyAgent},
		{"operator key", c.PublicKeyB64},
		{"deployment salt", c.DeploymentSalt},
		{"module source", c.ModuleSource},
		{"canary tokens", lenOrDash(c.CanaryTokensB64)},
		{"module table", lenOrDash(c.ModuleTableB64)},
		{"variant", variantLine(c)},
	} {
		fmt.Fprintf(stdout, "  %-16s %s\n", row[0], orDash(row[1]))
	}
	return nil
}

func orDash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}

func lenOrDash(s string) string {
	if s == "" {
		return ""
	}
	return fmt.Sprintf("%d bytes of base64", len(s))
}

func variantLine(c corecfg.Config) string {
	if c.VariantIndex == 0 && c.VariantChecksum == "" {
		// Not drawn from a batch: built on the operator's own host.
		return ""
	}
	return fmt.Sprintf("%d (%s)", c.VariantIndex, orDash(c.VariantChecksum))
}
