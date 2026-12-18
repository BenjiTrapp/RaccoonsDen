package main

// kitgen capmod — build and sign a Class II capability module.
//
//	kitgen capmod build --group recon --os windows --arch amd64 --out <path>
//	kitgen capmod sign  --in <path> --key <keyfile> --out <path.sealed> [--psk-env MESH_PSK]
//
// TWO STEPS, ON PURPOSE. controller/buildengine.go never holds the operator's
// private key: with none supplied it generates a pair, passes only the public
// half onward and shows the private half to the operator once. A module build
// that needed the key would pull the key into that pipeline. So `build` takes
// no key and cannot be given one, and says in so many words that what it made is
// unsigned; `sign` is the only step that sees the key, and it sees it as a FILE.
//
// SECRETS ARE NEVER ARGUMENTS. An argument vector is readable by every local
// user for the life of the process. --key is a path; --psk-env is the NAME of an
// environment variable. Both refuse a value that looks like the secret itself.
// What they cannot do is recognise every secret: a hex string that starts with a
// letter is a legal variable name, and a key in any unlisted encoding is a legal
// path. So no error here ever quotes the value of --key or --psk-env, nor a
// stray positional argument, whether or not the value looked like a secret.
//
// The rule is universal in this file, not a list of secret slots: nothing the
// operator typed is echoed unless it names something that exists (a file that
// was read, a group the manifest knows). `kitgen capmod <psk>` is as likely a
// slip as `--psk-env <psk>`, so an unknown subcommand, group, platform or flag
// is reported by what was expected instead. TestCapmodNeverEchoes… holds it.
//
// Not supported, and said here rather than left to be discovered: garble. The
// module is built with -trimpath and stripped, the same as the agent's plain
// path, but not obfuscated.

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"

	"internal/sync-mesh/pkg/capmod"
	capmodplan "internal/sync-mesh/pkg/capmod/plan"
	"internal/sync-mesh/pkg/signing"
)

const (
	// maxKeyFile bounds what is read as a key: a real key file is ~90 bytes, and
	// "--key /dev/zero" or a wrong file should fail, not be slurped.
	maxKeyFile = 4 << 10
	// maxModuleFile bounds what is signed. A module is a single Go executable.
	maxModuleFile = 256 << 20
)

// envNameRE is what an environment variable NAME looks like. A PSK pasted into
// --psk-env may fail it (punctuation) or may not (a hex string starting with a
// letter passes), so it is a courtesy and NOT the protection: the protection is
// that no error prints the --psk-env value. The check is also what stops
// "NAME=value" from being read as a name.
var envNameRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)

func cmdCapmod() {
	if err := runCapmod(os.Args[2:], os.Getenv, os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

// runCapmod is the subcommand with its inputs made explicit (args, environment,
// output streams) so that what it prints, and what it refuses to, can be tested.
func runCapmod(args []string, env func(string) string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		printCapmodUsage(stderr)
		return fmt.Errorf("capmod needs a subcommand: build or sign")
	}
	switch args[0] {
	case "build":
		return capmodBuild(args[1:], stdout, stderr)
	case "sign":
		return capmodSign(args[1:], env, stdout, stderr)
	case "gaps", "restgaps":
		// The honesty surface, as a subverb rather than printed after every
		// build: it is eight paragraphs and burying them under a successful
		// build is how they stop being read. `build` points at it instead.
		fmt.Fprintln(stdout, "Capability module plane — what it COSTS (honesty contract):")
		for _, g := range capmodplan.RestGaps() {
			fmt.Fprintf(stdout, "  - %s\n", wrapIndent(g, 76, "    "))
		}
		return nil
	case "help", "-h", "--help":
		printCapmodUsage(stdout)
		return nil
	default:
		printCapmodUsage(stderr)
		return fmt.Errorf("unknown capmod subcommand (not quoted, in case it is a secret): want build or sign")
	}
}

func printCapmodUsage(w io.Writer) {
	fmt.Fprint(w, `
Usage:
  kitgen capmod build --group <group> --os <os> --arch <arch> --out <path>
  kitgen capmod sign  --in <path> --key <keyfile> --out <path.sealed> [--psk-env <NAME>]
  kitgen capmod gaps

build compiles the group's module. It takes no key and produces an UNSIGNED
executable, which no agent will run. sign signs it with the operator key read
from a FILE (the base64 private key 'kitgen keygen' prints) and, if --psk-env
names an environment variable that holds the mesh pre-shared key, seals it under
that key. Neither the key nor the PSK is ever an argument.

gaps prints what the module plane costs: the Windows on-disk plaintext module and
its self-delete that can fail, what a captured module gives away, the groups and
commands that cannot be delivered, and the third-party rules a module core still
matches. Read it before deciding to deliver a capability rather than carry it.
`)
}

// ---- build ----

// capmodTools is what a module build needs: a Go toolchain and the source tree.
// In production both are embedded in kitgen; a test supplies the host's.
type capmodTools struct {
	SrcDir  string
	Go      string
	Env     func(goos, goarch string) []string
	Cleanup func()
}

// capmodToolchain yields the tools for a build. A variable so a test can supply
// the host's toolchain: the embedded one exists only in a `make kitgen` build.
var capmodToolchain = embeddedCapmodTools

func embeddedCapmodTools() (*capmodTools, error) {
	if err := ensureToolchain(); err != nil {
		return nil, err
	}
	gobin, err := goBin()
	if err != nil {
		return nil, err
	}
	root, err := goRoot()
	if err != nil {
		return nil, err
	}
	tmp, err := os.MkdirTemp("", "kitgen-capmod-*")
	if err != nil {
		return nil, fmt.Errorf("cannot create a build directory: %w", err)
	}
	src, err := sourceSnapshot()
	if err != nil {
		os.RemoveAll(tmp)
		return nil, err
	}
	if err := extractTarGz(src, tmp); err != nil {
		os.RemoveAll(tmp)
		return nil, fmt.Errorf("source extraction failed: %w", err)
	}
	return &capmodTools{
		SrcDir:  tmp,
		Go:      gobin,
		Env:     func(goos, goarch string) []string { return buildEnv(root, goos, goarch, tmp) },
		Cleanup: func() { os.RemoveAll(tmp) },
	}, nil
}

// noModule is the one shape of "this build produced nothing a caller can sign".
// The phrase is stable on purpose: a pipeline that drives kitgen can match on it
// rather than on the reason, which will change.
func noModule(format string, a ...any) error {
	return fmt.Errorf("no signable module produced: "+format, a...)
}

func capmodBuild(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("capmod build", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	group := fs.String("group", "", "capability group (required)")
	goos := fs.String("os", "", "target OS (required)")
	goarch := fs.String("arch", "", "target architecture (required)")
	out := fs.String("out", "", "where to write the unsigned module (required)")
	if err := fs.Parse(args); err != nil {
		return fmt.Errorf("capmod build: %s (build takes --group, --os, --arch and --out, and no key)", flagProblem(fs, err))
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("capmod build: unexpected positional argument (%d given; not quoted, in case it is a secret): "+
			"build takes only --group, --os, --arch and --out", fs.NArg())
	}
	for name, v := range map[string]string{"--group": *group, "--os": *goos, "--arch": *goarch, "--out": *out} {
		if v == "" {
			return fmt.Errorf("capmod build: %s is required", name)
		}
	}
	if !platformSupported(*goos, *goarch) {
		return noModule("unsupported --os/--arch combination (not quoted, in case it is a secret); supported: %s", platformList())
	}

	manifest := capmodplan.Manifest()
	p, ok := manifest[*group]
	if !ok {
		names := make([]string, 0, len(manifest))
		for g := range manifest {
			names = append(names, g)
		}
		sort.Strings(names)
		return noModule("unknown capability group (not quoted, in case it is a secret); have: %s", strings.Join(names, ", "))
	}
	switch p.Verdict {
	case capmod.VerdictBakedOnly:
		return noModule("group %q is baked-only: %s. It is compiled into the agent and is never a module", *group, p.Reason)
	case capmod.VerdictPlane:
		return noModule("group %q is the module plane itself (Class I), not a Class II module", *group)
	}
	if p.ModuleID == "" {
		return noModule("group %q names no module", *group)
	}

	tools, err := capmodToolchain()
	if err != nil {
		return noModule("%v", err)
	}
	defer tools.Cleanup()

	pkgDir := filepath.Join("cmd", string(p.ModuleID))
	if fi, err := os.Stat(filepath.Join(tools.SrcDir, pkgDir)); err != nil || !fi.IsDir() {
		return noModule("no module %q (%s) in the source tree this kitgen carries — either group %q has no module yet, "+
			"or this kitgen's embedded source predates it (rebuild kitgen with 'make kitgen')", p.ModuleID, pkgDir, *group)
	}

	absOut, err := filepath.Abs(*out)
	if err != nil {
		return noModule("invalid --out: %v", cause(err))
	}
	// Build to a sibling temp file and rename on success: a failed or interrupted
	// build must not leave something at --out that looks like a module.
	tmp, err := os.CreateTemp(filepath.Dir(absOut), ".capmod-build-*")
	if err != nil {
		return noModule("cannot create a file next to --out (its directory is not quoted): %v", cause(err))
	}
	tmpPath := tmp.Name()
	tmp.Close()
	defer os.Remove(tmpPath)

	buildArgs := []string{"build", "-trimpath", "-buildvcs=false", "-ldflags", "-s -w", "-o", tmpPath}
	if _, err := os.Stat(filepath.Join(tools.SrcDir, "vendor", "modules.txt")); err == nil {
		buildArgs = append(buildArgs, "-mod=vendor")
	}
	buildArgs = append(buildArgs, "./"+filepath.ToSlash(pkgDir))
	cmd := exec.Command(tools.Go, buildArgs...)
	cmd.Dir = tools.SrcDir
	cmd.Env = tools.Env(*goos, *goarch)
	fmt.Fprintf(stdout, "[*] Building %s for %s/%s...\n", p.ModuleID, *goos, *goarch)
	if b, err := cmd.CombinedOutput(); err != nil {
		return noModule("compilation of %s failed: %v\n%s", p.ModuleID, err, strings.TrimSpace(string(b)))
	}

	data, err := os.ReadFile(tmpPath)
	if err != nil || len(data) == 0 {
		return noModule("the compiler reported success and produced no executable (%v)", err)
	}
	if err := os.Chmod(tmpPath, 0o755); err != nil {
		return noModule("%v", err)
	}
	if err := os.Rename(tmpPath, absOut); err != nil {
		return noModule("cannot move the module into place: %v", err)
	}

	sum := sha256.Sum256(data)
	fmt.Fprintf(stdout, "[✓] %s %s/%s: %s (%d bytes, sha256 %s)\n", p.ModuleID, *goos, *goarch, absOut, len(data), hex.EncodeToString(sum[:]))
	fmt.Fprintf(stdout, "    unsigned module: no agent will run this until it is signed. Next:\n")
	fmt.Fprintf(stdout, "      kitgen capmod sign --in %s --key <operator-key-file> --out %s.sealed [--psk-env MESH_PSK]\n", absOut, absOut)
	// Pointed at rather than printed: the gaps are eight paragraphs, and
	// printing them after every successful build is how they stop being read.
	// The two that bear on this artefact directly are named here.
	fmt.Fprintf(stdout, "    what this costs: `kitgen capmod gaps` — notably that Windows runs the\n")
	fmt.Fprintf(stdout, "      module from %%TEMP%% in plaintext with a self-delete that can fail, and\n")
	fmt.Fprintf(stdout, "      that whoever picks this file up gets the whole capability group.\n")
	return nil
}

func platformList() string {
	var l []string
	for _, p := range supportedPlatforms {
		l = append(l, p.OS+"/"+p.Arch)
	}
	return strings.Join(l, ", ")
}

// cause is the underlying reason of an error from the os package, without the
// path it carries: *fs.PathError prints the path, and a path the operator typed
// that does not exist may be a secret typed in the wrong place.
func cause(err error) error {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err
	}
	var le *os.LinkError
	if errors.As(err, &le) {
		return le.Err
	}
	return errors.New("the underlying error carries a path, which is not repeated")
}

// flagProblem says what the flag parser objected to without repeating it. The
// flag package quotes what it was given ("flag provided but not defined: -X"),
// and an argument that begins with '-' can be a URL-safe base64 key.
func flagProblem(fs *flag.FlagSet, err error) string {
	if errors.Is(err, flag.ErrHelp) {
		return "help requested; run 'kitgen capmod help'"
	}
	var names []string
	fs.VisitAll(func(f *flag.Flag) { names = append(names, "--"+f.Name) })
	return "a flag was not recognised or is missing its value (not quoted, in case a secret was given in its place); flags: " +
		strings.Join(names, " ")
}

func platformSupported(goos, goarch string) bool {
	for _, p := range supportedPlatforms {
		if p.OS == goos && p.Arch == goarch {
			return true
		}
	}
	return false
}

// ---- sign ----

func capmodSign(args []string, env func(string) string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("capmod sign", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	in := fs.String("in", "", "the unsigned module (required)")
	keyPath := fs.String("key", "", "PATH of the operator private-key file (required)")
	out := fs.String("out", "", "where to write the signed module (required)")
	pskEnv := fs.String("psk-env", "", "NAME of the environment variable holding the mesh PSK, to seal the module")
	if err := fs.Parse(args); err != nil {
		return fmt.Errorf("capmod sign: %s (sign takes --in, --key <file>, --out and optionally --psk-env <NAME>; "+
			"a key or PSK is never an argument)", flagProblem(fs, err))
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("capmod sign: unexpected positional argument (%d given; not quoted, in case it is a secret): "+
			"sign takes only --in, --key, --out and --psk-env", fs.NArg())
	}
	for name, v := range map[string]string{"--in": *in, "--key": *keyPath, "--out": *out} {
		if v == "" {
			return fmt.Errorf("capmod sign: %s is required", name)
		}
	}

	// Refuse a secret in the wrong place BEFORE anything else, and without
	// repeating it.
	if looksLikeKey(*keyPath) {
		return fmt.Errorf("capmod sign: --key takes the PATH of a key file, not the key. A key on the command line is " +
			"visible to every local user while this runs; put it in a file (mode 0600) and pass that")
	}
	psk := ""
	if *pskEnv != "" {
		if !envNameRE.MatchString(*pskEnv) {
			return fmt.Errorf("capmod sign: --psk-env takes the NAME of an environment variable (like MESH_PSK), not the key itself " +
				"(the value given is not repeated here)")
		}
		psk = env(*pskEnv)
		if psk == "" {
			return fmt.Errorf("capmod sign: the environment variable named by --psk-env is not set or is empty (its name is not " +
				"repeated here, in case a key was given in its place): refusing to produce an unsealed module when a seal was asked for")
		}
	}

	priv, warn, err := readSigningKey(*keyPath)
	if err != nil {
		return err
	}
	defer wipeBytes(priv)
	if warn != "" {
		fmt.Fprintf(stderr, "warning: %s\n", warn)
	}

	payload, err := readModuleInput(*in)
	if err != nil {
		return err
	}
	if sameFile(*in, *out) {
		return fmt.Errorf("capmod sign: --out is the same file as --in: the unsigned module would be overwritten")
	}

	sealed, err := capmod.SealModule(payload, ed25519.PrivateKey(priv), psk)
	if err != nil {
		return fmt.Errorf("capmod sign: %w", err)
	}
	if err := writeFileAtomic(*out, sealed, 0o644); err != nil {
		return fmt.Errorf("capmod sign: cannot write the output: %w", err)
	}

	pub := base64.StdEncoding.EncodeToString(ed25519.PrivateKey(priv).Public().(ed25519.PublicKey))
	fmt.Fprintf(stdout, "[✓] signed %s -> %s (%d bytes)\n", *in, *out, len(sealed))
	fmt.Fprintf(stdout, "    signer KID: %s\n", signing.OperatorID(pub))
	if psk != "" {
		fmt.Fprintf(stdout, "    sealed under the PSK from the environment variable named by --psk-env\n")
	} else {
		fmt.Fprintf(stderr, "warning: the output is unsealed (no --psk-env). An agent running with a PSK will refuse it, "+
			"and the module is attributable at rest.\n")
	}
	return nil
}

// looksLikeKey reports whether s decodes, as hex or as any of the four base64
// alphabets (standard or URL-safe, padded or not), to the size of an Ed25519
// private key or its seed. A file path essentially never does. This catches the
// common pastes; it is not the guarantee, because nothing that fails it is ever
// quoted back either.
func looksLikeKey(s string) bool {
	s = strings.TrimSpace(s)
	if len(s) < 40 {
		return false
	}
	isKeySize := func(n int) bool { return n == ed25519.PrivateKeySize || n == ed25519.SeedSize }
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil && isKeySize(len(b)) {
			return true
		}
	}
	b, err := hex.DecodeString(s)
	return err == nil && isKeySize(len(b))
}

// readSigningKey reads the private key from path. Every failure is an error, and
// none quotes the file's contents: a malformed key is still a secret.
func readSigningKey(path string) (key []byte, warn string, err error) {
	fi, err := os.Stat(path)
	if err != nil {
		// The path is not quoted: it does not exist, so it may be the key.
		return nil, "", fmt.Errorf("capmod sign: cannot read the key file given as --key (%v); --key takes the PATH of a file "+
			"holding the key, and the value given is not repeated here", cause(err))
	}
	if !fi.Mode().IsRegular() {
		return nil, "", fmt.Errorf("capmod sign: %q is not a regular file", path)
	}
	if fi.Size() == 0 {
		return nil, "", fmt.Errorf("capmod sign: the key file %q is empty: refusing to sign with no key", path)
	}
	if fi.Size() > maxKeyFile {
		return nil, "", fmt.Errorf("capmod sign: %q is %d bytes, too large to be a key file", path, fi.Size())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, "", fmt.Errorf("capmod sign: cannot read the key file %q: %v", path, cause(err))
	}
	defer wipeBytes(raw)
	text := strings.TrimSpace(string(raw))
	if text == "" {
		return nil, "", fmt.Errorf("capmod sign: the key file %q holds no key: refusing to sign", path)
	}
	if strings.ContainsAny(text, " \t\r\n") {
		return nil, "", fmt.Errorf("capmod sign: %q does not hold exactly one base64 key", path)
	}
	b, err := base64.StdEncoding.DecodeString(text)
	if err != nil {
		return nil, "", fmt.Errorf("capmod sign: %q is not base64 (expected the private key 'kitgen keygen' prints)", path)
	}
	if len(b) != ed25519.PrivateKeySize {
		wipeBytes(b)
		return nil, "", fmt.Errorf("capmod sign: %q decodes to %d bytes, want the %d-byte Ed25519 private key "+
			"('kitgen keygen' prints it as 88 characters of base64)", path, len(b), ed25519.PrivateKeySize)
	}
	priv := ed25519.PrivateKey(b)
	if !priv.Public().(ed25519.PublicKey).Equal(ed25519.NewKeyFromSeed(priv.Seed()).Public()) {
		wipeBytes(b)
		return nil, "", fmt.Errorf("capmod sign: %q is not a consistent Ed25519 key (its public half does not match its seed)", path)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
		warn = fmt.Sprintf("the key file %q is readable by other users (mode %04o); restrict it with chmod 600", path, fi.Mode().Perm())
	}
	return b, warn, nil
}

func readModuleInput(path string) ([]byte, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("capmod sign: cannot read the file given as --in (its path is not quoted): %v", cause(err))
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("capmod sign: --in %q is not a regular file", path)
	}
	if fi.Size() == 0 {
		return nil, fmt.Errorf("capmod sign: --in %q is empty: there is no module to sign", path)
	}
	if fi.Size() > maxModuleFile {
		return nil, fmt.Errorf("capmod sign: --in %q is %d bytes; a module is one executable", path, fi.Size())
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("capmod sign: cannot read --in %q: %v", path, cause(err))
	}
	return b, nil
}

func sameFile(a, b string) bool {
	aa, err1 := filepath.Abs(a)
	bb, err2 := filepath.Abs(b)
	if err1 == nil && err2 == nil && aa == bb {
		return true
	}
	fa, err1 := os.Stat(a)
	fb, err2 := os.Stat(b)
	return err1 == nil && err2 == nil && os.SameFile(fa, fb)
}

// writeFileAtomic writes via a sibling temp file and a rename, so a failure at
// any point leaves path as it was: absent, or the previous complete output. A
// half-written signed module is the one outcome that must not exist.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".capmod-sign-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			tmp.Close()
			os.Remove(name)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(name, perm); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	ok = true
	return nil
}

func wipeBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
