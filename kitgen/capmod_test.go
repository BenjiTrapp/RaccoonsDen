package main

// Tests for `kitgen capmod build|sign`.
//
// The one rule they exist to hold: signing is a separate step, and the build
// step has no key. controller/buildengine.go never holds the operator's private
// key — with none supplied it generates a pair, passes on only the public half,
// and shows the private half once — so the tool that produces a module cannot
// need a key, and the tool that signs one takes a key FILE, because a key on a
// command line is visible to every local user for as long as the process lives.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/capmod"
	"internal/sync-mesh/pkg/signing"
)

// keyFile writes a fresh operator key in the format `kitgen keygen` prints (the
// base64 of the 64-byte Ed25519 private key) and returns its path and parts.
func keyFile(t *testing.T) (path string, pub ed25519.PublicKey, priv ed25519.PrivateKey, privB64 string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	privB64 = base64.StdEncoding.EncodeToString(priv)
	path = filepath.Join(t.TempDir(), "operator.key")
	if err := os.WriteFile(path, []byte(privB64+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path, pub, priv, privB64
}

func writeModule(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "capmod-recon")
	if err := os.WriteFile(p, []byte(content), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func noEnv(string) string { return "" }

func envOf(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

// capmodRun runs one capmod invocation and returns what it said.
func capmodRun(args []string, env func(string) string) (stdout, stderr string, err error) {
	var o, e bytes.Buffer
	err = runCapmod(args, env, &o, &e)
	return o.String(), e.String(), err
}

func mustNotExist(t *testing.T, path, why string) {
	t.Helper()
	if _, err := os.Stat(path); err == nil {
		t.Errorf("%s exists: %s", path, why)
	}
}

func TestCapmodSignRefusesAnEmptyOrMissingKey(t *testing.T) {
	in := writeModule(t, "MZ-not-really-a-binary")
	dir := t.TempDir()

	empty := filepath.Join(dir, "empty.key")
	os.WriteFile(empty, nil, 0o600)
	blank := filepath.Join(dir, "blank.key")
	os.WriteFile(blank, []byte(" \n\t\n"), 0o600)

	for name, key := range map[string]string{
		"empty file":   empty,
		"blank file":   blank,
		"missing file": filepath.Join(dir, "nonesuch.key"),
		"a directory":  dir,
	} {
		out := filepath.Join(t.TempDir(), "m.sealed")
		_, _, err := capmodRun([]string{"sign", "--in", in, "--key", key, "--out", out}, noEnv)
		if err == nil {
			t.Errorf("%s: sign succeeded: an unsigned or wrongly signed module would be handed out as signed", name)
		}
		mustNotExist(t, out, name+": sign failed but left an output behind, which an operator could ship as if it were signed")
	}
}

func TestCapmodSignRefusesABadKey(t *testing.T) {
	in := writeModule(t, "payload")
	dir := t.TempDir()
	seed := make([]byte, ed25519.SeedSize)
	rand.Read(seed)
	short := make([]byte, 63)
	rand.Read(short)

	for name, content := range map[string]string{
		"not base64":          "this is not a key at all!!",
		"a 32-byte seed":      base64.StdEncoding.EncodeToString(seed),
		"63 bytes":            base64.StdEncoding.EncodeToString(short),
		"a public key":        base64.StdEncoding.EncodeToString(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)),
		"two keys on 2 lines": "AAAA\nBBBB",
	} {
		kp := filepath.Join(dir, strings.ReplaceAll(name, " ", "_")+".key")
		os.WriteFile(kp, []byte(content), 0o600)
		out := filepath.Join(t.TempDir(), "m.sealed")

		stdout, stderr, err := capmodRun([]string{"sign", "--in", in, "--key", kp, "--out", out}, noEnv)

		if err == nil {
			t.Errorf("%s: sign accepted it", name)
		}
		mustNotExist(t, out, name+": a malformed key still produced an output")
		for _, s := range []string{stdout, stderr, errString(err)} {
			if content != "" && strings.Contains(s, content) {
				t.Errorf("%s: the key material was echoed back: %q", name, s)
			}
		}
	}
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func TestCapmodSignedOutputOpensWithTheMatchingPubkey(t *testing.T) {
	keyPath, pub, _, _ := keyFile(t)
	payload := "\x7fELF pretend module bytes \x00\x01\x02"
	in := writeModule(t, payload)

	for _, tc := range []struct {
		name string
		psk  string // "" = unsealed
		args []string
		env  map[string]string
	}{
		{"unsealed", "", nil, nil},
		{"sealed under the PSK in the environment", "correct horse", []string{"--psk-env", "MESH_PSK"}, map[string]string{"MESH_PSK": "correct horse"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "m.sealed")
			args := append([]string{"sign", "--in", in, "--key", keyPath, "--out", out}, tc.args...)

			stdout, _, err := capmodRun(args, envOf(tc.env))
			if err != nil {
				t.Fatalf("sign: %v", err)
			}
			blob, err := os.ReadFile(out)
			if err != nil {
				t.Fatalf("no output: %v", err)
			}

			// The agent trusts a key by baking in its public half; do the same.
			if err := signing.AddOperatorKey(base64.StdEncoding.EncodeToString(pub)); err != nil {
				t.Fatal(err)
			}
			kid := signing.OperatorID(base64.StdEncoding.EncodeToString(pub))

			got, err := capmod.OpenModuleBy(blob, tc.psk, kid)
			if err != nil {
				t.Fatalf("the signed output does not open with the matching public key: %v — an agent would refuse a module its operator just signed", err)
			}
			if string(got) != payload {
				t.Errorf("payload changed in signing: %q", got)
			}
			if !strings.Contains(stdout, kid) {
				t.Errorf("sign did not print the signer KID %q: the operator has no way to check which key signed (stdout %q)", kid, stdout)
			}
			if tc.psk != "" {
				if _, err := capmod.OpenModuleBy(blob, "wrong psk", kid); !errors.Is(err, capmod.ErrSealOpen) {
					t.Errorf("a sealed module opened under the wrong PSK: %v", err)
				}
				if bytes.Contains(blob, []byte(payload)) {
					t.Error("the payload appears in the sealed output in the clear")
				}
			}
		})
	}
}

func TestCapmodSignedOutputDoesNotOpenForAnotherKey(t *testing.T) {
	keyPath, _, _, _ := keyFile(t)
	_, otherPub, _, _ := keyFile(t)
	in := writeModule(t, "payload")
	out := filepath.Join(t.TempDir(), "m.sealed")
	if _, _, err := capmodRun([]string{"sign", "--in", in, "--key", keyPath, "--out", out}, noEnv); err != nil {
		t.Fatal(err)
	}
	blob, _ := os.ReadFile(out)

	otherB64 := base64.StdEncoding.EncodeToString(otherPub)
	signing.AddOperatorKey(otherB64)
	if _, err := capmod.OpenModuleBy(blob, "", signing.OperatorID(otherB64)); !errors.Is(err, capmod.ErrBadSignature) {
		t.Errorf("a module signed by one key verified under another: %v", err)
	}
}

func TestCapmodSignRefusesAPSKEnvThatIsNotSet(t *testing.T) {
	keyPath, _, _, _ := keyFile(t)
	in := writeModule(t, "payload")
	for name, env := range map[string]map[string]string{
		"unset": nil,
		"empty": {"MESH_PSK": ""},
	} {
		out := filepath.Join(t.TempDir(), "m.sealed")
		_, _, err := capmodRun([]string{"sign", "--in", in, "--key", keyPath, "--out", out, "--psk-env", "MESH_PSK"}, envOf(env))
		if err == nil {
			t.Errorf("%s: sign succeeded: the operator asked for a seal, and an unsealed module would be attributable at rest", name)
		}
		mustNotExist(t, out, name+": a failed seal still produced an output")
	}
}

func TestCapmodSignWithoutPSKSaysItIsUnsealed(t *testing.T) {
	keyPath, _, _, _ := keyFile(t)
	in := writeModule(t, "payload")
	out := filepath.Join(t.TempDir(), "m.sealed")
	_, stderr, err := capmodRun([]string{"sign", "--in", in, "--key", keyPath, "--out", out}, noEnv)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stderr, "unsealed") {
		t.Errorf("stderr %q does not say the output is unsealed: an agent running with a PSK will refuse it, and the operator should hear why now", stderr)
	}
}

func TestCapmodSignRefusesEmptyOrMissingInput(t *testing.T) {
	keyPath, _, _, _ := keyFile(t)
	empty := writeModule(t, "")
	for name, in := range map[string]string{"empty": empty, "missing": filepath.Join(t.TempDir(), "nope")} {
		out := filepath.Join(t.TempDir(), "m.sealed")
		if _, _, err := capmodRun([]string{"sign", "--in", in, "--key", keyPath, "--out", out}, noEnv); err == nil {
			t.Errorf("%s input: sign succeeded", name)
		}
		mustNotExist(t, out, name+" input produced an output")
	}
}

func TestCapmodSignWillNotOverwriteItsInput(t *testing.T) {
	keyPath, _, _, _ := keyFile(t)
	in := writeModule(t, "payload")
	if _, _, err := capmodRun([]string{"sign", "--in", in, "--key", keyPath, "--out", in}, noEnv); err == nil {
		t.Error("sign accepted --out equal to --in: the unsigned build would be destroyed")
	}
	if b, _ := os.ReadFile(in); string(b) != "payload" {
		t.Errorf("the input was modified: %q", b)
	}
}

func TestCapmodSignLeavesAnExistingOutputAloneOnFailure(t *testing.T) {
	in := writeModule(t, "payload")
	out := filepath.Join(t.TempDir(), "m.sealed")
	os.WriteFile(out, []byte("previous good output"), 0o644)
	_, _, err := capmodRun([]string{"sign", "--in", in, "--key", filepath.Join(t.TempDir(), "nope"), "--out", out}, noEnv)
	if err == nil {
		t.Fatal("sign succeeded without a key")
	}
	if b, _ := os.ReadFile(out); string(b) != "previous good output" {
		t.Errorf("a failed sign rewrote the existing output to %q: a half-written file would be shipped as signed", b)
	}
}

// A key is only ever a FILE. If someone pastes the key itself, the tool must
// refuse AND must not repeat it: the message lands in terminal scrollback and CI
// logs, which is the leak the file-only rule exists to prevent.
func TestCapmodKeyNeverAppearsInArgvOrOutput(t *testing.T) {
	keyPath, _, priv, privB64 := keyFile(t)
	in := writeModule(t, "payload")

	t.Run("a key pasted as --key is refused and not echoed", func(t *testing.T) {
		out := filepath.Join(t.TempDir(), "m.sealed")
		stdout, stderr, err := capmodRun([]string{"sign", "--in", in, "--key", privB64, "--out", out}, noEnv)
		if err == nil {
			t.Fatal("sign accepted a key given on the command line")
		}
		mustNotExist(t, out, "a key pasted on the command line produced an output")
		for where, s := range map[string]string{"stdout": stdout, "stderr": stderr, "error": errString(err)} {
			if strings.Contains(s, privB64) || strings.Contains(s, privB64[:24]) {
				t.Errorf("%s repeats the key: %q", where, s)
			}
		}
		if !strings.Contains(errString(err), "file") {
			t.Errorf("error %q does not tell the operator --key takes a file", err)
		}
	})

	t.Run("a PSK pasted as --psk-env is refused and not echoed", func(t *testing.T) {
		const psk = "hunter2-the-actual-shared-key"
		out := filepath.Join(t.TempDir(), "m.sealed")
		stdout, stderr, err := capmodRun([]string{"sign", "--in", in, "--key", keyPath, "--out", out, "--psk-env", psk}, noEnv)
		if err == nil {
			t.Fatal("sign accepted something that is not an environment variable name")
		}
		mustNotExist(t, out, "output despite a bad --psk-env")
		for where, s := range map[string]string{"stdout": stdout, "stderr": stderr, "error": errString(err)} {
			if strings.Contains(s, psk) {
				t.Errorf("%s repeats the PSK: %q", where, s)
			}
		}
	})

	t.Run("a successful sign prints no key and writes none", func(t *testing.T) {
		out := filepath.Join(t.TempDir(), "m.sealed")
		stdout, stderr, err := capmodRun([]string{"sign", "--in", in, "--key", keyPath, "--out", out, "--psk-env", "MESH_PSK"},
			envOf(map[string]string{"MESH_PSK": "the-shared-key"}))
		if err != nil {
			t.Fatal(err)
		}
		blob, _ := os.ReadFile(out)
		for where, b := range map[string][]byte{"stdout": []byte(stdout), "stderr": []byte(stderr), "output file": blob} {
			if bytes.Contains(b, []byte(privB64)) || bytes.Contains(b, priv) || bytes.Contains(b, priv.Seed()) {
				t.Errorf("the private key appears in %s", where)
			}
			if bytes.Contains(b, []byte("the-shared-key")) {
				t.Errorf("the PSK appears in %s", where)
			}
		}
	})

	t.Run("the subcommands take no flag that could carry a secret", func(t *testing.T) {
		for _, args := range [][]string{
			{"sign", "--in", in, "--out", "x", "--key-value", privB64},
			{"sign", "--in", in, "--out", "x", "--psk", "secret"},
			{"build", "--group", "recon", "--os", "linux", "--arch", "amd64", "--out", "x", "--key", keyPath},
		} {
			if _, _, err := capmodRun(args, noEnv); err == nil {
				t.Errorf("%v: accepted a secret-carrying flag", args)
			}
		}
	})
}

// The regression behind the file-only rule's loophole: `openssl rand -hex 32`
// begins with a letter 37.5% of the time, and a 64-character identifier is a
// legal environment-variable NAME, so the secret passes envNameRE, the lookup
// finds nothing, and "--psk-env <secret> is not set" went to stderr and CI logs.
// Whether or not a value looks like a secret, no error may quote it.
func TestCapmodNeverEchoesAValueGivenInTheWrongPlace(t *testing.T) {
	keyPath, _, priv, privB64 := keyFile(t)
	in := writeModule(t, "payload")
	const hexSecret = "a3f1c07e9b2d4856e1f0a9c8b7d6e5f4031221100ffeeddccbbaa99887766554"
	if len(hexSecret) != 64 || !envNameRE.MatchString(hexSecret) {
		t.Fatalf("test secret must be a 64-char string that passes envNameRE, or it does not reach the echo")
	}

	assertSilent := func(t *testing.T, secret string, stdout, stderr string, err error) {
		t.Helper()
		if err == nil {
			t.Fatal("accepted")
		}
		for where, s := range map[string]string{"stdout": stdout, "stderr": stderr, "error": errString(err)} {
			if strings.Contains(s, secret) {
				t.Errorf("%s repeats the secret: %q", where, s)
			}
			if len(secret) > 16 && strings.Contains(s, secret[:16]) {
				t.Errorf("%s repeats part of the secret: %q", where, s)
			}
		}
	}

	t.Run("a hex secret passed as --psk-env, which is a legal variable name", func(t *testing.T) {
		out := filepath.Join(t.TempDir(), "m.sealed")
		stdout, stderr, err := capmodRun([]string{"sign", "--in", in, "--key", keyPath, "--out", out, "--psk-env", hexSecret}, noEnv)
		assertSilent(t, hexSecret, stdout, stderr, err)
		mustNotExist(t, out, "output despite an unset --psk-env")
		if !strings.Contains(errString(err), "--psk-env") {
			t.Errorf("error %q does not say which flag was wrong", err)
		}
	})

	t.Run("the same name set to the empty string", func(t *testing.T) {
		out := filepath.Join(t.TempDir(), "m.sealed")
		stdout, stderr, err := capmodRun([]string{"sign", "--in", in, "--key", keyPath, "--out", out, "--psk-env", hexSecret},
			envOf(map[string]string{hexSecret: ""}))
		assertSilent(t, hexSecret, stdout, stderr, err)
	})

	t.Run("a successful seal does not name the variable", func(t *testing.T) {
		out := filepath.Join(t.TempDir(), "m.sealed")
		stdout, stderr, err := capmodRun([]string{"sign", "--in", in, "--key", keyPath, "--out", out, "--psk-env", hexSecret},
			envOf(map[string]string{hexSecret: "the-shared-key"}))
		if err != nil {
			t.Fatal(err)
		}
		for where, s := range map[string]string{"stdout": stdout, "stderr": stderr} {
			if strings.Contains(s, hexSecret) {
				t.Errorf("%s repeats the --psk-env value: %q", where, s)
			}
		}
	})

	keyForms := map[string]string{
		"hex":                hex.EncodeToString(priv),
		"hex seed":           hex.EncodeToString(priv.Seed()),
		"unpadded base64":    base64.RawStdEncoding.EncodeToString(priv),
		"URL-safe base64":    base64.URLEncoding.EncodeToString(priv),
		"unpadded URL-safe":  base64.RawURLEncoding.EncodeToString(priv),
		"padded base64 seed": base64.StdEncoding.EncodeToString(priv.Seed()),
		"standard base64":    privB64,
		"a mangled key":      privB64[:60] + "!" + privB64[61:],
		"a truncated key":    privB64[:50],
	}
	for name, k := range keyForms {
		t.Run("a key pasted as --key: "+name, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "m.sealed")
			stdout, stderr, err := capmodRun([]string{"sign", "--in", in, "--key", k, "--out", out}, noEnv)
			assertSilent(t, k, stdout, stderr, err)
			mustNotExist(t, out, "output from a key given on the command line")
		})
	}

	t.Run("a --key path that does not exist is not quoted", func(t *testing.T) {
		missing := filepath.Join(t.TempDir(), "no-such-key-file-"+hexSecret[:12])
		out := filepath.Join(t.TempDir(), "m.sealed")
		stdout, stderr, err := capmodRun([]string{"sign", "--in", in, "--key", missing, "--out", out}, noEnv)
		assertSilent(t, "no-such-key-file", stdout, stderr, err)
	})

	// The rule is universal, not a list of secret slots: `kitgen capmod <psk>` is
	// as likely a slip as `--psk-env <psk>`.
	t.Run("a secret given where a subcommand is expected", func(t *testing.T) {
		stdout, stderr, err := capmodRun([]string{hexSecret}, noEnv)
		assertSilent(t, hexSecret, stdout, stderr, err)
		if !strings.Contains(errString(err), "build") || !strings.Contains(errString(err), "sign") {
			t.Errorf("error %q does not list the subcommands that exist", err)
		}
	})

	t.Run("a secret given as --group", func(t *testing.T) {
		out := filepath.Join(t.TempDir(), "m")
		stdout, stderr, err := capmodRun([]string{"build", "--group", hexSecret, "--os", "linux", "--arch", "amd64", "--out", out}, noEnv)
		assertSilent(t, hexSecret, stdout, stderr, err)
		if !strings.Contains(errString(err), "recon") {
			t.Errorf("error %q does not name the groups that exist", err)
		}
		mustNotExist(t, out, "output for an unknown group")
	})

	t.Run("a secret given as --os or --arch", func(t *testing.T) {
		for _, args := range [][]string{
			{"build", "--group", "recon", "--os", hexSecret, "--arch", "amd64", "--out", "x"},
			{"build", "--group", "recon", "--os", "linux", "--arch", hexSecret, "--out", "x"},
		} {
			stdout, stderr, err := capmodRun(args, noEnv)
			assertSilent(t, hexSecret, stdout, stderr, err)
			if !strings.Contains(errString(err), "linux/amd64") {
				t.Errorf("error %q does not list the platforms that exist", err)
			}
		}
	})

	t.Run("a secret that reaches the flag parser as an unknown flag", func(t *testing.T) {
		// A URL-safe base64 key can begin with '-', which makes it a flag name.
		dashed := "-" + hexSecret
		for _, args := range [][]string{
			{"sign", "--in", in, "--key", keyPath, "--out", "x", dashed},
			{"sign", dashed},
			{"sign", "--" + hexSecret + "=1"},
			{"build", dashed},
			{"build", "--" + hexSecret},
		} {
			stdout, stderr, err := capmodRun(args, noEnv)
			assertSilent(t, hexSecret, stdout, stderr, err)
		}
	})

	t.Run("a secret given as --in or --out that is not a path that exists", func(t *testing.T) {
		out := filepath.Join(t.TempDir(), "m.sealed")
		stdout, stderr, err := capmodRun([]string{"sign", "--in", "no-such-dir/" + hexSecret, "--key", keyPath, "--out", out}, noEnv)
		assertSilent(t, hexSecret, stdout, stderr, err)

		// With the host's toolchain, so the build gets as far as creating a file
		// next to --out, which is where the directory would be quoted.
		withTools(t, hostTools(t))
		stdout, stderr, err = capmodRun([]string{"build", "--group", "recon", "--os", "linux", "--arch", "amd64",
			"--out", filepath.Join(t.TempDir(), hexSecret, "m")}, noEnv)
		assertSilent(t, hexSecret, stdout, stderr, err)
		if !strings.Contains(errString(err), "cannot create a file next to --out") {
			t.Errorf("error %q is not the create-a-file failure this case exists to reach", err)
		}
	})

	t.Run("stray positional arguments are not quoted", func(t *testing.T) {
		for _, args := range [][]string{
			{"sign", "--in", in, "--key", keyPath, "--out", "x", hexSecret},
			{"build", "--group", "recon", "--os", "linux", "--arch", "amd64", "--out", "x", hexSecret},
		} {
			stdout, stderr, err := capmodRun(args, noEnv)
			assertSilent(t, hexSecret, stdout, stderr, err)
		}
	})
}

func TestCapmodRequiresAKnownSubcommand(t *testing.T) {
	for _, args := range [][]string{nil, {"frobnicate"}} {
		if _, _, err := capmodRun(args, noEnv); err == nil {
			t.Errorf("%v: accepted", args)
		}
	}
}

// ---- build ----

// hostTools is the build host's own toolchain and the checked-out tree standing
// in for the embedded one: kitgen's production path extracts an embedded Go
// toolchain and source archive, neither of which exists in a test build.
func hostTools(t *testing.T) func() (*capmodTools, error) {
	t.Helper()
	return func() (*capmodTools, error) {
		gobin, err := exec.LookPath("go")
		if err != nil {
			return nil, err
		}
		src, err := filepath.Abs("..")
		if err != nil {
			return nil, err
		}
		return &capmodTools{
			SrcDir: src,
			Go:     gobin,
			Env: func(goos, goarch string) []string {
				return append(os.Environ(), "GOOS="+goos, "GOARCH="+goarch, "CGO_ENABLED=0")
			},
			Cleanup: func() {},
		}, nil
	}
}

func withTools(t *testing.T, f func() (*capmodTools, error)) {
	t.Helper()
	old := capmodToolchain
	capmodToolchain = f
	t.Cleanup(func() { capmodToolchain = old })
}

func TestCapmodBuildWorksWithoutAnyKeyAndSaysTheResultIsUnsigned(t *testing.T) {
	withTools(t, hostTools(t))
	out := filepath.Join(t.TempDir(), "capmod-recon")

	// The environment holds no key and no PSK, and none is given: the build
	// must neither need nor look for one.
	stdout, stderr, err := capmodRun([]string{"build", "--group", "recon", "--os", runtime.GOOS, "--arch", runtime.GOARCH, "--out", out}, noEnv)
	if err != nil {
		t.Fatalf("a keyless build failed: %v\n%s\n%s", err, stdout, stderr)
	}

	fi, err := os.Stat(out)
	if err != nil || fi.Size() == 0 {
		t.Fatalf("no module produced: %v", err)
	}
	said := stdout + stderr
	for _, want := range []string{"unsigned", "capmod sign", "capmod-recon"} {
		if !strings.Contains(said, want) {
			t.Errorf("build output does not contain %q: an operator who ships this as-is would ship an unsigned module\n%s", want, said)
		}
	}
}

func TestCapmodBuildProducesAModuleThatAnswers(t *testing.T) {
	withTools(t, hostTools(t))
	out := filepath.Join(t.TempDir(), "capmod-recon")
	if _, _, err := capmodRun([]string{"build", "--group", "recon", "--os", runtime.GOOS, "--arch", runtime.GOARCH, "--out", out}, noEnv); err != nil {
		t.Fatal(err)
	}

	// Speak the contract to it: a task in, one result frame out.
	var task bytes.Buffer
	capmod.WriteFrame(&task, []byte(`{"command":"wql","args":"list"}`))
	cmd := exec.Command(out)
	cmd.Stdin = &task
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	if err := cmd.Run(); err != nil {
		t.Fatalf("the built module exited with %v", err)
	}
	b, err := capmod.ReadFrame(&stdout)
	if err != nil || !strings.Contains(string(b), `"output"`) {
		t.Errorf("the built module did not answer a task: (%q, %v)", b, err)
	}
}

func TestCapmodBuildRefusesGroupsThatCannotBeAModule(t *testing.T) {
	withTools(t, hostTools(t))
	for name, tc := range map[string]struct{ group, want string }{
		"baked-only":                {"media", "baked-only"},
		"the plane itself":          {"bof", "plane"},
		"unknown":                   {"nonesuch", "unknown"},
		"deliverable but no module": {"lateral", "no module"},
	} {
		out := filepath.Join(t.TempDir(), "m")
		stdout, stderr, err := capmodRun([]string{"build", "--group", tc.group, "--os", runtime.GOOS, "--arch", runtime.GOARCH, "--out", out}, noEnv)
		if err == nil {
			t.Errorf("%s: build succeeded", name)
			continue
		}
		if !strings.Contains(strings.ToLower(err.Error()), tc.want) {
			t.Errorf("%s: error %q does not say %q", name, err, tc.want)
		}
		if !strings.Contains(stdout+stderr+err.Error(), "no signable module") {
			t.Errorf("%s: a build that produced nothing must say so, in a form a caller can match on (got %q)", name, stdout+stderr+err.Error())
		}
		mustNotExist(t, out, name+": a refused build left a file that looks like a module")
	}
}

func TestCapmodBuildRejectsAnUnsupportedPlatform(t *testing.T) {
	withTools(t, hostTools(t))
	out := filepath.Join(t.TempDir(), "m")
	if _, _, err := capmodRun([]string{"build", "--group", "recon", "--os", "plan9", "--arch", "mips", "--out", out}, noEnv); err == nil {
		t.Error("build accepted plan9/mips")
	}
	mustNotExist(t, out, "unsupported platform left an output")
}

func TestCapmodBuildFailureLeavesNoOutput(t *testing.T) {
	// A source tree without the module: the stale-embedded-snapshot case, where
	// kitgen was built before cmd/capmod-recon existed.
	withTools(t, func() (*capmodTools, error) {
		tl, err := hostTools(t)()
		if err != nil {
			return nil, err
		}
		tl.SrcDir = t.TempDir()
		return tl, nil
	})
	out := filepath.Join(t.TempDir(), "m")
	_, _, err := capmodRun([]string{"build", "--group", "recon", "--os", runtime.GOOS, "--arch", runtime.GOARCH, "--out", out}, noEnv)
	if err == nil {
		t.Fatal("build succeeded against a tree with no module")
	}
	if !strings.Contains(err.Error(), "rebuild kitgen") {
		t.Errorf("error %q does not point at the stale snapshot", err)
	}
	mustNotExist(t, out, "a failed build left an output")
}

func TestCapmodBuildRequiresItsFlags(t *testing.T) {
	withTools(t, hostTools(t))
	for _, args := range [][]string{
		{"build"},
		{"build", "--group", "recon"},
		{"build", "--group", "recon", "--os", "linux", "--arch", "amd64"},
		{"build", "--os", "linux", "--arch", "amd64", "--out", "x"},
	} {
		if _, _, err := capmodRun(args, noEnv); err == nil {
			t.Errorf("%v: accepted", args)
		}
	}
}
