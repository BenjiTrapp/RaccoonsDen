package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/corecfg"
)

const (
	// A published test key, as the vectors use. No real build may trust it.
	testPubB64 = "QZjjJ6jUWDYurYUu3w1zfYgSDqFrAAnVZcMNXDa2gxo="
	// A 64-character hex secret, the shape `openssl rand -hex 32` produces. It
	// is passed in every argument position below and must never appear in
	// output: this exact check is why kitgen/capmod.go has seven closed echo
	// paths, and a new subcommand must not reopen one.
	hexSecret = "a1b2c3d4e5f6071829303a4b5c6d7e8f90a1b2c3d4e5f6071829303a4b5c6d7e"
)

func corecfgRun(args []string, env func(string) string) (string, string, error) {
	var out, errb bytes.Buffer
	err := runCorecfg(args, env, &out, &errb)
	return out.String(), errb.String(), err
}

func noEnvCorecfg(string) string { return "" }

// writeFakeCore puts a plausible unconfigured core on disk.
func writeFakeCore(t *testing.T, dir string) string {
	t.Helper()
	p := filepath.Join(dir, "core.bin")
	img := make([]byte, 2048)
	copy(img, []byte("MZ\x90\x00"))
	for i := 4; i < len(img); i++ {
		img[i] = byte(i * 11 % 251)
	}
	if err := os.WriteFile(p, img, 0o600); err != nil {
		t.Fatalf("writing the fake core: %v", err)
	}
	return p
}

func writeKeyFile(t *testing.T, dir string) string {
	t.Helper()
	p := filepath.Join(dir, "op.pub")
	if err := os.WriteFile(p, []byte(testPubB64+"\n"), 0o600); err != nil {
		t.Fatalf("writing the key file: %v", err)
	}
	return p
}

func TestCorecfgAppendThenShowReportsWhatWentIn(t *testing.T) {
	dir := t.TempDir()
	in := writeFakeCore(t, dir)
	key := writeKeyFile(t, dir)
	out := filepath.Join(dir, "core.configured")

	if _, errb, err := corecfgRun([]string{
		"append", "--in", in, "--out", out,
		"--key", key, "--profile", "minimal", "--caps", "core,bof",
		"--build-id", "a1b2c3d4e5f60718", "--argv0", "worker",
		"--identify", "internal/sync-mesh@v0.5.2",
	}, noEnvCorecfg); err != nil {
		t.Fatalf("append: %v\n%s", err, errb)
	}

	stdout, _, err := corecfgRun([]string{"show", "--in", out}, noEnvCorecfg)
	if err != nil {
		t.Fatalf("show: %v", err)
	}
	for _, want := range []string{"minimal", "core,bof", "a1b2c3d4e5f60718", "worker", "internal/sync-mesh@v0.5.2"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("show did not report %q; an operator who cannot read a core's configuration "+
				"back cannot answer which variant is on which host:\n%s", want, stdout)
		}
	}
}

func TestCorecfgTakesThePublicKeyFromAFile(t *testing.T) {
	dir := t.TempDir()
	in := writeFakeCore(t, dir)
	key := writeKeyFile(t, dir)
	out := filepath.Join(dir, "c.bin")

	if _, _, err := corecfgRun([]string{"append", "--in", in, "--out", out, "--key", key, "--profile", "minimal"}, noEnvCorecfg); err != nil {
		t.Fatalf("append with a key FILE failed: %v", err)
	}
	img, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("reading the configured core: %v", err)
	}
	got, err := corecfg.Parse(img)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if got.PublicKeyB64 != testPubB64 {
		t.Errorf("PublicKeyB64 = %q, want the key file's contents %q", got.PublicKeyB64, testPubB64)
	}
}

// The blob carries no secret at all, so unlike `capmod sign` this subcommand
// has no business with a pre-shared key. Asserting the absence is cheaper than
// discovering later that someone added one "for symmetry".
// A reviewer showed the first version of this could not fail: none of its
// argument lists passed --key, so every case died on "--key is required"
// whether or not the parser accepted a secret flag. Adding --psk to the parser
// would have left it green.
//
// Every list below is otherwise COMPLETE, so the only reason it can fail is the
// flag under test, and the control case proves that.
func TestCorecfgTakesNoFlagThatCouldCarryASecret(t *testing.T) {
	dir := t.TempDir()
	in := writeFakeCore(t, dir)
	key := writeKeyFile(t, dir)

	complete := func(extra ...string) []string {
		return append([]string{"append", "--in", in, "--out", filepath.Join(dir, "x-"+extra[0]+".bin"),
			"--key", key, "--profile", "minimal"}, extra...)
	}

	// The control: without the extra flag this succeeds, so a failure below can
	// only come from the flag itself.
	if _, _, err := corecfgRun([]string{"append", "--in", in, "--out", filepath.Join(dir, "control.bin"),
		"--key", key, "--profile", "minimal"}, noEnvCorecfg); err != nil {
		t.Fatalf("the control case failed, so every assertion below would pass for the wrong "+
			"reason: %v", err)
	}

	for _, extra := range [][]string{
		{"--psk", hexSecret},
		{"--psk-env", "MESH_PSK"},
		{"--key-value", testPubB64},
		{"--salt-value", "engagement-salt"},
	} {
		if _, _, err := corecfgRun(complete(extra...), noEnvCorecfg); err == nil {
			t.Errorf("%v: accepted a flag that could carry a secret, in a command that is "+
				"otherwise complete", extra)
		}
	}
}

// Important 3: the echo rule leaked on paths that EXIST but cannot be read.
// os.ReadFile returns a *PathError whose %v includes the path, and the original
// tests only ever exercised ENOENT.
func TestCorecfgErrorsDoNotEchoAnUnreadableExistingPath(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root: a 0000 file is still readable, so this test would be vacuous")
	}
	dir := t.TempDir()
	key := writeKeyFile(t, dir)

	// A file named after a secret, which exists and cannot be read.
	secretPath := filepath.Join(dir, hexSecret)
	if err := os.WriteFile(secretPath, []byte("x"), 0o000); err != nil {
		t.Fatalf("writing the unreadable file: %v", err)
	}

	for _, args := range [][]string{
		{"append", "--in", secretPath, "--out", filepath.Join(dir, "o1.bin"), "--key", key},
		{"append", "--in", writeFakeCore(t, dir), "--out", filepath.Join(dir, "o2.bin"), "--key", secretPath},
		{"show", "--in", secretPath},
	} {
		stdout, errb, err := corecfgRun(args, noEnvCorecfg)
		combined := stdout + errb
		if err != nil {
			combined += err.Error()
		}
		if strings.Contains(combined, hexSecret) {
			t.Errorf("%v: an unreadable EXISTING path was echoed; os.ReadFile's *PathError "+
				"carries the path and %%v prints it:\n%s", args[0:1], combined)
		}
	}
}

// Important 4: the output must still be executable. CreateTemp makes a 0600
// file and rename keeps that mode, so a configured core could not run — and the
// original tests wrote their input at 0600, so nothing noticed.
func TestCorecfgPreservesTheExecutableBit(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "core.bin")
	img := make([]byte, 1024)
	copy(img, []byte("MZ\x90\x00"))
	if err := os.WriteFile(in, img, 0o755); err != nil {
		t.Fatalf("writing an executable core: %v", err)
	}
	key := writeKeyFile(t, dir)
	out := filepath.Join(dir, "c.bin")

	if _, _, err := corecfgRun([]string{"append", "--in", in, "--out", out, "--key", key, "--profile", "minimal"}, noEnvCorecfg); err != nil {
		t.Fatalf("append: %v", err)
	}
	st, err := os.Stat(out)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if st.Mode().Perm()&0o111 == 0 {
		t.Errorf("the configured core has mode %v and is not executable: it cannot be run, which "+
			"is the only thing a core is for", st.Mode().Perm())
	}
}

func TestCorecfgShowOnAnUnconfiguredCoreSaysSo(t *testing.T) {
	dir := t.TempDir()
	in := writeFakeCore(t, dir)

	stdout, errb, err := corecfgRun([]string{"show", "--in", in}, noEnvCorecfg)
	if err == nil {
		t.Fatalf("show on an unconfigured core succeeded:\n%s", stdout)
	}
	if !strings.Contains(err.Error()+errb, "no configuration") {
		t.Errorf("show on an unconfigured core said %q; it must distinguish \"not configured yet\" "+
			"from \"configured and broken\", because the operator action differs", err)
	}
}

// Every error path, with a 64-character hex secret in each argument position.
// kitgen/capmod.go had seven echo paths and they were closed one at a time; the
// flag parser's own errors were among them, because a URL-safe base64 key can
// begin with '-' and be read as a flag.
func TestCorecfgErrorsNeverEchoAnArgument(t *testing.T) {
	dir := t.TempDir()
	in := writeFakeCore(t, dir)
	key := writeKeyFile(t, dir)
	out := filepath.Join(dir, "c.bin")

	for _, args := range [][]string{
		{hexSecret},
		{"append", hexSecret},
		{"append", "--in", hexSecret, "--out", out, "--key", key},
		{"append", "--in", in, "--out", out, "--key", hexSecret},
		{"append", "--in", in, "--out", out, "--key", key, "--profile", hexSecret, "--nonsense", hexSecret},
		{"show", "--in", hexSecret},
		{"-" + hexSecret},
	} {
		stdout, errb, err := corecfgRun(args, noEnvCorecfg)
		combined := stdout + errb
		if err != nil {
			combined += err.Error()
		}
		if strings.Contains(combined, hexSecret) {
			t.Errorf("%v: the secret appeared in output — it reaches stderr, a CI log and a "+
				"shell history:\n%s", args[0:1], combined)
		}
	}
}

func TestCorecfgRefusesToOverwriteWithoutForce(t *testing.T) {
	dir := t.TempDir()
	in := writeFakeCore(t, dir)
	key := writeKeyFile(t, dir)
	out := filepath.Join(dir, "c.bin")

	if _, _, err := corecfgRun([]string{"append", "--in", in, "--out", out, "--key", key, "--profile", "minimal"}, noEnvCorecfg); err != nil {
		t.Fatalf("first append: %v", err)
	}
	if _, _, err := corecfgRun([]string{"append", "--in", in, "--out", out, "--key", key, "--profile", "standard"}, noEnvCorecfg); err == nil {
		t.Error("append silently overwrote an existing output: a build that clobbers the previous " +
			"core gives an operator no way to notice they configured the wrong file")
	}
}

// The module table is base64 JSON in the ldflag today, and an operator will
// hand it over as a file. Round-tripping it is what connects this subcommand to
// the capability-module plane.
func TestCorecfgCarriesTheModuleTable(t *testing.T) {
	dir := t.TempDir()
	in := writeFakeCore(t, dir)
	key := writeKeyFile(t, dir)
	table := filepath.Join(dir, "table.b64")
	if err := os.WriteFile(table, []byte("eyJncm91cHMiOltdfQ==\n"), 0o600); err != nil {
		t.Fatalf("writing the table: %v", err)
	}
	out := filepath.Join(dir, "c.bin")

	if _, _, err := corecfgRun([]string{
		"append", "--in", in, "--out", out, "--key", key,
		"--profile", "minimal", "--module-table", table,
		"--module-source", "12D3KooWJqSZ25d4QZY2uvq6MSqs6vRZGCKyxPN649FY3F8D5s1Q",
	}, noEnvCorecfg); err != nil {
		t.Fatalf("append: %v", err)
	}
	img, _ := os.ReadFile(out)
	got, err := corecfg.Parse(img)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if got.ModuleTableB64 != "eyJncm91cHMiOltdfQ==" {
		t.Errorf("ModuleTableB64 = %q, want the file's contents with surrounding whitespace trimmed", got.ModuleTableB64)
	}
	if got.ModuleSource == "" {
		t.Error("ModuleSource is empty: a baked table with no source means the plane can never fetch anything")
	}
}

func TestCorecfgShowIsMachineReadable(t *testing.T) {
	dir := t.TempDir()
	in := writeFakeCore(t, dir)
	key := writeKeyFile(t, dir)
	out := filepath.Join(dir, "c.bin")
	if _, _, err := corecfgRun([]string{"append", "--in", in, "--out", out, "--key", key, "--profile", "minimal", "--variant", "7"}, noEnvCorecfg); err != nil {
		t.Fatalf("append: %v", err)
	}

	stdout, _, err := corecfgRun([]string{"show", "--in", out, "--json"}, noEnvCorecfg)
	if err != nil {
		t.Fatalf("show --json: %v", err)
	}
	var c corecfg.Config
	if err := json.Unmarshal([]byte(stdout), &c); err != nil {
		t.Fatalf("show --json did not emit parseable JSON: %v\n%s", err, stdout)
	}
	if c.VariantIndex != 7 {
		t.Errorf("VariantIndex = %d, want 7: the batch tooling in the second plan reads this back "+
			"to record which variant it drew", c.VariantIndex)
	}
}
