package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/libp2p/go-libp2p/core/crypto"

	"internal/sync-mesh/pkg/yggmesh"
)

// ovlIdentity runs the subcommand into a temp dir and returns what it printed
// and where it wrote the key.
func ovlIdentity(t *testing.T, args ...string) (out string, keyPath string, err error) {
	t.Helper()
	keyPath = filepath.Join(t.TempDir(), "hub.key")
	var buf bytes.Buffer
	err = runOvlIdentity(append([]string{"-o", keyPath}, args...), &buf)
	return buf.String(), keyPath, err
}

func lines(out string) []string {
	return strings.Split(strings.TrimRight(out, "\n"), "\n")
}

// loadLikeTheRascal does exactly what loadOrGenerateIdentity does with an
// existing file: crypto.UnmarshalPrivateKey over the raw bytes.
func loadLikeTheRascal(t *testing.T, path string) crypto.PrivKey {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	priv, err := crypto.UnmarshalPrivateKey(data)
	if err != nil {
		t.Fatalf("the rascal cannot load the key: %v", err)
	}
	return priv
}

func TestOvlIdentity_WritesA0600KeyFile(t *testing.T) {
	_, keyPath, err := ovlIdentity(t, "--host", "hub.example.com")
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("key file mode = %v, want 0600", fi.Mode().Perm())
	}
}

func TestOvlIdentity_PrintsTheKeyAndAPinnedPeeringURI(t *testing.T) {
	out, keyPath, err := ovlIdentity(t, "--host", "hub.example.com")
	if err != nil {
		t.Fatal(err)
	}
	pub, err := loadLikeTheRascal(t, keyPath).GetPublic().Raw()
	if err != nil {
		t.Fatal(err)
	}
	want := hex.EncodeToString(pub)

	ls := lines(out)
	if len(ls) != 3 {
		t.Fatalf("want 3 lines, got %d:\n%s", len(ls), out)
	}
	if !strings.Contains(ls[0], keyPath) {
		t.Errorf("line 1 does not name the identity path %q: %q", keyPath, ls[0])
	}
	if !strings.Contains(ls[1], want) {
		t.Errorf("line 2 does not carry the hex public key: %q", ls[1])
	}
	// The last line is the URI and nothing else, so it can be piped or pasted.
	u, err := url.Parse(ls[2])
	if err != nil {
		t.Fatalf("line 3 is not a URI: %q: %v", ls[2], err)
	}
	if u.Scheme != "tls" || u.Host != "hub.example.com:443" {
		t.Errorf("URI = %q, want tls://hub.example.com:443", ls[2])
	}
	if got := u.Query()["key"]; len(got) != 1 || got[0] != want {
		t.Errorf("URI pin = %v, want [%s]", got, want)
	}
}

func TestOvlIdentity_PrintsNoPassword(t *testing.T) {
	out, _, err := ovlIdentity(t, "--host", "hub.example.com")
	if err != nil {
		t.Fatal(err)
	}
	// Line 1 holds the test's temp path, which is named after this test.
	if rest := strings.Join(lines(out)[1:], "\n"); strings.Contains(strings.ToLower(rest), "password") {
		t.Errorf("output mentions a password:\n%s", out)
	}
	for _, l := range lines(out) {
		if u, err := url.Parse(l); err == nil && u.Query().Has("password") {
			t.Errorf("URI carries a password: %s", l)
		}
	}
	// The command takes no PSK: the password is derived inside the agent.
	var buf bytes.Buffer
	if err := runOvlIdentity([]string{"-o", filepath.Join(t.TempDir(), "k"), "--host", "h", "--psk", "x"}, &buf); err == nil {
		t.Error("--psk accepted; the command has no use for it")
	}
}

// secretBearing are inputs a rejection must not echo. The malformed ones are the
// real leak path: url.Parse wraps its whole input in a *url.Error.
var secretBearing = []struct{ name, listen, secret string }{
	{"password param", "tls://h:443?password=hunter2", "hunter2"},
	{"key param", "tls://h:443?key=hunter2", "hunter2"},
	{"userinfo", "tls://u:hunter2@h:443", "hunter2"},
	{"malformed port", "tls://u:hunter2@h:badport?password=hunter2", "hunter2"},
	{"malformed escape", "tls://h:443/%zzhunter2?password=hunter2", "hunter2"},
	{"bad scheme", "hunter2://h:443", "hunter2"},
	{"control character", "tls://h:443/\x7fhunter2", "hunter2"},
}

func TestOvlIdentity_ARejectedListenURIEchoesNothingAndCreatesNoKey(t *testing.T) {
	for _, c := range secretBearing {
		t.Run(c.name, func(t *testing.T) {
			out, keyPath, err := ovlIdentity(t, "--listen", c.listen)
			if err == nil {
				t.Fatalf("--listen %q accepted", c.listen)
			}
			if strings.Contains(err.Error(), c.secret) {
				t.Errorf("the error echoes the input: %v", err)
			}
			if strings.Contains(out, c.secret) {
				t.Errorf("the output echoes the input: %s", out)
			}
			if _, statErr := os.Stat(keyPath); !os.IsNotExist(statErr) {
				t.Errorf("a rejected invocation left a key file behind (stat err = %v)", statErr)
			}
		})
	}
}

func TestOvlIdentity_AStrayArgumentIsNotEchoed(t *testing.T) {
	out, keyPath, err := ovlIdentity(t, "--host", "h", "hunter2")
	if err == nil {
		t.Fatal("a positional argument was accepted")
	}
	if strings.Contains(err.Error(), "hunter2") || strings.Contains(out, "hunter2") {
		t.Errorf("the argument was echoed: %v / %s", err, out)
	}
	if _, statErr := os.Stat(keyPath); !os.IsNotExist(statErr) {
		t.Error("a rejected invocation left a key file behind")
	}
}

func TestOvlIdentity_RefusesAnIdentityThatIsNotEd25519(t *testing.T) {
	priv, _, err := crypto.GenerateSecp256k1Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := crypto.MarshalPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "other.key")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := runOvlIdentity([]string{"-o", path, "--host", "h"}, &buf); err == nil {
		t.Errorf("a non-ed25519 identity was accepted and printed a pin:\n%s", buf.String())
	}
	if buf.Len() != 0 {
		t.Errorf("output was printed for a rejected identity:\n%s", buf.String())
	}
	if got, _ := os.ReadFile(path); !bytes.Equal(got, raw) {
		t.Error("the rejected identity file was modified")
	}
}

func TestOvlIdentity_KeyIsLoadableByTheRascal(t *testing.T) {
	out, keyPath, err := ovlIdentity(t, "--host", "hub.example.com")
	if err != nil {
		t.Fatal(err)
	}
	priv := loadLikeTheRascal(t, keyPath)
	if priv.Type() != crypto.Ed25519 {
		t.Fatalf("key type = %v, want Ed25519", priv.Type())
	}
	// The URI's pin is the node's overlay key, which must also be its libp2p
	// identity: the same bytes, derived the way the transport derives them.
	u, _ := url.Parse(lines(out)[2])
	pinned, err := hex.DecodeString(u.Query().Get("key"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := yggmesh.PeerID(ed25519.PublicKey(pinned)); err != nil {
		t.Fatal(err)
	}
	raw, err := priv.Raw() // 64 bytes: seed || public
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw[32:], pinned) || !ed25519.PublicKey(pinned).Equal(ed25519.NewKeyFromSeed(raw[:32]).Public()) {
		t.Error("the pinned key is not the loaded identity's public key")
	}
}

func TestOvlIdentity_ReusesAnExistingIdentityAndNeverOverwrites(t *testing.T) {
	out1, keyPath, err := ovlIdentity(t, "--host", "hub.example.com")
	if err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(keyPath)

	var buf bytes.Buffer
	if err := runOvlIdentity([]string{"-o", keyPath, "--host", "hub.example.com"}, &buf); err != nil {
		t.Fatal(err)
	}
	if after, _ := os.ReadFile(keyPath); !bytes.Equal(before, after) {
		t.Error("an existing identity was rewritten")
	}
	if lines(buf.String())[2] != lines(out1)[2] {
		t.Errorf("second run printed a different URI:\n%s\n%s", out1, buf.String())
	}

	// A file that is not an identity is an error, and is left alone.
	bad := filepath.Join(t.TempDir(), "bad.key")
	os.WriteFile(bad, []byte("not a key"), 0o600)
	if err := runOvlIdentity([]string{"-o", bad, "--host", "h"}, &bytes.Buffer{}); err == nil {
		t.Error("a corrupt file was accepted")
	} else if strings.Contains(err.Error(), "not a key") {
		t.Errorf("the file's contents were echoed: %v", err)
	}
	if got, _ := os.ReadFile(bad); string(got) != "not a key" {
		t.Error("a corrupt file was overwritten")
	}
}

func TestOvlIdentity_NeedsADialableHost(t *testing.T) {
	if _, _, err := ovlIdentity(t); err == nil {
		t.Error("the default wildcard listen address was turned into a URI nobody can dial")
	}
	out, _, err := ovlIdentity(t, "--listen", "quic://203.0.113.9:7000")
	if err != nil {
		t.Fatal(err)
	}
	if u, _ := url.Parse(lines(out)[2]); u.Scheme != "quic" || u.Host != "203.0.113.9:7000" {
		t.Errorf("--listen not honoured: %s", lines(out)[2])
	}
	out, _, err = ovlIdentity(t, "--listen", "tls://0.0.0.0:8443", "--host", "hub.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if u, _ := url.Parse(lines(out)[2]); u.Host != "hub.example.com:8443" {
		t.Errorf("--host should replace the wildcard and keep the port: %s", lines(out)[2])
	}
	if _, _, err := ovlIdentity(t, "--host", "h", "--listen", "ftp://h:21"); err == nil {
		t.Error("an unsupported scheme was accepted")
	}
}
