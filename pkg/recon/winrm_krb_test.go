package recon

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jcmturner/gokrb5/v8/keytab"
	"github.com/masterzen/winrm"

	"internal/sync-mesh/pkg/krbauth"
)

// What is and is NOT verified here, stated plainly.
//
// VERIFIED offline: the Kerberos auth path is selected correctly, the ticket
// SOURCE is chosen by the documented precedence, the SPN defaults and overrides
// work, mutually exclusive options are refused, and a bad credential source fails
// BEFORE any WinRM traffic.
//
// NOT verified: the Kerberos wire legs (AS-REQ to the KDC, AP-REQ to the service)
// are gokrb5's and need a real KDC — there is none on this bench, and faking one
// would test the fake. So unlike WinRM pass-the-hash (winrm_pth_test.go, which IS
// exercised end-to-end against a verifying server), the Kerberos path is
// KAT/config-verified only. pkg/krbauth proves the part that is ours: that the NT
// hash really is the RC4 long-term key and that the keytab we hand gokrb5 is
// byte-identical to its own encoding.

const testNT = "a4f49c406510bdcab6824ee7c30fd852"

func TestWinRMKerberos_SelectsSourceAndReportsIt(t *testing.T) {
	nt, _ := hex.DecodeString(testNT)
	cfg := WinRMDialConfig{
		Host: "dc01.corp.local", Port: 5985,
		User: "svc_admin", Realm: "CORP.LOCAL", KDC: "10.0.0.1",
		Kerberos: true, NTHash: nt, Timeout: 5 * time.Second,
	}
	if _, err := NewWinRMExecutor(cfg); err != nil {
		t.Fatalf("NewWinRMExecutor with Kerberos + NT hash: %v", err)
	}
	// KrbSource travels back through the pointer form, which the command layer
	// uses to tell the operator whether an AS-REQ will be sent (observable on the
	// DC) or an existing ticket is reused.
	c := cfg
	if _, err := newWinRMExecutor(&c); err != nil {
		t.Fatal(err)
	}
	if c.KrbSource != "nthash(overpass-the-hash)" {
		t.Errorf("KrbSource = %q, want the overpass-the-hash source", c.KrbSource)
	}
}

func TestWinRMKerberos_PasswordAndCCacheSources(t *testing.T) {
	base := WinRMDialConfig{
		Host: "dc01.corp.local", Port: 5985, User: "u",
		Realm: "CORP.LOCAL", KDC: "10.0.0.1", Kerberos: true,
	}

	pw := base
	pw.Password = "p"
	if _, err := newWinRMExecutor(&pw); err != nil {
		t.Fatalf("password source: %v", err)
	}
	if pw.KrbSource != "password" {
		t.Errorf("KrbSource = %q, want password", pw.KrbSource)
	}

	// A ccache that cannot be read must fail HERE, before any WinRM traffic, and
	// must not silently fall back to another source.
	cc := base
	cc.CCache = filepath.Join(t.TempDir(), "absent")
	cc.Password = "p"
	if _, err := newWinRMExecutor(&cc); err == nil {
		t.Error("an unreadable ccache must be an error, not a fall-back to the password")
	}
}

func TestWinRMKerberos_RejectsConflictingOptions(t *testing.T) {
	cases := map[string]WinRMDialConfig{
		"kerberos + basic": {Host: "h", Port: 5986, HTTPS: true, Kerberos: true, Basic: true,
			User: "u", Realm: "R", Password: "p"},
		"kerberos without realm": {Host: "h", Port: 5985, Kerberos: true, User: "u", Password: "p"},
		"kerberos without any credential": {Host: "h", Port: 5985, Kerberos: true,
			User: "u", Realm: "R"},
	}
	for name, cfg := range cases {
		c := cfg
		if _, err := newWinRMExecutor(&c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestWinRMKerberos_SPNDefaultAndOverride(t *testing.T) {
	nt, _ := hex.DecodeString(testNT)
	base := WinRMDialConfig{
		Host: "dc01.corp.local", Port: 5985, User: "u",
		Realm: "CORP.LOCAL", KDC: "10.0.0.1", Kerberos: true, NTHash: nt,
	}
	dec, _, err := newKerberosTransportDecorator(base)
	if err != nil {
		t.Fatal(err)
	}
	kt, ok := dec().(*krbTransporter)
	if !ok {
		t.Fatalf("decorator returned %T, want *krbTransporter", dec())
	}
	if kt.spn != "HTTP/dc01.corp.local" {
		t.Errorf("default SPN = %q, want HTTP/dc01.corp.local", kt.spn)
	}

	over := base
	over.SPN = "WSMAN/dc01.corp.local"
	dec, _, err = newKerberosTransportDecorator(over)
	if err != nil {
		t.Fatal(err)
	}
	if kt = dec().(*krbTransporter); kt.spn != "WSMAN/dc01.corp.local" {
		t.Errorf("SPN override = %q", kt.spn)
	}
}

// Transport() must build the stack and derive the endpoint URL the same way the
// vendored library does, since Client.url is unexported and we rebuild it.
func TestWinRMKerberos_TransportBuildsURL(t *testing.T) {
	nt, _ := hex.DecodeString(testNT)
	dec, _, err := newKerberosTransportDecorator(WinRMDialConfig{
		Host: "dc01.corp.local", Port: 5985, User: "u",
		Realm: "CORP.LOCAL", KDC: "10.0.0.1", Kerberos: true, NTHash: nt,
	})
	if err != nil {
		t.Fatal(err)
	}
	kt := dec().(*krbTransporter)
	if err := kt.Transport(&winrm.Endpoint{Host: "dc01.corp.local", Port: 5985,
		Timeout: 5 * time.Second}); err != nil {
		t.Fatalf("Transport: %v", err)
	}
	if kt.url != "http://dc01.corp.local:5985/wsman" {
		t.Errorf("url = %q", kt.url)
	}
	if kt.cl == nil {
		t.Error("SPNEGO client not built")
	}

	// HTTPS must flip the scheme.
	kt2 := dec().(*krbTransporter)
	if err := kt2.Transport(&winrm.Endpoint{Host: "h", Port: 5986, HTTPS: true}); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(kt2.url, "https://") {
		t.Errorf("url = %q, want https", kt2.url)
	}

	// A malformed CA PEM must be refused rather than silently ignored.
	kt3 := dec().(*krbTransporter)
	if err := kt3.Transport(&winrm.Endpoint{Host: "h", Port: 5986, HTTPS: true,
		CACert: []byte("not a certificate")}); err == nil {
		t.Error("a malformed CA PEM was accepted")
	}
}

// The three Kerberos failures an operator actually hits must come back as
// actionable text, with the original error preserved.
func TestKrbHint(t *testing.T) {
	cases := map[string]struct{ in, want string }{
		"skew":  {"KRB_AP_ERR_SKEW clock skew too great", "clock skew"},
		"spn":   {"KDC_ERR_S_PRINCIPAL_UNKNOWN server not found in Kerberos database", "is not registered"},
		"etype": {"KDC_ERR_ETYPE_NOSUPP encryption type not supported", "RC4-HMAC"},
	}
	for name, c := range cases {
		got := krbHint(errTest(c.in), "HTTP/h")
		if !strings.Contains(got.Error(), c.want) {
			t.Errorf("%s: hint = %q, want it to mention %q", name, got, c.want)
		}
		if !strings.Contains(got.Error(), c.in) {
			t.Errorf("%s: the original error was dropped: %q", name, got)
		}
	}
	if krbHint(nil, "x") != nil {
		t.Error("krbHint(nil) must stay nil")
	}
	// An unrecognised error passes through unchanged.
	if got := krbHint(errTest("something else"), "x"); got.Error() != "something else" {
		t.Errorf("unexpected rewrite: %q", got)
	}
}

type errTest string

func (e errTest) Error() string { return string(e) }

// A keytab FILE source must be accepted end-to-end through the executor.
func TestWinRMKerberos_KeytabFileSource(t *testing.T) {
	// Reuse pkg/krbauth's encoder by writing a keytab gokrb5 itself can read: the
	// simplest route is to let the krbauth round-trip produce one.
	nt, _ := hex.DecodeString(testNT)
	ktObj, err := keytabFromHashForTest("u", "CORP.LOCAL", nt)
	if err != nil {
		t.Fatal(err)
	}
	blob, err := ktObj.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "u.keytab")
	if err := os.WriteFile(path, blob, 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := WinRMDialConfig{Host: "h", Port: 5985, User: "u", Realm: "CORP.LOCAL",
		KDC: "10.0.0.1", Kerberos: true, Keytab: path}
	if _, err := newWinRMExecutor(&cfg); err != nil {
		t.Fatalf("keytab source: %v", err)
	}
	if cfg.KrbSource != "keytab" {
		t.Errorf("KrbSource = %q, want keytab", cfg.KrbSource)
	}
}

// keytabFromHashForTest builds a keytab via pkg/krbauth so the test exercises the
// real encoder rather than a second, divergent implementation.
func keytabFromHashForTest(user, realm string, ntHash []byte) (*keytab.Keytab, error) {
	return krbauth.KeytabFromNTHash(user, realm, ntHash)
}
