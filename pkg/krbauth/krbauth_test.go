package krbauth

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jcmturner/gokrb5/v8/iana/etypeID"
	"github.com/jcmturner/gokrb5/v8/keytab"
	"github.com/jcmturner/gokrb5/v8/types"

	"internal/sync-mesh/pkg/ntlmv2"
)

// The load-bearing claim of this package is that an NT hash can stand in for a
// Kerberos RC4-HMAC long-term key — overpass-the-hash. Two things must hold for
// that to be true rather than hopeful:
//
//   1. the keytab this package hand-encodes must be byte-identical to what gokrb5
//      itself produces for the same key, and
//   2. the key gokrb5 derives from a password via RC4-HMAC string-to-key must be
//      exactly the NT hash pkg/ntlmv2 computes for that password.
//
// Both are verified below against gokrb5's own code, offline. If either breaks,
// overpass-the-hash silently authenticates with the wrong key.

const (
	testUser  = "User"
	testRealm = "DOMAIN"
	testPass  = "Password"
	// MD4(UTF16LE("Password")) — the MS-NLMP §4.2.4 NT hash.
	testNTHash = "a4f49c406510bdcab6824ee7c30fd852"
)

// TestNTHashIsTheRC4KerberosKey is the identity the whole feature rests on: for
// etype 23 (RC4-HMAC), Kerberos string-to-key IS the NT hash. Verified by letting
// gokrb5 derive the key from the password and comparing it to pkg/ntlmv2's hash.
func TestNTHashIsTheRC4KerberosKey(t *testing.T) {
	kt := keytab.New()
	if err := kt.AddEntry(testUser, testRealm, testPass, time.Unix(0, 0), 1, etypeID.RC4_HMAC); err != nil {
		t.Fatalf("gokrb5 AddEntry: %v", err)
	}
	pn := types.PrincipalName{NameType: 1, NameString: []string{testUser}}
	key, _, err := kt.GetEncryptionKey(pn, testRealm, 1, etypeID.RC4_HMAC)
	if err != nil {
		t.Fatalf("GetEncryptionKey: %v", err)
	}
	fromNTLM := ntlmv2.NTHashFromPassword(testPass)
	if !bytes.Equal(key.KeyValue, fromNTLM) {
		t.Fatalf("gokrb5 RC4 string-to-key = %x, pkg/ntlmv2 NT hash = %x — "+
			"overpass-the-hash would authenticate with the WRONG key",
			key.KeyValue, fromNTLM)
	}
	if got := hex.EncodeToString(key.KeyValue); got != testNTHash {
		t.Errorf("key = %s, want the MS-NLMP vector %s", got, testNTHash)
	}
}

// TestKeytabEncoderMatchesGokrb5 compares the hand-written keytab v2 encoder with
// gokrb5's own Marshal for the same principal, realm, etype, key, timestamp and
// kvno. Byte equality proves the format (big-endian, component counting, field
// order, the trailing 32-bit kvno) is right — a format bug would otherwise surface
// only as an unexplained KDC rejection.
func TestKeytabEncoderMatchesGokrb5(t *testing.T) {
	ts := time.Unix(0, 0)

	ref := keytab.New()
	if err := ref.AddEntry(testUser, testRealm, testPass, ts, 1, etypeID.RC4_HMAC); err != nil {
		t.Fatal(err)
	}
	want, err := ref.Marshal()
	if err != nil {
		t.Fatal(err)
	}

	got := encodeKeytab(testUser, testRealm, etypeID.RC4_HMAC,
		ntlmv2.NTHashFromPassword(testPass), ts, 1)

	if !bytes.Equal(got, want) {
		t.Fatalf("hand-encoded keytab differs from gokrb5's Marshal\n got: %x\nwant: %x", got, want)
	}
}

// And the round trip: gokrb5 must parse what we emit and hand back exactly the NT
// hash as the key for that principal.
func TestKeytabFromNTHash_RoundTrip(t *testing.T) {
	nt, _ := hex.DecodeString(testNTHash)
	kt, err := KeytabFromNTHash(testUser, testRealm, nt)
	if err != nil {
		t.Fatalf("KeytabFromNTHash: %v", err)
	}
	pn := types.PrincipalName{NameType: 1, NameString: []string{testUser}}
	key, kvno, err := kt.GetEncryptionKey(pn, testRealm, 1, etypeID.RC4_HMAC)
	if err != nil {
		t.Fatalf("GetEncryptionKey from our keytab: %v", err)
	}
	if !bytes.Equal(key.KeyValue, nt) {
		t.Errorf("key = %x, want the NT hash %x", key.KeyValue, nt)
	}
	if key.KeyType != etypeID.RC4_HMAC {
		t.Errorf("key type = %d, want RC4_HMAC (%d)", key.KeyType, etypeID.RC4_HMAC)
	}
	if kvno != 1 {
		t.Errorf("kvno = %d, want 1", kvno)
	}
}

func TestKeytabFromNTHash_Rejects(t *testing.T) {
	good, _ := hex.DecodeString(testNTHash)
	cases := map[string]struct {
		user, realm string
		hash        []byte
	}{
		"short hash": {testUser, testRealm, good[:8]},
		"no hash":    {testUser, testRealm, nil},
		"no user":    {"", testRealm, good},
		"no realm":   {testUser, "", good},
	}
	for name, c := range cases {
		if _, err := KeytabFromNTHash(c.user, c.realm, c.hash); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// ── configuration ────────────────────────────────────────────────────────────

func TestKrb5Conf(t *testing.T) {
	conf, err := Krb5Conf("corp.local", "dc01.corp.local")
	if err != nil {
		t.Fatalf("Krb5Conf: %v", err)
	}
	// The realm must be upper-cased: Kerberos realms are case-sensitive and a
	// lower-case realm is one of the classic silent failures.
	if conf.LibDefaults.DefaultRealm != "CORP.LOCAL" {
		t.Errorf("default_realm = %q, want CORP.LOCAL", conf.LibDefaults.DefaultRealm)
	}
	if len(conf.Realms) != 1 || conf.Realms[0].Realm != "CORP.LOCAL" {
		t.Fatalf("realms = %+v, want one CORP.LOCAL block", conf.Realms)
	}
	// An explicit KDC must get the default port appended, and DNS lookup must be
	// off so a broken resolver cannot override it.
	if len(conf.Realms[0].KDC) != 1 || conf.Realms[0].KDC[0] != "dc01.corp.local:88" {
		t.Errorf("kdc = %v, want [dc01.corp.local:88]", conf.Realms[0].KDC)
	}
	if conf.LibDefaults.DNSLookupKDC {
		t.Error("dns_lookup_kdc should be false when an explicit KDC is given")
	}

	// An explicit port must be preserved.
	conf, err = Krb5Conf("CORP.LOCAL", "10.0.0.1:8888")
	if err != nil {
		t.Fatal(err)
	}
	if conf.Realms[0].KDC[0] != "10.0.0.1:8888" {
		t.Errorf("kdc = %v, want the explicit port kept", conf.Realms[0].KDC)
	}

	// No KDC → no realm block, so gokrb5 falls back to DNS SRV discovery.
	conf, err = Krb5Conf("CORP.LOCAL", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(conf.Realms) != 0 {
		t.Errorf("realms = %+v, want none without a KDC", conf.Realms)
	}
}

func TestConfigValidate(t *testing.T) {
	nt, _ := hex.DecodeString(testNTHash)
	cases := map[string]struct {
		c  Config
		ok bool
	}{
		"password":      {Config{User: "u", Realm: "R", Password: "p"}, true},
		"nthash":        {Config{User: "u", Realm: "R", NTHash: nt}, true},
		"keytab":        {Config{User: "u", Realm: "R", KeytabPath: "/k"}, true},
		"ccache only":   {Config{CCachePath: "/tmp/cc"}, true}, // carries its own principal
		"no credential": {Config{User: "u", Realm: "R"}, false},
		"no user":       {Config{Realm: "R", Password: "p"}, false},
		"no realm":      {Config{User: "u", Password: "p"}, false},
		"short hash":    {Config{User: "u", Realm: "R", NTHash: nt[:4]}, false},
	}
	for name, c := range cases {
		err := c.c.Validate()
		if (err == nil) != c.ok {
			t.Errorf("%s: Validate() = %v, want ok=%v", name, err, c.ok)
		}
	}
}

// $KRB5CCNAME must be honoured, including the conventional FILE: prefix, because
// that is what kinit/getTGT.py leave behind.
func TestCCachePathHonoursEnv(t *testing.T) {
	t.Setenv("KRB5CCNAME", "FILE:/tmp/krb5cc_1000")
	if got := (Config{}).ccachePath(); got != "/tmp/krb5cc_1000" {
		t.Errorf("ccachePath = %q, want the FILE: prefix stripped", got)
	}
	// An explicit path wins over the environment.
	if got := (Config{CCachePath: "/explicit"}).ccachePath(); got != "/explicit" {
		t.Errorf("ccachePath = %q, want /explicit", got)
	}
}

func TestDefaultSPN(t *testing.T) {
	for in, want := range map[string]string{
		"dc01.corp.local":      "HTTP/dc01.corp.local",
		"dc01.corp.local:5985": "HTTP/dc01.corp.local",
		"10.0.0.5":             "HTTP/10.0.0.5", // no SPN exists for this — see RestGaps
	} {
		if got := DefaultSPN(in); got != want {
			t.Errorf("DefaultSPN(%q) = %q, want %q", in, got, want)
		}
	}
}

// ── source precedence ────────────────────────────────────────────────────────

// Resolve must pick the documented source and must NOT contact a KDC while doing
// so (client construction is lazy in gokrb5; the AS-REQ happens on first use).
func TestResolveSourcePrecedence(t *testing.T) {
	nt, _ := hex.DecodeString(testNTHash)

	// NT hash → overpass-the-hash.
	_, src, err := Resolve(Config{User: testUser, Realm: testRealm, KDC: "127.0.0.1", NTHash: nt})
	if err != nil {
		t.Fatalf("nthash source: %v", err)
	}
	if src != SourceNTHash {
		t.Errorf("source = %q, want %q", src, SourceNTHash)
	}

	// Password → plain AS-REQ.
	_, src, err = Resolve(Config{User: testUser, Realm: testRealm, KDC: "127.0.0.1", Password: testPass})
	if err != nil {
		t.Fatal(err)
	}
	if src != SourcePassword {
		t.Errorf("source = %q, want %q", src, SourcePassword)
	}

	// A keytab FILE wins over an NT hash.
	dir := t.TempDir()
	ktPath := filepath.Join(dir, "svc.keytab")
	ref := keytab.New()
	if err := ref.AddEntry(testUser, testRealm, testPass, time.Unix(0, 0), 1, etypeID.RC4_HMAC); err != nil {
		t.Fatal(err)
	}
	blob, err := ref.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ktPath, blob, 0o600); err != nil {
		t.Fatal(err)
	}
	_, src, err = Resolve(Config{User: testUser, Realm: testRealm, KDC: "127.0.0.1",
		KeytabPath: ktPath, NTHash: nt})
	if err != nil {
		t.Fatalf("keytab source: %v", err)
	}
	if src != SourceKeytab {
		t.Errorf("source = %q, want %q", src, SourceKeytab)
	}

	// A bad ccache must be a clear error, not a silent fall-through to another
	// source — otherwise an operator who meant to reuse a ticket would quietly
	// send an AS-REQ with a password and light up 4768 on the DC.
	_, _, err = Resolve(Config{User: testUser, Realm: testRealm, KDC: "127.0.0.1",
		CCachePath: filepath.Join(dir, "nope"), Password: testPass})
	if err == nil {
		t.Error("an unreadable ccache must be an error, not a fall-through to the password")
	}
	if err != nil && !strings.Contains(err.Error(), "ccache") {
		t.Errorf("error should name the ccache: %v", err)
	}
}

func TestRestGapsAreHonest(t *testing.T) {
	gaps := RestGaps()
	if len(gaps) < 5 {
		t.Fatalf("only %d rest-gaps — the honesty contract expects the real list", len(gaps))
	}
	joined := strings.ToLower(strings.Join(gaps, " "))
	for _, must := range []string{"spn", "kdc", "rc4", "4768", "skew", "s4u2"} {
		if !strings.Contains(joined, must) {
			t.Errorf("rest-gaps do not mention %q", must)
		}
	}
}

// The hash must never be formatted into an error.
func TestNoHashInErrors(t *testing.T) {
	nt, _ := hex.DecodeString(testNTHash)
	_, err := KeytabFromNTHash("", testRealm, nt)
	if err == nil {
		t.Fatal("expected an error")
	}
	if strings.Contains(err.Error(), testNTHash) {
		t.Errorf("SECRET LEAK: %v", err)
	}
}
