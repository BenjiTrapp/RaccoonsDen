package loot

// CERTIFICATES, BUILT WITH REAL SANs.
//
// The one thing a certificate manager has to get right is the identity, and it
// is in the place Go throws away: Active Directory maps a certificate to an
// account by the userPrincipalName in an otherName SAN, and crypto/x509
// discards otherName entries entirely.
//
// So a certificate issued to a domain user parses cleanly, shows a convincing
// subject, and claims — as far as the standard library is concerned — NOBODY.
// That is the "looks right, is useless" failure, and the only way to test for
// it is to generate a certificate with a real UPN otherName and check it comes
// back out.
//
// The second thing is the verdict. "Can authenticate" is the conjunction of
// four independent conditions, and a manager that got it from any one of them
// would tell an operator to try a certificate that cannot work — or hide one
// that can.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

// upnSAN builds the otherName a Windows CA puts a userPrincipalName in:
//
//	GeneralName ::= [0] otherName SEQUENCE {
//	    type-id  OBJECT IDENTIFIER (1.3.6.1.4.1.311.20.2.3)
//	    value    [0] EXPLICIT UTF8String
//	}
//
// Written out by hand because that is the only way to produce one: no Go API
// emits it, which is the same reason none reads it.
func upnSAN(upn string) (pkix.Extension, error) {
	val, err := asn1.MarshalWithParams(upn, "utf8")
	if err != nil {
		return pkix.Extension{}, err
	}
	explicit, err := asn1.MarshalWithParams(asn1.RawValue{
		Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: val,
	}, "")
	if err != nil {
		return pkix.Extension{}, err
	}
	oid, err := asn1.Marshal(oidUPN)
	if err != nil {
		return pkix.Extension{}, err
	}
	inner := append(append([]byte{}, oid...), explicit...)
	otherName, err := asn1.MarshalWithParams(asn1.RawValue{
		Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: inner,
	}, "")
	if err != nil {
		return pkix.Extension{}, err
	}
	seq, err := asn1.Marshal(asn1.RawValue{
		Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true,
		Bytes: otherName,
	})
	if err != nil {
		return pkix.Extension{}, err
	}
	return pkix.Extension{
		Id:    asn1.ObjectIdentifier{2, 5, 29, 17}, // subjectAltName
		Value: seq,
	}, nil
}

type certOpts struct {
	cn        string
	upn       string
	dns       []string
	ekus      []x509.ExtKeyUsage
	unknown   []asn1.ObjectIdentifier
	notBefore time.Time
	notAfter  time.Time
	withKey   bool
}

func makeCert(t *testing.T, o certOpts) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if o.notBefore.IsZero() {
		o.notBefore = time.Now().Add(-time.Hour)
	}
	if o.notAfter.IsZero() {
		o.notAfter = time.Now().Add(90 * 24 * time.Hour)
	}
	tmpl := &x509.Certificate{
		SerialNumber:       big.NewInt(1337),
		Subject:            pkix.Name{CommonName: o.cn},
		Issuer:             pkix.Name{CommonName: "SEVENKINGDOMS-CA"},
		NotBefore:          o.notBefore,
		NotAfter:           o.notAfter,
		ExtKeyUsage:        o.ekus,
		UnknownExtKeyUsage: o.unknown,
		DNSNames:           o.dns,
	}
	if o.upn != "" {
		ext, err := upnSAN(o.upn)
		if err != nil {
			t.Fatal(err)
		}
		tmpl.ExtraExtensions = append(tmpl.ExtraExtensions, ext)
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	out := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if o.withKey {
		kb, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb})...)
	}
	return out
}

// THE UPN IS READ, AND THAT IS THE WHOLE POINT.
//
// crypto/x509 discards otherName SANs, so without reading it by hand a
// certificate issued to a domain user claims no identity at all — while
// parsing cleanly and showing a convincing subject.
func TestTheUPNSANIsReadBecauseGoThrowsItAway(t *testing.T) {
	pemBytes := makeCert(t, certOpts{
		cn:      "Administrator",
		upn:     "Administrator@sevenkingdoms.local",
		ekus:    []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		withKey: true,
	})

	// First: prove the standard library really does drop it, so this test is
	// about a real gap rather than a hypothetical one.
	block, _ := pem.Decode(pemBytes)
	std, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if len(std.EmailAddresses) > 0 || len(std.URIs) > 0 {
		t.Fatalf("the UPN landed in a field Go does parse; this test would then be " +
			"testing nothing")
	}

	c, err := ParseCertificate(pemBytes)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	if len(c.UPNs) != 1 || c.UPNs[0] != "Administrator@sevenkingdoms.local" {
		t.Fatalf("the UPN SAN was not read: %v — a certificate issued to a domain user "+
			"would appear to claim nobody", c.UPNs)
	}
	if !c.CanAuthenticate {
		t.Errorf("a client-auth certificate with a UPN, a key and a valid window cannot "+
			"authenticate: %v", c.Why)
	}
	if !strings.Contains(strings.Join(c.Why, " "), "UPN SAN") {
		t.Errorf("the verdict does not mention the UPN: %v", c.Why)
	}
}

// "CAN AUTHENTICATE" IS A CONJUNCTION. Any one condition missing makes the
// certificate useless for logging in, and the reason has to be stated — "no"
// without a reason sends the operator looking at the wrong thing.
func TestCanAuthenticateNeedsAllFourConditions(t *testing.T) {
	base := certOpts{
		cn: "Administrator", upn: "Administrator@sevenkingdoms.local",
		ekus: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, withKey: true,
	}

	// All four: yes.
	if c, _ := ParseCertificate(makeCert(t, base)); !c.CanAuthenticate {
		t.Fatalf("the complete case says no: %v", c.Why)
	}

	cases := []struct {
		name    string
		mod     func(*certOpts)
		wantWhy string
	}{
		{"no private key", func(o *certOpts) { o.withKey = false }, "NO PRIVATE KEY"},
		{"no authenticating EKU", func(o *certOpts) {
			o.ekus = []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}
		}, "NO authenticating EKU"},
		{"no SAN at all", func(o *certOpts) { o.upn = ""; o.dns = nil }, "NO UPN OR DNS SAN"},
		{"expired", func(o *certOpts) {
			o.notBefore = time.Now().Add(-48 * time.Hour)
			o.notAfter = time.Now().Add(-time.Hour)
		}, "EXPIRED"},
		{"not yet valid", func(o *certOpts) {
			o.notBefore = time.Now().Add(24 * time.Hour)
			o.notAfter = time.Now().Add(48 * time.Hour)
		}, "NOT YET VALID"},
	}
	for _, tc := range cases {
		o := base
		tc.mod(&o)
		c, err := ParseCertificate(makeCert(t, o))
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if c.CanAuthenticate {
			t.Errorf("%s: still reported as able to authenticate", tc.name)
		}
		if !strings.Contains(strings.Join(c.Why, " "), tc.wantWhy) {
			t.Errorf("%s: the reason does not say %q: %v", tc.name, tc.wantWhy, c.Why)
		}
	}
}

// A DNS-ONLY SAN IS ENOUGH FOR A MACHINE AND NOT FOR A USER, and saying so is
// the difference between an operator trying a machine certificate against a
// user logon and understanding why it failed.
func TestADNSOnlySANIsCalledOutAsMachineOnly(t *testing.T) {
	c, err := ParseCertificate(makeCert(t, certOpts{
		cn: "KINGSLANDING", dns: []string{"kingslanding.sevenkingdoms.local"},
		ekus: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, withKey: true,
	}))
	if err != nil {
		t.Fatal(err)
	}
	if !c.CanAuthenticate {
		t.Errorf("a machine certificate cannot authenticate: %v", c.Why)
	}
	why := strings.Join(c.Why, " ")
	if !strings.Contains(why, "machine account, not for a user") {
		t.Errorf("the verdict does not distinguish a machine from a user: %v", c.Why)
	}
}

// THE MICROSOFT AUTH EKUs ARE RECOGNISED. Go knows Client Authentication and
// nothing else that matters: Smart Card Logon and PKINIT are the two a
// certificate from an AD CS template most often carries, and both land in
// UnknownExtKeyUsage.
func TestTheMicrosoftAuthenticationEKUsAreRecognised(t *testing.T) {
	cases := map[string]asn1.ObjectIdentifier{
		"Smart Card Logon":             {1, 3, 6, 1, 4, 1, 311, 20, 2, 2},
		"PKINIT Client Authentication": {1, 3, 6, 1, 5, 2, 3, 4},
		"Certificate Request Agent":    {1, 3, 6, 1, 4, 1, 311, 20, 2, 1},
	}
	for name, oid := range cases {
		c, err := ParseCertificate(makeCert(t, certOpts{
			cn: "u", upn: "u@corp.test", unknown: []asn1.ObjectIdentifier{oid},
			withKey: true,
		}))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if c.AuthEKU != name {
			t.Errorf("%s (%s) came back as AuthEKU=%q — Go puts it in "+
				"UnknownExtKeyUsage and a manager that only reads ExtKeyUsage sees "+
				"nothing", name, oid, c.AuthEKU)
		}
		if !c.CanAuthenticate {
			t.Errorf("%s: cannot authenticate: %v", name, c.Why)
		}
	}
	// A non-authenticating unknown EKU is shown by NAME where known, so a
	// certificate that cannot log in says what it is for instead.
	c, _ := ParseCertificate(makeCert(t, certOpts{
		cn: "efs", upn: "u@corp.test", withKey: true,
		unknown: []asn1.ObjectIdentifier{{1, 3, 6, 1, 4, 1, 311, 10, 3, 4}},
	}))
	if c.AuthEKU != "" {
		t.Errorf("an EFS certificate claims the auth EKU %q", c.AuthEKU)
	}
	if !strings.Contains(strings.Join(c.EKUs, ","), "Encrypting File System") {
		t.Errorf("a known non-auth EKU is not named: %v", c.EKUs)
	}
	// And an EKU nobody named is SHOWN as its OID rather than dropped, so a
	// certificate does not look narrower than it is.
	c, _ = ParseCertificate(makeCert(t, certOpts{
		cn: "x", upn: "u@corp.test", withKey: true,
		unknown: []asn1.ObjectIdentifier{{1, 2, 3, 4, 5, 6, 7, 8}},
	}))
	if !strings.Contains(strings.Join(c.EKUs, ","), "1.2.3.4.5.6.7.8") {
		t.Errorf("an unnamed EKU was dropped: %v", c.EKUs)
	}
}

// NO EKU EXTENSION AT ALL MEANS ANY PURPOSE. An empty list is the absence of a
// restriction, not a restriction — and such a certificate authenticates.
// Treating it as "cannot" hides the broadest certificates there are.
func TestACertificateWithNoEKUIsUnrestricted(t *testing.T) {
	c, err := ParseCertificate(makeCert(t, certOpts{
		cn: "u", upn: "u@corp.test", withKey: true, // no EKUs at all
	}))
	if err != nil {
		t.Fatal(err)
	}
	if c.AuthEKU == "" {
		t.Errorf("a certificate with no EKU extension was treated as unable to "+
			"authenticate: %v", c.Why)
	}
	if !c.CanAuthenticate {
		t.Errorf("an unrestricted certificate cannot authenticate: %v", c.Why)
	}
	if !strings.Contains(strings.Join(c.EKUs, ","), "unrestricted") {
		t.Errorf("the EKU list does not say it is unrestricted: %v", c.EKUs)
	}
}

// RAW DER AND PEM BOTH PARSE. A .cer copied off a Windows host is DER; a
// certificate from a tool is usually PEM. Refusing one of them would be a
// refusal the operator cannot act on.
func TestBothPEMAndRawDERParse(t *testing.T) {
	pemBytes := makeCert(t, certOpts{cn: "u", upn: "u@corp.test",
		ekus: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	block, _ := pem.Decode(pemBytes)

	fromPEM, err := ParseCertificate(pemBytes)
	if err != nil {
		t.Fatalf("PEM: %v", err)
	}
	fromDER, err := ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("raw DER: %v", err)
	}
	if fromPEM.Serial != fromDER.Serial || fromPEM.Subject != fromDER.Subject {
		t.Errorf("PEM and DER disagree: %+v vs %+v", fromPEM, fromDER)
	}
	// Neither has a key, and both say so.
	for _, c := range []Certificate{fromPEM, fromDER} {
		if c.HasKey {
			t.Error("a certificate with no key reports one")
		}
	}
	// Garbage is refused with a message that says what was tried.
	if _, err := ParseCertificate([]byte("not a certificate")); err == nil {
		t.Error("random bytes parsed as a certificate")
	} else if !strings.Contains(err.Error(), "PEM then raw DER") {
		t.Errorf("the refusal does not say what was tried: %v", err)
	}
}

// THE LIMITS TRAVEL WITH THE ANSWER. The two that matter most: no chain is
// verified, and a DC in strong-mapping enforcement can reject a certificate
// this calls usable.
func TestTheCertificateAnalysisStatesWhatItCannotSee(t *testing.T) {
	h := strings.Join(CertificateHonesty(), " ")
	for what, want := range map[string]string{
		"no chain verification": "NO CHAIN IS VERIFIED",
		"why the UPN is manual": "DISCARDS otherName",
		"the conjunction":       "conjunction of four things",
		"strong mapping":        "KB5014754",
	} {
		if !strings.Contains(h, want) {
			t.Errorf("the honesty block does not cover %s (no %q)", what, want)
		}
	}
	// Strong mapping is the one that makes a "usable" verdict wrong in
	// practice, and it has to name the SID extension as the reason.
	if !strings.Contains(h, "SID security extension") {
		t.Error("the strong-mapping note does not say what a DC in enforcement requires")
	}
}
